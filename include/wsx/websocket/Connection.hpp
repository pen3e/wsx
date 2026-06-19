// wsx/websocket/Connection.hpp
// The per-peer WebSocket protocol engine.
//
// Lifecycle: Handshaking -> Open -> Closing -> Closed. All state is owned and
// mutated exclusively on the connection's EventLoop thread, so the hot path is
// lock-free; cross-thread sends are marshalled via EventLoop::post(). The class
// is reference-counted (enable_shared_from_this) so a pending posted task can
// keep it alive even as the loop tears the fd down — eliminating the classic
// use-after-free on connection close.
//
// Hardening highlights:
//   * Every decoder error maps to a defined Close code, never UB.
//   * Fragment reassembly is bounded by ConnectionGuard (size + count).
//   * Text payloads are UTF-8 validated incrementally (RFC 6455 §8.1).
//   * Control frames are answered immediately and can interleave fragments.
//   * Outbound backpressure: a bounded send queue; overflow closes the peer.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "wsx/core/Metrics.hpp"
#include "wsx/network/EventLoop.hpp"
#include "wsx/network/Transport.hpp"
#include "wsx/protocol/FrameCodec.hpp"
#include "wsx/protocol/Handshake.hpp"
#include "wsx/security/ConnectionGuard.hpp"
#include "wsx/utils/Logger.hpp"
#include "wsx/utils/Utf8.hpp"
#include "wsx/websocket/Config.hpp"

#if defined(WSX_ENABLE_DEFLATE)
#include "wsx/websocket/DeflateCodec.hpp"
#endif

namespace wsx::websocket {

enum class MessageType { Text, Binary };

#if defined(__linux__)

class Connection : public std::enable_shared_from_this<Connection> {
public:
    using Clock = std::chrono::steady_clock;
    using Ptr = std::shared_ptr<Connection>;

    // Application callbacks. Invoked on the connection's loop thread.
    using MessageHandler = std::function<void(Connection&, MessageType, std::span<const std::uint8_t>)>;
    using OpenHandler    = std::function<void(Connection&)>;
    using CloseHandler   = std::function<void(Connection&, std::uint16_t code, std::string_view reason)>;

    Connection(std::unique_ptr<network::ITransport> transport,
               network::EventLoop& loop,
               const ServerConfig& cfg,
               std::string peer)
        : transport_(std::move(transport)),
          loop_(loop),
          cfg_(cfg),
          peer_(std::move(peer)),
          decoder_(cfg.maxFramePayload, /*requireMask=*/true),
          guard_(cfg.limits) {
        lastActivity_ = Clock::now();
    }

    ~Connection() {
        core::metricAdd(core::Metrics::instance().connectionsActive, -1);
    }

    void setMessageHandler(MessageHandler h) { onMessage_ = std::move(h); }
    void setOpenHandler(OpenHandler h) { onOpen_ = std::move(h); }
    void setCloseHandler(CloseHandler h) { onClose_ = std::move(h); }

    [[nodiscard]] const std::string& peer() const noexcept { return peer_; }
    [[nodiscard]] bool isOpen() const noexcept { return state_ == State::Open; }
    [[nodiscard]] bool finished() const noexcept { return state_ == State::Closed; }

    // Registers the fd with the loop and begins the handshake. Must be called
    // on the loop thread.
    void start() {
        auto self = shared_from_this();
        loop_.add(transport_->fd(), network::kReadable | network::kWritable,
                  [self](std::uint32_t events) { self->onEvent(events); });
        // Kick TLS handshake (no-op for plain TCP).
        onEvent(network::kReadable);
    }

    // --- public send API (thread-safe) ---------------------------------------
    // Safe to call from any thread; the actual enqueue+flush runs on the loop.
    void sendText(std::string_view text) {
        sendMessage(MessageType::Text,
                    {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
    }
    void sendBinary(std::span<const std::uint8_t> data) {
        sendMessage(MessageType::Binary, data);
    }

    void sendMessage(MessageType type, std::span<const std::uint8_t> data) {
        std::vector<std::uint8_t> owned(data.begin(), data.end());
        auto self = shared_from_this();
        loop_.post([self, type, payload = std::move(owned)]() mutable {
            if (self->state_ != State::Open) return;
            const auto op = (type == MessageType::Text) ? protocol::OpCode::Text
                                                        : protocol::OpCode::Binary;
            self->enqueueFrame(op, payload, /*fin=*/true);
            core::metricInc(core::Metrics::instance().messagesSent);
        });
    }

    // Initiates the closing handshake.
    void close(std::uint16_t code = 1000, std::string_view reason = {}) {
        auto self = shared_from_this();
        loop_.post([self, code, r = std::string(reason)]() {
            self->doClose(code, r);
        });
    }

    // Called periodically by the server's tick for heartbeat + timeout sweep.
    void onTick(Clock::time_point now) {
        if (state_ == State::Closed) return;

        const auto idle = now - lastActivity_;
        if (state_ == State::Handshaking &&
            idle > cfg_.handshakeTimeout) {
            core::metricInc(core::Metrics::instance().timeouts);
            terminate("handshake timeout");
            return;
        }
        if (idle > cfg_.idleTimeout) {
            core::metricInc(core::Metrics::instance().timeouts);
            doClose(1001, "idle timeout");
            return;
        }
        if (state_ == State::Open && now - lastPing_ > cfg_.pingInterval) {
            sendPing();
            lastPing_ = now;
        }
        if (state_ == State::Closing && now - closeStarted_ > cfg_.closeTimeout) {
            terminate("close timeout");
        }
    }

private:
    enum class State { Handshaking, Open, Closing, Closed };

    // ---- event dispatch -----------------------------------------------------
    void onEvent(std::uint32_t events) {
        if (state_ == State::Closed) return;
        if (events & (network::kError | network::kHangup)) {
            // Still try a final read to drain a clean close, then tear down.
        }

        if (!tlsReady_) {
            const auto r = transport_->handshake();
            if (r == network::IoResult::WantRead || r == network::IoResult::WantWrite) {
                rearm(r);
                return;
            }
            if (r != network::IoResult::Ok) { terminate("tls handshake failed"); return; }
            tlsReady_ = true;
        }

        if (events & network::kWritable) flushOutbound();
        if (events & (network::kReadable | network::kWritable)) doRead();
    }

    void rearm(network::IoResult r) {
        std::uint32_t mask = network::kReadable;
        if (r == network::IoResult::WantWrite || !sendQueue_.empty())
            mask |= network::kWritable;
        loop_.modify(transport_->fd(), mask);
    }

    // ---- reading ------------------------------------------------------------
    void doRead() {
        // Edge-triggered: drain until WouldBlock.
        std::uint8_t buf[16 * 1024];
        for (;;) {
            const auto st = transport_->read(buf);
            switch (st.result) {
                case network::IoResult::Ok:
                    lastActivity_ = Clock::now();
                    core::metricInc(core::Metrics::instance().bytesReceived, st.bytes);
                    if (!ingest({buf, st.bytes})) return;  // connection torn down
                    break;
                case network::IoResult::WouldBlock:
                case network::IoResult::WantRead:
                    return;
                case network::IoResult::WantWrite:
                    rearm(network::IoResult::WantWrite);
                    return;
                case network::IoResult::Closed:
                    handlePeerClosed();
                    return;
                case network::IoResult::Error:
                    terminate("read error");
                    return;
            }
        }
    }

    // Returns false if the connection was destroyed during processing.
    bool ingest(std::span<const std::uint8_t> bytes) {
        if (state_ == State::Handshaking) {
            return ingestHandshake(bytes);
        }
        return ingestFrames(bytes);
    }

    // ---- handshake ----------------------------------------------------------
    bool ingestHandshake(std::span<const std::uint8_t> bytes) {
        handshakeBuf_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        protocol::HandshakeRequest req;
        const auto pr = protocol::parseHandshakeRequest(handshakeBuf_, req);
        switch (pr) {
            case protocol::HandshakeParse::Incomplete:
                if (handshakeBuf_.size() > protocol::kMaxHandshakeBytes) {
                    rejectHandshake(431, "Request Header Fields Too Large");
                    return false;
                }
                return true;
            case protocol::HandshakeParse::TooLarge:
                rejectHandshake(431, "Request Header Fields Too Large");
                return false;
            case protocol::HandshakeParse::Malformed:
                rejectHandshake(400, "Bad Request");
                return false;
            case protocol::HandshakeParse::Ok:
                break;
        }

        auto accept = protocol::validateUpgrade(req);
        if (!accept) {
            rejectHandshake(400, "Bad Request");
            return false;
        }

        // permessage-deflate negotiation. We only advertise support when we can
        // actually inflate (WSX_ENABLE_DEFLATE) — otherwise we would hand the
        // application compressed bytes, a correctness bug.
        std::vector<std::string> extra;
#if defined(WSX_ENABLE_DEFLATE)
        if (cfg_.enablePermessageDeflate) {
            if (auto ext = req.header("sec-websocket-extensions");
                ext && ext->find("permessage-deflate") != std::string_view::npos) {
                deflateNegotiated_ = true;
                // server_no_context_takeover bounds per-connection memory.
                inflater_ = std::make_unique<DeflateCodec>(
                    15, /*noContextTakeover=*/true, cfg_.limits.maxMessageBytes);
                extra.emplace_back(
                    "Sec-WebSocket-Extensions: permessage-deflate; "
                    "client_no_context_takeover; server_no_context_takeover");
            }
        }
#endif

        const std::string resp = protocol::buildHandshakeResponse(*accept, extra);
        queueRaw({reinterpret_cast<const std::uint8_t*>(resp.data()), resp.size()});
        flushOutbound();

        state_ = State::Open;
        lastPing_ = Clock::now();
        WSX_INFO("ws").msg("connection open").kv("peer", peer_);
        if (onOpen_) onOpen_(*this);
        if (state_ != State::Open) return false;  // onOpen may have closed us

        // If the client pipelined frame bytes right after the handshake (same
        // TCP segment), they were appended to handshakeBuf_ and must not be
        // dropped — feed the remainder to the frame decoder.
        const std::size_t headerEnd = handshakeBuf_.find("\r\n\r\n");
        const std::size_t consumed = headerEnd + 4;
        std::string leftover = handshakeBuf_.substr(consumed);
        handshakeBuf_.clear();
        handshakeBuf_.shrink_to_fit();
        if (!leftover.empty()) {
            return ingestFrames({reinterpret_cast<const std::uint8_t*>(leftover.data()),
                                 leftover.size()});
        }
        return true;
    }

    void rejectHandshake(int status, std::string_view reason) {
        core::metricInc(core::Metrics::instance().handshakeFailures);
        const std::string resp = protocol::buildHandshakeError(status, reason);
        queueRaw({reinterpret_cast<const std::uint8_t*>(resp.data()), resp.size()});
        flushOutbound();
        terminate("handshake rejected");
    }

    // ---- frame processing ---------------------------------------------------
    bool ingestFrames(std::span<const std::uint8_t> bytes) {
        auto status = decoder_.consume(bytes);
        for (;;) {
            if (status == protocol::DecodeStatus::Error) {
                core::metricInc(core::Metrics::instance().protocolErrors);
                doClose(static_cast<std::uint16_t>(decoder_.errorCode()), "protocol error");
                return false;
            }
            if (status != protocol::DecodeStatus::FrameReady) return true;

            protocol::Frame frame = decoder_.takeFrame();
            core::metricInc(core::Metrics::instance().framesReceived);

            if (!guard_.onInboundFrame(frame.header.payloadLen)) {
                doClose(1008, "rate/size policy");
                return false;
            }
            if (!handleFrame(frame)) return false;  // closed during handling

            status = decoder_.advance();
        }
    }

    bool handleFrame(protocol::Frame& frame) {
        const auto op = frame.header.opcode;

        // rsv1 is only legal on the first frame of a message when deflate is on.
        if (frame.header.rsv1 && !(deflateNegotiated_ && !inMessage_)) {
            doClose(1002, "unexpected rsv1");
            return false;
        }

        if (protocol::isControlOpcode(op)) {
            return handleControlFrame(frame);
        }

        // Data frame fragmentation rules (§5.4).
        if (op == protocol::OpCode::Continuation) {
            if (!inMessage_) { doClose(1002, "unexpected continuation"); return false; }
        } else {
            if (inMessage_) { doClose(1002, "expected continuation"); return false; }
            // New message begins.
            if (!guard_.onInboundMessageStart()) { doClose(1008, "message rate"); return false; }
            inMessage_ = true;
            messageType_ = (op == protocol::OpCode::Text) ? MessageType::Text : MessageType::Binary;
            messageBuf_.clear();
            guard_.resetMessage();
            utf8_.reset();
            messageCompressed_ = frame.header.rsv1;
        }

        if (!guard_.accumulate(frame.header.payloadLen)) {
            doClose(1009, "message too big");
            return false;
        }

        // Incremental UTF-8 validation for uncompressed text (compressed payload
        // is validated after inflation in the deflate codec path).
        if (messageType_ == MessageType::Text && !messageCompressed_) {
            if (!utf8_.feed({frame.payload.data(), frame.payload.size()})) {
                doClose(1007, "invalid utf-8");
                return false;
            }
        }

        messageBuf_.insert(messageBuf_.end(), frame.payload.begin(), frame.payload.end());

        if (frame.header.fin) {
            return finishMessage();
        }
        return true;
    }

    bool finishMessage() {
        inMessage_ = false;

        std::span<const std::uint8_t> payload{messageBuf_.data(), messageBuf_.size()};
        std::vector<std::uint8_t> inflated;
        if (messageCompressed_) {
#if defined(WSX_ENABLE_DEFLATE)
            if (!inflater_ ||
                !inflater_->decompress(messageBuf_.data(), messageBuf_.size(), inflated)) {
                doClose(1009, "decompression failed/too big");  // also bomb guard
                return false;
            }
            payload = {inflated.data(), inflated.size()};
            // Compressed text must be UTF-8 validated AFTER inflation (§8.1).
            if (messageType_ == MessageType::Text &&
                !utils::Utf8Validator::validate(
                    {reinterpret_cast<const char*>(payload.data()), payload.size()})) {
                doClose(1007, "invalid utf-8");
                return false;
            }
#else
            doClose(1002, "compression not supported");
            return false;
#endif
        } else if (messageType_ == MessageType::Text && !utf8_.isComplete()) {
            doClose(1007, "incomplete utf-8");
            return false;
        }

        core::metricInc(core::Metrics::instance().messagesReceived);
        if (onMessage_) onMessage_(*this, messageType_, payload);
        messageBuf_.clear();
        messageBuf_.shrink_to_fit();
        return true;
    }

    bool handleControlFrame(protocol::Frame& frame) {
        switch (frame.header.opcode) {
            case protocol::OpCode::Ping:
                // Echo payload back as Pong (§5.5.2).
                enqueueFrame(protocol::OpCode::Pong, frame.payload, true);
                return true;
            case protocol::OpCode::Pong:
                guard_.onPong();
                core::metricInc(core::Metrics::instance().pongsReceived);
                return true;
            case protocol::OpCode::Close: {
                std::uint16_t code = 1005;
                std::string reason;
                if (frame.payload.size() == 1) {  // illegal: 1 byte body
                    doClose(1002, "bad close payload");
                    return false;
                }
                if (frame.payload.size() >= 2) {
                    code = static_cast<std::uint16_t>((frame.payload[0] << 8) | frame.payload[1]);
                    if (!protocol::isValidCloseCode(code)) {
                        doClose(1002, "invalid close code");
                        return false;
                    }
                    reason.assign(reinterpret_cast<const char*>(frame.payload.data()) + 2,
                                  frame.payload.size() - 2);
                    if (!utils::Utf8Validator::validate(reason)) {
                        doClose(1007, "invalid close reason utf-8");
                        return false;
                    }
                }
                respondToClose(code, reason);
                return false;
            }
            default:
                doClose(1002, "bad control opcode");
                return false;
        }
    }

    // ---- closing ------------------------------------------------------------
    void doClose(std::uint16_t code, std::string_view reason) {
        if (state_ == State::Closing || state_ == State::Closed) return;
        sendCloseFrame(code, reason);
        state_ = State::Closing;
        closeStarted_ = Clock::now();
        if (onClose_) onClose_(*this, code, reason);
    }

    void respondToClose(std::uint16_t code, std::string_view reason) {
        if (state_ != State::Closing) {
            sendCloseFrame(code, reason);
        }
        if (onClose_) onClose_(*this, code, reason);
        terminate("close handshake complete");
    }

    void sendCloseFrame(std::uint16_t code, std::string_view reason) {
        std::vector<std::uint8_t> body;
        if (code != 1005 && code != 1006) {
            body.reserve(2 + reason.size());
            body.push_back(static_cast<std::uint8_t>((code >> 8) & 0xFF));
            body.push_back(static_cast<std::uint8_t>(code & 0xFF));
            body.insert(body.end(), reason.begin(), reason.end());
        }
        enqueueFrame(protocol::OpCode::Close, body, true);
    }

    void handlePeerClosed() {
        terminate("peer closed");
    }

    void terminate(std::string_view why) {
        if (state_ == State::Closed) return;
        state_ = State::Closed;
        WSX_DEBUG("ws").msg("terminate").kv("peer", peer_).kv("why", why);
        transport_->shutdown();
        loop_.remove(transport_->fd());
        // transport_ destruction closes the fd via RAII; shared_ptr keeps us
        // alive until any in-flight posted lambdas have run.
    }

    // ---- writing ------------------------------------------------------------
    // Server frames are never masked (§5.1). Append to the bounded send queue.
    void enqueueFrame(protocol::OpCode op, std::span<const std::uint8_t> payload, bool fin,
                      bool rsv1 = false) {
        auto bytes = protocol::encodeFrame(op, payload, fin, rsv1, std::nullopt);
        queueRaw({bytes.data(), bytes.size()});
        core::metricInc(core::Metrics::instance().framesSent);
        flushOutbound();
    }

    void queueRaw(std::span<const std::uint8_t> bytes) {
        queuedBytes_ += bytes.size();
        if (!guard_.sendQueueWithinBudget(queuedBytes_)) {
            core::metricInc(core::Metrics::instance().sendQueueOverflows);
            terminate("send queue overflow");
            return;
        }
        sendQueue_.emplace_back(bytes.begin(), bytes.end());
    }

    void flushOutbound() {
        while (!sendQueue_.empty()) {
            auto& front = sendQueue_.front();
            std::span<const std::uint8_t> remaining{front.data() + sendOffset_,
                                                    front.size() - sendOffset_};
            const auto st = transport_->write(remaining);
            if (st.result == network::IoResult::Ok) {
                sendOffset_ += st.bytes;
                queuedBytes_ -= st.bytes;
                core::metricInc(core::Metrics::instance().bytesSent, st.bytes);
                if (sendOffset_ == front.size()) {
                    sendQueue_.pop_front();
                    sendOffset_ = 0;
                }
            } else if (st.result == network::IoResult::WouldBlock ||
                       st.result == network::IoResult::WantWrite) {
                loop_.modify(transport_->fd(), network::kReadable | network::kWritable);
                return;
            } else if (st.result == network::IoResult::WantRead) {
                return;
            } else {
                terminate("write error");
                return;
            }
        }
        // Queue drained: stop asking for writability to avoid busy-looping.
        if (state_ == State::Closed) return;
        loop_.modify(transport_->fd(), network::kReadable);
    }

    void sendPing() {
        if (!guard_.registerPing()) {
            doClose(1011, "ping timeout");
            return;
        }
        core::metricInc(core::Metrics::instance().pingsSent);
        static const std::uint8_t kPayload[] = {'w', 's', 'x'};
        enqueueFrame(protocol::OpCode::Ping, kPayload, true);
    }

    // ---- members ------------------------------------------------------------
    std::unique_ptr<network::ITransport> transport_;
    network::EventLoop& loop_;
    const ServerConfig& cfg_;
    std::string peer_;

    protocol::FrameDecoder decoder_;
    security::ConnectionGuard guard_;
    utils::Utf8Validator utf8_;

    State state_ = State::Handshaking;
    bool tlsReady_ = false;
    bool deflateNegotiated_ = false;
#if defined(WSX_ENABLE_DEFLATE)
    std::unique_ptr<DeflateCodec> inflater_;
#endif

    // Handshake buffering.
    std::string handshakeBuf_;

    // Inbound message reassembly.
    bool inMessage_ = false;
    bool messageCompressed_ = false;
    MessageType messageType_ = MessageType::Binary;
    std::vector<std::uint8_t> messageBuf_;

    // Outbound queue (bounded; backpressure via guard).
    std::deque<std::vector<std::uint8_t>> sendQueue_;
    std::size_t sendOffset_ = 0;
    std::size_t queuedBytes_ = 0;

    // Timekeeping.
    Clock::time_point lastActivity_{};
    Clock::time_point lastPing_{};
    Clock::time_point closeStarted_{};

    MessageHandler onMessage_;
    OpenHandler onOpen_;
    CloseHandler onClose_;
};

#endif  // __linux__

}  // namespace wsx::websocket

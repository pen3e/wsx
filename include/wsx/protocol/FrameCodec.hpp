// wsx/protocol/FrameCodec.hpp
// Incremental, allocation-light RFC 6455 frame decoder + encoder.
//
// The decoder is a resumable state machine: it accepts arbitrary byte chunks
// from the transport and emits complete frames as they become available. It is
// strict by construction — every malformed-input branch maps to a defined
// CloseCode rather than undefined behaviour, which is the whole point of a
// hardened WebSocket stack.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

#include "wsx/protocol/Frame.hpp"

namespace wsx::protocol {

// Result of feeding bytes to the decoder.
enum class DecodeStatus {
    NeedMore,   // consumed input, no complete frame yet
    FrameReady, // a frame is available via takeFrame()
    Error,      // protocol violation; see errorCode()
};

// Applies the 4-byte XOR mask in place (RFC 6455 §5.3). Symmetric.
inline void applyMask(std::uint8_t* data, std::size_t len, std::uint32_t key) noexcept {
    std::uint8_t k[4];
    std::memcpy(k, &key, 4);
    // Process word-at-a-time where possible for throughput; tail byte-wise.
    std::size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        data[i + 0] ^= k[0];
        data[i + 1] ^= k[1];
        data[i + 2] ^= k[2];
        data[i + 3] ^= k[3];
    }
    for (; i < len; ++i) {
        data[i] ^= k[i & 3];
    }
}

class FrameDecoder {
public:
    // Hard ceiling on a single frame's payload. Frames larger than this are
    // rejected with MessageTooBig BEFORE buffering — the anti-DoS guarantee.
    explicit FrameDecoder(std::uint64_t maxFramePayload = 16ull * 1024 * 1024,
                          bool requireMask = true)
        : maxFramePayload_(maxFramePayload), requireMask_(requireMask) {}

    // Feed a chunk of transport bytes. Call repeatedly; check the status and
    // drain frames with takeFrame() while FrameReady is returned.
    DecodeStatus consume(std::span<const std::uint8_t> input) {
        inbuf_.insert(inbuf_.end(), input.begin(), input.end());
        return advance();
    }

    // After FrameReady, retrieve and clear the decoded frame. Calling advance()
    // again continues parsing any remaining buffered bytes.
    [[nodiscard]] Frame takeFrame() {
        Frame f = std::move(pending_);
        pending_ = Frame{};
        haveFrame_ = false;
        return f;
    }

    DecodeStatus advance() {
        if (errored_) return DecodeStatus::Error;
        if (haveFrame_) return DecodeStatus::FrameReady;
        // Need at least the 2-byte minimum header.
        if (inbuf_.size() < 2) return DecodeStatus::NeedMore;

        std::size_t offset = 0;
        const std::uint8_t b0 = inbuf_[offset];
        const std::uint8_t b1 = inbuf_[offset + 1];

        FrameHeader h;
        h.fin  = (b0 & 0x80) != 0;
        h.rsv1 = (b0 & 0x40) != 0;
        h.rsv2 = (b0 & 0x20) != 0;
        h.rsv3 = (b0 & 0x10) != 0;
        h.opcode = static_cast<OpCode>(b0 & 0x0F);
        h.masked = (b1 & 0x80) != 0;
        std::uint64_t len7 = b1 & 0x7F;

        // --- structural validation (§5.2, §5.5) ---
        if (isReservedOpcode(h.opcode)) {
            return fail(CloseCode::ProtocolError);
        }
        if (isControlOpcode(h.opcode)) {
            if (!h.fin) return fail(CloseCode::ProtocolError);       // control must not fragment
            if (len7 > 125) return fail(CloseCode::ProtocolError);   // control <= 125 bytes
        }
        // rsv2/rsv3 are never valid here (no negotiated extension uses them);
        // rsv1 is validated by the caller against permessage-deflate state.
        if (h.rsv2 || h.rsv3) {
            return fail(CloseCode::ProtocolError);
        }
        if (requireMask_ && !h.masked) {
            // Server side: clients MUST mask (§5.1).
            return fail(CloseCode::ProtocolError);
        }

        offset += 2;

        // --- extended payload length ---
        if (len7 == 126) {
            if (inbuf_.size() < offset + 2) return DecodeStatus::NeedMore;
            h.payloadLen = (static_cast<std::uint64_t>(inbuf_[offset]) << 8) |
                            static_cast<std::uint64_t>(inbuf_[offset + 1]);
            offset += 2;
            if (h.payloadLen < 126) return fail(CloseCode::ProtocolError);  // not minimally encoded
        } else if (len7 == 127) {
            if (inbuf_.size() < offset + 8) return DecodeStatus::NeedMore;
            h.payloadLen = 0;
            for (int i = 0; i < 8; ++i) {
                h.payloadLen = (h.payloadLen << 8) | inbuf_[offset + static_cast<std::size_t>(i)];
            }
            offset += 8;
            if (h.payloadLen >> 63) return fail(CloseCode::ProtocolError);  // MSB must be 0
            if (h.payloadLen <= 0xFFFF) return fail(CloseCode::ProtocolError);
        } else {
            h.payloadLen = len7;
        }

        if (h.payloadLen > maxFramePayload_) {
            return fail(CloseCode::MessageTooBig);
        }

        // --- masking key ---
        if (h.masked) {
            if (inbuf_.size() < offset + 4) return DecodeStatus::NeedMore;
            std::memcpy(&h.maskingKey, inbuf_.data() + offset, 4);
            offset += 4;
        }

        // --- payload ---
        if (inbuf_.size() < offset + h.payloadLen) return DecodeStatus::NeedMore;

        Frame f;
        f.header = h;
        f.payload.resize(static_cast<std::size_t>(h.payloadLen));
        if (h.payloadLen > 0) {
            std::memcpy(f.payload.data(), inbuf_.data() + offset,
                        static_cast<std::size_t>(h.payloadLen));
            if (h.masked) {
                applyMask(f.payload.data(), f.payload.size(), h.maskingKey);
            }
        }
        offset += static_cast<std::size_t>(h.payloadLen);

        // Consume parsed bytes from the front of the buffer.
        inbuf_.erase(inbuf_.begin(), inbuf_.begin() + static_cast<std::ptrdiff_t>(offset));

        pending_ = std::move(f);
        haveFrame_ = true;
        return DecodeStatus::FrameReady;
    }

    [[nodiscard]] CloseCode errorCode() const noexcept { return errorCode_; }
    [[nodiscard]] bool hasBufferedBytes() const noexcept { return !inbuf_.empty(); }

private:
    DecodeStatus fail(CloseCode code) {
        errored_ = true;
        errorCode_ = code;
        return DecodeStatus::Error;
    }

    std::vector<std::uint8_t> inbuf_;
    Frame pending_;
    std::uint64_t maxFramePayload_;
    CloseCode errorCode_ = CloseCode::Normal;
    bool requireMask_ = true;
    bool haveFrame_ = false;
    bool errored_ = false;
};

// --- encoder ---------------------------------------------------------------

// Serializes a frame. If `maskingKey` is set, the payload is masked (client
// role); pass std::nullopt for server-to-client frames (unmasked, §5.1).
inline std::vector<std::uint8_t> encodeFrame(OpCode opcode,
                                             std::span<const std::uint8_t> payload,
                                             bool fin = true,
                                             bool rsv1 = false,
                                             std::optional<std::uint32_t> maskingKey = std::nullopt) {
    std::vector<std::uint8_t> out;
    const std::uint64_t len = payload.size();
    out.reserve(static_cast<std::size_t>(len) + 14);

    std::uint8_t b0 = static_cast<std::uint8_t>(opcode);
    if (fin)  b0 |= 0x80;
    if (rsv1) b0 |= 0x40;
    out.push_back(b0);

    std::uint8_t b1 = maskingKey ? 0x80 : 0x00;
    if (len <= 125) {
        out.push_back(b1 | static_cast<std::uint8_t>(len));
    } else if (len <= 0xFFFF) {
        out.push_back(b1 | 126);
        out.push_back(static_cast<std::uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(len & 0xFF));
    } else {
        out.push_back(b1 | 127);
        for (int i = 7; i >= 0; --i) {
            out.push_back(static_cast<std::uint8_t>((len >> (i * 8)) & 0xFF));
        }
    }

    if (maskingKey) {
        std::uint8_t k[4];
        std::memcpy(k, &*maskingKey, 4);
        out.insert(out.end(), k, k + 4);
        const std::size_t payloadStart = out.size();
        out.insert(out.end(), payload.begin(), payload.end());
        applyMask(out.data() + payloadStart, payload.size(), *maskingKey);
    } else {
        out.insert(out.end(), payload.begin(), payload.end());
    }
    return out;
}

}  // namespace wsx::protocol

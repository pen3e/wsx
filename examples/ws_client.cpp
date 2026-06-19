// examples/ws_client.cpp
// Self-contained blocking ws:// client demonstrating the client side of the
// protocol with the same wsx codec/handshake primitives the server uses.
// It also showcases automatic reconnection with exponential backoff.
//
//   ./ws_client <host> <port> [message]
//
// (TLS/wss client is identical except the transport is wrapped in TlsTransport
//  with TlsContext::Role::Client — omitted here to keep the example dependency
//  free in non-TLS builds.)
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "wsx/protocol/FrameCodec.hpp"
#include "wsx/protocol/Handshake.hpp"

namespace {

using namespace wsx;

// Blocking, all-or-nothing send.
bool sendAll(int fd, const std::uint8_t* data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

int dialTcp(const std::string& host, std::uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        return -1;
    }
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    return fd;
}

// Performs the client opening handshake; returns true on a verified 101.
bool clientHandshake(int fd, const std::string& host, std::uint16_t port) {
    const std::string key = protocol::generateClientKey();
    std::string req;
    req.append("GET / HTTP/1.1\r\n");
    req.append("Host: ").append(host).append(":").append(std::to_string(port)).append("\r\n");
    req.append("Upgrade: websocket\r\n");
    req.append("Connection: Upgrade\r\n");
    req.append("Sec-WebSocket-Key: ").append(key).append("\r\n");
    req.append("Sec-WebSocket-Version: 13\r\n\r\n");
    if (!sendAll(fd, reinterpret_cast<const std::uint8_t*>(req.data()), req.size())) return false;

    std::string resp;
    char buf[1024];
    while (resp.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        resp.append(buf, static_cast<std::size_t>(n));
        if (resp.size() > protocol::kMaxHandshakeBytes) return false;
    }
    // Verify the server's accept value matches what we computed.
    const std::string expect = protocol::computeAcceptKey(key);
    return resp.find(expect) != std::string::npos &&
           resp.find("101") != std::string::npos;
}

}  // namespace

int main(int argc, char** argv) {
    const std::string host = (argc > 1) ? argv[1] : "127.0.0.1";
    const auto port = static_cast<std::uint16_t>((argc > 2) ? std::atoi(argv[2]) : 8080);
    const std::string message = (argc > 3) ? argv[3] : "hello, wsx";

    std::mt19937 rng{std::random_device{}()};
    std::uniform_int_distribution<std::uint32_t> maskDist;

    // Reconnect loop with exponential backoff (capped).
    int attempt = 0;
    for (;;) {
        const int fd = dialTcp(host, port);
        if (fd < 0 || !clientHandshake(fd, host, port)) {
            if (fd >= 0) ::close(fd);
            const int delayMs = std::min(8000, 250 * (1 << std::min(attempt, 5)));
            std::fprintf(stderr, "connect failed; retrying in %d ms\n", delayMs);
            std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
            ++attempt;
            continue;
        }
        attempt = 0;
        std::fprintf(stderr, "connected, handshake OK\n");

        // Send one masked text frame (clients MUST mask, §5.1).
        const std::uint32_t mask = maskDist(rng);
        const auto frame = protocol::encodeFrame(
            protocol::OpCode::Text,
            {reinterpret_cast<const std::uint8_t*>(message.data()), message.size()},
            /*fin=*/true, /*rsv1=*/false, mask);
        sendAll(fd, frame.data(), frame.size());

        // Read the echoed reply.
        protocol::FrameDecoder decoder(16 * 1024 * 1024, /*requireMask=*/false);
        std::uint8_t buf[4096];
        bool gotReply = false;
        while (!gotReply) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            auto st = decoder.consume({buf, static_cast<std::size_t>(n)});
            while (st == protocol::DecodeStatus::FrameReady) {
                auto f = decoder.takeFrame();
                if (f.header.opcode == protocol::OpCode::Text) {
                    std::fprintf(stdout, "echo: %.*s\n",
                                 static_cast<int>(f.payload.size()),
                                 reinterpret_cast<const char*>(f.payload.data()));
                    gotReply = true;
                }
                st = decoder.advance();
            }
        }

        // Clean close (masked close frame).
        const std::uint8_t closeBody[2] = {0x03, 0xE8};  // 1000
        const auto closeFrame = protocol::encodeFrame(
            protocol::OpCode::Close, closeBody, true, false, maskDist(rng));
        sendAll(fd, closeFrame.data(), closeFrame.size());
        ::close(fd);
        return 0;
    }
}

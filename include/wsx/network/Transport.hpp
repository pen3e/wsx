// wsx/network/Transport.hpp
// Transport abstraction decoupling the WebSocket protocol engine from the
// byte-moving layer underneath it. The same connection code drives plaintext
// TCP (ws://) and TLS (wss://) through this single interface — no protocol code
// ever calls ::read/SSL_read directly.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace wsx::network {

// Outcome of a non-blocking I/O attempt. The protocol engine reacts to these
// rather than to errno/SSL error codes, keeping it transport-agnostic.
enum class IoResult {
    Ok,         // progressed; `bytes` is meaningful
    WouldBlock, // no progress now; re-arm epoll and retry on the next event
    Closed,     // peer closed cleanly
    Error,      // fatal transport error; tear the connection down
    WantRead,   // TLS only: the write/handshake needs the socket readable
    WantWrite,  // TLS only: the read/handshake needs the socket writable
};

struct IoStatus {
    IoResult result = IoResult::Error;
    std::size_t bytes = 0;
};

// Pure-virtual transport. Implementations are non-blocking; partial progress is
// the norm and callers must loop until WouldBlock (edge-triggered contract).
class ITransport {
public:
    virtual ~ITransport() = default;

    // For TLS: drives the handshake. Returns Ok when established. TCP returns
    // Ok immediately. May return WantRead/WantWrite mid-handshake.
    virtual IoResult handshake() = 0;

    virtual IoStatus read(std::span<std::uint8_t> dst) = 0;
    virtual IoStatus write(std::span<const std::uint8_t> src) = 0;

    [[nodiscard]] virtual int fd() const = 0;
    [[nodiscard]] virtual bool isSecure() const = 0;

    // Cleanly signal end-of-stream (TLS close_notify / TCP shutdown(WR)).
    virtual void shutdown() = 0;
};

}  // namespace wsx::network

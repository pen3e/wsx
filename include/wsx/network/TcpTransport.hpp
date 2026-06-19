// wsx/network/TcpTransport.hpp
// Plaintext TCP implementation of ITransport. Owns the accepted fd via RAII.
#pragma once

#include <cerrno>
#include <span>

#if defined(__linux__)
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "wsx/network/Socket.hpp"
#include "wsx/network/Transport.hpp"

namespace wsx::network {

#if defined(__linux__)

class TcpTransport final : public ITransport {
public:
    explicit TcpTransport(FileDescriptor fd) : fd_(std::move(fd)) {}

    IoResult handshake() override { return IoResult::Ok; }  // nothing to do for plain TCP

    IoStatus read(std::span<std::uint8_t> dst) override {
        const ssize_t n = ::recv(fd_.get(), dst.data(), dst.size(), 0);
        if (n > 0) return {IoResult::Ok, static_cast<std::size_t>(n)};
        if (n == 0) return {IoResult::Closed, 0};
        if (errno == EAGAIN || errno == EWOULDBLOCK) return {IoResult::WouldBlock, 0};
        if (errno == EINTR) return {IoResult::WouldBlock, 0};
        return {IoResult::Error, 0};
    }

    IoStatus write(std::span<const std::uint8_t> src) override {
        // MSG_NOSIGNAL: never raise SIGPIPE; a dead peer is just an error here.
        const ssize_t n = ::send(fd_.get(), src.data(), src.size(), MSG_NOSIGNAL);
        if (n > 0) return {IoResult::Ok, static_cast<std::size_t>(n)};
        if (n == 0) return {IoResult::WouldBlock, 0};
        if (errno == EAGAIN || errno == EWOULDBLOCK) return {IoResult::WouldBlock, 0};
        if (errno == EINTR) return {IoResult::WouldBlock, 0};
        return {IoResult::Error, 0};
    }

    [[nodiscard]] int fd() const override { return fd_.get(); }
    [[nodiscard]] bool isSecure() const override { return false; }

    void shutdown() override {
        if (fd_.valid()) ::shutdown(fd_.get(), SHUT_WR);
    }

private:
    FileDescriptor fd_;
};

#endif  // __linux__

}  // namespace wsx::network

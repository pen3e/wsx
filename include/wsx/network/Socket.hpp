// wsx/network/Socket.hpp
// RAII wrapper over a POSIX socket file descriptor + small helpers for the
// non-blocking listen/accept path. Linux-only (epoll-oriented).
//
// The descriptor is owned: copying is forbidden, moving transfers ownership,
// and the destructor close()s. This is the single source of truth that the fd
// can never leak or be double-closed (a classic use-after-free vector when fds
// are recycled).
#pragma once

#include <cstdint>
#include <string>
#include <utility>

#if defined(__linux__)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace wsx::network {

class FileDescriptor {
public:
    FileDescriptor() noexcept = default;
    explicit FileDescriptor(int fd) noexcept : fd_(fd) {}

    FileDescriptor(FileDescriptor&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    FileDescriptor& operator=(FileDescriptor&& o) noexcept {
        if (this != &o) {
            close();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;

    ~FileDescriptor() { close(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

    void close() noexcept {
#if defined(__linux__)
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
#endif
    }

private:
    int fd_ = -1;
};

#if defined(__linux__)

// Sets O_NONBLOCK. Returns false on failure.
[[nodiscard]] inline bool setNonBlocking(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

// Disable Nagle for latency-sensitive small frames.
[[nodiscard]] inline bool setTcpNoDelay(int fd, bool on = true) noexcept {
    int v = on ? 1 : 0;
    return ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)) == 0;
}

// Creates a non-blocking listening socket bound to host:port with SO_REUSEADDR
// (+ SO_REUSEPORT so multiple worker threads can each own an accept fd for the
// same port, letting the kernel load-balance incoming connections).
[[nodiscard]] inline FileDescriptor makeListener(const std::string& host, std::uint16_t port,
                                                 int backlog = 1024, bool reusePort = true) {
    FileDescriptor sock(::socket(AF_INET, SOCK_STREAM, 0));
    if (!sock.valid()) return {};

    int one = 1;
    ::setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (reusePort) {
        ::setsockopt(sock.get(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        return {};
    }

    if (::bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return {};
    if (!setNonBlocking(sock.get())) return {};
    if (::listen(sock.get(), backlog) != 0) return {};
    return sock;
}

// Stable 64-bit key derived from a peer address, used by the IP rate limiter.
[[nodiscard]] inline std::uint64_t addressKey(const sockaddr_in& a) noexcept {
    return (static_cast<std::uint64_t>(a.sin_addr.s_addr) << 16) ^ a.sin_port;
}

[[nodiscard]] inline std::string addressToString(const sockaddr_in& a) {
    char buf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &a.sin_addr, buf, sizeof(buf));
    return std::string(buf) + ":" + std::to_string(::ntohs(a.sin_port));
}

#endif  // __linux__

}  // namespace wsx::network

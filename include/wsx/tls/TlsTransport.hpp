// wsx/tls/TlsTransport.hpp
// OpenSSL-backed ITransport for wss://. Non-blocking, memory-BIO-free design:
// the SSL object is attached directly to the socket fd and driven by the same
// epoll readiness events as the TCP path. WANT_READ/WANT_WRITE are surfaced so
// the event loop can re-arm the correct interest set.
#pragma once

#if defined(WSX_ENABLE_TLS)

#include <memory>
#include <span>

#include <openssl/ssl.h>

#include "wsx/network/Socket.hpp"
#include "wsx/network/Transport.hpp"
#include "wsx/tls/TlsContext.hpp"

namespace wsx::tls {

class TlsTransport final : public network::ITransport {
public:
    TlsTransport(network::FileDescriptor fd, const TlsContext& ctx)
        : fd_(std::move(fd)), ssl_(SSL_new(ctx.native())) {
        SSL_set_fd(ssl_.get(), fd_.get());
        if (ctx.role() == TlsContext::Role::Server) {
            SSL_set_accept_state(ssl_.get());
        } else {
            SSL_set_connect_state(ssl_.get());
        }
    }

    network::IoResult handshake() override {
        const int rc = SSL_do_handshake(ssl_.get());
        if (rc == 1) {
            established_ = true;
            return network::IoResult::Ok;
        }
        return translate(SSL_get_error(ssl_.get(), rc));
    }

    network::IoStatus read(std::span<std::uint8_t> dst) override {
        if (!established_) {
            if (const auto r = handshake(); r != network::IoResult::Ok)
                return {r, 0};
        }
        const int n = SSL_read(ssl_.get(), dst.data(), static_cast<int>(dst.size()));
        if (n > 0) return {network::IoResult::Ok, static_cast<std::size_t>(n)};
        return {translate(SSL_get_error(ssl_.get(), n)), 0};
    }

    network::IoStatus write(std::span<const std::uint8_t> src) override {
        if (!established_) {
            if (const auto r = handshake(); r != network::IoResult::Ok)
                return {r, 0};
        }
        const int n = SSL_write(ssl_.get(), src.data(), static_cast<int>(src.size()));
        if (n > 0) return {network::IoResult::Ok, static_cast<std::size_t>(n)};
        return {translate(SSL_get_error(ssl_.get(), n)), 0};
    }

    [[nodiscard]] int fd() const override { return fd_.get(); }
    [[nodiscard]] bool isSecure() const override { return true; }

    void shutdown() override {
        if (ssl_) SSL_shutdown(ssl_.get());  // best-effort close_notify
    }

private:
    static network::IoResult translate(int sslError) {
        switch (sslError) {
            case SSL_ERROR_NONE:        return network::IoResult::Ok;
            case SSL_ERROR_WANT_READ:   return network::IoResult::WantRead;
            case SSL_ERROR_WANT_WRITE:  return network::IoResult::WantWrite;
            case SSL_ERROR_ZERO_RETURN: return network::IoResult::Closed;
            default:                    return network::IoResult::Error;
        }
    }

    struct SslDeleter {
        void operator()(SSL* s) const noexcept { if (s) SSL_free(s); }
    };

    network::FileDescriptor fd_;
    std::unique_ptr<SSL, SslDeleter> ssl_;
    bool established_ = false;
};

}  // namespace wsx::tls

#endif  // WSX_ENABLE_TLS

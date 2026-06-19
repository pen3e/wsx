// wsx/tls/TlsContext.hpp
// OpenSSL SSL_CTX wrapper, hardened for TLS 1.3-only operation.
//
// Compiled only when WSX_ENABLE_TLS is defined (OpenSSL >= 1.1.1 for TLS 1.3).
// One TlsContext is shared by all connections on all threads (SSL_CTX is
// thread-safe for concurrent SSL_new); per-connection state lives in SSL*.
#pragma once

#if defined(WSX_ENABLE_TLS)

#include <memory>
#include <stdexcept>
#include <string>

#include <openssl/err.h>
#include <openssl/ssl.h>

namespace wsx::tls {

class TlsContext {
public:
    enum class Role { Server, Client };

    explicit TlsContext(Role role) : role_(role) {
        const SSL_METHOD* method =
            (role == Role::Server) ? TLS_server_method() : TLS_client_method();
        ctx_.reset(SSL_CTX_new(method));
        if (!ctx_) throw std::runtime_error("SSL_CTX_new failed: " + lastError());

        // TLS 1.3 ONLY. Floor and ceiling both pinned to 1.3 as required.
        SSL_CTX_set_min_proto_version(ctx_.get(), TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ctx_.get(), TLS1_3_VERSION);

        // Strong defaults: no renegotiation surprises, no compression (CRIME),
        // server cipher preference honoured.
        SSL_CTX_set_options(ctx_.get(),
                            SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                            SSL_OP_NO_RENEGOTIATION);
        SSL_CTX_set_mode(ctx_.get(),
                         SSL_MODE_ENABLE_PARTIAL_WRITE |
                         SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

        // Restrict the TLS 1.3 ciphersuites to the AEAD/PFS set.
        SSL_CTX_set_ciphersuites(ctx_.get(),
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
    }

    // Loads the server certificate chain + private key (PEM) and verifies match.
    void useCertificate(const std::string& certPath, const std::string& keyPath) {
        if (SSL_CTX_use_certificate_chain_file(ctx_.get(), certPath.c_str()) != 1) {
            throw std::runtime_error("load cert failed: " + lastError());
        }
        if (SSL_CTX_use_PrivateKey_file(ctx_.get(), keyPath.c_str(), SSL_FILETYPE_PEM) != 1) {
            throw std::runtime_error("load key failed: " + lastError());
        }
        if (SSL_CTX_check_private_key(ctx_.get()) != 1) {
            throw std::runtime_error("cert/key mismatch: " + lastError());
        }
    }

    // Enables peer verification against a CA bundle (mTLS or client-side checks).
    void setVerifyPeer(const std::string& caFile, bool required) {
        if (SSL_CTX_load_verify_locations(ctx_.get(), caFile.c_str(), nullptr) != 1) {
            throw std::runtime_error("load CA failed: " + lastError());
        }
        int mode = SSL_VERIFY_PEER;
        if (required) mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_CTX_set_verify(ctx_.get(), mode, nullptr);
    }

    [[nodiscard]] SSL_CTX* native() const noexcept { return ctx_.get(); }
    [[nodiscard]] Role role() const noexcept { return role_; }

    static std::string lastError() {
        char buf[256] = {};
        const unsigned long e = ERR_get_error();
        if (e == 0) return "(no error)";
        ERR_error_string_n(e, buf, sizeof(buf));
        return buf;
    }

private:
    struct CtxDeleter {
        void operator()(SSL_CTX* c) const noexcept { if (c) SSL_CTX_free(c); }
    };
    std::unique_ptr<SSL_CTX, CtxDeleter> ctx_;
    Role role_;
};

}  // namespace wsx::tls

#endif  // WSX_ENABLE_TLS

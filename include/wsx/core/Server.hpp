// wsx/core/Server.hpp
// The WebSocket server: a pool of worker reactors, each owning a SO_REUSEPORT
// listener, an epoll loop, and the set of connections pinned to that thread.
//
// Threading model: shared-nothing per worker. A connection lives, reads, writes,
// times out and dies entirely on one thread. The only cross-thread interaction
// is EventLoop::post() (used by Connection's public send API). This avoids
// per-connection locks on the hot path and scales linearly with cores.
#pragma once

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include "wsx/core/Metrics.hpp"
#include "wsx/network/EventLoop.hpp"
#include "wsx/network/Socket.hpp"
#include "wsx/network/TcpTransport.hpp"
#include "wsx/security/RateLimiter.hpp"
#include "wsx/utils/Logger.hpp"
#include "wsx/websocket/Config.hpp"
#include "wsx/websocket/Connection.hpp"

#if defined(WSX_ENABLE_TLS)
#include "wsx/tls/TlsContext.hpp"
#include "wsx/tls/TlsTransport.hpp"
#endif

namespace wsx::core {

#if defined(__linux__)

class Server {
public:
    explicit Server(websocket::ServerConfig cfg)
        : cfg_(std::move(cfg)),
          ipLimiter_(cfg_.connectionsPerSecPerIp, cfg_.connectionBurstPerIp) {
#if defined(WSX_ENABLE_TLS)
        if (cfg_.tlsEnabled) {
            tlsCtx_ = std::make_unique<tls::TlsContext>(tls::TlsContext::Role::Server);
            tlsCtx_->useCertificate(cfg_.certPath, cfg_.keyPath);
        }
#endif
    }

    void onMessage(websocket::Connection::MessageHandler h) { onMessage_ = std::move(h); }
    void onOpen(websocket::Connection::OpenHandler h) { onOpen_ = std::move(h); }
    void onClose(websocket::Connection::CloseHandler h) { onClose_ = std::move(h); }

    // Starts all workers and blocks until stop() is called (or run in a thread).
    void run() {
        unsigned n = cfg_.workerThreads;
        if (n == 0) n = std::max(1u, std::thread::hardware_concurrency());
        running_ = true;

        WSX_INFO("server").msg("starting")
            .kv("host", cfg_.host).kv("port", cfg_.port).kv("workers", n)
            .kv("tls", cfg_.tlsEnabled ? 1 : 0);

        for (unsigned i = 0; i < n; ++i) {
            workers_.emplace_back(std::make_unique<Worker>(*this, i));
        }
        for (auto& w : workers_) {
            w->thread = std::thread([&w] { w->run(); });
        }
        for (auto& w : workers_) {
            if (w->thread.joinable()) w->thread.join();
        }
    }

    void stop() {
        running_ = false;
        for (auto& w : workers_) w->loop.stop();
    }

private:
    // One worker = one thread, one reactor, one listener, one connection set.
    struct Worker {
        Worker(Server& s, unsigned id) : server(s), index(id) {
            listener = network::makeListener(s.cfg_.host, s.cfg_.port, s.cfg_.backlog,
                                             /*reusePort=*/true);
            if (!listener.valid()) {
                throw std::runtime_error("failed to create listener (port in use?)");
            }
        }

        void run() {
            if (!loop.valid()) {
                WSX_CRIT("worker").msg("epoll init failed").kv("worker", index);
                return;
            }
            loop.add(listener.get(), network::kReadable,
                     [this](std::uint32_t) { acceptLoop(); });

            auto lastSweep = std::chrono::steady_clock::now();
            loop.run(/*timeoutMs=*/250, [this, &lastSweep] {
                const auto now = std::chrono::steady_clock::now();
                // Heartbeat + timeout sweep, plus prune dead connections.
                for (auto it = connections.begin(); it != connections.end();) {
                    if (auto c = it->lock()) {
                        c->onTick(now);
                        if (c->finished()) it = connections.erase(it);
                        else ++it;
                    } else {
                        it = connections.erase(it);
                    }
                }
                if (now - lastSweep > std::chrono::seconds(10)) {
                    server.ipLimiter_.sweep();
                    lastSweep = now;
                }
            });
        }

        void acceptLoop() {
            // Edge-triggered: accept until EAGAIN.
            for (;;) {
                sockaddr_in addr{};
                socklen_t len = sizeof(addr);
                const int cfd = ::accept4(listener.get(),
                                          reinterpret_cast<sockaddr*>(&addr), &len,
                                          SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    if (errno == EMFILE || errno == ENFILE) {
                        WSX_WARN("worker").msg("fd exhaustion on accept");
                        break;
                    }
                    break;
                }
                network::FileDescriptor fd(cfd);

                // Anti-flood: per-IP connection-rate gate BEFORE we spend any
                // memory on this peer.
                if (!server.ipLimiter_.allowConnection(network::addressKey(addr))) {
                    metricInc(Metrics::instance().connectionsRejected);
                    continue;  // fd closed by RAII
                }

                network::setTcpNoDelay(fd.get());
                acceptConnection(std::move(fd), addr);
            }
        }

        void acceptConnection(network::FileDescriptor fd, const sockaddr_in& addr) {
            std::unique_ptr<network::ITransport> transport;
#if defined(WSX_ENABLE_TLS)
            if (server.cfg_.tlsEnabled) {
                transport = std::make_unique<tls::TlsTransport>(std::move(fd), *server.tlsCtx_);
            } else
#endif
            {
                transport = std::make_unique<network::TcpTransport>(std::move(fd));
            }

            auto conn = std::make_shared<websocket::Connection>(
                std::move(transport), loop, server.cfg_, network::addressToString(addr));
            conn->setMessageHandler(server.onMessage_);
            conn->setOpenHandler(server.onOpen_);
            conn->setCloseHandler(server.onClose_);

            metricInc(Metrics::instance().connectionsAccepted);
            metricAdd(Metrics::instance().connectionsActive, 1);
            connections.push_back(conn);  // weak tracking for tick/prune
            conn->start();                // strong ref now held by the loop handler
        }

        Server& server;
        unsigned index;
        network::FileDescriptor listener;
        network::EventLoop loop;
        std::vector<std::weak_ptr<websocket::Connection>> connections;
        std::thread thread;
    };

    websocket::ServerConfig cfg_;
    security::IpRateLimiter ipLimiter_;
    std::vector<std::unique_ptr<Worker>> workers_;
    std::atomic<bool> running_{false};

    websocket::Connection::MessageHandler onMessage_;
    websocket::Connection::OpenHandler onOpen_;
    websocket::Connection::CloseHandler onClose_;

#if defined(WSX_ENABLE_TLS)
    std::unique_ptr<tls::TlsContext> tlsCtx_;
#endif
};

#endif  // __linux__

}  // namespace wsx::core

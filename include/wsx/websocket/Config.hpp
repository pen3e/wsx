// wsx/websocket/Config.hpp
// Centralized, typed configuration. Plain struct so it can be populated from
// any source (env, JSON, CLI). Sensible, production-leaning defaults.
#pragma once

#include <chrono>
#include <cstdint>
#include <string>

#include "wsx/security/ConnectionGuard.hpp"

namespace wsx::websocket {

struct ServerConfig {
    std::string host = "0.0.0.0";
    std::uint16_t port = 8080;
    int backlog = 1024;

    // One reactor per worker; defaults to hardware concurrency at startup.
    unsigned workerThreads = 0;  // 0 => std::thread::hardware_concurrency()

    // TLS (only honoured when built with WSX_ENABLE_TLS).
    bool tlsEnabled = false;
    std::string certPath;
    std::string keyPath;

    // Timeouts.
    std::chrono::milliseconds handshakeTimeout{5'000};
    std::chrono::milliseconds idleTimeout{120'000};
    std::chrono::milliseconds pingInterval{30'000};
    std::chrono::milliseconds closeTimeout{5'000};

    // permessage-deflate negotiation (advertise + accept). The transform itself
    // is pluggable; see DeflateCodec.
    bool enablePermessageDeflate = true;

    // Anti-flood: per-source-IP connection rate.
    double connectionsPerSecPerIp = 50.0;
    double connectionBurstPerIp = 100.0;

    // Per-connection sandbox limits.
    security::ConnectionLimits limits{};

    // Decoder ceiling (also enforced per-connection by the guard).
    std::uint64_t maxFramePayload = 16ull * 1024 * 1024;
};

}  // namespace wsx::websocket

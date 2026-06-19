// wsx/core/Metrics.hpp
// Lightweight internal metrics: relaxed atomic counters/gauges, snapshotable to
// a Prometheus-style exposition. Zero allocation on the hot path; the counters
// are mutated with relaxed ordering because exact cross-counter consistency is
// not required for monitoring.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace wsx::core {

class Metrics {
public:
    static Metrics& instance() {
        static Metrics m;
        return m;
    }

    // Connections.
    std::atomic<std::uint64_t> connectionsAccepted{0};
    std::atomic<std::uint64_t> connectionsRejected{0};   // rate-limited / sandboxed
    std::atomic<std::int64_t>  connectionsActive{0};
    std::atomic<std::uint64_t> handshakeFailures{0};

    // Traffic.
    std::atomic<std::uint64_t> framesReceived{0};
    std::atomic<std::uint64_t> framesSent{0};
    std::atomic<std::uint64_t> messagesReceived{0};
    std::atomic<std::uint64_t> messagesSent{0};
    std::atomic<std::uint64_t> bytesReceived{0};
    std::atomic<std::uint64_t> bytesSent{0};

    // Health / errors.
    std::atomic<std::uint64_t> protocolErrors{0};
    std::atomic<std::uint64_t> timeouts{0};
    std::atomic<std::uint64_t> pingsSent{0};
    std::atomic<std::uint64_t> pongsReceived{0};
    std::atomic<std::uint64_t> sendQueueOverflows{0};

    // Renders a Prometheus text-exposition snapshot.
    [[nodiscard]] std::string prometheus() const {
        std::string o;
        auto line = [&](const char* name, auto value) {
            o.append("wsx_").append(name).append(" ")
             .append(std::to_string(value)).append("\n");
        };
        line("connections_accepted_total", connectionsAccepted.load());
        line("connections_rejected_total", connectionsRejected.load());
        line("connections_active", connectionsActive.load());
        line("handshake_failures_total", handshakeFailures.load());
        line("frames_received_total", framesReceived.load());
        line("frames_sent_total", framesSent.load());
        line("messages_received_total", messagesReceived.load());
        line("messages_sent_total", messagesSent.load());
        line("bytes_received_total", bytesReceived.load());
        line("bytes_sent_total", bytesSent.load());
        line("protocol_errors_total", protocolErrors.load());
        line("timeouts_total", timeouts.load());
        line("pings_sent_total", pingsSent.load());
        line("pongs_received_total", pongsReceived.load());
        line("send_queue_overflows_total", sendQueueOverflows.load());
        return o;
    }

private:
    Metrics() = default;
};

// Convenience helpers (relaxed; monitoring-grade accuracy).
inline void metricInc(std::atomic<std::uint64_t>& c, std::uint64_t n = 1) {
    c.fetch_add(n, std::memory_order_relaxed);
}
inline void metricAdd(std::atomic<std::int64_t>& g, std::int64_t n) {
    g.fetch_add(n, std::memory_order_relaxed);
}

}  // namespace wsx::core

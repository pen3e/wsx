// wsx/security/ConnectionGuard.hpp
// Per-connection "sandbox": a bundle of hard resource limits and abuse counters
// that bound what a single peer can do, independent of application logic.
//
// The guard is the policy object the connection state machine consults before
// committing resources (buffering a fragment, answering a ping, etc.). It turns
// "trust the peer" into "verify every step against a budget".
#pragma once

#include <cstddef>
#include <cstdint>

#include "wsx/security/RateLimiter.hpp"

namespace wsx::security {

struct ConnectionLimits {
    // Largest reassembled application message (sum of fragments).
    std::uint64_t maxMessageBytes = 4ull * 1024 * 1024;
    // Largest single frame payload (mirrors the decoder ceiling).
    std::uint64_t maxFrameBytes = 1ull * 1024 * 1024;
    // Cap on fragments per message to stop "death by a thousand 1-byte frames".
    std::uint32_t maxFragmentsPerMessage = 1024;
    // Inbound message rate (token bucket).
    double messagesPerSec = 200.0;
    double messageBurst = 400.0;
    // Inbound byte rate.
    double bytesPerSec = 8.0 * 1024 * 1024;
    double byteBurst = 16.0 * 1024 * 1024;
    // Unanswered pings before we consider the peer dead.
    std::uint32_t maxOutstandingPings = 2;
    // Outbound backpressure: queued bytes before we shed/close the connection.
    std::size_t maxSendQueueBytes = 8ull * 1024 * 1024;
};

class ConnectionGuard {
public:
    explicit ConnectionGuard(const ConnectionLimits& limits = {})
        : limits_(limits),
          msgBucket_(limits.messagesPerSec, limits.messageBurst),
          byteBucket_(limits.bytesPerSec, limits.byteBurst) {}

    [[nodiscard]] const ConnectionLimits& limits() const noexcept { return limits_; }

    // Called when a complete frame arrives. Enforces rate + size budgets.
    // Returns false to signal the connection must be closed (policy violation).
    [[nodiscard]] bool onInboundFrame(std::uint64_t frameBytes) {
        if (frameBytes > limits_.maxFrameBytes) return false;
        if (!byteBucket_.allow(static_cast<double>(frameBytes))) return false;
        return true;
    }

    [[nodiscard]] bool onInboundMessageStart() {
        return msgBucket_.allow(1.0);
    }

    // Tracks message reassembly against the fragment/size caps.
    [[nodiscard]] bool accumulate(std::uint64_t addBytes) {
        if (++fragments_ > limits_.maxFragmentsPerMessage) return false;
        messageBytes_ += addBytes;
        if (messageBytes_ > limits_.maxMessageBytes) return false;
        return true;
    }

    void resetMessage() noexcept {
        fragments_ = 0;
        messageBytes_ = 0;
    }

    [[nodiscard]] bool registerPing() noexcept {
        return ++outstandingPings_ <= limits_.maxOutstandingPings;
    }
    void onPong() noexcept {
        if (outstandingPings_ > 0) --outstandingPings_;
    }

    [[nodiscard]] bool sendQueueWithinBudget(std::size_t queuedBytes) const noexcept {
        return queuedBytes <= limits_.maxSendQueueBytes;
    }

private:
    ConnectionLimits limits_;
    TokenBucket msgBucket_;
    TokenBucket byteBucket_;
    std::uint64_t messageBytes_ = 0;
    std::uint32_t fragments_ = 0;
    std::uint32_t outstandingPings_ = 0;
};

}  // namespace wsx::security

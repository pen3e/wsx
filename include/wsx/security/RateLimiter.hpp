// wsx/security/RateLimiter.hpp
// Token-bucket rate limiters for anti-flood / anti-DoS enforcement.
//
// Two granularities are provided:
//   - TokenBucket: a single per-connection bucket (messages/sec, bytes/sec).
//   - IpRateLimiter: a sharded map of per-source-IP buckets for connection-rate
//     limiting at accept() time, the first line of defence against SYN/accept
//     floods from a single origin.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace wsx::security {

// Classic token bucket. Refills continuously at `rate` tokens/second up to
// `burst`. Not internally synchronized — callers that share one instance across
// threads must lock (IpRateLimiter does this per shard).
class TokenBucket {
public:
    using Clock = std::chrono::steady_clock;

    TokenBucket() = default;
    TokenBucket(double ratePerSec, double burst)
        : rate_(ratePerSec), capacity_(burst), tokens_(burst), last_(Clock::now()) {}

    // Attempts to consume `cost` tokens. Returns false when the bucket is dry,
    // which the caller treats as "rate exceeded".
    [[nodiscard]] bool allow(double cost = 1.0, Clock::time_point now = Clock::now()) {
        refill(now);
        if (tokens_ < cost) return false;
        tokens_ -= cost;
        return true;
    }

    [[nodiscard]] double available(Clock::time_point now = Clock::now()) {
        refill(now);
        return tokens_;
    }

private:
    void refill(Clock::time_point now) {
        const std::chrono::duration<double> elapsed = now - last_;
        last_ = now;
        tokens_ = std::min(capacity_, tokens_ + elapsed.count() * rate_);
    }

    double rate_ = 0;
    double capacity_ = 0;
    double tokens_ = 0;
    Clock::time_point last_{};
};

// Per-IP connection-rate limiter. Sharded by IP hash to keep lock contention
// low under heavy concurrent accept load. Stale buckets are reclaimed lazily.
class IpRateLimiter {
public:
    IpRateLimiter(double connectionsPerSec, double burst, std::size_t shards = 16)
        : rate_(connectionsPerSec), burst_(burst), shards_(shards) {
        buckets_.resize(shards_);
        locks_ = std::vector<std::mutex>(shards_);
    }

    // Returns true if a new connection from `ipKey` (e.g. the 4/16-byte address)
    // is permitted right now.
    [[nodiscard]] bool allowConnection(std::uint64_t ipKey) {
        const std::size_t shard = ipKey % shards_;
        std::lock_guard lk(locks_[shard]);
        auto& map = buckets_[shard];
        auto it = map.find(ipKey);
        if (it == map.end()) {
            it = map.emplace(ipKey, TokenBucket(rate_, burst_)).first;
        }
        return it->second.allow(1.0);
    }

    // Periodic maintenance: drop buckets that have fully refilled (idle).
    void sweep() {
        for (std::size_t s = 0; s < shards_; ++s) {
            std::lock_guard lk(locks_[s]);
            auto& map = buckets_[s];
            for (auto it = map.begin(); it != map.end();) {
                if (it->second.available() >= burst_) {
                    it = map.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }

private:
    double rate_;
    double burst_;
    std::size_t shards_;
    std::vector<std::unordered_map<std::uint64_t, TokenBucket>> buckets_;
    std::vector<std::mutex> locks_;
};

}  // namespace wsx::security

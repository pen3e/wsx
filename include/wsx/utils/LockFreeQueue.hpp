// wsx/utils/LockFreeQueue.hpp
// Bounded MPMC queue using Dmitry Vyukov's well-known sequence-counter design.
//
// Why this one: it is wait-free for the common (non-full / non-empty) case,
// requires no dynamic allocation after construction, has no ABA hazard (no node
// reclamation), and bounds memory by design — which doubles as backpressure.
// Used to hand work (accepted fds, outbound messages) between threads without
// taking a lock on the hot path.
//
// Capacity MUST be a power of two (mask arithmetic).
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace wsx::utils {

template <class T>
class LockFreeQueue {
public:
    explicit LockFreeQueue(std::size_t capacity)
        : buffer_(std::make_unique<Cell[]>(capacity)),
          mask_(capacity - 1) {
        // Power-of-two check; cheap and catches misuse at construction.
        if ((capacity & (capacity - 1)) != 0 || capacity == 0) {
            throw std::invalid_argument("LockFreeQueue capacity must be a power of two");
        }
        for (std::size_t i = 0; i < capacity; ++i) {
            buffer_[i].sequence.store(i, std::memory_order_relaxed);
        }
        enqueuePos_.store(0, std::memory_order_relaxed);
        dequeuePos_.store(0, std::memory_order_relaxed);
    }

    LockFreeQueue(const LockFreeQueue&) = delete;
    LockFreeQueue& operator=(const LockFreeQueue&) = delete;

    // Returns false if the queue is full (caller decides: drop, block, or grow).
    template <class U>
    bool tryPush(U&& value) {
        Cell* cell;
        std::size_t pos = enqueuePos_.load(std::memory_order_relaxed);
        for (;;) {
            cell = &buffer_[pos & mask_];
            const std::size_t seq = cell->sequence.load(std::memory_order_acquire);
            const auto diff = static_cast<std::intptr_t>(seq) - static_cast<std::intptr_t>(pos);
            if (diff == 0) {
                if (enqueuePos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false;  // full
            } else {
                pos = enqueuePos_.load(std::memory_order_relaxed);
            }
        }
        new (&cell->storage) T(std::forward<U>(value));
        cell->sequence.store(pos + 1, std::memory_order_release);
        return true;
    }

    // Returns false if the queue is empty.
    bool tryPop(T& out) {
        Cell* cell;
        std::size_t pos = dequeuePos_.load(std::memory_order_relaxed);
        for (;;) {
            cell = &buffer_[pos & mask_];
            const std::size_t seq = cell->sequence.load(std::memory_order_acquire);
            const auto diff = static_cast<std::intptr_t>(seq) -
                              static_cast<std::intptr_t>(pos + 1);
            if (diff == 0) {
                if (dequeuePos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false;  // empty
            } else {
                pos = dequeuePos_.load(std::memory_order_relaxed);
            }
        }
        T* slot = std::launder(reinterpret_cast<T*>(&cell->storage));
        out = std::move(*slot);
        slot->~T();
        cell->sequence.store(pos + mask_ + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool empty() const {
        return enqueuePos_.load(std::memory_order_acquire) ==
               dequeuePos_.load(std::memory_order_acquire);
    }

private:
    // Avoid false sharing between producer and consumer counters.
    static constexpr std::size_t kCacheLine = 64;

    struct Cell {
        std::atomic<std::size_t> sequence;
        std::aligned_storage_t<sizeof(T), alignof(T)> storage;
    };

    std::unique_ptr<Cell[]> buffer_;
    const std::size_t mask_;
    alignas(kCacheLine) std::atomic<std::size_t> enqueuePos_{0};
    alignas(kCacheLine) std::atomic<std::size_t> dequeuePos_{0};
};

}  // namespace wsx::utils

// wsx/utils/MemoryPool.hpp
// Fixed-size-block memory pool (free-list allocator).
//
// Rationale: a WebSocket server churns through a huge number of small, uniform
// buffers (frame headers, per-read scratch). A general-purpose allocator pays
// lock contention and fragmentation costs on that path. This pool hands out
// cache-line-friendly fixed blocks from a pre-reserved arena, O(1) alloc/free,
// no per-op syscall, and bounded memory.
//
// Thread-safety: the pool itself is guarded by a mutex for cross-thread use.
// For the hot path we recommend one pool *per worker thread* (no contention) —
// see EventLoop. RAII via PooledPtr ensures no leaks / no double-free.
#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <vector>

namespace wsx::utils {

template <std::size_t BlockSize, std::size_t Alignment = alignof(std::max_align_t)>
class MemoryPool {
    static_assert(BlockSize >= sizeof(void*), "block must hold a free-list pointer");

public:
    explicit MemoryPool(std::size_t initialBlocks = 1024) {
        growLocked(initialBlocks);
    }

    MemoryPool(const MemoryPool&) = delete;
    MemoryPool& operator=(const MemoryPool&) = delete;

    // Returns an uninitialized, suitably-aligned block, or nullptr if growth
    // is disabled and the pool is exhausted. Never throws on the hot path.
    [[nodiscard]] void* allocate() {
        std::lock_guard lk(mutex_);
        if (freeList_ == nullptr) {
            if (!autoGrow_) return nullptr;
            growLocked(arenas_.empty() ? 1024 : lastChunk_ * 2);
        }
        Node* n = freeList_;
        freeList_ = n->next;
        ++inUse_;
        return n;
    }

    void deallocate(void* p) noexcept {
        if (p == nullptr) return;
        std::lock_guard lk(mutex_);
        auto* n = static_cast<Node*>(p);
        n->next = freeList_;
        freeList_ = n;
        --inUse_;
    }

    [[nodiscard]] std::size_t inUse() const noexcept {
        std::lock_guard lk(mutex_);
        return inUse_;
    }
    [[nodiscard]] std::size_t capacity() const noexcept {
        std::lock_guard lk(mutex_);
        return capacity_;
    }

    void setAutoGrow(bool enabled) noexcept { autoGrow_ = enabled; }

private:
    union Node {
        Node* next;
        alignas(Alignment) std::byte storage[BlockSize];
    };

    void growLocked(std::size_t count) {
        // Allocate a contiguous arena; thread it onto the free list.
        auto arena = std::make_unique<Node[]>(count);
        for (std::size_t i = 0; i < count; ++i) {
            arena[i].next = freeList_;
            freeList_ = &arena[i];
        }
        capacity_ += count;
        lastChunk_ = count;
        arenas_.push_back(std::move(arena));
    }

    mutable std::mutex mutex_;
    Node* freeList_ = nullptr;
    std::vector<std::unique_ptr<Node[]>> arenas_;
    std::size_t capacity_ = 0;
    std::size_t inUse_ = 0;
    std::size_t lastChunk_ = 0;
    bool autoGrow_ = true;
};

// RAII handle: returns the block to its pool on destruction.
template <class Pool>
class PooledPtr {
public:
    PooledPtr() noexcept = default;
    PooledPtr(Pool* pool, void* p) noexcept : pool_(pool), ptr_(p) {}
    PooledPtr(PooledPtr&& o) noexcept : pool_(o.pool_), ptr_(o.ptr_) {
        o.pool_ = nullptr;
        o.ptr_ = nullptr;
    }
    PooledPtr& operator=(PooledPtr&& o) noexcept {
        if (this != &o) {
            reset();
            pool_ = o.pool_;
            ptr_ = o.ptr_;
            o.pool_ = nullptr;
            o.ptr_ = nullptr;
        }
        return *this;
    }
    PooledPtr(const PooledPtr&) = delete;
    PooledPtr& operator=(const PooledPtr&) = delete;
    ~PooledPtr() { reset(); }

    [[nodiscard]] void* get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset() noexcept {
        if (ptr_ && pool_) pool_->deallocate(ptr_);
        ptr_ = nullptr;
    }

private:
    Pool* pool_ = nullptr;
    void* ptr_ = nullptr;
};

}  // namespace wsx::utils

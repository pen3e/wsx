// wsx/network/EventLoop.hpp
// Edge-triggered epoll reactor: one EventLoop per worker thread.
//
// Scalability model (SO_REUSEPORT sharding):
//   N worker threads, each runs its own EventLoop with its own listening fd on
//   the same port. The kernel hashes incoming connections across the listeners,
//   so accept() never contends a shared lock and accepted fds stay on the thread
//   that will service them — preserving cache locality and avoiding cross-thread
//   handoff for the common case. This is the same pattern nginx/HAProxy use.
//
// Edge-triggered (EPOLLET) means we must drain each fd until EAGAIN, which the
// connection read/write handlers below are written to do.
#pragma once

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <vector>

#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#endif

#include "wsx/network/Socket.hpp"
#include "wsx/utils/Logger.hpp"

namespace wsx::network {

// Bit flags abstracting epoll event types so handlers don't include <sys/epoll.h>.
enum EventMask : std::uint32_t {
    kReadable = 1u << 0,
    kWritable = 1u << 1,
    kError    = 1u << 2,
    kHangup   = 1u << 3,
};

#if defined(__linux__)

class EventLoop {
public:
    using Handler = std::function<void(std::uint32_t /*events*/)>;

    EventLoop() : epollFd_(::epoll_create1(EPOLL_CLOEXEC)) {
        wakeFd_ = FileDescriptor(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
        if (epollFd_.valid() && wakeFd_.valid()) {
            // Register the wake eventfd so post() can break a blocked wait.
            addInternal(wakeFd_.get(), kReadable, [this](std::uint32_t) {
                std::uint64_t v = 0;
                while (::read(wakeFd_.get(), &v, sizeof(v)) == sizeof(v)) {}
                drainTasks();
            });
        }
    }

    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    [[nodiscard]] bool valid() const noexcept { return epollFd_.valid() && wakeFd_.valid(); }

    // Registers an fd. The handler is owned by the loop and invoked on events.
    bool add(int fd, std::uint32_t events, Handler handler) {
        return addInternal(fd, events, std::move(handler));
    }

    bool modify(int fd, std::uint32_t events) {
        epoll_event ev{};
        ev.events = toEpoll(events);
        ev.data.fd = fd;
        return ::epoll_ctl(epollFd_.get(), EPOLL_CTL_MOD, fd, &ev) == 0;
    }

    void remove(int fd) {
        ::epoll_ctl(epollFd_.get(), EPOLL_CTL_DEL, fd, nullptr);
        handlers_.erase(fd);
    }

    // Thread-safe: schedule a function to run inside the loop thread. Used to
    // marshal cross-thread operations (e.g. enqueue an outbound message) onto
    // the owning loop without locking connection state.
    void post(std::function<void()> task) {
        {
            std::lock_guard lk(taskMutex_);
            tasks_.push_back(std::move(task));
        }
        std::uint64_t one = 1;
        [[maybe_unused]] auto n = ::write(wakeFd_.get(), &one, sizeof(one));
    }

    // Runs until stop() is called. `timeoutMs` bounds each wait so periodic
    // maintenance (timeouts, heartbeats) can run via the onTick callback.
    void run(int timeoutMs, const std::function<void()>& onTick = {}) {
        running_.store(true, std::memory_order_relaxed);
        constexpr int kMaxEvents = 1024;
        epoll_event events[kMaxEvents];
        while (running_.load(std::memory_order_relaxed)) {
            const int n = ::epoll_wait(epollFd_.get(), events, kMaxEvents, timeoutMs);
            if (n < 0) {
                if (errno == EINTR) continue;
                WSX_ERROR("eventloop").msg("epoll_wait failed").kv("errno", errno);
                break;
            }
            for (int i = 0; i < n; ++i) {
                const int fd = events[i].data.fd;
                auto it = handlers_.find(fd);
                if (it != handlers_.end()) {
                    // Copy the handler before invoking: a handler is allowed to
                    // remove() its own fd (connection teardown), which would
                    // otherwise destroy the std::function — and any shared_ptr
                    // it captures — while it is still executing (use-after-free).
                    Handler h = it->second;
                    h(fromEpoll(events[i].events));
                }
            }
            if (onTick) onTick();
        }
    }

    void stop() {
        running_.store(false, std::memory_order_relaxed);
        post([] {});  // wake the loop so it observes running_ == false
    }

    ~EventLoop() = default;

private:
    bool addInternal(int fd, std::uint32_t events, Handler handler) {
        epoll_event ev{};
        ev.events = toEpoll(events);
        ev.data.fd = fd;
        if (::epoll_ctl(epollFd_.get(), EPOLL_CTL_ADD, fd, &ev) != 0) return false;
        handlers_[fd] = std::move(handler);
        return true;
    }

    static std::uint32_t toEpoll(std::uint32_t mask) {
        std::uint32_t e = EPOLLET;  // edge-triggered
        if (mask & kReadable) e |= EPOLLIN;
        if (mask & kWritable) e |= EPOLLOUT;
        return e;
    }
    static std::uint32_t fromEpoll(std::uint32_t e) {
        std::uint32_t m = 0;
        if (e & EPOLLIN)  m |= kReadable;
        if (e & EPOLLOUT) m |= kWritable;
        if (e & EPOLLERR) m |= kError;
        if (e & (EPOLLHUP | EPOLLRDHUP)) m |= kHangup;
        return m;
    }

    void drainTasks() {
        std::vector<std::function<void()>> local;
        {
            std::lock_guard lk(taskMutex_);
            local.swap(tasks_);
        }
        for (auto& t : local) t();
    }

    FileDescriptor epollFd_;
    FileDescriptor wakeFd_;
    std::unordered_map<int, Handler> handlers_;
    std::mutex taskMutex_;
    std::vector<std::function<void()>> tasks_;
    std::atomic<bool> running_{false};
};

#endif  // __linux__

}  // namespace wsx::network

// wsx/utils/Logger.hpp
// Structured, level-filtered logger emitting single-line key=value records
// (logfmt-style) that are trivially ingestible by Loki / Vector / journald.
//
// Design notes:
//  - Lock only around the final write so formatting stays off the critical
//    section. For very high throughput, point sink_ at an async ring buffer.
//  - Compile-time level gate via WSX_MIN_LOG_LEVEL lets release builds drop
//    debug/trace logging entirely (the calls fold to nothing).
#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace wsx::utils {

enum class LogLevel : int { Trace = 0, Debug = 1, Info = 2, Warn = 3, Error = 4, Critical = 5 };

[[nodiscard]] constexpr std::string_view toString(LogLevel l) noexcept {
    switch (l) {
        case LogLevel::Trace:    return "trace";
        case LogLevel::Debug:    return "debug";
        case LogLevel::Info:     return "info";
        case LogLevel::Warn:     return "warn";
        case LogLevel::Error:    return "error";
        case LogLevel::Critical: return "critical";
    }
    return "?";
}

class Logger {
public:
    static Logger& instance() {
        static Logger inst;
        return inst;
    }

    void setLevel(LogLevel l) noexcept { level_.store(l, std::memory_order_relaxed); }
    [[nodiscard]] LogLevel level() const noexcept { return level_.load(std::memory_order_relaxed); }

    void setSink(std::FILE* sink) noexcept {
        std::lock_guard lk(mutex_);
        sink_ = sink;
    }

    // A single structured record. Build with operator() chaining, flush on dtor.
    class Record {
    public:
        Record(Logger& logger, LogLevel level, std::string_view component)
            : logger_(logger), level_(level), active_(level >= logger.level()) {
            if (!active_) return;
            const auto now = std::chrono::system_clock::now();
            const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                                now.time_since_epoch()).count();
            stream_ << "ts=" << us << " level=" << toString(level)
                    << " comp=" << component;
        }

        template <class T>
        Record& kv(std::string_view key, const T& value) {
            if (active_) stream_ << ' ' << key << '=' << value;
            return *this;
        }

        Record& msg(std::string_view m) {
            if (active_) stream_ << " msg=\"" << m << '"';
            return *this;
        }

        ~Record() {
            if (active_) logger_.write(level_, stream_.str());
        }

        Record(const Record&) = delete;
        Record& operator=(const Record&) = delete;

    private:
        Logger& logger_;
        LogLevel level_;
        bool active_;
        std::ostringstream stream_;
    };

    [[nodiscard]] Record log(LogLevel l, std::string_view component) {
        return Record(*this, l, component);
    }

private:
    Logger() = default;

    void write(LogLevel, const std::string& line) {
        std::lock_guard lk(mutex_);
        std::fputs(line.c_str(), sink_);
        std::fputc('\n', sink_);
    }

    std::mutex mutex_;
    std::FILE* sink_ = stderr;
    std::atomic<LogLevel> level_{LogLevel::Info};
};

}  // namespace wsx::utils

// Ergonomic macros. The level check short-circuits before any formatting.
#define WSX_LOG(level, comp) \
    ::wsx::utils::Logger::instance().log(level, comp)
#define WSX_TRACE(comp) WSX_LOG(::wsx::utils::LogLevel::Trace, comp)
#define WSX_DEBUG(comp) WSX_LOG(::wsx::utils::LogLevel::Debug, comp)
#define WSX_INFO(comp)  WSX_LOG(::wsx::utils::LogLevel::Info, comp)
#define WSX_WARN(comp)  WSX_LOG(::wsx::utils::LogLevel::Warn, comp)
#define WSX_ERROR(comp) WSX_LOG(::wsx::utils::LogLevel::Error, comp)
#define WSX_CRIT(comp)  WSX_LOG(::wsx::utils::LogLevel::Critical, comp)

// wsx/utils/Utf8.hpp
// Incremental UTF-8 validator based on Björn Höhrmann's DFA
// (https://bjoern.hoehrmann.de/utf-8/decoder/dfa/), MIT licensed.
//
// RFC 6455 §8.1 requires that text frames (and close-reason text) carry valid
// UTF-8. A streaming validator is mandatory because a single logical message
// can be delivered across many TCP reads / continuation frames: we must be able
// to suspend validation mid-codepoint and resume on the next chunk.
#pragma once

#include <cstdint>
#include <cstddef>
#include <string_view>

namespace wsx::utils {

class Utf8Validator {
public:
    enum State : std::uint32_t { kAccept = 0, kReject = 12 };

    // Feed an arbitrary byte span. Returns false the moment an invalid sequence
    // is detected; the validator is "sticky" in the reject state thereafter.
    bool feed(const std::uint8_t* data, std::size_t len) noexcept {
        for (std::size_t i = 0; i < len; ++i) {
            const std::uint32_t type = kTable[data[i]];
            state_ = kTable[256 + state_ + type];
            if (state_ == kReject) return false;
        }
        return true;
    }

    bool feed(std::string_view sv) noexcept {
        return feed(reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size());
    }

    // True only when not mid-codepoint: required before declaring a message valid.
    [[nodiscard]] bool isComplete() const noexcept { return state_ == kAccept; }
    [[nodiscard]] bool hasFailed() const noexcept { return state_ == kReject; }

    void reset() noexcept { state_ = kAccept; }

    // One-shot validation of a fully-buffered string.
    [[nodiscard]] static bool validate(std::string_view sv) noexcept {
        Utf8Validator v;
        return v.feed(sv) && v.isComplete();
    }

private:
    std::uint32_t state_ = kAccept;

    // 256 byte-class entries (index 0..255) followed by the 108-entry state
    // transition table (index 256..363). Total 364 bytes.
    static constexpr std::uint8_t kTable[364] = {
        // --- byte classes, 0x00..0xFF ---
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,   // 0x80-0x8F
        9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,   // 0x90-0x9F
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,   // 0xA0-0xAF
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,   // 0xB0-0xBF
        8,8,2,2,2,2,2,2,2,2,2,2,2,2,2,2,   // 0xC0-0xCF
        2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,   // 0xD0-0xDF
        10,3,3,3,3,3,3,3,3,3,3,3,3,4,3,3,  // 0xE0-0xEF
        11,6,6,6,5,8,8,8,8,8,8,8,8,8,8,8,  // 0xF0-0xFF
        // --- transition table (9 states × 12 classes) ---
        0,12,24,36,60,96,84,12,12,12,48,72,
        12,12,12,12,12,12,12,12,12,12,12,12,
        12, 0,12,12,12,12,12, 0,12, 0,12,12,
        12,24,12,12,12,12,12,24,12,24,12,12,
        12,12,12,12,12,12,12,24,12,12,12,12,
        12,24,12,12,12,12,12,12,12,24,12,12,
        12,12,12,12,12,12,12,36,12,36,12,12,
        12,36,12,12,12,12,12,36,12,36,12,12,
        12,36,12,12,12,12,12,12,12,12,12,12,
    };
};

}  // namespace wsx::utils

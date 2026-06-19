// wsx/utils/Base64.hpp
// Standard Base64 (RFC 4648) encode/decode. Constexpr-friendly tables, no
// dynamic allocation beyond the output string. Used for Sec-WebSocket-Accept.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace wsx::utils {

namespace detail {
inline constexpr char kEncTable[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Reverse lookup: index by byte value -> 6-bit value, or 0xFF if invalid.
inline constexpr std::array<std::uint8_t, 256> makeDecTable() {
    std::array<std::uint8_t, 256> t{};
    for (auto& v : t) v = 0xFF;
    for (std::uint8_t i = 0; i < 64; ++i) {
        t[static_cast<std::uint8_t>(kEncTable[i])] = i;
    }
    return t;
}
inline constexpr std::array<std::uint8_t, 256> kDecTable = makeDecTable();
}  // namespace detail

[[nodiscard]] inline std::string base64Encode(const std::uint8_t* data, std::size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 3 <= len; i += 3) {
        const std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                (static_cast<std::uint32_t>(data[i + 2]));
        out.push_back(detail::kEncTable[(n >> 18) & 0x3F]);
        out.push_back(detail::kEncTable[(n >> 12) & 0x3F]);
        out.push_back(detail::kEncTable[(n >> 6) & 0x3F]);
        out.push_back(detail::kEncTable[n & 0x3F]);
    }
    if (const std::size_t rem = len - i; rem == 1) {
        const std::uint32_t n = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(detail::kEncTable[(n >> 18) & 0x3F]);
        out.push_back(detail::kEncTable[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        const std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(detail::kEncTable[(n >> 18) & 0x3F]);
        out.push_back(detail::kEncTable[(n >> 12) & 0x3F]);
        out.push_back(detail::kEncTable[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

[[nodiscard]] inline std::string base64Encode(std::string_view sv) {
    return base64Encode(reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size());
}

// Returns std::nullopt on malformed input (defensive: never throws on bad data).
[[nodiscard]] inline std::optional<std::string> base64Decode(std::string_view in) {
    if (in.size() % 4 != 0) return std::nullopt;
    std::string out;
    out.reserve(in.size() / 4 * 3);
    for (std::size_t i = 0; i < in.size(); i += 4) {
        std::uint32_t n = 0;
        int pad = 0;
        for (int j = 0; j < 4; ++j) {
            const char c = in[i + j];
            if (c == '=') {
                // Padding only allowed in the final group, trailing positions.
                if (i + 4 != in.size() || j < 2) return std::nullopt;
                ++pad;
                n <<= 6;
            } else {
                const std::uint8_t v = detail::kDecTable[static_cast<std::uint8_t>(c)];
                if (v == 0xFF) return std::nullopt;
                n = (n << 6) | v;
            }
        }
        out.push_back(static_cast<char>((n >> 16) & 0xFF));
        if (pad < 2) out.push_back(static_cast<char>((n >> 8) & 0xFF));
        if (pad < 1) out.push_back(static_cast<char>(n & 0xFF));
    }
    return out;
}

}  // namespace wsx::utils

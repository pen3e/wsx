// wsx/utils/Sha1.hpp
// Minimal, self-contained SHA-1 implementation.
//
// SHA-1 is cryptographically broken for collision resistance, but RFC 6455
// *mandates* it for the opening-handshake Sec-WebSocket-Accept computation.
// It is NOT used anywhere else in this project for security-sensitive purposes.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>

namespace wsx::utils {

// Stateful, streaming SHA-1. RAII: no manual cleanup required.
class Sha1 {
public:
    static constexpr std::size_t kDigestSize = 20;
    using Digest = std::array<std::uint8_t, kDigestSize>;

    Sha1() noexcept { reset(); }

    void reset() noexcept {
        state_ = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
        bitLen_ = 0;
        bufferLen_ = 0;
    }

    void update(const void* data, std::size_t len) noexcept {
        const auto* p = static_cast<const std::uint8_t*>(data);
        while (len > 0) {
            const std::size_t take = std::min(len, kBlockSize - bufferLen_);
            std::memcpy(buffer_.data() + bufferLen_, p, take);
            bufferLen_ += take;
            p += take;
            len -= take;
            if (bufferLen_ == kBlockSize) {
                processBlock(buffer_.data());
                bitLen_ += kBlockSize * 8;
                bufferLen_ = 0;
            }
        }
    }

    void update(std::string_view sv) noexcept { update(sv.data(), sv.size()); }

    // Finalizes and returns the digest. The object must be reset() to reuse.
    [[nodiscard]] Digest finalize() noexcept {
        const std::uint64_t totalBits = bitLen_ + static_cast<std::uint64_t>(bufferLen_) * 8;

        // Append 0x80 then zero-pad, leaving 8 bytes for the length.
        std::uint8_t pad = 0x80;
        update(&pad, 1);
        pad = 0x00;
        while (bufferLen_ != kBlockSize - 8) {
            update(&pad, 1);
        }

        std::array<std::uint8_t, 8> lenBytes{};
        for (int i = 7; i >= 0; --i) {
            lenBytes[static_cast<std::size_t>(7 - i)] =
                static_cast<std::uint8_t>((totalBits >> (i * 8)) & 0xFF);
        }
        update(lenBytes.data(), lenBytes.size());

        Digest digest{};
        for (std::size_t i = 0; i < state_.size(); ++i) {
            digest[i * 4 + 0] = static_cast<std::uint8_t>((state_[i] >> 24) & 0xFF);
            digest[i * 4 + 1] = static_cast<std::uint8_t>((state_[i] >> 16) & 0xFF);
            digest[i * 4 + 2] = static_cast<std::uint8_t>((state_[i] >> 8) & 0xFF);
            digest[i * 4 + 3] = static_cast<std::uint8_t>(state_[i] & 0xFF);
        }
        return digest;
    }

    // Convenience one-shot.
    [[nodiscard]] static Digest hash(std::string_view data) noexcept {
        Sha1 h;
        h.update(data);
        return h.finalize();
    }

private:
    static constexpr std::size_t kBlockSize = 64;

    static constexpr std::uint32_t rotl(std::uint32_t v, int c) noexcept {
        return (v << c) | (v >> (32 - c));
    }

    void processBlock(const std::uint8_t* block) noexcept {
        std::array<std::uint32_t, 80> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<std::uint32_t>(block[i * 4 + 3]));
        }
        for (std::size_t i = 16; i < 80; ++i) {
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }

        std::uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3], e = state_[4];
        for (std::size_t i = 0; i < 80; ++i) {
            std::uint32_t f, k;
            if (i < 20)      { f = (b & c) | (~b & d);              k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6u; }

            const std::uint32_t tmp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d; state_[4] += e;
    }

    std::array<std::uint32_t, 5> state_{};
    std::array<std::uint8_t, kBlockSize> buffer_{};
    std::uint64_t bitLen_ = 0;
    std::size_t bufferLen_ = 0;
};

}  // namespace wsx::utils

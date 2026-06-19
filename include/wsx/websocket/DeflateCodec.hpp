// wsx/websocket/DeflateCodec.hpp
// permessage-deflate (RFC 7692) transform using zlib with raw DEFLATE streams.
//
// Built only when WSX_ENABLE_DEFLATE is defined. Implements the two key RFC 7692
// details that trip up naive implementations:
//   1. Raw deflate (windowBits negative) — no zlib header/trailer.
//   2. On inflate, the 4-byte 0x00 0x00 0xFF 0xFF "empty block" tail that the
//      sender strips per §7.2.2 must be appended back before inflating.
//   3. With *no_context_takeover*, the (de)compression context is reset per
//      message, bounding per-connection memory (a DoS consideration) at a small
//      ratio cost. We default to that conservative, safer mode.
#pragma once

#if defined(WSX_ENABLE_DEFLATE)

#include <cstdint>
#include <stdexcept>
#include <vector>

#include <zlib.h>

namespace wsx::websocket {

class DeflateCodec {
public:
    // windowBits in [9,15]; negative selects raw deflate. noContextTakeover
    // resets the dictionary between messages.
    explicit DeflateCodec(int windowBits = 15, bool noContextTakeover = true,
                          std::uint64_t maxInflatedBytes = 16ull * 1024 * 1024)
        : windowBits_(windowBits),
          noContextTakeover_(noContextTakeover),
          maxInflated_(maxInflatedBytes) {
        deflate_.zalloc = inflate_.zalloc = Z_NULL;
        deflate_.zfree  = inflate_.zfree  = Z_NULL;
        deflate_.opaque = inflate_.opaque = Z_NULL;
        if (::deflateInit2(&deflate_, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                           -windowBits_, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            throw std::runtime_error("deflateInit2 failed");
        }
        if (::inflateInit2(&inflate_, -windowBits_) != Z_OK) {
            ::deflateEnd(&deflate_);
            throw std::runtime_error("inflateInit2 failed");
        }
    }

    DeflateCodec(const DeflateCodec&) = delete;
    DeflateCodec& operator=(const DeflateCodec&) = delete;

    ~DeflateCodec() {
        ::deflateEnd(&deflate_);
        ::inflateEnd(&inflate_);
    }

    // Compress one full message. Strips the trailing 4-byte empty block (§7.2.1).
    bool compress(const std::uint8_t* in, std::size_t len, std::vector<std::uint8_t>& out) {
        out.clear();
        deflate_.next_in = const_cast<Bytef*>(in);
        deflate_.avail_in = static_cast<uInt>(len);
        std::uint8_t buf[16 * 1024];
        do {
            deflate_.next_out = buf;
            deflate_.avail_out = sizeof(buf);
            const int rc = ::deflate(&deflate_, Z_SYNC_FLUSH);
            if (rc != Z_OK && rc != Z_BUF_ERROR) return false;
            out.insert(out.end(), buf, buf + (sizeof(buf) - deflate_.avail_out));
        } while (deflate_.avail_out == 0);

        // Remove the trailing 0x00 0x00 0xFF 0xFF appended by Z_SYNC_FLUSH.
        if (out.size() >= 4) out.resize(out.size() - 4);
        if (noContextTakeover_) ::deflateReset(&deflate_);
        return true;
    }

    // Decompress one full message. Appends the stripped empty-block tail first.
    // Enforces maxInflated_ to defeat decompression-bomb DoS.
    bool decompress(const std::uint8_t* in, std::size_t len, std::vector<std::uint8_t>& out) {
        out.clear();
        std::vector<std::uint8_t> framed(in, in + len);
        static constexpr std::uint8_t kTail[4] = {0x00, 0x00, 0xFF, 0xFF};
        framed.insert(framed.end(), kTail, kTail + 4);

        inflate_.next_in = framed.data();
        inflate_.avail_in = static_cast<uInt>(framed.size());
        std::uint8_t buf[16 * 1024];
        do {
            inflate_.next_out = buf;
            inflate_.avail_out = sizeof(buf);
            const int rc = ::inflate(&inflate_, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_BUF_ERROR && rc != Z_STREAM_END) return false;
            const std::size_t produced = sizeof(buf) - inflate_.avail_out;
            out.insert(out.end(), buf, buf + produced);
            if (out.size() > maxInflated_) return false;  // bomb guard
        } while (inflate_.avail_out == 0);

        if (noContextTakeover_) ::inflateReset(&inflate_);
        return true;
    }

private:
    z_stream deflate_{};
    z_stream inflate_{};
    int windowBits_;
    bool noContextTakeover_;
    std::uint64_t maxInflated_;
};

}  // namespace wsx::websocket

#endif  // WSX_ENABLE_DEFLATE

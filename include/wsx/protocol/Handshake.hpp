// wsx/protocol/Handshake.hpp
// RFC 6455 §4 opening handshake: server-side request parsing/validation and
// response generation, plus the client-side key/accept helpers.
//
// The HTTP parsing here is deliberately minimal and strict: just enough of
// RFC 7230 to validate an Upgrade request. It bounds header count and total
// size to resist slow-loris / header-flood abuse.
#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "wsx/utils/Base64.hpp"
#include "wsx/utils/Sha1.hpp"

namespace wsx::protocol {

inline constexpr std::string_view kWsMagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
inline constexpr std::size_t kMaxHandshakeBytes = 16 * 1024;
inline constexpr std::size_t kMaxHeaders = 100;

// Computes Sec-WebSocket-Accept from the client's Sec-WebSocket-Key (§4.2.2).
[[nodiscard]] inline std::string computeAcceptKey(std::string_view clientKey) {
    std::string concat;
    concat.reserve(clientKey.size() + kWsMagicGuid.size());
    concat.append(clientKey);
    concat.append(kWsMagicGuid);
    const auto digest = utils::Sha1::hash(concat);
    return utils::base64Encode(digest.data(), digest.size());
}

// Generates a fresh, random 16-byte base64 Sec-WebSocket-Key for clients (§4.1).
[[nodiscard]] inline std::string generateClientKey() {
    std::random_device rd;
    std::uint8_t raw[16];
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto& b : raw) b = static_cast<std::uint8_t>(dist(rd));
    return utils::base64Encode(raw, sizeof(raw));
}

struct HandshakeRequest {
    std::string method;
    std::string target;
    std::string version;
    std::unordered_map<std::string, std::string> headers;  // lowercase keys

    [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const {
        auto it = headers.find(std::string(name));
        if (it == headers.end()) return std::nullopt;
        return std::string_view(it->second);
    }
};

namespace detail {
inline std::string toLower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}
inline std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}
// Case-insensitive token search within a comma/space separated header value.
inline bool containsToken(std::string_view value, std::string_view token) {
    const std::string lv = toLower(value);
    const std::string lt = toLower(token);
    std::size_t pos = 0;
    while ((pos = lv.find(lt, pos)) != std::string::npos) {
        const bool startOk = pos == 0 || !std::isalnum(static_cast<unsigned char>(lv[pos - 1]));
        const std::size_t end = pos + lt.size();
        const bool endOk = end == lv.size() || !std::isalnum(static_cast<unsigned char>(lv[end]));
        if (startOk && endOk) return true;
        pos = end;
    }
    return false;
}
}  // namespace detail

enum class HandshakeParse { Incomplete, Ok, TooLarge, Malformed };

// Parses a buffered HTTP request. Returns Incomplete until the terminating
// CRLFCRLF is seen, so it can be driven incrementally from the read loop.
[[nodiscard]] inline HandshakeParse parseHandshakeRequest(std::string_view raw,
                                                          HandshakeRequest& out) {
    if (raw.size() > kMaxHandshakeBytes) return HandshakeParse::TooLarge;
    const std::size_t headerEnd = raw.find("\r\n\r\n");
    if (headerEnd == std::string_view::npos) return HandshakeParse::Incomplete;

    std::string_view head = raw.substr(0, headerEnd);
    const std::size_t firstLineEnd = head.find("\r\n");
    if (firstLineEnd == std::string_view::npos) return HandshakeParse::Malformed;

    // Request line: METHOD SP target SP HTTP/x.y
    std::string_view requestLine = head.substr(0, firstLineEnd);
    const std::size_t sp1 = requestLine.find(' ');
    const std::size_t sp2 = requestLine.rfind(' ');
    if (sp1 == std::string_view::npos || sp1 == sp2) return HandshakeParse::Malformed;
    out.method = std::string(requestLine.substr(0, sp1));
    out.target = std::string(requestLine.substr(sp1 + 1, sp2 - sp1 - 1));
    out.version = std::string(requestLine.substr(sp2 + 1));

    // Headers.
    std::size_t pos = firstLineEnd + 2;
    out.headers.clear();
    while (pos < head.size()) {
        const std::size_t lineEnd = head.find("\r\n", pos);
        const std::size_t end = (lineEnd == std::string_view::npos) ? head.size() : lineEnd;
        std::string_view line = head.substr(pos, end - pos);
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos) return HandshakeParse::Malformed;
        if (out.headers.size() >= kMaxHeaders) return HandshakeParse::TooLarge;
        std::string key = detail::toLower(detail::trim(line.substr(0, colon)));
        std::string value(detail::trim(line.substr(colon + 1)));
        out.headers[std::move(key)] = std::move(value);
        if (lineEnd == std::string_view::npos) break;
        pos = lineEnd + 2;
    }
    return HandshakeParse::Ok;
}

// Validates an upgrade request per §4.2.1 and returns the accept key on success.
[[nodiscard]] inline std::optional<std::string> validateUpgrade(const HandshakeRequest& req) {
    if (req.method != "GET") return std::nullopt;
    if (req.version != "HTTP/1.1") return std::nullopt;

    auto upgrade = req.header("upgrade");
    if (!upgrade || !detail::containsToken(*upgrade, "websocket")) return std::nullopt;

    auto connection = req.header("connection");
    if (!connection || !detail::containsToken(*connection, "upgrade")) return std::nullopt;

    auto version = req.header("sec-websocket-version");
    if (!version || *version != "13") return std::nullopt;

    auto key = req.header("sec-websocket-key");
    if (!key) return std::nullopt;
    // The key must decode to exactly 16 bytes (§4.1).
    auto decoded = utils::base64Decode(*key);
    if (!decoded || decoded->size() != 16) return std::nullopt;

    return computeAcceptKey(*key);
}

// Builds the 101 Switching Protocols response. `extraHeaders` is appended raw
// (each must already be a complete "Name: value" string without CRLF).
[[nodiscard]] inline std::string buildHandshakeResponse(
    std::string_view acceptKey,
    const std::vector<std::string>& extraHeaders = {}) {
    std::string resp;
    resp.reserve(160);
    resp.append("HTTP/1.1 101 Switching Protocols\r\n");
    resp.append("Upgrade: websocket\r\n");
    resp.append("Connection: Upgrade\r\n");
    resp.append("Sec-WebSocket-Accept: ").append(acceptKey).append("\r\n");
    for (const auto& h : extraHeaders) {
        resp.append(h).append("\r\n");
    }
    resp.append("\r\n");
    return resp;
}

// Minimal error response for rejected handshakes.
[[nodiscard]] inline std::string buildHandshakeError(int status, std::string_view reason) {
    std::string resp = "HTTP/1.1 " + std::to_string(status) + " " + std::string(reason) + "\r\n";
    resp.append("Connection: close\r\n");
    resp.append("Content-Length: 0\r\n\r\n");
    return resp;
}

}  // namespace wsx::protocol

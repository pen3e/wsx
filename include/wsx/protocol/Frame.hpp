// wsx/protocol/Frame.hpp
// RFC 6455 framing primitives: opcodes, close codes, and the decoded frame view.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wsx::protocol {

// RFC 6455 §5.2 opcodes.
enum class OpCode : std::uint8_t {
    Continuation = 0x0,
    Text         = 0x1,
    Binary       = 0x2,
    // 0x3-0x7 reserved for further non-control frames
    Close        = 0x8,
    Ping         = 0x9,
    Pong         = 0xA,
    // 0xB-0xF reserved for further control frames
};

[[nodiscard]] constexpr bool isControlOpcode(OpCode op) noexcept {
    return (static_cast<std::uint8_t>(op) & 0x08) != 0;
}

[[nodiscard]] constexpr bool isReservedOpcode(OpCode op) noexcept {
    const auto v = static_cast<std::uint8_t>(op);
    return (v >= 0x3 && v <= 0x7) || (v >= 0xB && v <= 0xF);
}

// RFC 6455 §7.4.1 close status codes.
enum class CloseCode : std::uint16_t {
    Normal              = 1000,
    GoingAway           = 1001,
    ProtocolError       = 1002,
    UnsupportedData     = 1003,
    NoStatusRcvd        = 1005,  // reserved, must not be sent on the wire
    AbnormalClosure     = 1006,  // reserved, must not be sent on the wire
    InvalidPayload      = 1007,  // non-UTF-8 in a text frame
    PolicyViolation     = 1008,
    MessageTooBig       = 1009,
    MandatoryExtension  = 1010,
    InternalError       = 1011,
    ServiceRestart      = 1012,
    TryAgainLater       = 1013,
    TlsHandshakeFailed  = 1015,  // reserved, must not be sent on the wire
};

// Validates a close code per §7.4: 1000-1003, 1007-1011 and the registered
// 3000-4999 ranges are sendable; the rest are reserved/invalid.
[[nodiscard]] constexpr bool isValidCloseCode(std::uint16_t code) noexcept {
    if (code >= 3000 && code <= 4999) return true;
    switch (code) {
        case 1000: case 1001: case 1002: case 1003:
        case 1007: case 1008: case 1009: case 1010:
        case 1011: case 1012: case 1013: case 1014:
            return true;
        default:
            return false;
    }
}

// The fixed parts of a frame header, before any payload.
struct FrameHeader {
    bool fin = false;
    bool rsv1 = false;   // permessage-deflate "compressed" bit
    bool rsv2 = false;
    bool rsv3 = false;
    OpCode opcode = OpCode::Continuation;
    bool masked = false;
    std::uint64_t payloadLen = 0;
    std::uint32_t maskingKey = 0;   // network order bytes, see applyMask()
};

// A fully decoded frame (header + owned payload). Payload is already unmasked.
struct Frame {
    FrameHeader header;
    std::vector<std::uint8_t> payload;
};

}  // namespace wsx::protocol

// examples/bench_codec.cpp
// Microbenchmark for the frame codec hot path (encode + mask + decode). This
// measures the *protocol* ceiling independent of the network, which is the
// right first number to know: if the codec can't sustain your target msg/s on
// one core, no amount of epoll tuning will save you.
//
//   ./bench_codec [payloadBytes] [iterations]
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "wsx/protocol/FrameCodec.hpp"

int main(int argc, char** argv) {
    using namespace wsx;
    const std::size_t payloadSize = (argc > 1) ? std::strtoul(argv[1], nullptr, 10) : 256;
    const std::uint64_t iters = (argc > 2) ? std::strtoull(argv[2], nullptr, 10) : 5'000'000;

    std::vector<std::uint8_t> payload(payloadSize, 0xAB);
    const std::uint32_t mask = 0x12345678;

    // --- encode throughput ---
    auto t0 = std::chrono::steady_clock::now();
    std::uint64_t encodedBytes = 0;
    for (std::uint64_t i = 0; i < iters; ++i) {
        auto bytes = protocol::encodeFrame(protocol::OpCode::Binary, payload, true, false, mask);
        encodedBytes += bytes.size();
        // Prevent the optimizer from eliding the work.
        asm volatile("" : : "r"(bytes.data()) : "memory");
    }
    auto t1 = std::chrono::steady_clock::now();

    // --- decode throughput ---
    auto frame = protocol::encodeFrame(protocol::OpCode::Binary, payload, true, false, mask);
    std::uint64_t decoded = 0;
    auto t2 = std::chrono::steady_clock::now();
    for (std::uint64_t i = 0; i < iters; ++i) {
        protocol::FrameDecoder dec(1 << 20, true);
        if (dec.consume({frame.data(), frame.size()}) == protocol::DecodeStatus::FrameReady) {
            auto f = dec.takeFrame();
            decoded += f.payload.size();
        }
    }
    auto t3 = std::chrono::steady_clock::now();

    auto secs = [](auto a, auto b) {
        return std::chrono::duration<double>(b - a).count();
    };
    const double encS = secs(t0, t1);
    const double decS = secs(t2, t3);

    std::printf("payload=%zu bytes  iterations=%llu\n", payloadSize,
                static_cast<unsigned long long>(iters));
    std::printf("encode: %.2f Mframes/s  %.2f GiB/s\n",
                iters / encS / 1e6,
                encodedBytes / encS / (1024.0 * 1024 * 1024));
    std::printf("decode: %.2f Mframes/s  %.2f GiB/s\n",
                iters / decS / 1e6,
                static_cast<double>(decoded) / decS / (1024.0 * 1024 * 1024));
    return 0;
}

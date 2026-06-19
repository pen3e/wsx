// tests/unit_tests.cpp
// Unit tests for the protocol/codec/utility layers. These are platform
// independent (no epoll), so they build and run anywhere with a C++20 compiler.
#include "TestFramework.hpp"

#include <span>
#include <string>
#include <thread>
#include <vector>

#include "wsx/protocol/FrameCodec.hpp"
#include "wsx/protocol/Handshake.hpp"
#include "wsx/security/RateLimiter.hpp"
#include "wsx/utils/Base64.hpp"
#include "wsx/utils/LockFreeQueue.hpp"
#include "wsx/utils/MemoryPool.hpp"
#include "wsx/utils/Sha1.hpp"
#include "wsx/utils/Utf8.hpp"

using namespace wsx;

// --- handshake (RFC 6455 §1.3 worked example) ------------------------------
WSX_TEST(handshake_accept_key_rfc_example) {
    // The canonical example from the RFC.
    const auto accept = protocol::computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    WSX_CHECK_EQ(accept, std::string("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

WSX_TEST(base64_roundtrip) {
    const std::string msg = "Many hands make light work.";
    const auto enc = utils::base64Encode(msg);
    WSX_CHECK_EQ(enc, std::string("TWFueSBoYW5kcyBtYWtlIGxpZ2h0IHdvcmsu"));
    auto dec = utils::base64Decode(enc);
    WSX_CHECK(dec.has_value());
    WSX_CHECK_EQ(*dec, msg);
    // Malformed input must not throw, must return nullopt.
    WSX_CHECK(!utils::base64Decode("not!base64").has_value());
}

WSX_TEST(sha1_known_vector) {
    const auto d = utils::Sha1::hash("abc");
    // SHA1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
    const std::uint8_t expect[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
        0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d};
    for (int i = 0; i < 20; ++i) WSX_CHECK_EQ(d[i], expect[i]);
}

// --- UTF-8 validator -------------------------------------------------------
WSX_TEST(utf8_valid_and_invalid) {
    WSX_CHECK(utils::Utf8Validator::validate("Ascii"));
    WSX_CHECK(utils::Utf8Validator::validate("héllo wörld"));      // 2-byte
    WSX_CHECK(utils::Utf8Validator::validate("\xE2\x82\xAC"));      // € 3-byte
    WSX_CHECK(utils::Utf8Validator::validate("\xF0\x9F\x98\x80"));  // 😀 4-byte
    // Invalid sequences (overlong, lone continuation, truncated).
    WSX_CHECK(!utils::Utf8Validator::validate("\xC0\xAF"));         // overlong
    WSX_CHECK(!utils::Utf8Validator::validate("\x80"));            // lone cont
    WSX_CHECK(!utils::Utf8Validator::validate("\xE2\x82"));        // truncated
}

WSX_TEST(utf8_incremental_split_codepoint) {
    utils::Utf8Validator v;
    // Feed € one byte at a time across "reads".
    WSX_CHECK(v.feed("\xE2"));
    WSX_CHECK(!v.isComplete());  // mid-codepoint
    WSX_CHECK(v.feed("\x82"));
    WSX_CHECK(v.feed("\xAC"));
    WSX_CHECK(v.isComplete());
}

// --- frame codec -----------------------------------------------------------
WSX_TEST(frame_roundtrip_unmasked) {
    const std::string payload = "frame payload";
    auto bytes = protocol::encodeFrame(
        protocol::OpCode::Text,
        {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()});

    protocol::FrameDecoder dec(1 << 20, /*requireMask=*/false);
    auto st = dec.consume({bytes.data(), bytes.size()});
    WSX_CHECK(st == protocol::DecodeStatus::FrameReady);
    auto f = dec.takeFrame();
    WSX_CHECK(f.header.fin);
    WSX_CHECK(f.header.opcode == protocol::OpCode::Text);
    std::string got(f.payload.begin(), f.payload.end());
    WSX_CHECK_EQ(got, payload);
}

WSX_TEST(frame_roundtrip_masked) {
    const std::string payload = "masked client frame with some length 12345";
    auto bytes = protocol::encodeFrame(
        protocol::OpCode::Binary,
        {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()},
        true, false, 0xDEADBEEF);

    protocol::FrameDecoder dec(1 << 20, /*requireMask=*/true);
    auto st = dec.consume({bytes.data(), bytes.size()});
    WSX_CHECK(st == protocol::DecodeStatus::FrameReady);
    auto f = dec.takeFrame();
    WSX_CHECK(f.header.masked);
    std::string got(f.payload.begin(), f.payload.end());
    WSX_CHECK_EQ(got, payload);
}

WSX_TEST(frame_decoder_incremental_bytewise) {
    const std::string payload(200, 'x');  // forces 16-bit extended length
    auto bytes = protocol::encodeFrame(
        protocol::OpCode::Binary,
        {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()},
        true, false, 0x11223344);

    protocol::FrameDecoder dec(1 << 20, true);
    protocol::DecodeStatus st = protocol::DecodeStatus::NeedMore;
    // Feed one byte at a time; only the final byte should complete the frame.
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        st = dec.consume({&bytes[i], 1});
        if (i + 1 < bytes.size()) WSX_CHECK(st == protocol::DecodeStatus::NeedMore);
    }
    WSX_CHECK(st == protocol::DecodeStatus::FrameReady);
    auto f = dec.takeFrame();
    WSX_CHECK_EQ(f.payload.size(), payload.size());
}

WSX_TEST(frame_rejects_unmasked_when_required) {
    const std::string payload = "x";
    auto bytes = protocol::encodeFrame(
        protocol::OpCode::Text,
        {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()});  // unmasked
    protocol::FrameDecoder dec(1 << 20, /*requireMask=*/true);
    auto st = dec.consume({bytes.data(), bytes.size()});
    WSX_CHECK(st == protocol::DecodeStatus::Error);
    WSX_CHECK(dec.errorCode() == protocol::CloseCode::ProtocolError);
}

WSX_TEST(frame_rejects_oversize_payload) {
    // Hand-craft a header advertising a 1 MiB payload but cap the decoder at 16.
    std::vector<std::uint8_t> hdr = {0x82, 126, 0x00, 0xFF};  // binary, len=255
    protocol::FrameDecoder dec(/*maxFramePayload=*/16, /*requireMask=*/false);
    auto st = dec.consume({hdr.data(), hdr.size()});
    WSX_CHECK(st == protocol::DecodeStatus::Error);
    WSX_CHECK(dec.errorCode() == protocol::CloseCode::MessageTooBig);
}

WSX_TEST(close_code_validation) {
    WSX_CHECK(protocol::isValidCloseCode(1000));
    WSX_CHECK(protocol::isValidCloseCode(3000));
    WSX_CHECK(protocol::isValidCloseCode(4999));
    WSX_CHECK(!protocol::isValidCloseCode(1004));  // reserved
    WSX_CHECK(!protocol::isValidCloseCode(1005));  // must not be on the wire
    WSX_CHECK(!protocol::isValidCloseCode(999));
    WSX_CHECK(!protocol::isValidCloseCode(5000));
}

// --- memory pool -----------------------------------------------------------
WSX_TEST(memory_pool_alloc_free) {
    utils::MemoryPool<64> pool(8);
    std::vector<void*> blocks;
    for (int i = 0; i < 100; ++i) blocks.push_back(pool.allocate());  // auto-grows
    WSX_CHECK_EQ(pool.inUse(), std::size_t(100));
    for (void* b : blocks) pool.deallocate(b);
    WSX_CHECK_EQ(pool.inUse(), std::size_t(0));
}

// --- lock-free queue (single-producer/single-consumer smoke + MPMC) --------
WSX_TEST(lockfree_queue_spsc) {
    utils::LockFreeQueue<int> q(1024);
    for (int i = 0; i < 1000; ++i) WSX_CHECK(q.tryPush(i));
    int out = -1;
    for (int i = 0; i < 1000; ++i) {
        WSX_CHECK(q.tryPop(out));
        WSX_CHECK_EQ(out, i);
    }
    WSX_CHECK(!q.tryPop(out));  // empty
}

WSX_TEST(lockfree_queue_mpmc_concurrent) {
    constexpr int kPerProducer = 10000;
    constexpr int kProducers = 4;
    utils::LockFreeQueue<int> q(1 << 14);
    std::atomic<int> produced{0}, consumed{0};
    std::atomic<long> sum{0};

    std::vector<std::thread> threads;
    for (int p = 0; p < kProducers; ++p) {
        threads.emplace_back([&] {
            for (int i = 0; i < kPerProducer; ++i) {
                while (!q.tryPush(1)) std::this_thread::yield();
                produced.fetch_add(1);
            }
        });
    }
    std::thread consumer([&] {
        const int total = kPerProducer * kProducers;
        int got = 0, v = 0;
        while (got < total) {
            if (q.tryPop(v)) { sum.fetch_add(v); ++got; }
            else std::this_thread::yield();
        }
        consumed.store(got);
    });
    for (auto& t : threads) t.join();
    consumer.join();
    WSX_CHECK_EQ(consumed.load(), kPerProducer * kProducers);
    WSX_CHECK_EQ(sum.load(), long(kPerProducer) * kProducers);
}

// --- rate limiter ----------------------------------------------------------
WSX_TEST(token_bucket_enforces_burst) {
    security::TokenBucket bucket(/*rate=*/10.0, /*burst=*/5.0);
    int allowed = 0;
    // With a frozen clock, only `burst` requests should pass immediately.
    auto now = security::TokenBucket::Clock::now();
    for (int i = 0; i < 100; ++i) if (bucket.allow(1.0, now)) ++allowed;
    WSX_CHECK_EQ(allowed, 5);
}

int main() {
    return wsxtest::runAll();
}

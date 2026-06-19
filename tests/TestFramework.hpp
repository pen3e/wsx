// tests/TestFramework.hpp
// Tiny zero-dependency test harness. Keeps the project free of a heavyweight
// test framework while still giving us registration, assertions and a summary.
#pragma once

#include <cstdio>
#include <exception>
#include <functional>
#include <string>
#include <vector>

namespace wsxtest {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(std::string name, std::function<void()> fn) {
        registry().push_back({std::move(name), std::move(fn)});
    }
};

struct AssertionFailure : std::exception {
    std::string message;
    explicit AssertionFailure(std::string m) : message(std::move(m)) {}
    const char* what() const noexcept override { return message.c_str(); }
};

inline int runAll() {
    int passed = 0, failed = 0;
    for (auto& t : registry()) {
        try {
            t.fn();
            std::printf("[ PASS ] %s\n", t.name.c_str());
            ++passed;
        } catch (const std::exception& e) {
            std::printf("[ FAIL ] %s\n          %s\n", t.name.c_str(), e.what());
            ++failed;
        }
    }
    std::printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}

}  // namespace wsxtest

#define WSX_TEST(name)                                                       \
    static void name();                                                      \
    static ::wsxtest::Registrar reg_##name(#name, name);                     \
    static void name()

#define WSX_CHECK(cond)                                                      \
    do {                                                                     \
        if (!(cond)) {                                                       \
            throw ::wsxtest::AssertionFailure(                               \
                std::string("CHECK failed: " #cond " @ ") + __FILE__ + ":" + \
                std::to_string(__LINE__));                                   \
        }                                                                    \
    } while (0)

#define WSX_CHECK_EQ(a, b)                                                   \
    do {                                                                     \
        if (!((a) == (b))) {                                                 \
            throw ::wsxtest::AssertionFailure(                               \
                std::string("CHECK_EQ failed: " #a " == " #b " @ ") +        \
                __FILE__ + ":" + std::to_string(__LINE__));                  \
        }                                                                    \
    } while (0)

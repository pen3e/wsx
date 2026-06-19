# Contributing to wsx

Thanks for your interest in improving **wsx**. This document explains how to set
up a development environment, the quality bar a change must clear, and the
workflow for getting a patch merged.

## Table of contents

- [Ground rules](#ground-rules)
- [Development setup](#development-setup)
- [Building & testing](#building--testing)
- [Conformance testing](#conformance-testing)
- [Coding style](#coding-style)
- [Commit & PR conventions](#commit--pr-conventions)
- [Reporting bugs](#reporting-bugs)
- [Security issues](#security-issues)

## Ground rules

- The **core library stays dependency-free** (only the standard library +
  OpenSSL/zlib behind feature flags). Do not introduce a third-party runtime
  dependency into `include/wsx/` without prior discussion in an issue.
- The library is **header-only**. New code goes under `include/wsx/<module>/`.
- Every new branch in the protocol engine must map to a **defined behaviour**
  (a `CloseCode`, a `ProtocolError`, a bounded rejection) — never undefined
  behaviour and never an unbounded allocation.
- Bounds are enforced **before allocation**, not after.

## Development setup

Requirements (Linux is the supported target; macOS/Windows can build the
platform-independent tests):

```bash
sudo apt install build-essential cmake libssl-dev zlib1g-dev   # Debian/Ubuntu
```

| Tool | Minimum | Notes |
|---|---|---|
| C++ compiler | GCC 11 / Clang 14 | C++20, no GNU extensions in the dialect |
| CMake | 3.20 | |
| OpenSSL | 1.1.1 | TLS 1.3 path; optional (`-DWSX_ENABLE_TLS=OFF`) |
| zlib | any | permessage-deflate; optional (`-DWSX_ENABLE_DEFLATE=OFF`) |

## Building & testing

```bash
# Debug build with sanitizers — use this while developing
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DWSX_ENABLE_SANITIZERS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

A change is **not ready for review** until:

1. `ctest` passes in a `-DWSX_ENABLE_SANITIZERS=ON` (ASan+UBSan) build.
2. It compiles clean with `-DWSX_ENABLE_TLS=ON` **and** `-DWSX_ENABLE_TLS=OFF`
   (same for `WSX_ENABLE_DEFLATE`) — feature flags must not bit-rot.
3. New behaviour is covered by a test in `tests/unit_tests.cpp`.
4. There are **no new compiler warnings** (the project builds at a high warning
   level via `cmake/Hardening.cmake`).

## Conformance testing

Protocol-level changes must be validated against the canonical RFC 6455 fuzzer
before merge:

```bash
pip install autobahntestsuite
./build/echo_server 8080 &
wstest -m fuzzingclient -s fuzzingclient.json   # targets ws://127.0.0.1:8080
```

All cases should report **Pass** / **Non-Strict**. Attach the Autobahn report
summary to any PR that touches `protocol/` or `websocket/`.

## Coding style

- Match the surrounding code: 4-space indent, `PascalCase` types,
  `camelCase` methods, `lower_snake` files only where already present.
- Prefer RAII over manual cleanup — there should be no raw `close()`/`free()` on
  any happy or error path.
- Keep the hot path allocation-free; reuse the `MemoryPool` / scratch buffers.
- Document non-obvious *why*, not *what*. In-code `// EXTENSION POINT:` comments
  mark deliberate seams — keep them accurate.

## Commit & PR conventions

- Write commits in the imperative mood: "Add fragment-bomb guard", not "Added".
- Keep each PR focused on one logical change. Reference the issue it closes.
- Describe **what** changed, **why**, and **how you verified it** (tests run,
  Autobahn results, sanitizer build).
- The CI workflow (`.github/workflows/ci.yml`) must be green.

## Reporting bugs

Open an issue using the bug-report template. Include: OS/compiler/version,
build flags, a minimal reproduction, and the observed vs expected behaviour.
For protocol bugs, the Autobahn case number is the most useful signal.

## Security issues

**Do not** open a public issue for a vulnerability. Follow the process in
[SECURITY.md](SECURITY.md).

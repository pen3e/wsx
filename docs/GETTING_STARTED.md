# Getting started with wsx

This guide takes you from a clean checkout to a running, hardened WebSocket
server and explains how to embed the library in your own project.

> Platform: the server/runtime path targets **Linux** (epoll, `SO_REUSEPORT`,
> `accept4`). The protocol engine and utilities are platform-independent, so the
> unit tests build on macOS/Windows too.

## 1. Install dependencies

```bash
# Debian / Ubuntu
sudo apt install build-essential cmake libssl-dev zlib1g-dev
```

OpenSSL and zlib are optional and gated behind `-DWSX_ENABLE_TLS` /
`-DWSX_ENABLE_DEFLATE`.

## 2. Build, test, run

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

ctest --test-dir build --output-on-failure     # unit tests
./build/echo_server 8080                        # start the echo server
./build/ws_client 127.0.0.1 8080 "hello"        # talk to it
```

Want to measure the raw protocol ceiling (no network)?

```bash
./build/bench_codec 256 5000000   # frame size, iterations
```

## 3. A minimal server

The public surface is three callbacks plus a `ServerConfig`. This is the whole
echo server:

```cpp
#include "wsx/core/Server.hpp"

int main() {
    using namespace wsx;

    websocket::ServerConfig cfg;
    cfg.port = 8080;
    cfg.workerThreads = 0;              // 0 = one worker per core
    cfg.enablePermessageDeflate = true;

    core::Server server(cfg);

    server.onOpen([](websocket::Connection& c) {
        // a client finished the handshake
    });

    server.onMessage([](websocket::Connection& c,
                        websocket::MessageType type,
                        std::span<const std::uint8_t> data) {
        c.sendMessage(type, data);      // echo it back
    });

    server.onClose([](websocket::Connection& c,
                      std::uint16_t code, std::string_view reason) {
        // peer went away
    });

    server.run();                       // blocks until server.stop()
    return 0;
}
```

`Connection::send*` is the only thread-safe entry point — it marshals the
outbound message onto the connection's owning event loop, so you can call it
from any thread.

## 4. Enabling TLS (wss://)

```cpp
websocket::ServerConfig cfg;
cfg.tlsEnabled = true;
cfg.certPath = "/etc/ssl/fullchain.pem";
cfg.keyPath  = "/etc/ssl/privkey.pem";
core::Server server(cfg);   // callbacks are identical; transport swaps to TLS
```

The TLS context is pinned to TLS 1.3 with AEAD ciphersuites, no compression and
no renegotiation. For mutual TLS, call `setVerifyPeer(caFile, required=true)`.

## 5. Using wsx from your own CMake project

The library is a header-only `INTERFACE` target. After installing it
(`cmake --install build`) or vendoring it via `add_subdirectory`:

```cmake
find_package(wsx CONFIG REQUIRED)      # or: add_subdirectory(third_party/wsx)

add_executable(myapp main.cpp)
target_link_libraries(myapp PRIVATE wsx::wsx)
```

That single link line pulls in the include paths, the C++20 requirement, and the
OpenSSL/zlib/Threads dependencies that were enabled at configure time.

## 6. Observability

```cpp
#include "wsx/core/Metrics.hpp"

std::string body = wsx::core::Metrics::instance().prometheus();
// serve `body` on an internal admin port
```

Alert on `send_queue_overflows_total`, `protocol_errors_total`,
`timeouts_total`, and `connections_rejected_total`.

## 7. Before you ship

1. Run the [Autobahn|Testsuite](https://github.com/crossbario/autobahn-testsuite)
   against `echo_server` and fix every failure.
2. Build with `-DWSX_ENABLE_SANITIZERS=ON` and run under load.
3. Apply the kernel/sysctl, `systemd` sandboxing and limiter recommendations in
   the [README](../README.md#9-production-deployment-recommendations).

## Where to go next

- [README](../README.md) — architecture, design rationale, security matrix.
- [CONTRIBUTING](../CONTRIBUTING.md) — dev setup and the quality bar.
- [SECURITY](../SECURITY.md) — reporting vulnerabilities.

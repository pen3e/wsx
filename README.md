# wsx — High-performance, hardened C++20 WebSocket stack

[![CI](https://github.com/pen3e/wsx/actions/workflows/ci.yml/badge.svg)](https://github.com/pen3e/wsx/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)
[![Standard: RFC 6455](https://img.shields.io/badge/RFC-6455%20%2F%207692-informational.svg)](https://datatracker.ietf.org/doc/html/rfc6455)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](#)

A modular, production-oriented WebSocket implementation (RFC 6455 / RFC 7692)
for Linux, built around an epoll reactor-per-core architecture with TLS 1.3,
strict frame validation, and an explicit security sandbox per connection.

📖 **Docs:** [Getting started](docs/GETTING_STARTED.md) ·
[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) ·
[Changelog](CHANGELOG.md)

> **Scope & honesty note.** This is a real, reviewable codebase — not a toy —
> with the protocol engine, event loop, memory pool, lock-free queue, rate
> limiter, TLS abstraction and metrics fully implemented. It is meant as a
> strong, auditable foundation. Before betting production traffic on it, run it
> under the Autobahn|Testsuite (see *Conformance*) and ASan/UBSan + a load test;
> a few integration points (notably wiring `DeflateCodec` into the message path)
> are marked in-code as explicit extension points.

---

## 1. Directory structure

```
include/wsx/
  core/        Server (reactor pool, accept, lifecycle) + Metrics
  network/     FileDescriptor/Socket, EventLoop (epoll), Transport iface, TcpTransport
  websocket/   Connection (protocol state machine), Config, DeflateCodec
  tls/         TlsContext (SSL_CTX, TLS 1.3 only), TlsTransport (SSL over fd)
  protocol/    Frame, FrameCodec (decoder/encoder), Handshake (RFC 6455 §4)
  utils/       Sha1, Base64, Utf8 (DFA), MemoryPool, LockFreeQueue, Logger
  security/    RateLimiter (token bucket + per-IP), ConnectionGuard (sandbox)
examples/      echo_server.cpp, ws_client.cpp, bench_codec.cpp
tests/         unit_tests.cpp + TestFramework.hpp
cmake/         Hardening.cmake (warnings, hardening, LTO, sanitizers)
```

The library is **header-only**; `add_library(wsx INTERFACE)` exposes it. Examples
and tests are the only compiled artifacts.

---

## 2. Architecture overview

### Reactor-per-core, shared-nothing

```
                    ┌──────── kernel (SO_REUSEPORT load-balances accepts) ───────┐
                    │                                                            │
   ┌────────────────┴───────┐   ┌────────────────────────┐   ┌──────────────────┴─────┐
   │ Worker 0               │   │ Worker 1               │   │ Worker N-1             │
   │  EventLoop (epoll, ET) │   │  EventLoop (epoll, ET) │   │  EventLoop (epoll, ET) │
   │  listener fd  ─ accept │   │  listener fd  ─ accept │   │  listener fd  ─ accept │
   │  Connection set (weak) │   │  Connection set (weak) │   │  Connection set (weak) │
   └────────────────────────┘   └────────────────────────┘   └────────────────────────┘
```

* **One thread = one `EventLoop` = one listening socket** on the same port via
  `SO_REUSEPORT`. The kernel hashes new connections across listeners, so
  `accept()` never contends a shared lock and an accepted fd stays on the thread
  that will service it (cache locality, no cross-thread handoff).
* A connection is **born, read, written, timed-out and destroyed on a single
  thread**. The only cross-thread operation is `EventLoop::post()`, used by the
  public `Connection::send*` API to marshal an outbound message onto the owning
  loop. This is the *shared-nothing* model used by nginx/HAProxy/Seastar.
* **Edge-triggered epoll** (`EPOLLET`): every readable/writable handler drains
  until `EAGAIN`, minimizing syscalls per event.

### Data flow of one inbound message

```
epoll EPOLLIN → TcpTransport/TlsTransport::read (drain to EAGAIN)
            → FrameDecoder::consume (resumable state machine)
            → per-frame: ConnectionGuard budget check
            → control frame? answer inline (Pong / Close)
            → data frame: fragment reassembly + incremental UTF-8 validation
            → FIN: onMessage(type, payload)   [application callback]
```

### Lifecycle & memory safety

`Connection` is `enable_shared_from_this`. The **only strong reference** lives
inside the epoll handler `std::function`. `EventLoop::run` copies the handler
before invoking it, so a connection may remove its own fd mid-handler (teardown)
without destroying the executing lambda — closing the classic **use-after-free**
on close. Cross-thread `post()` lambdas also capture a `shared_ptr`, keeping the
object alive until in-flight work drains. Workers hold only `weak_ptr`s for the
heartbeat/timeout sweep.

---

## 3. Technical choices & rationale

| Decision | Why |
|---|---|
| **epoll (not io_uring) + reactor-per-core** | epoll is universally available, predictable, and with ET + per-core sharding already saturates 10–40 GbE for WS workloads. io_uring is a worthwhile *future* swap behind the `ITransport`/`EventLoop` seam, but adds kernel-version risk. |
| **Boost.Asio not used** | Zero third-party deps for the core; the reactor is ~200 lines and fully owned/auditable. Asio would hide the scheduling we want explicit control over. |
| **Header-only library** | Aggressive inlining of the codec hot path across TU boundaries; trivial consumption (`target_link_libraries(app wsx)`). |
| **OpenSSL, TLS 1.3 pinned** | `min == max == TLS1_3_VERSION`; AEAD-only ciphersuites; no compression (CRIME), no renegotiation. SSL attached directly to the fd (no memory BIO) and driven by the same epoll readiness. |
| **Streaming everything** | Frame decoder, UTF-8 validator and handshake parser are all resumable — they accept arbitrary TCP chunk boundaries without buffering whole messages first. |
| **Bounded by construction** | Max frame size, max message size, max fragments, send-queue cap, header size/count caps — all enforced *before* allocation. |

---

## 4. Design patterns used

* **Reactor** — `EventLoop` demultiplexes I/O readiness to handlers.
* **Strategy / bridge** — `ITransport` decouples the protocol engine from
  TCP vs TLS; the same `Connection` code drives both.
* **State machine** — `FrameDecoder` (header→len→mask→payload) and
  `Connection` (`Handshaking→Open→Closing→Closed`).
* **RAII everywhere** — `FileDescriptor`, `PooledPtr`, `unique_ptr` deleters for
  `SSL`/`SSL_CTX`/`z_stream`; no manual `close`/`free` on any happy or error path.
* **Object pool** — `MemoryPool` free-list allocator for uniform small buffers.
* **Producer/consumer** — Vyukov bounded MPMC `LockFreeQueue` for cross-thread
  handoff with built-in backpressure.
* **Policy object** — `ConnectionGuard` centralizes per-peer resource policy.
* **Singleton (controlled)** — `Logger` and `Metrics` process-wide sinks.

---

## 5. Performance optimizations

1. **Reactor-per-core + `SO_REUSEPORT`** — linear scaling, no accept lock, no
   cross-thread cache bouncing.
2. **Edge-triggered epoll** — drain-to-EAGAIN minimizes `epoll_wait`/syscall
   ratio.
3. **`TCP_NODELAY`** — disables Nagle for small-frame latency.
4. **Lock-free hot path** — per-connection state is single-threaded; the
   cross-thread queue is wait-free in the common case; metrics use relaxed atomics.
5. **Memory pool** — O(1) fixed-block alloc/free, no allocator lock or
   fragmentation for the per-read scratch path; one pool *per worker* avoids
   contention entirely.
6. **Word-at-a-time XOR unmasking** in `applyMask` (vectorizes under `-O3`).
7. **Cache-line padding** of the lock-free queue's producer/consumer counters to
   avoid false sharing.
8. **Compile-time log gating** — below-threshold log calls fold away before any
   formatting cost.
9. **`-O3 + LTO`** — cross-module inlining of the codec into the connection loop.

Measure the protocol ceiling first with `bench_codec` (single core, no network):

```
./bench_codec 256 5000000
# encode: ~XX Mframes/s   decode: ~XX Mframes/s on your hardware
```

---

## 6. Security protections

| Threat | Mitigation | Where |
|---|---|---|
| Malformed frames / protocol confusion | Strict RFC 6455 validation; every bad branch → defined `CloseCode`, never UB | `FrameCodec`, `Connection::handleFrame` |
| Unmasked client frames | Rejected (`requireMask=true`, §5.1) | `FrameDecoder` |
| Reserved bits / opcodes, non-minimal lengths | Rejected with `ProtocolError` | `FrameDecoder::advance` |
| Invalid UTF-8 in text/close reason | Incremental DFA validation (§8.1) → `1007` | `Utf8Validator`, `Connection` |
| Oversized frame (memory DoS) | Hard ceiling checked **before buffering** → `1009` | `FrameDecoder` |
| Fragment bomb (1-byte × ∞) | Max fragments + max reassembled size per message | `ConnectionGuard` |
| Decompression bomb | `maxInflatedBytes` guard; `no_context_takeover` default | `DeflateCodec` |
| Message/byte flood | Per-connection token buckets (msg/s, bytes/s) | `ConnectionGuard` |
| Connection flood / single-source DDoS | Per-IP token bucket at `accept()`, before any allocation | `IpRateLimiter`, `Server::acceptLoop` |
| Slow-loris handshake | Handshake byte/header caps + handshake timeout | `Handshake`, `Connection::onTick` |
| Idle/zombie sockets | Idle timeout + ping/pong heartbeat with unanswered-ping cap | `Connection::onTick` |
| Send-queue blowup (slow consumer) | Bounded outbound queue; overflow closes peer | `Connection`, `ConnectionGuard` |
| TLS downgrade / CRIME / renegotiation | TLS 1.3 only, no compression, `NO_RENEGOTIATION`, AEAD ciphers | `TlsContext` |
| fd leak / double-close / UAF on close | RAII `FileDescriptor`; handler-copy-before-invoke; `shared_ptr` keepalive | `Socket`, `EventLoop`, `Connection` |
| SIGPIPE on dead peer | `MSG_NOSIGNAL` on every send | `TcpTransport` |

---

## 7. Build

```bash
sudo apt install build-essential cmake libssl-dev zlib1g-dev   # Debian/Ubuntu

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

ctest --test-dir build --output-on-failure      # unit tests
./build/echo_server 8080                         # run the server
./build/ws_client 127.0.0.1 8080 "hello"         # exercise it
```

Useful options: `-DWSX_ENABLE_TLS=OFF`, `-DWSX_ENABLE_DEFLATE=OFF`,
`-DWSX_ENABLE_SANITIZERS=ON` (ASan+UBSan for CI), `-DWSX_ENABLE_HARDENING=ON`
(default), `-DWSX_ENABLE_LTO=ON` (default).

### Secure compilation (all applied automatically by `cmake/Hardening.cmake`)

| Requirement | Flag |
|---|---|
| `-O3` | `$<$<CONFIG:Release>:-O3>` |
| LTO | `INTERPROCEDURAL_OPTIMIZATION` (IPO/LTO) when supported |
| ASLR | `-fPIE` + `-pie` |
| Stack protector | `-fstack-protector-strong` (+ `-fstack-clash-protection`) |
| FORTIFY | `-D_FORTIFY_SOURCE=2` (release) |
| RELRO | `-Wl,-z,relro -Wl,-z,now` |
| NX stack | `-Wl,-z,noexecstack` |
| CFI | `-fcf-protection=full` (x86 CET) |

Verify a built binary:

```bash
hardening-check ./build/echo_server     # or: checksec --file=./build/echo_server
```

---

## 8. TLS / wss

```cpp
websocket::ServerConfig cfg;
cfg.tlsEnabled = true;
cfg.certPath = "/etc/ssl/fullchain.pem";
cfg.keyPath  = "/etc/ssl/privkey.pem";
core::Server server(cfg);   // identical callbacks; transport swaps to TlsTransport
```

`TlsContext` pins TLS 1.3, AEAD ciphersuites, disables compression and
renegotiation. For mTLS call `setVerifyPeer(caFile, required=true)`.

---

## 9. Production deployment recommendations

**Kernel / sysctl** (`/etc/sysctl.d/99-wsx.conf`):
```
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
fs.file-max = 2000000
```

**Limits** (`systemd` unit): `LimitNOFILE=1000000`. One WS connection ≈ one fd;
plan fd budget = peak connections + headroom.

**Process model**: run one process; set `workerThreads` to the core count (the
default). Pin with `taskset`/`CPUAffinity` and isolate IRQs (RSS) onto the same
cores for NUMA locality. Don't run more workers than cores.

**Hardening**: run as a non-root user, `systemd` sandboxing
(`NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`,
`RestrictAddressFamilies=AF_INET AF_INET6`). Terminate TLS here (TLS 1.3) or at a
front LB; if behind a LB, propagate the real client IP (PROXY protocol /
`X-Forwarded-For`) and feed it to `IpRateLimiter`.

**Observability**: expose `Metrics::prometheus()` on an admin port; alert on
`send_queue_overflows_total`, `protocol_errors_total`, `timeouts_total`,
`connections_rejected_total`. Ship the logfmt logs to Loki/Vector.

**Rollout**: build with sanitizers in CI; run Autobahn before every release;
deploy behind a connection-draining LB; `SO_REUSEPORT` also enables zero-downtime
restarts (start new process, drain old).

---

## 10. Benchmarking thousands of concurrent connections

**Step 0 — raise local limits** on both client and server hosts:
```bash
ulimit -n 1048576
sysctl -w net.ipv4.ip_local_port_range="1024 65535"   # client needs ephemeral ports
```
A single client IP→server IP:port 4-tuple caps at ~64k ports; to exceed that use
multiple client IPs/NICs or multiple server ports.

**Tools:**

1. **[Autobahn|Testsuite](https://github.com/crossbario/autobahn-testsuite)** —
   *conformance first, always.* This is the canonical RFC 6455 fuzzer.
   ```bash
   pip install autobahntestsuite
   wstest -m fuzzingclient -s fuzzingclient.json   # targets ws://host:8080
   ```
   Aim for all "Non-Strict"→"Pass". Fix every failure before perf testing.

2. **Throughput / latency** — [`tcpkali`](https://github.com/satori-com/tcpkali):
   ```bash
   tcpkali -c 10000 --connect-rate 2000 -T 60s \
           --ws -m '{"ping":1}' 127.0.0.1:8080
   ```
   `-c` = concurrent connections, `--connect-rate` exercises the per-IP limiter
   and accept path, `-m` sends a WS message template.

3. **Massive connection count** —
   [Tsung](http://tsung.erlang-projects.org/) or
   [k6](https://k6.io/) (`k6 run --vus 20000 ws_test.js`) distributed across
   several load-generator hosts to get past the single-host ephemeral-port wall.

**What to measure & watch:**

* **Server**: `connections_active` (target steady-state), CPU per core
  (should be balanced across workers — imbalance ⇒ `SO_REUSEPORT` hashing or
  pinning issue), p50/p99 echo latency, `send_queue_overflows_total` (must stay
  0 under your SLA), RSS (≈ per-connection memory × N — bound it via the guard
  limits).
* **Methodology**: ramp connections in stages (1k → 10k → 50k → 100k), hold each
  for 60s, record steady-state. Separate the *connection-establishment* rate test
  (handshake/sec) from the *steady-state messaging* test (msg/sec) — they stress
  different code paths (accept+TLS+handshake vs codec+epoll).
* **Profile** the server under load with `perf top -p <pid>` and a flamegraph;
  the codec, `applyMask`, and TLS record processing should dominate — anything
  else (lock contention, allocator) is a tuning target.

**Reference expectation** (single modern x86 server, plaintext ws, small frames):
100k+ idle connections per process at a few GiB RSS, and per-core message
throughput in the low millions of small frames/sec — verify on *your* hardware
with the steps above rather than trusting any quoted number.

---

## Conformance & testing status

* `tests/unit_tests.cpp` covers: RFC handshake accept-key vector, SHA-1/Base64
  vectors, UTF-8 DFA (valid/invalid/split-codepoint), frame encode/decode
  roundtrip (masked + unmasked), incremental byte-wise decode, oversize/unmasked
  rejection, close-code validation, memory pool, MPMC queue (concurrent), and the
  token-bucket limiter.
* **Run before production**: Autobahn|Testsuite (protocol conformance) and a
  sanitizer build (`-DWSX_ENABLE_SANITIZERS=ON`) under load.

## License

Released under the [MIT License](LICENSE). © 2026 pen3e.

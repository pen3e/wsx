# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Wire `DeflateCodec` into the message receive/send path (currently an in-code
  extension point).
- Optional `io_uring` transport behind the existing `ITransport`/`EventLoop`
  seam.
- Published Autobahn|Testsuite conformance report.

## [1.0.0] - 2026-06-19

Initial public release.

### Added
- **Protocol engine** — resumable RFC 6455 frame decoder/encoder with strict
  validation (masking, reserved bits, opcodes, non-minimal lengths), incremental
  UTF-8 DFA validation, and RFC 6455 §4 handshake parsing.
- **Networking** — epoll reactor-per-core architecture with `SO_REUSEPORT`,
  edge-triggered I/O, `TCP_NODELAY`, RAII file descriptors, and a `Transport`
  abstraction over TCP and TLS.
- **TLS** — `TlsContext` pinned to TLS 1.3, AEAD-only ciphersuites, no
  compression (CRIME) and no renegotiation; `TlsTransport` driving SSL directly
  on the fd.
- **permessage-deflate** — `DeflateCodec` with decompression-bomb guard and
  `no_context_takeover` default (RFC 7692).
- **Security sandbox** — `ConnectionGuard` (per-peer message/byte/fragment
  budgets), `RateLimiter`/`IpRateLimiter` (token buckets), slow-loris and
  idle/zombie timeouts, bounded outbound queue.
- **Utilities** — `Sha1`, `Base64`, `Utf8` validator, `MemoryPool`,
  Vyukov bounded MPMC `LockFreeQueue`, compile-time-gated `Logger`.
- **Observability** — `Metrics` with a Prometheus exposition format.
- **Build** — header-only CMake `INTERFACE` target (`wsx::wsx`), install/export
  rules, and `cmake/Hardening.cmake` (warnings, `-O3`/LTO, ASLR, stack
  protector, FORTIFY, RELRO, NX, CFI, optional ASan/UBSan).
- **Examples** — `echo_server`, `ws_client`, `bench_codec`.
- **Tests** — `tests/unit_tests.cpp` covering handshake vectors, SHA-1/Base64,
  UTF-8 DFA, frame roundtrips, incremental decode, rejection paths, memory pool,
  concurrent MPMC queue, and the token-bucket limiter.

[Unreleased]: https://github.com/pen3e/wsx/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/pen3e/wsx/releases/tag/v1.0.0

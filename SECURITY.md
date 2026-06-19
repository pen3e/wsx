# Security Policy

`wsx` is network-facing software whose explicit goal is to survive hostile
input. Security reports are taken seriously.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | ✅ |
| < 1.0 | ❌ |

The `main` branch always receives security fixes first.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
pull requests, or discussions.**

Instead, use one of:

- GitHub's private **[Report a vulnerability](../../security/advisories/new)**
  flow (preferred — keeps the advisory and fix linked), or
- email **penn3e@gmail.com** with subject `wsx security: <short summary>`.

Please include, as far as you can:

- The affected component (e.g. `FrameDecoder`, `Handshake`, `TlsContext`).
- A description of the issue and its impact (memory safety, DoS, bypass of a
  documented bound, TLS downgrade, etc.).
- A minimal reproduction — ideally a frame/byte sequence or an Autobahn case.
- The commit hash and build flags you tested.

## What to expect

- **Acknowledgement** within 72 hours.
- An initial assessment (severity, affected versions) within 7 days.
- Coordinated disclosure: we agree on a timeline before any public detail is
  released, and credit you in the advisory unless you prefer to remain
  anonymous.

## Scope

In scope: anything reachable from untrusted network input — the frame codec,
handshake parser, UTF-8 validator, deflate path, rate limiters, connection
guard, TLS configuration, and the event-loop lifecycle (use-after-free,
double-close, fd leaks).

Out of scope: misconfiguration by the operator (e.g. disabling the rate
limiter), issues that require a privileged local attacker, and the example
programs (`echo_server`, `ws_client`) used as illustrations rather than
hardened entry points.

## Hardening reminders for operators

Defense-in-depth assumptions this library is built on — keep them true in
production:

- Run as a **non-root** user under a `systemd` sandbox
  (`NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`).
- Keep the per-IP and per-connection limiters **enabled**.
- Terminate or pass through TLS 1.3 only; feed the real client IP to
  `IpRateLimiter` when behind a load balancer.
- Build releases with the default hardening flags
  (`-DWSX_ENABLE_HARDENING=ON`) and verify with `checksec`/`hardening-check`.

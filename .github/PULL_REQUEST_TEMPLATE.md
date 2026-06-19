<!-- Thanks for contributing to wsx! Please fill in the sections below. -->

## Summary

<!-- What does this PR change and why? -->

## Related issue

<!-- e.g. Closes #123 -->

## Type of change

- [ ] Bug fix (non-breaking)
- [ ] New feature (non-breaking)
- [ ] Breaking change
- [ ] Documentation / build / CI only

## How was this verified?

- [ ] `ctest` passes in a Release build
- [ ] `ctest` passes in a `-DWSX_ENABLE_SANITIZERS=ON` (ASan+UBSan) build
- [ ] Builds clean with TLS/deflate both ON and OFF
- [ ] No new compiler warnings
- [ ] Autobahn|Testsuite run (required for `protocol/` or `websocket/` changes)

<!-- Paste relevant test / Autobahn / sanitizer output here -->

## Checklist

- [ ] The core library remains dependency-free (stdlib + OpenSSL/zlib only)
- [ ] New behaviour is covered by a test
- [ ] Every new untrusted-input branch maps to a defined, bounded outcome
- [ ] Docs updated (README / CHANGELOG) where relevant

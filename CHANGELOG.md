# Changelog

## 0.2.0 — Unreleased

- Added explicit QUIC v2 with version-specific Initial, Retry, packet
  protection and key updates, plus RFC 9369 vectors and UDP tests.
- Kept the AES-first Chrome recipe and GREASE ECH selection consistent
  across CPUs. Building now requires a C++17 compiler.
- Used AWS-LC's own result type for certificate verification callbacks.
- **Compatibility.** No public Rust signatures were removed or changed.
  The default is still v1. Malformed, duplicate or contradictory peer
  version information is now rejected. V2 custom endpoints must use
  the socket adapter described in the README.

## 0.1.0

- Initial standalone client and measured QUIC v1 recipe.

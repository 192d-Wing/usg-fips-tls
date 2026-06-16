# usg-fips-tls

A restricted, fail-closed FIPS 140-3 TLS 1.3 crypto core.

This crate provides a single, shared definition of a deliberately narrow TLS 1.3
posture, so that independent peers can agree byte-for-byte on what they consider
acceptable. Keeping the allow-list in one place means both ends of a handshake
fail closed on anything outside the policy.

## What it pins

- **TLS 1.3 only** (the tls12 code path is compiled out).
- **AES-256-GCM-SHA384 only** — a uniform 256-bit symmetric / SHA-384 posture;
  AES-128 and ChaCha20-Poly1305 are not offered.
- **Key exchange = ML-KEM-1024 only** (FIPS 203, `NamedGroup` `0x0202`). No
  classical (P-256/P-384, X25519) and no hybrid groups. A handshake that
  negotiates anything else fails closed.

## API

- `provider::fips_provider()` / `fips_provider_arc()` — the restricted
  `CryptoProvider` to install in a rustls `ClientConfig`/`ServerConfig`.
- `provider::assert_fips(&provider)` — fail-closed gate; `Ok` only when the
  FIPS-validated AWS-LC module is active.
- `params::enforce_fips_parameters(version, suite, group)` — transport-agnostic
  check on a completed handshake's *negotiated* parameters.

## Features

- `fips` — route crypto through the FIPS 140-3 validated AWS-LC module. When it
  is off, the non-FIPS provider is used and `assert_fips` fails closed at runtime.
  FIPS enforcement is intentionally at runtime, not build time, so this crate can
  be linked into consumers' dev/test/benchmark/release builds without breaking
  them; a binary that must guarantee a validated module in production should add
  its own build-time gate and call `assert_fips` at startup.

## Build

```sh
cargo build
cargo test
cargo build --features fips   # requires the FIPS build toolchain
```

## License

MIT

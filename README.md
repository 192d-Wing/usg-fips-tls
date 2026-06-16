# usg-fips-tls

Canonical FIPS 140-3 TLS 1.3 crypto core for the USG 802.1X trio.

This crate is the **single source of truth** for the restricted aws-lc-rs crypto
provider and the fail-closed FIPS/PQ allow-list shared by every trio repo:

- **usg-supplicant** — TEAP inner TLS tunnel (carried in EAP).
- **usg-radius** — RadSec transport (RADIUS over TLS 1.3, TCP/2083).
- **usg-authenticator** — NAS side of RadSec.

Keeping it in one place guarantees both ends of every handshake agree,
byte-for-byte, on what "FIPS-approved" means.

## What it pins

- **TLS 1.3 only** (the tls12 code path is compiled out).
- **AEAD suites:** `TLS_AES_256_GCM_SHA384`.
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

- `fips` — route crypto through the FIPS 140-3 validated AWS-LC module. Required
  for release builds (enforced by a `compile_error!` gate); dev/test builds run
  the non-FIPS provider and `assert_fips` then fails closed at runtime.

## Build

```sh
cargo build
cargo test
cargo build --features fips   # requires the FIPS build toolchain
```

//! Canonical FIPS 140-3 TLS 1.3 crypto core for the USG 802.1X trio.
//!
//! This crate is the **single source of truth** for the restricted crypto
//! provider (TLS 1.3 only, AES-GCM AEAD suites, **ML-KEM-1024-only** key
//! exchange — FIPS 203) and the fail-closed allow-list enforced on negotiated
//! parameters. Every trio repo depends on it so the two ends of every handshake
//! agree, byte-for-byte, on what "FIPS-approved" means:
//!
//! - **usg-supplicant** — the TEAP inner TLS tunnel (carried in EAP).
//! - **usg-radius** — the `RadSec` transport (RADIUS over TLS 1.3, TCP/2083).
//! - **usg-authenticator** — the NAS side of `RadSec`.
//!
//! All cryptography runs through aws-lc-rs; a `--features fips` build routes it
//! through the FIPS 140-3 validated AWS-LC module. [`provider::assert_fips`]
//! fails closed when the validated module is not active.
//!
//! Transport-specific concerns (tunnel lifecycle, `RadSec` framing, key custody)
//! live in the consuming crates; this crate stays transport-agnostic.
#![forbid(unsafe_code)]

// Fail closed at build time: a release binary MUST use the validated AWS-LC
// module. Debug and test builds may run the non-FIPS provider for local
// development (the runtime self-check still reports it as non-FIPS).
#[cfg(all(not(feature = "fips"), not(debug_assertions), not(test)))]
compile_error!(
    "usg-fips-tls release builds must enable the `fips` feature (validated AWS-LC). Build with `--features fips`."
);

pub mod error;
pub mod params;
pub mod provider;

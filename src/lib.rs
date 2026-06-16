//! A restricted, fail-closed FIPS 140-3 TLS 1.3 crypto core.
//!
//! This crate provides a single, shared definition of a deliberately narrow
//! TLS 1.3 posture, so that independent peers can agree byte-for-byte on what
//! they consider acceptable:
//!
//! - **TLS 1.3 only** (the tls12 code path is compiled out).
//! - **AES-256-GCM-SHA384 only** — a uniform 256-bit symmetric / SHA-384
//!   posture; AES-128 and ChaCha20-Poly1305 are not offered.
//! - **ML-KEM-1024-only key exchange** (FIPS 203, post-quantum). No classical
//!   (P-256/P-384, X25519) and no hybrid groups: the handshake is post-quantum
//!   or it fails.
//!
//! It exposes the restricted [`provider`] (a rustls [`CryptoProvider`]) and a
//! transport-agnostic [`params`] check that enforces the allow-list on a
//! handshake's *negotiated* parameters, so both ends fail closed on anything
//! outside the policy.
//!
//! All cryptography runs through aws-lc-rs; a `--features fips` build routes it
//! through the FIPS 140-3 validated AWS-LC module. [`provider::assert_fips`]
//! fails closed when the validated module is not active.
//!
//! [`CryptoProvider`]: rustls::crypto::CryptoProvider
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

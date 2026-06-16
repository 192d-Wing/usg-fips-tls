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
//!
//! ## FIPS enforcement is at runtime, not build time
//!
//! Whether the validated module is active is enforced at **runtime** by
//! [`provider::assert_fips`] (fail closed). This crate deliberately does **not**
//! `compile_error!` on a non-`fips` release build: as a shared library it is
//! linked into consumers' dev, test, benchmark, and release builds alike, and a
//! build-time gate here would break all of those. A *binary* that must guarantee
//! a validated module in production should add its own build-time gate and call
//! [`provider::assert_fips`] at startup.
#![forbid(unsafe_code)]

pub mod error;
pub mod params;
pub mod provider;

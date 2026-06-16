//! The restricted FIPS crypto provider: TLS 1.3 only, AES-GCM suites, and
//! FIPS-approved post-quantum key exchange.
//!
//! Centralized so the single allow-list governs both the rustls config and the
//! self-check, and so ML-KEM-1024 can be added/changed in exactly one place. This
//! is the canonical definition every USG trio repo shares; do not fork it.

use std::sync::Arc;

use rustls::SupportedCipherSuite;
use rustls::crypto::aws_lc_rs;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

use crate::error::FipsError;

/// The single FIPS-approved TLS 1.3 cipher suite: AES-256-GCM with SHA-384.
///
/// Deliberately AES-256 only — no AES-128 — to hold a uniform 256-bit symmetric
/// / SHA-384 posture across the trio. ChaCha20-Poly1305 is not FIPS-approved and
/// is never offered.
#[must_use]
pub fn fips_cipher_suites() -> Vec<SupportedCipherSuite> {
    vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384]
}

/// FIPS-approved key-exchange groups, preference order.
///
/// Standalone **ML-KEM-1024** (FIPS 203, `NamedGroup` `0x0202`, NIST PQ category
/// 5). ML-KEM is FIPS-approved on its own, so no classical curve is required for
/// FIPS compliance. We deliberately do not offer X25519/secp hybrids or
/// classical-only groups: the handshake is post-quantum or it fails.
///
/// Trade-off (accepted): a pure (non-hybrid) PQ exchange has no classical
/// fallback if ML-KEM were broken. Both ends are ours and require ML-KEM-1024.
#[must_use]
pub fn fips_kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![aws_lc_rs::kx_group::MLKEM1024]
}

/// Build the restricted FIPS crypto provider.
///
/// In a `--features fips` build the base provider is the FIPS-validated AWS-LC
/// module; otherwise it is the standard AWS-LC build (and [`assert_fips`] will
/// fail closed at runtime).
#[must_use]
pub fn fips_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: fips_cipher_suites(),
        kx_groups: fips_kx_groups(),
        ..aws_lc_rs::default_provider()
    }
}

/// Build the provider behind an `Arc`, ready to install in a rustls config.
#[must_use]
pub fn fips_provider_arc() -> Arc<CryptoProvider> {
    Arc::new(fips_provider())
}

/// Fail-closed FIPS gate: returns `Ok` only when `provider` is the FIPS-validated
/// module. Call at startup and before each authentication / new connection.
///
/// # Errors
/// [`FipsError::NotFips`] when the provider is not FIPS-validated.
pub fn assert_fips(provider: &CryptoProvider) -> Result<(), FipsError> {
    if provider.fips() {
        Ok(())
    } else {
        Err(FipsError::NotFips)
    }
}

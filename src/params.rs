//! Transport-agnostic, fail-closed enforcement of the FIPS/PQ allow-list on the
//! *negotiated* TLS parameters.
//!
//! The provider ([`crate::provider`]) constrains what each end *offers*; this
//! check constrains what was *negotiated*, so a peer that somehow lands outside
//! the allow-list (downgrade, misconfiguration, future provider change) is
//! refused before any secret-bearing traffic flows. Both the TEAP inner tunnel
//! (usg-supplicant) and the `RadSec` transport (usg-radius) run this same gate, so
//! the two ends can never disagree on what "FIPS-approved" means.

use rustls::{CipherSuite, NamedGroup, ProtocolVersion};

use crate::error::FipsError;

/// Whether `suite` is the sole FIPS-approved TLS 1.3 suite the provider offers
/// (AES-256-GCM-SHA384 — AES-256 only). Exposed so consumers can gate on the
/// negotiated suite without re-encoding the list.
#[must_use]
pub fn is_allowed_suite(suite: CipherSuite) -> bool {
    matches!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384)
}

/// Whether `group` is the sole FIPS-approved key-exchange group (ML-KEM-1024).
#[must_use]
pub fn is_allowed_group(group: NamedGroup) -> bool {
    matches!(group, NamedGroup::MLKEM1024)
}

/// Enforce the FIPS/PQ allow-list on a completed handshake's negotiated
/// parameters. Pass the values read off the live connection (`None` if the
/// connection has not negotiated that parameter yet).
///
/// Order of checks — version, suite, then key-exchange group — is deliberate so
/// the reported failure is the most fundamental mismatch first.
///
/// # Errors
/// - [`FipsError::DisallowedParameter`] if the version is not TLS 1.3, the suite
///   is outside the AEAD allow-list, or the group is not ML-KEM-1024.
/// - [`FipsError::NoNegotiatedParameters`] if the suite or group is absent on a
///   handshake that should have negotiated them.
pub fn enforce_fips_parameters(
    version: Option<ProtocolVersion>,
    suite: Option<CipherSuite>,
    group: Option<NamedGroup>,
) -> Result<(), FipsError> {
    if version != Some(ProtocolVersion::TLSv1_3) {
        return Err(FipsError::DisallowedParameter {
            what: "protocol version",
        });
    }
    match suite {
        Some(s) if is_allowed_suite(s) => {}
        Some(_) => {
            return Err(FipsError::DisallowedParameter {
                what: "cipher suite",
            });
        }
        None => return Err(FipsError::NoNegotiatedParameters),
    }
    match group {
        Some(g) if is_allowed_group(g) => {}
        Some(_) => {
            return Err(FipsError::DisallowedParameter {
                what: "key exchange group",
            });
        }
        None => return Err(FipsError::NoNegotiatedParameters),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_allow_list() {
        assert!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_3),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                Some(NamedGroup::MLKEM1024),
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_aes_128() {
        // AES-256 only: AES-128-GCM is deliberately outside the allow-list.
        assert_eq!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_3),
                Some(CipherSuite::TLS13_AES_128_GCM_SHA256),
                Some(NamedGroup::MLKEM1024),
            ),
            Err(FipsError::DisallowedParameter {
                what: "cipher suite"
            })
        );
    }

    #[test]
    fn rejects_non_tls13() {
        assert_eq!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_2),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                Some(NamedGroup::MLKEM1024),
            ),
            Err(FipsError::DisallowedParameter {
                what: "protocol version"
            })
        );
    }

    #[test]
    fn rejects_classical_group() {
        assert_eq!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_3),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                Some(NamedGroup::secp384r1),
            ),
            Err(FipsError::DisallowedParameter {
                what: "key exchange group"
            })
        );
    }

    #[test]
    fn rejects_non_aead_suite() {
        assert_eq!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_3),
                Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
                Some(NamedGroup::MLKEM1024),
            ),
            Err(FipsError::DisallowedParameter {
                what: "cipher suite"
            })
        );
    }

    #[test]
    fn missing_group_is_no_params() {
        assert_eq!(
            enforce_fips_parameters(
                Some(ProtocolVersion::TLSv1_3),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                None,
            ),
            Err(FipsError::NoNegotiatedParameters)
        );
    }
}

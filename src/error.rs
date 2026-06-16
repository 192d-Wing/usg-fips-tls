//! Errors for the FIPS/PQ crypto core.

/// Errors from building the FIPS provider or enforcing the FIPS/PQ allow-list on
/// negotiated TLS parameters.
///
/// This is the *transport-agnostic* core error: it covers the provider self-check
/// and the parameter allow-list, which are identical for every consumer (the
/// TEAP inner tunnel in usg-supplicant, the `RadSec` transport in usg-radius).
/// Transport-specific concerns (server-name validation, handshake lifecycle,
/// rustls byte-I/O) stay in the consuming crate's own error type, which converts
/// from this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FipsError {
    /// The active crypto provider is not the FIPS-validated module (the build
    /// was not compiled with `--features fips`, or the OS is not in FIPS mode).
    NotFips,
    /// A negotiated parameter fell outside the FIPS/PQ allow-list.
    DisallowedParameter {
        /// What was rejected (`"protocol version"`, `"cipher suite"`, or
        /// `"key exchange group"`).
        what: &'static str,
    },
    /// The handshake completed but a required negotiated parameter was absent.
    NoNegotiatedParameters,
}

impl core::fmt::Display for FipsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotFips => write!(
                f,
                "crypto provider is not the FIPS-validated AWS-LC module (built without the `fips` feature)"
            ),
            Self::DisallowedParameter { what } => {
                write!(f, "negotiated {what} is outside the FIPS allow-list")
            }
            Self::NoNegotiatedParameters => {
                write!(f, "handshake produced no negotiated parameters")
            }
        }
    }
}

impl std::error::Error for FipsError {}

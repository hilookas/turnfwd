use std::io;
use std::net::SocketAddr;
use thiserror::Error;

/// Errors returned by `turnfwd`.
#[derive(Debug, Error)]
pub enum TurnFwdError {
    /// Invalid TURN server URI or local target address.
    #[error("invalid address or URI: {0}")]
    InvalidAddress(String),

    /// Non-loopback local target rejected unless explicitly allowed.
    #[error(
        "local target {0} is not a loopback address (pass --allow-non-loopback-local or set allow_non_loopback_local = true to override)"
    )]
    NonLoopbackLocalTarget(SocketAddr),

    /// Missing or invalid authentication parameters.
    #[error("authentication configuration error: {0}")]
    AuthConfig(String),

    /// Network or TLS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// TLS configuration or handshake error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Malformed STUN/TURN frame or attribute.
    #[error("STUN/TURN protocol parse/encode error: {0}")]
    Protocol(String),

    /// Server returned a STUN/TURN error response (e.g. 401, 437, 441, 508).
    #[error("TURN server rejected {method} with {code} ({reason})")]
    ServerRejected {
        /// STUN/TURN method name.
        method: &'static str,
        /// Numeric STUN error code.
        code: u16,
        /// Server reason phrase.
        reason: String,
    },

    /// Operation timed out waiting for TURN server response.
    #[error("timed out waiting for TURN {0} response")]
    Timeout(&'static str),
}

/// Convenience `Result` alias for `turnfwd`.
pub type Result<T> = std::result::Result<T, TurnFwdError>;

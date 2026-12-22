//! Core error types for the Nebula proxy kernel.

use std::io;

use thiserror::Error;

/// Unified error type shared across Nebula crates.
#[derive(Debug, Error)]
pub enum NebulaError {
    /// Configuration parsing or loading error.
    #[error("config error: {0}")]
    Config(String),

    /// Semantic validation error in configuration or rules.
    #[error("validation error: {0}")]
    Validation(String),

    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    /// DNS resolution, parsing, or upstream exchange error.
    #[error("dns error: {0}")]
    Dns(String),

    /// Routing rule compilation or matching error.
    #[error("route error: {0}")]
    Route(String),

    /// Protocol sniffing or packet parsing error.
    #[error("sniff error: {0}")]
    Sniff(String),

    /// Wire protocol violation or malformed frame.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// TLS handshake, certificate, or configuration error.
    #[error("tls error: {0}")]
    Tls(String),

    /// Authentication or authorization failure.
    #[error("auth error: {0}")]
    Auth(String),

    /// Operation exceeded its configured timeout.
    #[error("timeout: {0}")]
    Timeout(String),

    /// Stream, socket, or connection was closed.
    #[error("closed: {0}")]
    Closed(String),

    /// Feature or protocol is not supported in the current build or target.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// Connection or request was explicitly rejected by policy.
    #[error("rejected: {0}")]
    Rejected(String),

    /// Unexpected internal kernel error.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience result alias using [`NebulaError`].
pub type Result<T> = std::result::Result<T, NebulaError>;

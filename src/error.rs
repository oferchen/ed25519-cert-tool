//! Error types for field, curve, signature, and X.509 certificate operations.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),

    #[error("invalid length: expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },

    #[error("failed to recover x-coordinate during point decompression")]
    InvalidPointEncoding,

    #[error("scalar out of range (>= l)")]
    ScalarOutOfRange,

    #[error("X.509 parse error: {0}")]
    X509Parse(String),

    #[error("unsupported OID {oid}: expected Ed25519 (1.3.101.112)")]
    UnsupportedOid { oid: String },

    #[error("empty certificate bundle")]
    EmptyBundle,

    #[error("chain verification failed at index {index} ({subject}): {reason}")]
    ChainVerificationFailed {
        index: usize,
        subject: String,
        reason: String,
    },

    #[error("signature verification failed")]
    VerificationFailed,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

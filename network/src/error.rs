//! Error types used by the network crate.

use thiserror::Error;

/// Result alias for network operations.
pub type Result<T> = std::result::Result<T, NetworkError>;

/// Errors returned by request construction, transport, and response parsing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetworkError {
    /// MessagePack serialization or deserialization failed.
    #[error("msgpack operation failed")]
    Msgpack(#[from] rmp_serde::encode::Error),

    /// MessagePack response decoding failed.
    #[error("msgpack response decoding failed")]
    MsgpackDecode(#[from] rmp_serde::decode::Error),

    /// MessagePack value decoding failed.
    #[error("msgpack value decoding failed")]
    MsgpackValueDecode(#[from] rmpv::decode::Error),

    /// MessagePack value encoding failed.
    #[error("msgpack value encoding failed")]
    MsgpackValueEncode(#[from] rmpv::encode::Error),

    /// HTTP transport failed.
    #[error("http request failed")]
    Http(#[from] reqwest::Error),

    /// Cryptographic operation failed.
    #[error("crypto operation failed: {0}")]
    Crypto(&'static str),

    /// Base64 decoding failed.
    #[error("base64 decoding failed")]
    Base64(#[from] base64::DecodeError),

    /// A required value is missing.
    #[error("missing required value: {0}")]
    Missing(&'static str),

    /// A response failed validation.
    #[error("invalid response: {0}")]
    InvalidResponse(&'static str),
}

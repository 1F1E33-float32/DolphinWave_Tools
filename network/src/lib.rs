//! Network primitives for Dolphin Wave API requests.

pub mod api;
pub mod client;
pub mod crypto;
pub mod error;
pub mod request;
pub mod response;

pub use api::{ApiEndpoint, ApiPath, ServerUrls};
pub use client::{NetworkClient, NetworkClientBuilder};
pub use crypto::CryptoKeys;
pub use error::{NetworkError, Result};
pub use request::{AppInfo, AuthInfo, GameStartRequest, PreparedRequest, RequestContext, TimeSyncRequest, prepare_api_request, prepare_game_start, prepare_time_sync};
pub use response::{GameStartResponse, NativeResponseEnvelope, ParsedResponse};

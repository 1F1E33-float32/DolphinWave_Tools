//! Request envelope construction.

use rand::Rng;
use rmpv::Value;
use serde::Serialize;

use crate::api::{ApiEndpoint, ApiPath, ServerUrls};
use crate::crypto::{CryptoKeys, random_key, to_base64};
use crate::error::{NetworkError, Result};

/// Application version fields sent in headers and request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    version: String,
    resource_version: String,
    platform_id: i64,
}

impl AppInfo {
    /// Creates app metadata.
    #[must_use]
    pub fn new(version: impl Into<String>, resource_version: impl Into<String>, platform_id: i64) -> Self {
        Self {
            version: version.into(),
            resource_version: resource_version.into(),
            platform_id,
        }
    }

    /// Returns the app version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the resource version.
    #[must_use]
    pub fn resource_version(&self) -> &str {
        &self.resource_version
    }

    /// Returns the platform id.
    #[must_use]
    pub const fn platform_id(&self) -> i64 {
        self.platform_id
    }
}

impl Default for AppInfo {
    fn default() -> Self {
        Self::new("5.19.0", "0-0-0", 0)
    }
}

/// Account-related values included in native request envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthInfo {
    user_id: i64,
    open_user_id: Option<String>,
    access_token: Option<String>,
}

impl AuthInfo {
    /// Creates account metadata.
    #[must_use]
    pub fn new(user_id: i64, open_user_id: Option<String>, access_token: Option<String>) -> Self {
        Self { user_id, open_user_id, access_token }
    }

    /// Returns the numeric user id.
    #[must_use]
    pub const fn user_id(&self) -> i64 {
        self.user_id
    }

    /// Returns the optional open user id.
    #[must_use]
    pub fn open_user_id(&self) -> Option<&str> {
        self.open_user_id.as_deref()
    }

    /// Returns the optional access token.
    #[must_use]
    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }
}

/// Runtime values used to construct an API request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestContext {
    urls: ServerUrls,
    app: AppInfo,
    auth: AuthInfo,
}

impl RequestContext {
    /// Creates a request context.
    #[must_use]
    pub fn new(urls: ServerUrls, app: AppInfo, auth: AuthInfo) -> Self {
        Self { urls, app, auth }
    }

    /// Returns URL configuration.
    #[must_use]
    pub const fn urls(&self) -> &ServerUrls {
        &self.urls
    }

    /// Returns app metadata.
    #[must_use]
    pub const fn app(&self) -> &AppInfo {
        &self.app
    }

    /// Returns account metadata.
    #[must_use]
    pub const fn auth(&self) -> &AuthInfo {
        &self.auth
    }
}

impl Default for RequestContext {
    fn default() -> Self {
        Self::new(ServerUrls::production(), AppInfo::default(), AuthInfo::default())
    }
}

/// Native `GameStart_Req` business payload.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GameStartRequest {
    vc: String,
}

impl GameStartRequest {
    /// Verification code string observed in the native client.
    pub const DEFAULT_VC: &'static str = "vwM4ahOsuZvMkbFE";

    /// Creates a game-start request payload.
    #[must_use]
    pub fn new(vc: impl Into<String>) -> Self {
        Self { vc: vc.into() }
    }

    /// Returns the native default game-start payload.
    #[must_use]
    pub fn native_default() -> Self {
        Self::new(Self::DEFAULT_VC)
    }
}

impl Default for GameStartRequest {
    fn default() -> Self {
        Self::native_default()
    }
}

/// Native `TimeSync_Req` business payload.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TimeSyncRequest {
    dummy: i64,
}

impl TimeSyncRequest {
    /// Creates a time-sync request payload.
    #[must_use]
    pub const fn new(dummy: i64) -> Self {
        Self { dummy }
    }

    /// Returns the native-style default time-sync payload.
    #[must_use]
    pub fn native_default() -> Self {
        Self::new(dynamic_dummy_value())
    }
}

impl Default for TimeSyncRequest {
    fn default() -> Self {
        Self::native_default()
    }
}

/// A fully constructed HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRequest {
    method: HttpMethod,
    url: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl PreparedRequest {
    /// Creates a prepared request.
    #[must_use]
    pub fn new(method: HttpMethod, url: String, body: Vec<u8>, headers: Vec<(String, String)>) -> Self {
        Self { method, url, body, headers }
    }

    /// Returns the HTTP method.
    #[must_use]
    pub const fn method(&self) -> HttpMethod {
        self.method
    }

    /// Returns the URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Returns request headers.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

/// HTTP method used by the native request layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// POST request.
    Post,
}

/// Builds the default game-start request.
///
/// # Errors
///
/// Returns an error if messagepack serialization or crypto processing fails.
pub fn prepare_game_start(context: &RequestContext) -> Result<PreparedRequest> {
    let payload = rmp_serde::to_vec_named(&GameStartRequest::native_default())?;
    prepare_api_request(context, ApiPath::GameStart, &payload, &CryptoKeys::game_start())
}

/// Builds the default time-sync request.
///
/// # Errors
///
/// Returns an error if messagepack serialization or crypto processing fails.
pub fn prepare_time_sync(context: &RequestContext) -> Result<PreparedRequest> {
    let payload = rmp_serde::to_vec_named(&TimeSyncRequest::native_default())?;
    prepare_api_request(context, ApiPath::TimeSync, &payload, &CryptoKeys::game_start())
}

/// Builds an encrypted API request using a pre-packed business payload.
///
/// # Errors
///
/// Returns an error if messagepack serialization or crypto processing fails.
pub fn prepare_api_request(context: &RequestContext, path: ApiPath, packed_payload: &[u8], keys: &CryptoKeys) -> Result<PreparedRequest> {
    let endpoint = ApiEndpoint::new(context.urls(), path);
    let nonce = request_nonce();
    let packed_envelope = pack_native_envelope(&nonce, context, packed_payload)?;
    let iv = random_key();
    let random_key = random_key();
    let body = keys.encrypt(&packed_envelope, &iv)?;
    let sugar = to_base64(&keys.request_sugar_bytes(&iv, &random_key, &packed_envelope)?);

    let headers = vec![
        ("Content-Type".to_owned(), "application/octet-stream".to_owned()),
        ("X-App-Version".to_owned(), context.app().version().to_owned()),
        ("X-Rsc-Version".to_owned(), context.app().resource_version().to_owned()),
        ("X-Sugar".to_owned(), sugar),
        ("User-Agent".to_owned(), "Dolphin".to_owned()),
        ("Cache-Control".to_owned(), "no-cache".to_owned()),
    ];

    Ok(PreparedRequest::new(HttpMethod::Post, endpoint.url(context.auth().open_user_id()), body, headers))
}

fn pack_native_envelope(nonce: &str, context: &RequestContext, packed_payload: &[u8]) -> Result<Vec<u8>> {
    let payload = rmpv::decode::read_value(&mut std::io::Cursor::new(packed_payload))?;
    let envelope = Value::Map(vec![
        (Value::from("rn"), Value::from(nonce)),
        (Value::from("av"), Value::from(context.app().version())),
        (Value::from("rv"), Value::from(context.app().resource_version())),
        (Value::from("pi"), Value::from(context.app().platform_id())),
        (Value::from("ui"), Value::from(context.auth().user_id())),
        (Value::from("oui"), Value::from(context.auth().open_user_id().unwrap_or_default())),
        (Value::from("at"), Value::from(context.auth().access_token().unwrap_or_default())),
        (Value::from("p"), payload),
    ]);

    let mut packed = Vec::new();
    rmpv::encode::write_value(&mut packed, &envelope)?;
    if packed.is_empty() {
        return Err(NetworkError::InvalidResponse("packed envelope is empty"));
    }
    Ok(packed)
}

fn request_nonce() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |duration| duration.as_secs());
    let random = rand::thread_rng().gen_range(0..1_000_000);
    format!("{now}{random:06}")
}

fn dynamic_dummy_value() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |duration| duration.as_micros() as i64);
    now ^ rand::thread_rng().gen_range(0..1_000_000)
}

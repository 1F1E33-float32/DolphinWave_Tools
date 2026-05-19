//! Response parsing helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::{CryptoKeys, from_base64};
use crate::error::{NetworkError, Result};

/// Raw response bytes and decoded body state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    status: u16,
    body: Vec<u8>,
    headers: BTreeMap<String, String>,
}

impl ParsedResponse {
    /// Creates a parsed response from HTTP status and bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP status is not successful.
    pub fn from_bytes(status: u16, body: Vec<u8>) -> Result<Self> {
        Self::from_parts(status, BTreeMap::new(), body)
    }

    /// Creates a parsed response from HTTP status, headers, and bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP status is not successful.
    pub fn from_parts(status: u16, headers: BTreeMap<String, String>, body: Vec<u8>) -> Result<Self> {
        if !(200..300).contains(&status) {
            return Err(NetworkError::InvalidResponse("http status is not success"));
        }

        Ok(Self { status, body, headers })
    }

    /// Returns the HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the raw response body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Returns response headers keyed by lowercase header name.
    #[must_use]
    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Returns a header value by case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// Decodes and validates the native response envelope.
    ///
    /// # Errors
    ///
    /// Returns an error if required headers are missing, crypto validation
    /// fails, or MessagePack decoding fails.
    pub fn decode_native(&self, keys: &CryptoKeys) -> Result<NativeResponseEnvelope> {
        if let Some(response_type) = self.header("x-response-type") {
            if response_type != "1" {
                return Err(NetworkError::InvalidResponse("unsupported native response type"));
            }
        }

        let sugar = self.header("x-sugar").ok_or(NetworkError::Missing("X-Sugar response header"))?;
        let sugar = from_base64(sugar)?;
        if sugar.len() != 64 {
            return Err(NetworkError::InvalidResponse("invalid response sugar length"));
        }

        let iv = fixed_16(&sugar[..16])?;
        let random_key = fixed_16(&sugar[16..32])?;
        let expected_hmac = &sugar[32..64];
        let plaintext = keys.decrypt(&self.body, &iv)?;
        let actual_hmac = keys.hmac_digest(&random_key, &plaintext)?;
        if actual_hmac.as_slice() != expected_hmac {
            return Err(NetworkError::InvalidResponse("response hmac mismatch"));
        }

        Ok(rmp_serde::from_slice(&plaintext)?)
    }
}

/// Native common response envelope.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct NativeResponseEnvelope {
    /// Request nonce.
    pub rn: Option<String>,
    /// Latest app version.
    pub lav: Option<String>,
    /// Latest resource version.
    pub lrv: Option<String>,
    /// API status category.
    pub asc: i64,
    /// Server time.
    pub st: i64,
    /// Date time.
    pub dt: i64,
    /// Business response object.
    pub r: Value,
}

impl NativeResponseEnvelope {
    /// Attempts to parse the game-start business payload.
    ///
    /// # Errors
    ///
    /// Returns an error if `r.cd` is not a JSON string or if JSON parsing fails.
    pub fn parse_game_start(&self) -> Result<GameStartResponse> {
        let Some(cd) = self.r.get("cd").and_then(Value::as_str) else {
            return Err(NetworkError::Missing("r.cd"));
        };

        let content: Value = serde_json::from_str(cd).map_err(|_| NetworkError::InvalidResponse("game-start cd json is invalid"))?;
        Ok(GameStartResponse { raw_cd: cd.to_owned(), content })
    }
}

/// Parsed `GameStart_Response` business body.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GameStartResponse {
    /// Raw JSON string stored in the native `cd` field.
    pub raw_cd: String,
    /// Parsed JSON content from `cd`.
    pub content: Value,
}

fn fixed_16(bytes: &[u8]) -> Result<[u8; 16]> {
    bytes.try_into().map_err(|_| NetworkError::InvalidResponse("expected 16 bytes"))
}

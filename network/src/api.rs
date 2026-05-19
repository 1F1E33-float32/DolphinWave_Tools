//! API endpoint and URL definitions.

use std::borrow::Cow;

/// Server base URLs initialized by the native app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrls {
    game: String,
}

impl ServerUrls {
    /// Production game API host observed in the native client.
    pub const GAME_PRODUCTION: &'static str = "https://game-dolphin.marv-games.jp";

    /// Creates URL settings with the production game API host.
    #[must_use]
    pub fn production() -> Self {
        Self {
            game: Self::GAME_PRODUCTION.to_owned(),
        }
    }

    /// Creates URL settings using a caller-provided game API host.
    #[must_use]
    pub fn new(game: impl Into<String>) -> Self {
        Self { game: game.into() }
    }

    /// Returns the base game API URL.
    #[must_use]
    pub fn game(&self) -> &str {
        &self.game
    }
}

impl Default for ServerUrls {
    fn default() -> Self {
        Self::production()
    }
}

/// API path entries mirrored from `CServerAPIBase::msc_astrAPI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiPath {
    /// `/api/game/start`
    GameStart,
    /// `/api/time/sync`
    TimeSync,
}

impl ApiPath {
    /// Returns the native API function index.
    #[must_use]
    pub const fn function_id(self) -> u16 {
        match self {
            Self::GameStart => 1,
            Self::TimeSync => 0x8c,
        }
    }

    /// Returns the endpoint path.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::GameStart => "/api/game/start",
            Self::TimeSync => "/api/time/sync",
        }
    }

    /// Returns whether this endpoint appends a non-empty open user id.
    #[must_use]
    pub const fn appends_open_user_id(self) -> bool {
        match self {
            Self::GameStart => false,
            Self::TimeSync => true,
        }
    }
}

/// A concrete API endpoint URL target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiEndpoint {
    base_url: String,
    path: ApiPath,
}

impl ApiEndpoint {
    /// Creates an endpoint from server URLs and API path.
    #[must_use]
    pub fn new(urls: &ServerUrls, path: ApiPath) -> Self {
        Self {
            base_url: urls.game().trim_end_matches('/').to_owned(),
            path,
        }
    }

    /// Returns the API path metadata.
    #[must_use]
    pub const fn path(&self) -> ApiPath {
        self.path
    }

    /// Builds the request URL, including the native `openUserId` query key.
    #[must_use]
    pub fn url(&self, open_user_id: Option<&str>) -> String {
        let user_id = match (self.path.appends_open_user_id(), open_user_id) {
            (true, Some(value)) => Cow::Owned(value.replace('-', "")),
            _ => Cow::Borrowed(""),
        };

        let mut url = String::with_capacity(self.base_url.len() + self.path.path().len() + "?openUserId=".len() + user_id.len());
        url.push_str(&self.base_url);
        url.push_str(self.path.path());
        url.push_str("?openUserId=");
        url.push_str(&user_id);
        url
    }
}

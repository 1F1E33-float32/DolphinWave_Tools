//! HTTP client facade for prepared API requests.

use reqwest::header::{HeaderName, HeaderValue};
use std::collections::BTreeMap;

use crate::api::ServerUrls;
use crate::error::{NetworkError, Result};
use crate::request::{AppInfo, AuthInfo, HttpMethod, PreparedRequest, RequestContext};
use crate::response::ParsedResponse;

/// Async API client for Dolphin Wave network requests.
#[derive(Debug, Clone)]
pub struct NetworkClient {
    http: reqwest::Client,
    context: RequestContext,
}

impl NetworkClient {
    /// Creates a client using defaults.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP client cannot be created.
    pub fn new(context: RequestContext) -> Result<Self> {
        NetworkClientBuilder::new().context(context).build()
    }

    /// Returns the request context.
    #[must_use]
    pub const fn context(&self) -> &RequestContext {
        &self.context
    }

    /// Sends a prepared request.
    ///
    /// # Errors
    ///
    /// Returns transport errors or response validation errors.
    pub async fn send(&self, request: &PreparedRequest) -> Result<ParsedResponse> {
        let mut builder = match request.method() {
            HttpMethod::Post => self.http.post(request.url()).body(request.body().to_vec()),
        };

        for (name, value) in request.headers() {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| NetworkError::InvalidResponse("invalid header name"))?;
            let value = HeaderValue::from_str(value).map_err(|_| NetworkError::InvalidResponse("invalid header value"))?;
            builder = builder.header(name, value);
        }

        let response = builder.send().await?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str().to_ascii_lowercase(), value.to_owned())))
            .collect::<BTreeMap<_, _>>();
        let body = response.bytes().await?.to_vec();
        ParsedResponse::from_parts(status, headers, body)
    }
}

/// Builder for [`NetworkClient`].
#[derive(Debug, Clone)]
#[must_use]
pub struct NetworkClientBuilder {
    context: RequestContext,
    user_agent: Option<String>,
}

impl NetworkClientBuilder {
    /// Creates a default client builder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            context: RequestContext::default(),
            user_agent: None,
        }
    }

    /// Sets the full request context.
    #[must_use]
    pub fn context(mut self, context: RequestContext) -> Self {
        self.context = context;
        self
    }

    /// Sets server URLs.
    #[must_use]
    pub fn urls(mut self, urls: ServerUrls) -> Self {
        self.context = RequestContext::new(urls, self.context.app().clone(), self.context.auth().clone());
        self
    }

    /// Sets app metadata.
    #[must_use]
    pub fn app(mut self, app: AppInfo) -> Self {
        self.context = RequestContext::new(self.context.urls().clone(), app, self.context.auth().clone());
        self
    }

    /// Sets account metadata.
    #[must_use]
    pub fn auth(mut self, auth: AuthInfo) -> Self {
        self.context = RequestContext::new(self.context.urls().clone(), self.context.app().clone(), auth);
        self
    }

    /// Sets reqwest's default user agent.
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Builds a network client.
    ///
    /// # Errors
    ///
    /// Returns an error if reqwest fails to build the client.
    pub fn build(self) -> Result<NetworkClient> {
        let mut builder = reqwest::Client::builder();
        if let Some(user_agent) = self.user_agent {
            builder = builder.user_agent(user_agent);
        }

        Ok(NetworkClient {
            http: builder.build()?,
            context: self.context,
        })
    }
}

impl Default for NetworkClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

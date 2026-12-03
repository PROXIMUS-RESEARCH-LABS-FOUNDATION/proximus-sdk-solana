// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{blocking::Client as HttpClient, redirect::Policy, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    fmt,
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

pub const VERSION: &str = "0.2.0-alpha.5";
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone)]
pub struct Error {
    pub code: &'static str,
    pub status: Option<u16>,
    pub retry_after: Option<String>,
    pub message: String,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}
impl std::error::Error for Error {}
pub(crate) fn error(code: &'static str, message: &str) -> Error {
    Error {
        code,
        status: None,
        retry_after: None,
        message: message.into(),
    }
}
pub(crate) fn invalid(message: &str) -> Error {
    error("VALIDATION", message)
}
pub(crate) fn identifier(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(invalid("Invalid request or event ID."));
    }
    Ok(())
}
pub(crate) fn text(value: &str, maximum: usize) -> Result<()> {
    if value.trim().is_empty() || value.chars().count() > maximum {
        return Err(invalid("Invalid text field."));
    }
    Ok(())
}
pub(crate) fn integer(value: &str, maximum: Option<&str>) -> Result<()> {
    if value.is_empty()
        || value.len() > 78
        || !value.bytes().all(|c| c.is_ascii_digit())
        || value.len() > 1 && value.starts_with('0')
    {
        return Err(invalid("Use an exact non-negative integer string."));
    }
    if let Some(max) = maximum {
        if value.len() > max.len() || value.len() == max.len() && value > max {
            return Err(invalid("Amount exceeds maximum."));
        }
    }
    Ok(())
}
pub(crate) fn hex_bytes(value: &str) -> bool {
    value.starts_with("0x")
        && (value.len() - 2).is_multiple_of(2)
        && value[2..].bytes().all(|c| c.is_ascii_hexdigit())
}
pub(crate) fn origin(value: &str) -> Result<()> {
    let u = Url::parse(value).map_err(|_| invalid("Invalid application origin."))?;
    if value.len() > 2048
        || value.chars().any(|c| c.is_control())
        || !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(invalid("Invalid application origin."));
    }
    Ok(())
}
pub(crate) fn encode<T: Serialize>(value: &T, maximum: usize) -> Result<Vec<u8>> {
    let v = serde_json::to_value(value).map_err(|_| invalid("Invalid JSON."))?;
    fn depth(v: &Value, d: usize) -> bool {
        if d > 32 {
            return false;
        }
        match v {
            Value::Array(items) => items.iter().all(|v| depth(v, d + 1)),
            Value::Object(items) => items.values().all(|v| depth(v, d + 1)),
            _ => true,
        }
    }
    if !depth(&v, 0) {
        return Err(invalid("JSON nesting exceeds 32 levels."));
    }
    let b = serde_json::to_vec(&v).map_err(|_| invalid("Invalid JSON."))?;
    if b.len() > maximum {
        return Err(invalid("Request too large."));
    }
    Ok(b)
}
pub(crate) fn base64_bytes(value: &str, maximum: usize) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > maximum.div_ceil(3) * 4 {
        return Err(invalid("Invalid base64 envelope."));
    }
    let b = STANDARD
        .decode(value)
        .map_err(|_| invalid("Invalid base64 envelope."))?;
    if b.len() > maximum || STANDARD.encode(&b) != value {
        return Err(invalid("Invalid base64 envelope."));
    }
    Ok(b)
}

#[derive(Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);
impl Cancellation {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst)
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(error("ABORTED", "Request cancelled."))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Action {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<crate::protection::ProtectionRequirements>,
    pub request_id: String,
    pub network: String,
    pub action_type: String,
    pub origin: String,
    pub payload: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_ref_hash: Option<String>,
}
impl Action {
    pub fn validate(&self) -> Result<()> {
        identifier(&self.request_id)?;
        origin(&self.origin)?;
        let valid = match self.action_type.as_str() {
            "wallet_approval" | "wallet_signature" => {
                matches!(self.network.as_str(), "bitcoin" | "evm" | "solana")
            }
            "card_payment" | "bank_transfer" => self.network == "bank",
            "account_recovery" => matches!(self.network.as_str(), "bank" | "web"),
            "web_session" => self.network == "web",
            "agent_action" => self.network == "agent",
            _ => false,
        };
        if !valid {
            return Err(invalid("Unsupported action/network combination."));
        }
        if let Some(v) = &self.account {
            text(v, 256)?
        }
        if let Some(v) = &self.user_ref_hash {
            if v.len() != 64 || !v.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid("Invalid user reference hash."));
            }
        }
        encode(self, 65536)?;
        Ok(())
    }
}
pub(crate) fn action(value: Value) -> Result<Action> {
    let a: Action = serde_json::from_value(value).map_err(|_| invalid("Invalid action fields."))?;
    a.validate()?;
    Ok(a)
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Challenge,
    Block,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Review {
    pub ok: bool,
    pub request_id: String,
    pub analysis_status: String,
    pub verdict: Verdict,
    pub risk_score: f64,
    pub environment: String,
    #[serde(flatten)]
    pub details: Map<String, Value>,
}
impl Review {
    pub fn validate(&self, id: &str) -> Result<()> {
        if !self.ok
            || self.request_id != id
            || self.analysis_status != "completed"
            || !self.risk_score.is_finite()
            || !(0.0..=1.0).contains(&self.risk_score)
            || !matches!(self.environment.as_str(), "sandbox" | "production")
        {
            return Err(error(
                "INVALID_RESPONSE",
                "The API did not return a valid matching decision.",
            ));
        }
        Ok(())
    }
    pub fn require_allow(&self) -> Result<()> {
        self.validate(&self.request_id)?;
        if self.verdict != Verdict::Allow {
            return Err(error(
                "DECISION_REQUIRED",
                "Protected action requires another decision.",
            ));
        }
        Ok(())
    }
}
pub fn review_and_execute<T>(
    action: &Action,
    reviewer: impl FnOnce(&Action) -> Result<Review>,
    execute: impl FnOnce(&Action, &Review) -> Result<T>,
    cancel: &Cancellation,
) -> Result<(Review, T)> {
    action.validate()?;
    cancel.check()?;
    let stable = action.clone();
    let review = reviewer(&stable)?;
    review.validate(&stable.request_id)?;
    review.require_allow()?;
    cancel.check()?;
    let authorized = crate::protection::authorized_action(&stable, &review)?;
    let output = execute(&authorized, &review)?;
    Ok((review, output))
}

// Does not implement Debug: API keys must not be included in diagnostic output.
#[derive(Clone)]
pub struct Client {
    api_key: String,
    base_url: String,
    http: HttpClient,
}
impl Client {
    pub fn new(api_key: impl Into<String>) -> Result<Self> {
        Self::with_options(api_key, "https://api.proximus.sh", Duration::from_secs(15))
    }
    pub fn with_options(
        api_key: impl Into<String>,
        base_url: &str,
        timeout: Duration,
    ) -> Result<Self> {
        let api_key = api_key.into();
        text(&api_key, 512)?;
        if !api_key.bytes().all(|c| (33..=126).contains(&c)) {
            return Err(invalid("Invalid API key."));
        }
        let u = Url::parse(base_url).map_err(|_| error("CONFIGURATION", "Invalid API URL."))?;
        let local = matches!(
            u.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        );
        if base_url.chars().any(|c| c.is_whitespace())
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || !(u.scheme() == "https" || u.scheme() == "http" && local)
        {
            return Err(error("CONFIGURATION", "Use HTTPS, or HTTP on loopback."));
        }
        if timeout.is_zero() || timeout > Duration::from_secs(120) {
            return Err(error("CONFIGURATION", "Timeout must be 0-120 seconds."));
        }
        let http = HttpClient::builder()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .timeout(timeout)
            .build()
            .map_err(|_| error("CONFIGURATION", "Unable to create HTTPS client."))?;
        Ok(Self {
            api_key,
            base_url: base_url.trim_end_matches('/').into(),
            http,
        })
    }
    pub fn is_sandbox_key(&self) -> bool {
        self.api_key.starts_with("prox_test_")
    }
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        id: Option<&str>,
        cancel: &Cancellation,
    ) -> Result<Value> {
        if !matches!(method, "GET" | "POST")
            || !path.starts_with("/v1/")
            || path.len() <= 4
            || path.contains("..")
            || !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/_-".contains(&c))
        {
            return Err(invalid("Invalid API request."));
        }
        cancel.check()?;
        let method = if method == "POST" {
            reqwest::Method::POST
        } else {
            reqwest::Method::GET
        };
        let mut request = self
            .http
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.api_key)
            .header("Accept", "application/json")
            .header("X-Proximus-SDK", format!("rust/{VERSION}"));
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(encode(body, 65536)?)
        }
        if let Some(id) = id {
            identifier(id)?;
            request = request.header("Idempotency-Key", id)
        }
        let response = request.send().map_err(|e| {
            if e.is_timeout() {
                error("TIMEOUT", "Request timed out; retry with the same ID.")
            } else {
                error(
                    "NETWORK_ERROR",
                    "Network request failed; retry with the same ID.",
                )
            }
        })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error {
                code: "HTTP_ERROR",
                status: Some(status),
                retry_after: response
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                message: format!("Proximus API returned HTTP {status}."),
            });
        }
        let mut bytes = Vec::new();
        response
            .take(1048577)
            .read_to_end(&mut bytes)
            .map_err(|_| error("NETWORK_ERROR", "Unable to read response."))?;
        cancel.check()?;
        if bytes.len() > 1048576 {
            return Err(error("INVALID_RESPONSE", "API response exceeds 1 MiB."));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| error("INVALID_RESPONSE", "Invalid JSON response."))
    }
    pub fn review(&self, action: &Action, cancel: &Cancellation) -> Result<Review> {
        action.validate()?;
        let body = serde_json::to_value(action).map_err(|_| invalid("Invalid action."))?;
        let value = self.request(
            "POST",
            "/v1/review/action",
            Some(&body),
            Some(&action.request_id),
            cancel,
        )?;
        let review: Review = serde_json::from_value(value)
            .map_err(|_| error("INVALID_RESPONSE", "Invalid review response."))?;
        review.validate(&action.request_id)?;
        Ok(review)
    }
    pub fn get_review(&self, id: &str, cancel: &Cancellation) -> Result<Value> {
        identifier(id)?;
        let result = self.request("GET", &format!("/v1/reviews/{id}"), None, None, cancel)?;
        if result["ok"] != true
            || !result["review"].is_object()
            || result["review"]["request_id"] != id
        {
            return Err(error("INVALID_RESPONSE", "Invalid stored review response."));
        }
        Ok(result["review"].clone())
    }
}

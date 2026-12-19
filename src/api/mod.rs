//! Panel API abstraction and shared models.
//!
//! Mirrors `api/api.go` and `api/apimodel.go` of the Go project.

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

pub mod bunpanel;
pub mod gov2panel;
pub mod pmpanel;
pub mod proxypanel;
pub mod sspanel;
pub mod v2board;
pub mod v2raysocks;

pub const USER_NOT_MODIFIED: &str = "users not modified";
pub const NODE_NOT_MODIFIED: &str = "node not modified";
pub const RULE_NOT_MODIFIED: &str = "rules not modified";

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Sentinel errors used by panels to signal HTTP 304 (not modified).
    #[error("{0}")]
    NotModified(&'static str),
    #[error("{0}")]
    Other(String),
}

impl ApiError {
    pub fn other(msg: impl Into<String>) -> Self {
        ApiError::Other(msg.into())
    }
    pub fn is_not_modified(&self) -> bool {
        matches!(self, ApiError::NotModified(_))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeStatus {
    #[serde(rename = "CPU")]
    pub cpu: f64,
    #[serde(rename = "Mem")]
    pub mem: f64,
    #[serde(rename = "Disk")]
    pub disk: f64,
    #[serde(rename = "Uptime")]
    pub uptime: u64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RealityConfig {
    pub dest: String,
    pub proxy_protocol_ver: u64,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub min_client_ver: String,
    pub max_client_ver: String,
    pub max_time_diff: u64,
    pub short_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NameServerConfig {
    pub address: String,
    pub domains: Vec<String>,
}

/// Node information returned by a panel. Mirrors `api.NodeInfo`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NodeInfo {
    pub accept_proxy_protocol: bool,
    pub authority: String,
    pub node_type: String,
    pub node_id: i64,
    pub port: u32,
    pub speed_limit: u64,
    pub alter_id: u16,
    pub transport_protocol: String,
    pub fake_type: String,
    pub host: String,
    pub path: String,
    pub enable_tls: bool,
    pub enable_sniffing: bool,
    pub route_only: bool,
    pub enable_vless: bool,
    pub vless_flow: String,
    pub cypher_method: String,
    pub server_key: String,
    pub service_name: String,
    pub method: String,
    pub header: Option<Value>,
    pub http_headers: Option<Value>,
    pub headers: HashMap<String, String>,
    pub name_server_config: Vec<NameServerConfig>,
    pub enable_reality: bool,
    pub reality_config: Option<RealityConfig>,
    pub show: bool,
    pub enable_tfo: bool,
    pub dest: String,
    pub proxy_protocol_ver: u64,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub min_client_ver: String,
    pub max_client_ver: String,
    pub max_time_diff: u64,
    pub short_ids: Vec<String>,
    pub xver: u64,
    pub flow: String,
    pub security: String,
    pub key: String,
    pub reject_unknown_sni: bool,
}

/// Raw panel user record plus an internal, keyed kernel alias bound by the controller.
///
/// `email`, `uuid` and `passwd` intentionally remain the real panel values: authentication/account
/// builders need them and existing panel reports keep their original semantics. They are never a
/// kernel label by themselves and must never be formatted into logs/Debug output.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct UserInfo {
    pub uid: i64,
    pub email: String,
    pub uuid: String,
    pub passwd: String,
    pub port: u32,
    pub alter_id: u16,
    pub method: String,
    pub speed_limit: u64,
    pub device_limit: i64,
    /// P1-15: keyed, node-scoped, opaque kernel pseudonym. `None` means the record was not produced
    /// through the controller's authoritative binding pass and is unusable as a kernel identity.
    pub kernel_alias: Option<crate::xray::user::KernelAlias>,
}

impl fmt::Debug for UserInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print raw panel email/UUID/password even if a future caller logs a whole user or a
        // report containing users. The derived alias is safe (64 lowercase hex) and useful for
        // identity diagnostics. Fingerprints that need raw equality hash explicit fields instead.
        f.debug_struct("UserInfo")
            .field("uid", &self.uid)
            .field("email", &"<redacted>")
            .field("uuid", &"<redacted>")
            .field("passwd", &"<redacted>")
            .field("port", &self.port)
            .field("alter_id", &self.alter_id)
            .field("method", &self.method)
            .field("speed_limit", &self.speed_limit)
            .field("device_limit", &self.device_limit)
            .field("kernel_alias", &self.kernel_alias)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct OnlineUser {
    pub uid: i64,
    pub ip: String,
}

/// Outbound traffic report row. Only panels whose existing wire contract includes `Email` consume
/// the field; `Debug` is always redacted because this may hold the panel's raw email credential.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UserTraffic {
    pub uid: i64,
    pub email: String,
    pub upload: i64,
    pub download: i64,
}

impl fmt::Debug for UserTraffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserTraffic")
            .field("uid", &self.uid)
            .field("email", &"<redacted>")
            .field("upload", &self.upload)
            .field("download", &self.download)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientInfo {
    pub api_host: String,
    pub node_id: i64,
    pub key: String,
    pub node_type: String,
}

/// A compiled audit rule. `pattern` keeps the original regex text.
#[derive(Debug, Clone)]
pub struct DetectRule {
    pub id: i32,
    pub pattern: String,
    regex: Regex,
}

impl DetectRule {
    pub fn new(id: i32, pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            id,
            pattern: pattern.to_string(),
            regex: Regex::new(pattern)?,
        })
    }
    pub fn matches(&self, s: &str) -> bool {
        self.regex.is_match(s)
    }
}

impl PartialEq for DetectRule {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.pattern == other.pattern
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DetectResult {
    pub uid: i64,
    pub rule_id: i32,
}

/// The interface implemented by all panel API clients.
#[async_trait]
pub trait Api: Send + Sync {
    async fn get_node_info(&self) -> ApiResult<NodeInfo>;
    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>>;
    async fn report_node_status(&self, status: &NodeStatus) -> ApiResult<()>;
    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()>;
    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()>;
    fn describe(&self) -> ClientInfo;
    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>>;
    async fn report_illegal(&self, results: &[DetectResult]) -> ApiResult<()>;
    fn debug(&self);
}

/// Read a local rule list file (one regex per line), mirrors `readLocalRuleList`.
pub fn read_local_rule_list(path: &str) -> Vec<DetectRule> {
    let mut out = Vec::new();
    if path.is_empty() {
        return out;
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("Error when opening rule list file {}: {}", path, e);
            return out;
        }
    };
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        match DetectRule::new(-1, line) {
            Ok(r) => out.push(r),
            Err(e) => tracing::error!("Invalid regex in rule list {}: {} ({})", path, line, e),
        }
    }
    out
}

/// Shared HTTP plumbing: timeout, retry and ETag helpers.
#[derive(Clone)]
pub struct Http {
    pub client: reqwest::Client,
}

impl Http {
    pub fn new(timeout_secs: u64) -> Self {
        let timeout = if timeout_secs > 0 { timeout_secs } else { 5 };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout))
            .user_agent("XrayR-rs/0.9.7")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    /// Send a request with up to 3 retries on transport errors (like resty's SetRetryCount(3)).
    pub async fn send(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
        let mut last_err = String::new();
        for attempt in 0..4 {
            let req = match builder.try_clone() {
                Some(r) => r,
                None => {
                    return builder
                        .send()
                        .await
                        .map_err(|e| format!("request failed: {}", e));
                }
            };
            match req.send().await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    last_err = safe_transport_error(&e);
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        Err(format!("request failed after retries: {}", last_err))
    }

    /// Send exactly once, with no transport-level retry. Reserved for traffic-report POSTs: a report
    /// may already have been applied by the panel even when the connection fails or times out, so the
    /// transport must not silently replay it. All other API requests keep using `send` above.
    pub async fn send_once(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
        builder.send().await.map_err(|e| format!("request failed: {}", safe_transport_error(&e)))
    }
}

/// Transport failures can contain request URLs (and therefore panel tokens in query strings) or
/// other environment text. API errors may be logged by the controller, so expose only a fixed
/// category and never the underlying Display/Debug text.
fn safe_transport_error(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_redirect() {
        "redirect"
    } else {
        "request"
    };
    format!("transport error ({})", kind)
}

pub fn header_etag(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Update an ETag map entry from a response header. Returns nothing.
pub fn store_etag(etags: &mut HashMap<String, String>, key: &str, resp: &reqwest::Response) {
    store_etag_header(etags, key, header_etag(resp));
}

/// Commit an ETag captured from a response. Validation paths call this only after the whole payload was
/// accepted, so a rejected list can never poison the next conditional request with a 304.
pub fn store_etag_header(etags: &mut HashMap<String, String>, key: &str, tag: Option<String>) {
    if let Some(tag) = tag {
        if !tag.is_empty() && etags.get(key) != Some(&tag) {
            etags.insert(key.to_string(), tag);
        }
    }
}

// --- strict payload validation used by get_user_list (authoritative desired-state input) ---
//
// Generic JSON helpers deliberately stay tolerant (old panels send numbers as strings, and unrelated
// model fields use them). The user-list boundary is different: accepting a damaged item or envelope can
// delete healthy kernel users, so required fields and container types are checked before mapping.

pub(crate) fn list_items<'a>(data: &'a Value, what: &str) -> ApiResult<&'a Vec<Value>> {
    data.as_array()
        .ok_or_else(|| ApiError::other(format!("{}: list must be a JSON array", what)))
}

pub(crate) fn list_item_object<'a>(item: &'a Value, what: &str, index: usize) -> ApiResult<&'a serde_json::Map<String, Value>> {
    item.as_object()
        .ok_or_else(|| ApiError::other(format!("{}[{}]: user item must be a JSON object", what, index)))
}

fn integer_like(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64).map(|f| f as i64)
        }),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn unsigned_like(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0 && *f >= 0.0 && *f <= u64::MAX as f64).map(|f| f as u64)
        }),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn number_like(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

pub(crate) fn required_id(obj: &serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<i64> {
    let v = obj
        .get(field)
        .ok_or_else(|| ApiError::other(format!("{}: missing required '{}' ", what, field)))?;
    integer_like(v)
        .filter(|id| *id > 0)
        .ok_or_else(|| ApiError::other(format!("{}: '{}' must be a positive integer", what, field)))
}

pub(crate) fn required_string<'a>(obj: &'a serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<&'a str> {
    let v = obj
        .get(field)
        .ok_or_else(|| ApiError::other(format!("{}: missing required '{}' ", what, field)))?;
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::other(format!("{}: '{}' must be a non-empty string", what, field)))
}

pub(crate) fn required_object<'a>(obj: &'a serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<&'a serde_json::Map<String, Value>> {
    let v = obj
        .get(field)
        .ok_or_else(|| ApiError::other(format!("{}: missing required object '{}' ", what, field)))?;
    v.as_object()
        .ok_or_else(|| ApiError::other(format!("{}: '{}' must be a JSON object", what, field)))
}

pub(crate) fn optional_string(obj: &serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<Option<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ApiError::other(format!("{}: '{}' must be a string", what, field))),
    }
}

pub(crate) fn optional_i64(obj: &serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<Option<i64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => integer_like(v)
            .map(Some)
            .ok_or_else(|| ApiError::other(format!("{}: '{}' must be an integer", what, field))),
    }
}

pub(crate) fn optional_u64(obj: &serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<Option<u64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => unsigned_like(v)
            .map(Some)
            .ok_or_else(|| ApiError::other(format!("{}: '{}' must be a non-negative integer", what, field))),
    }
}

pub(crate) fn optional_f64(obj: &serde_json::Map<String, Value>, field: &str, what: &str) -> ApiResult<Option<f64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => number_like(v)
            .map(Some)
            .ok_or_else(|| ApiError::other(format!("{}: '{}' must be a finite number", what, field))),
    }
}

pub fn join_url(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

/// Safe replacement for the former 300-character raw response snippet.
///
/// Panel responses can echo user UUIDs, passwords or email credentials. Errors produced here are
/// surfaced by controller/app logs, so only a non-reversible length fact is retained: never raw
/// text, a prefix/suffix, parsed free-form message fields, or a digest that could confirm guesses.
pub fn body_snippet(text: &str) -> String {
    format!("<response body omitted: {} bytes>", text.len())
}

/// Stable non-content category for a serde_json error that may be surfaced in app logs.
///
/// `serde_json::Error` Display/Debug can include the offending string value (for example
/// `invalid type: string "<raw UUID/password>", expected ...`), so API clients must never format
/// its Display/Debug into an ApiError. Classification is enough for diagnostics.
pub fn serde_error_class(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    }
}

/// Parse a float-ish JSON value (some panels return numbers as strings).
pub fn json_u64(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)).unwrap_or(0),
        Value::String(s) => s.trim().parse::<u64>().unwrap_or(0),
        Value::Bool(b) => *b as u64,
        _ => 0,
    }
}

pub fn json_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(b) => *b as i64,
        _ => 0,
    }
}

pub fn json_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

pub fn json_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub fn json_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

// --- serde helpers tolerating panels that encode numbers/strings loosely ---

pub fn de_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(json_str(&v))
}

pub fn de_opt_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Option::<Value>::deserialize(d)?;
    Ok(v.as_ref().map(|x| if x.is_null() { String::new() } else { json_str(x) }))
}

pub fn de_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(json_u64(&v))
}

pub fn de_i64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(json_i64(&v))
}

pub fn de_f64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(json_f64(&v))
}

pub fn de_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(json_bool(&v))
}

/// Panels built on PHP serialize an unset nested object as JSON `null`
/// (e.g. `"networkSettings": null`) or as an empty array (`[]`), because PHP
/// has a single type for lists and maps. `#[serde(default)]` only covers a
/// missing key, so both spellings must be mapped to the type's default to
/// match Go's `encoding/json`, which leaves the destination value untouched.
pub fn de_null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(T::default()),
        Some(Value::Array(a)) if a.is_empty() => Ok(T::default()),
        Some(v) => T::deserialize(v).map_err(serde::de::Error::custom),
    }
}

/// Build the panel client matching a `PanelType` string.
pub fn build_api(panel_type: &str, cfg: crate::config::ApiConfig) -> Result<std::sync::Arc<dyn Api>, String> {
    let api: std::sync::Arc<dyn Api> = match panel_type {
        "SSpanel" => std::sync::Arc::new(sspanel::ApiClient::new(cfg)),
        "NewV2board" | "V2board" | "Xboard" => std::sync::Arc::new(v2board::ApiClient::new(cfg)),
        "PMpanel" => std::sync::Arc::new(pmpanel::ApiClient::new(cfg)),
        "Proxypanel" => std::sync::Arc::new(proxypanel::ApiClient::new(cfg)),
        "V2RaySocks" => std::sync::Arc::new(v2raysocks::ApiClient::new(cfg)),
        "GoV2Panel" => std::sync::Arc::new(gov2panel::ApiClient::new(cfg)),
        "BunPanel" => std::sync::Arc::new(bunpanel::ApiClient::new(cfg)),
        other => {
            return Err(format!(
                "Unsupport panel type: {} (supported: SSpanel, NewV2board, V2board, Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel)",
                other
            ))
        }
    };
    Ok(api)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiConfig;

    #[test]
    fn xboard_panel_type_builds_v2board_client() {
        let cfg = ApiConfig { node_type: "Vless".into(), ..Default::default() };
        let api = build_api("Xboard", cfg).expect("Xboard must be an accepted PanelType");
        assert_eq!(api.describe().node_type, "Vless");
        assert!(build_api("V2board", ApiConfig::default()).is_ok());
        let err = match build_api("NoSuchPanel", ApiConfig::default()) {
            Ok(_) => panic!("unknown panel type must be rejected"),
            Err(e) => e,
        };
        assert!(err.contains("Xboard"));
    }

    #[test]
    fn api_error_material_and_traffic_debug_never_echo_raw_user_credentials() {
        let raw = "{\"users\":[{\"uuid\":\"5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15\",\"passwd\":\"p115-synthetic-passwd\"}]}";
        let summary = body_snippet(raw);
        for forbidden in ["5f0e6a11", "p115-synthetic-passwd", "users", "uuid"] {
            assert!(!summary.contains(forbidden), "safe body summary leaked {forbidden}: {summary}");
        }
        assert!(summary.contains("bytes"));
        let err = ApiError::other(format!("ret {} invalid", summary));
        let rendered = format!("{:?} / {}", err, err);
        assert!(!rendered.contains("5f0e6a11") && !rendered.contains("p115-synthetic-passwd"));
        let traffic = UserTraffic {
            uid: 7001,
            email: "5f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15@v2board.user".into(),
            upload: 11,
            download: 22,
        };
        let rendered = format!("{:?}", traffic);
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("5f0e6a11") && !rendered.contains("v2board.user"));
        assert!(rendered.contains("7001"));
    }

    #[test]
    fn serde_json_error_text_is_never_used_as_api_diagnostic() {
        #[derive(Debug, Deserialize)]
        struct TypedProbe {
            #[allow(dead_code)]
            port: u32,
        }
        // Demonstrates the root cause: serde_json's own Display includes the offending raw string.
        let raw_error = serde_json::from_str::<TypedProbe>(r#"{"port":"p115-synthetic-uuid-or-password"}"#).unwrap_err();
        assert!(raw_error.to_string().contains("p115-synthetic-uuid-or-password"));
        // The API boundary exposes only the fixed category and can never carry that value.
        let safe = format!("unmarshal user list failed: serde_{}", serde_error_class(&raw_error));
        assert_eq!(safe, "unmarshal user list failed: serde_data");
        assert!(!safe.contains("p115-synthetic-uuid-or-password"));
        let syntax = serde_json::from_str::<TypedProbe>("{secret").unwrap_err();
        assert_eq!(serde_error_class(&syntax), "syntax");
        let eof = serde_json::from_str::<TypedProbe>("{\"port\":1").unwrap_err();
        assert_eq!(serde_error_class(&eof), "eof");
    }
}

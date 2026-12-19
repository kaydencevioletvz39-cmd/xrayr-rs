//! GoV2Panel API client. Port of `api/gov2panel/gov2panel.go`.

use super::*;
use crate::config::ApiConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServerConfig {
    #[serde(default, deserialize_with = "de_string")]
    pub port: String,
    #[serde(default, deserialize_with = "de_string")]
    pub scy: String,
    #[serde(default, deserialize_with = "de_string")]
    pub net: String,
    #[serde(rename = "type", default, deserialize_with = "de_string")]
    pub header_type: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_string")]
    pub tls: String,
    #[serde(default, deserialize_with = "de_string")]
    pub sni: String,
    #[serde(default, deserialize_with = "de_string")]
    pub alpn: String,
    #[serde(default, deserialize_with = "de_string")]
    pub encryption: String,
    #[serde(default, deserialize_with = "de_string")]
    pub obfs: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub obfs_settings: ObfsSettings,
    #[serde(default, deserialize_with = "de_string")]
    pub server_key: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub header: Option<Value>,
}

impl ServerConfig {
    pub fn port_u32(&self) -> u32 {
        self.port.trim().parse::<u32>().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ObfsSettings {
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Route {
    #[serde(default, deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub r#match: Vec<String>,
    #[serde(default, deserialize_with = "de_string")]
    pub action: String,
    #[serde(default, deserialize_with = "de_string")]
    pub action_value: String,
}

#[derive(Clone, Deserialize, Default)]
struct User {
    #[serde(default, deserialize_with = "de_i64")]
    id: i64,
    #[serde(default, deserialize_with = "de_string")]
    uuid: String,
    #[serde(default, deserialize_with = "de_i64")]
    speed_limit: i64,
}

pub struct ApiClient {
    http: Http,
    api_host: String,
    node_id: i64,
    key: String,
    node_type: String,
    enable_vless: bool,
    vless_flow: String,
    speed_limit: f64,
    device_limit: i64,
    local_rule_list: Vec<DetectRule>,
    resp: Mutex<Option<ServerConfig>>,
    etags: Mutex<HashMap<String, String>>,
    debug: AtomicBool,
}

impl ApiClient {
    pub fn new(cfg: ApiConfig) -> Self {
        let local_rule_list = read_local_rule_list(&cfg.rule_list_path);
        Self {
            http: Http::new(cfg.timeout),
            api_host: cfg.api_host,
            node_id: cfg.node_id,
            key: cfg.key,
            node_type: cfg.node_type,
            enable_vless: cfg.enable_vless,
            vless_flow: cfg.vless_flow,
            speed_limit: cfg.speed_limit,
            device_limit: cfg.device_limit,
            local_rule_list,
            resp: Mutex::new(None),
            etags: Mutex::new(HashMap::new()),
            debug: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn with_query(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.query(&[
            ("node_id", self.node_id.to_string()),
            ("node_type", self.node_type.to_lowercase()),
            ("token", self.key.clone()),
        ])
    }

    fn get_etag(&self, key: &str) -> String {
        self.etags.lock().unwrap().get(key).cloned().unwrap_or_default()
    }

    fn set_etag_from(&self, key: &str, resp: &reqwest::Response) {
        let mut map = self.etags.lock().unwrap();
        store_etag(&mut map, key, resp);
    }

    async fn parse_response(&self, resp: reqwest::Response, path: &str) -> ApiResult<Value> {
        let status = resp.status();
        let text = resp.text().await.map_err(|_| ApiError::other(format!("request {} failed: response body read failed", self.url(path))))?;
        if status.as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        if status.as_u16() > 399 {
            return Err(ApiError::other(format!("request {} failed: {}", self.url(path), body_snippet(&text))));
        }
        serde_json::from_str::<Value>(&text).map_err(|_| ApiError::other(format!("ret {} invalid", body_snippet(&text))))
    }

    pub fn parse_trojan_node_response(&self, s: &ServerConfig) -> NodeInfo {
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.port_u32(),
            transport_protocol: "tcp".into(),
            enable_tls: true,
            host: s.host.clone(),
            service_name: s.sni.clone(),
            name_server_config: parse_dns_config(s),
            ..Default::default()
        }
    }

    pub fn parse_ss_node_response(&self, s: &ServerConfig) -> NodeInfo {
        let mut header = None;
        if s.obfs == "http" {
            let mut path = "/".to_string();
            let p = &s.obfs_settings.path;
            if !p.is_empty() {
                if p.starts_with('/') {
                    path = p.clone();
                } else {
                    path.push_str(p);
                }
            }
            header = Some(json!({"type": "http", "request": {"path": path}}));
        }
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.port_u32(),
            transport_protocol: "tcp".into(),
            cypher_method: s.encryption.clone(),
            server_key: s.server_key.clone(),
            name_server_config: parse_dns_config(s),
            header,
            ..Default::default()
        }
    }

    pub fn parse_v2ray_node_response(&self, s: &ServerConfig) -> NodeInfo {
        let mut header = None;
        if s.net == "tcp" {
            if let Some(h) = &s.header {
                if !h.is_null() {
                    header = Some(h.clone());
                }
            }
        }
        let enable_tls = s.tls == "tls";
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.port_u32(),
            alter_id: 0,
            transport_protocol: s.net.clone(),
            enable_tls,
            path: s.path.clone(),
            host: s.host.clone(),
            enable_vless: self.enable_vless,
            vless_flow: self.vless_flow.clone(),
            service_name: s.sni.clone(),
            header,
            name_server_config: parse_dns_config(s),
            ..Default::default()
        }
    }
}

fn parse_dns_config(s: &ServerConfig) -> Vec<NameServerConfig> {
    s.routes
        .iter()
        .filter(|r| r.action == "dns")
        .map(|r| NameServerConfig {
            address: r.action_value.clone(),
            domains: r.r#match.clone(),
        })
        .collect()
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let path = "/api/server/config";
        let etag = self.get_etag("node");
        let rb = self.with_query(self.http.client.get(self.url(path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        self.set_etag_from("node", &resp);
        let value = self.parse_response(resp, path).await?;
        let server: ServerConfig = serde_json::from_value(value)
            .map_err(|e| ApiError::other(format!("parse node config failed: serde_{}", serde_error_class(&e))))?;
        if server.port_u32() == 0 {
            return Err(ApiError::other("server port must > 0"));
        }
        *self.resp.lock().unwrap() = Some(server.clone());
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => Ok(self.parse_v2ray_node_response(&server)),
            "Trojan" => Ok(self.parse_trojan_node_response(&server)),
            "Shadowsocks" => Ok(self.parse_ss_node_response(&server)),
            other => Err(ApiError::other(format!("unsupported node type: {}", other))),
        }
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        match self.node_type.as_str() {
            "V2ray" | "Trojan" | "Shadowsocks" | "Vmess" | "Vless" => {}
            other => return Err(ApiError::other(format!("unsupported node type: {}", other))),
        }
        let path = "/api/server/user";
        let etag = self.get_etag("users");
        let rb = self.with_query(self.http.client.get(self.url(path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(USER_NOT_MODIFIED));
        }
        // Validate the whole authoritative list before committing its ETag.
        let response_etag = header_etag(&resp);
        let value = self.parse_response(resp, path).await?;
        let root = value
            .as_object()
            .ok_or_else(|| ApiError::other("unmarshal users failed: response must be a JSON object"))?;
        let raw_users = match root.get("users") {
            Some(Value::Array(items)) => items,
            Some(_) => return Err(ApiError::other("unmarshal users failed: 'users' must be an array")),
            None => return Err(ApiError::other("unmarshal users failed: missing 'users' array")),
        };
        // Keep the existing conservative rejection of an empty/missing GoV2Panel list.
        if raw_users.is_empty() {
            return Err(ApiError::other("users is null"));
        }
        let mut users: Vec<User> = Vec::with_capacity(raw_users.len());
        for (idx, item) in raw_users.iter().enumerate() {
            let what = format!("gov2panel users[{}]", idx);
            let obj = list_item_object(item, "gov2panel users", idx)?;
            let _ = required_id(obj, "id", &what)?;
            let _ = required_string(obj, "uuid", &what)?;
            if let Some(speed) = optional_i64(obj, "speed_limit", &what)? {
                if speed < 0 {
                    return Err(ApiError::other(format!("{}: 'speed_limit' must not be negative", what)));
                }
            }
            let u: User = serde_json::from_value(item.clone())
                .map_err(|e| ApiError::other(format!("unmarshal users failed at {}: serde_{}", what, serde_error_class(&e))))?;
            users.push(u);
        }
        let mut out = Vec::with_capacity(users.len());
        for u in &users {
            let speed_limit = if self.speed_limit > 0.0 {
                ((self.speed_limit * 1000000.0) / 8.0) as u64
            } else {
                ((u.speed_limit as f64 * 1000000.0) / 8.0) as u64
            };
            let mut info = UserInfo {
                uid: u.id,
                uuid: u.uuid.clone(),
                speed_limit,
                device_limit: self.device_limit,
                email: format!("{}@gov2panel.user", u.uuid),
                ..Default::default()
            };
            if self.node_type == "Shadowsocks" {
                info.passwd = u.uuid.clone();
            }
            out.push(info);
        }
        store_etag_header(&mut self.etags.lock().unwrap(), "users", response_etag);
        Ok(out)
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let path = "/api/server/push";
        // Go marshals api.UserTraffic directly (no json tags) => field names as-is.
        let body: Vec<Value> = traffic
            .iter()
            .map(|t| json!({"UID": t.uid, "Email": t.email, "Upload": t.upload, "Download": t.download}))
            .collect();
        let rb = self.with_query(self.http.client.post(self.url(path))).json(&body);
        let resp = self.http.send_once(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        let routes = self.resp.lock().unwrap().as_ref().map(|s| s.routes.clone()).unwrap_or_default();
        let mut rule_list = self.local_rule_list.clone();
        for (i, r) in routes.iter().enumerate() {
            if r.action == "block" {
                let pattern = r.r#match.join("|");
                match DetectRule::new(i as i32, &pattern) {
                    Ok(rule) => rule_list.push(rule),
                    Err(e) => tracing::error!("Invalid route regex '{}': {}", pattern, e),
                }
            }
        }
        Ok(rule_list)
    }

    async fn report_node_status(&self, _status: &NodeStatus) -> ApiResult<()> {
        Ok(())
    }

    async fn report_node_online_users(&self, _online: &[OnlineUser]) -> ApiResult<()> {
        Ok(())
    }

    async fn report_illegal(&self, _results: &[DetectResult]) -> ApiResult<()> {
        Ok(())
    }

    fn describe(&self) -> ClientInfo {
        ClientInfo {
            api_host: self.api_host.clone(),
            node_id: self.node_id,
            key: self.key.clone(),
            node_type: self.node_type.clone(),
        }
    }

    fn debug(&self) {
        self.debug.store(true, Ordering::Relaxed);
    }
}

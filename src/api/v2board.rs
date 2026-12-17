//! V2board / NewV2board / Xboard API client. Port of `api/newV2board/v2board.go`.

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
    pub server_port: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub base_config: BaseConfig,
    #[serde(default, deserialize_with = "de_null_default")]
    pub routes: Vec<Route>,
    // shadowsocks
    #[serde(default, deserialize_with = "de_string")]
    pub cipher: String,
    #[serde(default, deserialize_with = "de_string")]
    pub obfs: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub obfs_settings: ObfsSettings,
    #[serde(default, deserialize_with = "de_string")]
    pub server_key: String,
    // v2ray
    #[serde(default, deserialize_with = "de_string")]
    pub network: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub network_settings: NetworkSettings,
    #[serde(default, rename = "networkSettings", deserialize_with = "de_null_default")]
    pub network_settings_camel: NetworkSettingsCamel,
    #[serde(default, deserialize_with = "de_string")]
    pub flow: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tls_settings: TlsSettings,
    #[serde(default, deserialize_with = "de_i64")]
    pub tls: i64,
    // trojan
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
    #[serde(default, deserialize_with = "de_string")]
    pub server_name: String,
}

impl ServerConfig {
    pub fn port(&self) -> u32 {
        self.server_port.trim().parse::<u32>().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BaseConfig {
    #[serde(default, deserialize_with = "de_i64")]
    pub push_interval: i64,
    #[serde(default, deserialize_with = "de_i64")]
    pub pull_interval: i64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ObfsSettings {
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NetworkSettings {
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
    #[serde(default)]
    pub headers: Option<Value>,
    /// V2board and Xboard write `serviceName`; a few forks write `service_name`.
    #[serde(default, rename = "serviceName", alias = "service_name", deserialize_with = "de_opt_string")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub header: Option<Value>,
    /// Xboard lets a node accept the HAProxy PROXY protocol per node.
    #[serde(default, rename = "acceptProxyProtocol", alias = "accept_proxy_protocol")]
    pub accept_proxy_protocol: bool,
}

impl NetworkSettings {
    /// True when the panel sent no transport details at all, so the payload of the
    /// other key spelling (`networkSettings` vs `network_settings`) can be used.
    pub fn is_blank(&self) -> bool {
        self.path.is_empty()
            && self.host.is_empty()
            && self.headers.as_ref().map_or(true, |v| v.is_null())
            && self.header.as_ref().map_or(true, |v| v.is_null())
            && self.service_name.as_deref().map_or(true, str::is_empty)
            && !self.accept_proxy_protocol
    }
}

/// `networkSettings` (camelCase) and `network_settings` (snake_case) carry the same
/// payload; the alias documents which key each field was deserialized from.
pub type NetworkSettingsCamel = NetworkSettings;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TlsSettings {
    #[serde(default, deserialize_with = "de_string")]
    pub server_port: String,
    #[serde(default, deserialize_with = "de_string")]
    pub dest: String,
    #[serde(default, rename = "xver", deserialize_with = "de_u64")]
    pub xver: u64,
    #[serde(default, rename = "server_name", deserialize_with = "de_string")]
    pub server_name: String,
    #[serde(default, rename = "private_key", deserialize_with = "de_string")]
    pub private_key: String,
    #[serde(default, rename = "short_id", deserialize_with = "de_string")]
    pub short_id: String,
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

#[derive(Debug, Clone, Deserialize, Default)]
struct User {
    #[serde(default, deserialize_with = "de_i64")]
    id: i64,
    #[serde(default, deserialize_with = "de_string")]
    uuid: String,
    #[serde(default, deserialize_with = "de_i64")]
    speed_limit: i64,
    /// Xboard sends a per-user device limit; 0 (or absent) means "use the node default".
    #[serde(default, deserialize_with = "de_i64")]
    device_limit: i64,
}

pub struct ApiClient {
    http: Http,
    api_host: String,
    node_id: i64,
    key: String,
    node_type: String,
    enable_vless: bool,
    speed_limit: f64,
    device_limit: i64,
    local_rule_list: Vec<DetectRule>,
    resp: Mutex<Option<ServerConfig>>,
    etags: Mutex<HashMap<String, String>>,
    debug: AtomicBool,
    /// Xboard (not V2board) serves the v2 node report endpoint, which is the
    /// only stock panel channel able to carry user-sync health. Opt-in via
    /// ApiConfig.ReportSyncHealth so existing Xboard deployments see exactly
    /// the same HTTP traffic until the operator enables it.
    report_xboard_v2: bool,
    /// Set after the panel answered 404/405 for the v2 report endpoint so an
    /// older Xboard is not re-probed on every tick.
    v2_report_unsupported: AtomicBool,
}

impl ApiClient {
    pub fn new(cfg: ApiConfig) -> Self {
        Self::with_panel_kind(cfg, false)
    }

    /// Xboard keeps using the same UniProxy client for config/user/push, but
    /// additionally supports the v2 `POST /api/v2/server/report` endpoint.
    pub fn new_xboard(cfg: ApiConfig) -> Self {
        let enabled = cfg.report_sync_health;
        Self::with_panel_kind(cfg, enabled)
    }

    fn with_panel_kind(cfg: ApiConfig, report_xboard_v2: bool) -> Self {
        let local_rule_list = read_local_rule_list(&cfg.rule_list_path);
        Self {
            http: Http::new(cfg.timeout),
            api_host: cfg.api_host,
            node_id: cfg.node_id,
            key: cfg.key,
            node_type: cfg.node_type,
            enable_vless: cfg.enable_vless,
            speed_limit: cfg.speed_limit,
            device_limit: cfg.device_limit,
            local_rule_list,
            resp: Mutex::new(None),
            etags: Mutex::new(HashMap::new()),
            debug: AtomicBool::new(false),
            report_xboard_v2,
            v2_report_unsupported: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn with_query(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let node_type = if self.node_type == "V2ray" && self.enable_vless {
            "vless".to_string()
        } else {
            self.node_type.to_lowercase()
        };
        rb.query(&[
            ("node_id", self.node_id.to_string()),
            ("node_type", node_type),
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
        let text = resp.text().await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if status.as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        if status.as_u16() > 399 {
            return Err(ApiError::other(format!("request {} failed: {}", self.url(path), body_snippet(&text))));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|_| ApiError::other(format!("ret {} invalid", body_snippet(&text))))
    }

    pub fn parse_trojan_node_response(&self, s: &ServerConfig) -> NodeInfo {
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.port(),
            transport_protocol: "tcp".into(),
            enable_tls: true,
            host: s.host.clone(),
            service_name: s.server_name.clone(),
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
            port: s.port(),
            transport_protocol: "tcp".into(),
            cypher_method: s.cipher.clone(),
            server_key: s.server_key.clone(),
            name_server_config: parse_dns_config(s),
            header,
            ..Default::default()
        }
    }

    pub fn parse_v2ray_node_response(&self, s: &ServerConfig) -> NodeInfo {
        let tls = &s.tls_settings;
        let dest = if !tls.dest.is_empty() { tls.dest.clone() } else { tls.server_name.clone() };
        // Xboard's REALITY settings leave `server_port` null; Xray needs an explicit port.
        let reality_port = if tls.server_port.is_empty() { "443".to_string() } else { tls.server_port.clone() };
        let xver = tls.xver;
        let reality_config = RealityConfig {
            dest: format!("{}:{}", dest, reality_port),
            proxy_protocol_ver: xver,
            server_names: vec![tls.server_name.clone()],
            private_key: tls.private_key.clone(),
            min_client_ver: String::new(),
            max_client_ver: String::new(),
            max_time_diff: 0,
            short_ids: vec![tls.short_id.clone()],
        };

        // V2board >= 1.7 moves VLESS transport settings to snake_case `network_settings`,
        // while V2board VMess and Xboard keep camelCase `networkSettings` for every
        // protocol. Read whichever spelling actually carries data.
        let snake = &s.network_settings;
        let camel = &s.network_settings_camel;
        let ns = if self.enable_vless {
            if !snake.is_blank() { snake } else { camel }
        } else if !camel.is_blank() {
            camel
        } else {
            snake
        };

        // Xboard leaves `network` null when no transport was picked; its own node
        // backend falls back to raw TCP.
        let network = if s.network.is_empty() { "tcp" } else { s.network.as_str() };

        let mut host = String::new();
        let mut header = None;
        match network {
            "ws" => {
                if let Some(h) = &ns.headers {
                    host = h.get("Host").map(json_str).unwrap_or_default();
                }
                // Xboard lets a top-level `host` override the Host header.
                if !ns.host.is_empty() {
                    host = ns.host.clone();
                }
            }
            "tcp" => {
                if let Some(h) = &ns.header {
                    header = Some(h.clone());
                }
            }
            "h2" | "http" => {
                host = ns.host.clone();
                if host.is_empty() {
                    if let Some(h) = &ns.headers {
                        host = h.get("Host").map(json_str).unwrap_or_default();
                    }
                }
            }
            "httpupgrade" | "splithttp" | "xhttp" => {
                if let Some(h) = &ns.headers {
                    host = h.get("Host").map(json_str).unwrap_or_default();
                }
                if !ns.host.is_empty() {
                    host = ns.host.clone();
                }
            }
            _ => {}
        }

        let (enable_tls, enable_reality) = match s.tls {
            0 => (false, false),
            1 => (true, false),
            _ => (true, true),
        };

        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.port(),
            alter_id: 0,
            transport_protocol: network.to_string(),
            enable_tls,
            path: ns.path.clone(),
            host,
            enable_vless: self.enable_vless,
            vless_flow: s.flow.clone(),
            service_name: ns.service_name.clone().unwrap_or_default(),
            header,
            accept_proxy_protocol: ns.accept_proxy_protocol,
            enable_reality,
            reality_config: Some(reality_config),
            name_server_config: parse_dns_config(s),
            ..Default::default()
        }
    }
}

fn parse_dns_config(s: &ServerConfig) -> Vec<NameServerConfig> {
    let mut out = Vec::new();
    for r in &s.routes {
        if r.action == "dns" {
            out.push(NameServerConfig {
                address: r.action_value.clone(),
                domains: r.r#match.clone(),
            });
        }
    }
    out
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let path = "/api/v1/server/UniProxy/config";
        let etag = self.get_etag("node");
        let rb = self.with_query(self.http.client.get(self.url(path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        self.set_etag_from("node", &resp);
        let value = self.parse_response(resp, path).await?;
        let server: ServerConfig = serde_json::from_value(value)
            .map_err(|e| ApiError::other(format!("parse node config failed: {}", e)))?;
        if server.port() == 0 {
            return Err(ApiError::other("server port must > 0"));
        }
        *self.resp.lock().unwrap() = Some(server.clone());
        let node = match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => self.parse_v2ray_node_response(&server),
            "Trojan" => self.parse_trojan_node_response(&server),
            "Shadowsocks" => self.parse_ss_node_response(&server),
            other => return Err(ApiError::other(format!("unsupported node type: {}", other))),
        };
        Ok(node)
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        match self.node_type.as_str() {
            "V2ray" | "Trojan" | "Shadowsocks" | "Vmess" | "Vless" => {}
            other => return Err(ApiError::other(format!("unsupported node type: {}", other))),
        }
        let path = "/api/v1/server/UniProxy/user";
        let etag = self.get_etag("users");
        let rb = self.with_query(self.http.client.get(self.url(path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(USER_NOT_MODIFIED));
        }
        self.set_etag_from("users", &resp);
        let value = self.parse_response(resp, path).await?;
        let users: Vec<User> = value
            .get("users")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| ApiError::other(format!("unmarshal users failed: {}", e)))?
            .unwrap_or_default();
        if users.is_empty() {
            return Err(ApiError::other("users is null"));
        }
        let mut out = Vec::with_capacity(users.len());
        for u in users {
            out.push(self.user_info(&u));
        }
        Ok(out)
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let path = "/api/v1/server/UniProxy/push";
        let mut data = serde_json::Map::new();
        for t in traffic {
            data.insert(t.uid.to_string(), json!([t.upload, t.download]));
        }
        let rb = self.with_query(self.http.client.post(self.url(path))).json(&Value::Object(data));
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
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

    /// User-sync aware status report.
    ///
    /// * Plain V2board / NewV2board: unchanged (no status endpoint exists).
    /// * Xboard: `POST /api/v2/server/report` with a `status` object (cpu,
    ///   mem, swap, disk) plus `metrics.kernel_status`. `kernel_status` is the
    ///   stock Xboard knob for node health, so a degraded user table makes the
    ///   node visibly unhealthy in the panel even without a panel patch.
    ///   `metrics.node_sync` carries the typed breakdown
    ///   ([`UserSyncHealth`]); newer/patched Xboard versions persist it,
    ///   stock versions ignore unknown metric keys. Only counts, uids and
    ///   error classes are sent - never credentials or raw kernel errors.
    ///   If the endpoint is absent (older Xboard -> 404/405) it is disabled
    ///   for this process and the local status file remains the record.
    async fn report_node_status_with_sync(
        &self,
        status: &NodeStatus,
        sync: &UserSyncHealth,
    ) -> ApiResult<()> {
        if !self.report_xboard_v2 || self.v2_report_unsupported.load(Ordering::Relaxed) {
            return self.report_node_status(status).await;
        }
        let path = "/api/v2/server/report";
        let body = build_v2_report_body(status, sync);
        let rb = self
            .http
            .client
            .post(self.url(path))
            .query(&[
                ("node_id", self.node_id.to_string()),
                ("token", self.key.clone()),
            ])
            .json(&body);
        let resp = match self.http.send(rb).await {
            Ok(r) => r,
            Err(e) => return Err(ApiError::other(format!("report v2 failed: {}", e))),
        };
        let code = resp.status().as_u16();
        if code == 404 || code == 405 {
            if !self.v2_report_unsupported.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "Xboard v2 report endpoint {} returned {}; user-sync health will only be written to the local status file",
                    self.url(path),
                    code
                );
            }
            return Ok(());
        }
        let value = self.parse_response(resp, path).await?;
        // Stock Xboard answers {"data": true}; accept any 2xx JSON without an
        // explicit error envelope.
        if let Some(ok) = value.get("data").and_then(|v| v.as_bool()) {
            if !ok {
                return Err(ApiError::other(format!("report v2 rejected: {}", body_snippet(&value.to_string()))));
            }
        }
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

impl ApiClient {
    /// Map one panel user record onto the runtime user model.
    fn user_info(&self, u: &User) -> UserInfo {
        let speed_limit = if self.speed_limit > 0.0 {
            ((self.speed_limit * 1000000.0) / 8.0) as u64
        } else {
            ((u.speed_limit as f64 * 1000000.0) / 8.0) as u64
        };
        let mut info = UserInfo {
            uid: u.id,
            uuid: u.uuid.clone(),
            speed_limit,
            // Node config wins when set; otherwise honour the panel's per-user value (Xboard).
            device_limit: if self.device_limit > 0 { self.device_limit } else { u.device_limit },
            email: format!("{}@v2board.user", u.uuid),
            ..Default::default()
        };
        if self.node_type == "Shadowsocks" {
            info.passwd = u.uuid.clone();
        }
        info
    }
}

/// Payload of Xboard's v2 node report, limited to what this client can
/// truthfully supply: resource status and user-sync health.
///
/// `metrics.kernel_status` is set to the user-table health because that is
/// the only stock Xboard field surfaced as node health; the kernel process
/// itself is running (otherwise no report could be sent). The precise
/// breakdown travels in `metrics.node_sync`.
fn build_v2_report_body(status: &NodeStatus, sync: &UserSyncHealth) -> Value {
    let cpu = status.cpu.clamp(0.0, 100.0);
    json!({
        "status": {
            "cpu": cpu,
            "mem": {"total": status.mem_total, "used": status.mem_used},
            "swap": {"total": status.swap_total, "used": status.swap_used},
            "disk": {"total": status.disk_total, "used": status.disk_used},
        },
        "metrics": {
            "uptime": status.uptime,
            "kernel_status": sync.ok,
            "node_sync": sync,
        }
    })
}

// Keep the unused helper referenced for forks with `networkSettings` snake_case service_name.
#[allow(dead_code)]
fn _touch(_: &NetworkSettingsCamel) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn cfg(enable_vless: bool) -> ApiConfig {
        ApiConfig {
            api_host: "http://127.0.0.1:667".into(),
            node_id: 7,
            key: "token".into(),
            node_type: "V2ray".into(),
            enable_vless,
            vless_flow: "xtls-rprx-vision".into(),
            ..Default::default()
        }
    }

    #[test]
    fn parse_v2ray_ws_tls() {
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "server_port": 443,
            "network": "ws",
            "networkSettings": {"path": "/ws", "headers": {"Host": "cdn.example.com"}},
            "tls": 1,
            "routes": [{"id": 1, "match": ["example.com"], "action": "block", "action_value": ""},
                       {"id": 2, "match": ["geosite:cn"], "action": "dns", "action_value": "223.5.5.5"}]
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.port, 443);
        assert_eq!(n.transport_protocol, "ws");
        assert_eq!(n.path, "/ws");
        assert_eq!(n.host, "cdn.example.com");
        assert!(n.enable_tls);
        assert!(!n.enable_reality);
        assert_eq!(n.name_server_config.len(), 1);
        assert_eq!(n.name_server_config[0].address, "223.5.5.5");
        *c.resp.lock().unwrap() = Some(s.clone());
        let rules = futures_lite_block_on(c.get_node_rule()).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "example.com");
    }

    #[test]
    fn parse_vless_reality() {
        let c = ApiClient::new(cfg(true));
        let s: ServerConfig = serde_json::from_value(json!({
            "server_port": "8443",
            "network": "tcp",
            "network_settings": {"path": "", "host": ""},
            "flow": "xtls-rprx-vision",
            "tls": 2,
            "tls_settings": {"server_port": "443", "dest": "www.amazon.com", "xver": 0, "server_name": "www.amazon.com", "private_key": "PRIV", "short_id": "abcd"}
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.port, 8443);
        assert!(n.enable_vless);
        assert!(n.enable_tls);
        assert!(n.enable_reality);
        let r = n.reality_config.unwrap();
        assert_eq!(r.dest, "www.amazon.com:443");
        assert_eq!(r.server_names, vec!["www.amazon.com"]);
        assert_eq!(r.short_ids, vec!["abcd"]);
        assert_eq!(n.vless_flow, "xtls-rprx-vision");
    }

    #[test]
    fn parse_node_config_tolerates_null_sections() {
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "server_port": 443,
            "network": "ws",
            "network_settings": null,
            "networkSettings": null,
            "tls": 1,
            "tls_settings": null,
            "obfs_settings": null,
            "base_config": null,
            "routes": null
        }))
        .unwrap();
        assert_eq!(s.port(), 443);
        assert_eq!(s.network_settings.path, "");
        assert_eq!(s.network_settings_camel.path, "");
        assert!(s.routes.is_empty());
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.port, 443);
        assert_eq!(n.transport_protocol, "ws");
        assert_eq!(n.path, "");
        assert!(n.enable_tls);
        assert!(!n.enable_reality);
        assert!(n.name_server_config.is_empty());
    }

    #[test]
    fn parse_node_config_tolerates_php_empty_arrays() {
        // PHP encodes an empty map as `[]`, which serde rejects for struct fields.
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "server_port": 443,
            "network": "tcp",
            "network_settings": [],
            "networkSettings": [],
            "tls": 0,
            "tls_settings": [],
            "obfs_settings": [],
            "base_config": [],
            "routes": []
        }))
        .unwrap();
        assert!(s.tls_settings.server_name.is_empty());
        assert!(s.network_settings.is_blank());
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.transport_protocol, "tcp");
        assert!(!n.enable_tls);
        assert!(n.name_server_config.is_empty());
    }

    #[test]
    fn xboard_vless_reads_camel_network_settings() {
        // Xboard always sends `networkSettings` (camelCase), even for VLESS, while the
        // V2board >= 1.7 path reads `network_settings` when EnableVless is set.
        let c = ApiClient::new(cfg(true));
        let s: ServerConfig = serde_json::from_value(json!({
            "protocol": "vless",
            "listen_ip": "0.0.0.0",
            "server_port": 8443,
            "network": "ws",
            "networkSettings": {"path": "/xboard", "headers": {"Host": "cdn.example.com"}},
            "tls": 1,
            "tls_settings": {
                "server_name": "cdn.example.com",
                "allow_insecure": false,
                "ech": {"enabled": false, "config": null, "query_server_name": null, "key": null}
            },
            "flow": null,
            "decryption": null,
            "multiplex": null,
            "base_config": {"push_interval": 60, "pull_interval": 60}
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.transport_protocol, "ws");
        assert_eq!(n.path, "/xboard");
        assert_eq!(n.host, "cdn.example.com");
        assert!(n.enable_vless);
        assert!(n.enable_tls);
        assert!(!n.enable_reality);
    }

    #[test]
    fn xboard_grpc_service_name_and_ws_host_override() {
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "server_port": "443",
            "network": "grpc",
            "networkSettings": {"serviceName": "grpc-svc"},
            "tls": 1,
            "tls_settings": {"server_name": "example.com"}
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.service_name, "grpc-svc");
        assert_eq!(n.transport_protocol, "grpc");

        // Some forks spell it `service_name`.
        let s2: ServerConfig = serde_json::from_value(json!({
            "server_port": 443,
            "network": "grpc",
            "networkSettings": {"service_name": "snake-svc"},
            "tls": 1
        }))
        .unwrap();
        assert_eq!(c.parse_v2ray_node_response(&s2).service_name, "snake-svc");

        // Xboard allows a top-level `host` in networkSettings that overrides headers.Host.
        let s3: ServerConfig = serde_json::from_value(json!({
            "server_port": 443,
            "network": "ws",
            "networkSettings": {
                "path": "/ws",
                "headers": {"Host": "header.example.com"},
                "host": "override.example.com"
            },
            "tls": 1
        }))
        .unwrap();
        let n3 = c.parse_v2ray_node_response(&s3);
        assert_eq!(n3.path, "/ws");
        assert_eq!(n3.host, "override.example.com");
    }

    #[test]
    fn xboard_reality_settings_without_dest_or_xver() {
        // Xboard reality_settings: {server_name, server_port, public_key, private_key, short_id, allow_insecure}
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "protocol": "vless",
            "server_port": 443,
            "network": "tcp",
            "networkSettings": null,
            "tls": 2,
            "flow": "xtls-rprx-vision",
            "tls_settings": {
                "server_name": "www.example.com",
                "server_port": null,
                "public_key": "PUB",
                "private_key": "PRIV",
                "short_id": "abcd",
                "allow_insecure": false
            }
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert!(n.enable_reality);
        assert_eq!(n.vless_flow, "xtls-rprx-vision");
        let r = n.reality_config.unwrap();
        assert_eq!(r.dest, "www.example.com:443");
        assert_eq!(r.server_names, vec!["www.example.com"]);
        assert_eq!(r.private_key, "PRIV");
        assert_eq!(r.short_ids, vec!["abcd"]);
        assert_eq!(r.proxy_protocol_ver, 0);
    }

    #[test]
    fn xboard_null_network_and_proxy_protocol() {
        let c = ApiClient::new(cfg(false));
        let s: ServerConfig = serde_json::from_value(json!({
            "protocol": "vmess",
            "server_port": 443,
            "network": null,
            "networkSettings": {"acceptProxyProtocol": true},
            "tls": 0
        }))
        .unwrap();
        let n = c.parse_v2ray_node_response(&s);
        assert_eq!(n.transport_protocol, "tcp");
        assert!(n.accept_proxy_protocol);
    }

    #[test]
    fn xboard_user_device_limit() {
        let c = ApiClient::new(cfg(false));
        let u: User = serde_json::from_value(
            json!({"id": 5, "uuid": "u-5", "speed_limit": 0, "device_limit": 3}),
        )
        .unwrap();
        let info = c.user_info(&u);
        assert_eq!(info.uid, 5);
        assert_eq!(info.uuid, "u-5");
        assert_eq!(info.device_limit, 3);
        assert_eq!(info.email, "u-5@v2board.user");

        // An explicit node DeviceLimit still wins.
        let mut c2 = ApiClient::new(cfg(false));
        c2.device_limit = 7;
        assert_eq!(c2.user_info(&u).device_limit, 7);

        // Missing device_limit (older V2board) keeps the node default of 0.
        let u0: User = serde_json::from_value(
            json!({"id": 6, "uuid": "u-6", "speed_limit": 10}),
        )
        .unwrap();
        assert_eq!(c.user_info(&u0).device_limit, 0);
        assert_eq!(c.user_info(&u0).speed_limit, 10 * 1_000_000 / 8);
    }

    // tiny executor for async calls in sync tests
    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    fn sync_health(pending: usize) -> UserSyncHealth {
        UserSyncHealth {
            ok: pending == 0,
            desired: 2,
            applied: 2 - pending,
            pending,
            pending_adds: pending,
            permanent_failures: if pending > 0 { 1 } else { 0 },
            oldest_failure_at: if pending > 0 { 100 } else { 0 },
            updated_at: 200,
            pending_users: if pending > 0 {
                vec![PendingUserHealth {
                    uid: 7,
                    action: "add".into(),
                    attempts: 3,
                    permanent: true,
                    error_kind: "invalid_argument".into(),
                    since: 100,
                    next_retry_at: 140,
                }]
            } else {
                Vec::new()
            },
            ..Default::default()
        }
    }

    fn sample_status() -> NodeStatus {
        NodeStatus {
            cpu: 12.5,
            mem: 50.0,
            disk: 25.0,
            uptime: 3600,
            mem_total: 1000,
            mem_used: 500,
            swap_total: 200,
            swap_used: 20,
            disk_total: 4000,
            disk_used: 1000,
            user_sync: None,
        }
    }

    #[test]
    fn v2_report_body_carries_typed_sync_without_secrets() {
        let body = build_v2_report_body(&sample_status(), &sync_health(1));
        assert_eq!(body["status"]["cpu"], 12.5);
        assert_eq!(body["status"]["mem"]["total"], 1000);
        assert_eq!(body["status"]["mem"]["used"], 500);
        assert_eq!(body["status"]["swap"]["used"], 20);
        assert_eq!(body["status"]["disk"]["total"], 4000);
        assert_eq!(body["metrics"]["kernel_status"], false);
        assert_eq!(body["metrics"]["uptime"], 3600);
        let sync = &body["metrics"]["node_sync"];
        assert_eq!(sync["ok"], false);
        assert_eq!(sync["pending_adds"], 1);
        assert_eq!(sync["pending_users"][0]["uid"], 7);
        assert_eq!(sync["pending_users"][0]["action"], "add");
        assert_eq!(sync["pending_users"][0]["error_kind"], "invalid_argument");
        // Healthy table reports kernel_status=true; no raw credential fields.
        let ok_body = build_v2_report_body(&sample_status(), &sync_health(0));
        assert_eq!(ok_body["metrics"]["kernel_status"], true);
        let text = format!("{}{}", body, ok_body);
        for forbidden in ["password", "passwd", "uuid", "secret", "email", "alice"] {
            assert!(!text.to_ascii_lowercase().contains(forbidden), "payload leaked {forbidden}: {text}");
        }
    }

    /// Tiny HTTP panel mock: answers every request with `(status, body)` and
    /// records method/path/query/body of each request.
    fn spawn_panel(status: u16, response_body: &'static str) -> (u16, Arc<Mutex<Vec<(String, String, String)>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let log: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = log.clone();
        std::thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        use std::io::{Read, Write};
                        stream.set_nonblocking(false).unwrap();
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let header_end = loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break None,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break Some(p);
                                    }
                                }
                                Err(_) => break None,
                            }
                        };
                        let Some(header_end) = header_end else { continue };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut cl = 0usize;
                        for l in head.lines().skip(1) {
                            if let Some((k, v)) = l.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    cl = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        while buf.len() < header_end + 4 + cl {
                            match stream.read(&mut tmp) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let req_line = head.lines().next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("").to_string();
                        let body = String::from_utf8_lossy(&buf[header_end + 4..buf.len().min(header_end + 4 + cl)]).to_string();
                        log_clone.lock().unwrap().push((method, path, body));
                        let reason = if status == 200 { "OK" } else { "Not Found" };
                        let resp = format!(
                            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            status, reason, response_body.len(), response_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, log)
    }

    fn api_cfg(port: u16, report_sync_health: bool) -> ApiConfig {
        ApiConfig {
            api_host: format!("http://127.0.0.1:{}", port),
            node_id: 7,
            key: "secret-token".into(),
            node_type: "Shadowsocks".into(),
            report_sync_health,
            ..Default::default()
        }
    }

    #[test]
    fn sync_health_is_pushed_only_when_xboard_opt_in_is_enabled() {
        let (port, log) = spawn_panel(200, r#"{"data":true}"#);
        let health = sync_health(1);

        // Xboard + opt-in: POST /api/v2/server/report with node_id/token.
        futures_lite_block_on(async {
            let client = ApiClient::new_xboard(api_cfg(port, true));
            client
                .report_node_status_with_sync(&sample_status(), &health)
                .await
                .unwrap();
        });
        {
            let entries = log.lock().unwrap();
            assert_eq!(entries.len(), 1, "{:?}", *entries);
            let (method, path, body) = &entries[0];
            assert_eq!(method, "POST");
            assert!(path.starts_with("/api/v2/server/report?"), "{}", path);
            assert!(path.contains("node_id=7"), "{}", path);
            assert!(path.contains("token=secret-token"), "{}", path);
            let json: Value = serde_json::from_str(body).unwrap();
            assert_eq!(json["metrics"]["kernel_status"], false);
            assert_eq!(json["metrics"]["node_sync"]["pending_adds"], 1);
            assert!(!body.contains("alice"));
        }
        log.lock().unwrap().clear();

        // Opt-in disabled (default) on Xboard: no HTTP traffic at all.
        let cfg = api_cfg(port, false);
        assert!(!cfg.report_sync_health);
        futures_lite_block_on(async {
            let client = ApiClient::new_xboard(cfg);
            client
                .report_node_status_with_sync(&sample_status(), &health)
                .await
                .unwrap();
        });
        assert!(log.lock().unwrap().is_empty(), "disabled reporting must stay a no-op");

        // Plain V2board with the flag accidentally on: still a no-op (no such endpoint).
        futures_lite_block_on(async {
            let client = ApiClient::new(api_cfg(port, true));
            client
                .report_node_status_with_sync(&sample_status(), &health)
                .await
                .unwrap();
        });
        assert!(log.lock().unwrap().is_empty(), "plain V2board must never receive /api/v2/server/report");
    }

    #[test]
    fn unsupported_v2_endpoint_is_probed_once_then_skipped() {
        let (port, log) = spawn_panel(404, r#"{"message":"not found"}"#);
        let health = sync_health(0);
        futures_lite_block_on(async {
            let client = ApiClient::new_xboard(api_cfg(port, true));
            // First failure is tolerated (older Xboard) and remembered.
            client.report_node_status_with_sync(&sample_status(), &health).await.unwrap();
            client.report_node_status_with_sync(&sample_status(), &health).await.unwrap();
            client.report_node_status_with_sync(&sample_status(), &health).await.unwrap();
        });
        assert_eq!(log.lock().unwrap().len(), 1, "404 must disable the optional endpoint");
    }
}

//! V2board / NewV2board API client. Port of `api/newV2board/v2board.go`.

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
    #[serde(default)]
    pub base_config: BaseConfig,
    #[serde(default)]
    pub routes: Vec<Route>,
    // shadowsocks
    #[serde(default, deserialize_with = "de_string")]
    pub cipher: String,
    #[serde(default, deserialize_with = "de_string")]
    pub obfs: String,
    #[serde(default)]
    pub obfs_settings: ObfsSettings,
    #[serde(default, deserialize_with = "de_string")]
    pub server_key: String,
    // v2ray
    #[serde(default, deserialize_with = "de_string")]
    pub network: String,
    #[serde(default)]
    pub network_settings: NetworkSettings,
    #[serde(default, rename = "networkSettings")]
    pub network_settings_camel: NetworkSettingsCamel,
    #[serde(default, deserialize_with = "de_string")]
    pub flow: String,
    #[serde(default)]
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
    #[serde(default)]
    pub push_interval: i64,
    #[serde(default)]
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
    #[serde(default, rename = "serviceName", deserialize_with = "de_opt_string")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub header: Option<Value>,
}

/// `networkSettings` uses snake_case `service_name` in some V2board forks.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct NetworkSettingsCamel {
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
    #[serde(default)]
    pub headers: Option<Value>,
    #[serde(default, rename = "service_name", deserialize_with = "de_opt_string")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub header: Option<Value>,
}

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
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub r#match: Vec<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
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
        let xver = tls.xver;
        let reality_config = RealityConfig {
            dest: format!("{}:{}", dest, tls.server_port),
            proxy_protocol_ver: xver,
            server_names: vec![tls.server_name.clone()],
            private_key: tls.private_key.clone(),
            min_client_ver: String::new(),
            max_client_ver: String::new(),
            max_time_diff: 0,
            short_ids: vec![tls.short_id.clone()],
        };

        // Vless uses `network_settings` (snake_case) in V2board >= 1.7.
        let ns = if self.enable_vless {
            NetworkSettings {
                path: s.network_settings.path.clone(),
                host: s.network_settings.host.clone(),
                headers: s.network_settings.headers.clone(),
                service_name: s.network_settings.service_name.clone(),
                header: s.network_settings.header.clone(),
            }
        } else {
            NetworkSettings {
                path: s.network_settings_camel.path.clone(),
                host: s.network_settings_camel.host.clone(),
                headers: s.network_settings_camel.headers.clone(),
                service_name: s.network_settings_camel.service_name.clone(),
                header: s.network_settings_camel.header.clone(),
            }
        };

        let mut host = String::new();
        let mut header = None;
        match s.network.as_str() {
            "ws" => {
                if let Some(h) = &ns.headers {
                    host = h.get("Host").map(json_str).unwrap_or_default();
                }
            }
            "tcp" => {
                if let Some(h) = &ns.header {
                    header = Some(h.clone());
                }
            }
            "httpupgrade" | "splithttp" => {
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
            transport_protocol: s.network.clone(),
            enable_tls,
            path: ns.path.clone(),
            host,
            enable_vless: self.enable_vless,
            vless_flow: s.flow.clone(),
            service_name: ns.service_name.clone().unwrap_or_default(),
            header,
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
                email: format!("{}@v2board.user", u.uuid),
                ..Default::default()
            };
            if self.node_type == "Shadowsocks" {
                info.passwd = u.uuid;
            }
            out.push(info);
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

// Keep the unused helper referenced for forks with `networkSettings` snake_case service_name.
#[allow(dead_code)]
fn _touch(_: &NetworkSettingsCamel) {}

#[cfg(test)]
mod tests {
    use super::*;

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

    // tiny executor for async calls in sync tests
    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }
}

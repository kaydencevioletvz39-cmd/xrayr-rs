//! SSpanel (sspanel-uim) API client. Port of `api/sspanel/sspanel.go`.

use super::*;
use crate::config::ApiConfig;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct NodeInfoResponse {
    #[serde(default)]
    pub node_group: i64,
    #[serde(default)]
    pub node_class: i64,
    #[serde(default)]
    pub node_speedlimit: f64,
    #[serde(default)]
    pub traffic_rate: f64,
    #[serde(default)]
    pub sort: i64,
    #[serde(default)]
    pub server: String,
    #[serde(rename = "type", default)]
    pub node_type_field: String,
    #[serde(default)]
    pub custom_config: Option<Value>,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CustomConfig {
    #[serde(default)]
    pub offset_port_node: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub tls: String,
    #[serde(default)]
    pub enable_vless: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub verify_cert: bool,
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub header: Option<Value>,
    #[serde(default)]
    pub allow_insecure: String,
    #[serde(default)]
    pub servicename: String,
    #[serde(default)]
    pub enable_xtls: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub enable_reality: bool,
    #[serde(rename = "reality-opts", default)]
    pub reality_opts: Option<RealityOpts>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RealityOpts {
    #[serde(default)]
    pub dest: String,
    #[serde(default)]
    pub proxy_protocol_ver: u64,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub min_client_ver: String,
    #[serde(default)]
    pub max_client_ver: String,
    #[serde(default)]
    pub max_time_diff: u64,
    #[serde(default)]
    pub short_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Default)]
pub struct UserResponse {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub passwd: String,
    #[serde(default)]
    pub port: u32,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub node_speedlimit: f64,
    #[serde(default)]
    pub node_iplimit: i64,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub alive_ip: i64,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct Response {
    #[serde(default)]
    ret: i64,
    #[serde(default)]
    data: Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RuleItem {
    #[serde(default)]
    id: i32,
    #[serde(default)]
    regex: String,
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
    disable_custom_config: bool,
    local_rule_list: Vec<DetectRule>,
    last_report_online: Mutex<HashMap<i64, i64>>,
    version: Mutex<String>,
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
            disable_custom_config: cfg.disable_custom_config,
            local_rule_list,
            last_report_online: Mutex::new(HashMap::new()),
            version: Mutex::new(String::new()),
            etags: Mutex::new(HashMap::new()),
            debug: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn with_key(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.query(&[("key", &self.key), ("muKey", &self.key)])
    }

    fn get_etag(&self, key: &str) -> String {
        self.etags.lock().unwrap().get(key).cloned().unwrap_or_default()
    }

    fn set_etag_from(&self, key: &str, resp: &reqwest::Response) {
        let mut map = self.etags.lock().unwrap();
        store_etag(&mut map, key, resp);
    }

    async fn parse_response(&self, resp: reqwest::Response, path: &str) -> ApiResult<Response> {
        let status = resp.status();
        let text = resp.text().await.map_err(|_| ApiError::other(format!("request {} failed: response body read failed", self.url(path))))?;
        if status.as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        if status.as_u16() >= 400 {
            return Err(ApiError::other(format!(
                "request {} failed: {}",
                self.url(path),
                body_snippet(&text)
            )));
        }
        let parsed: Response = serde_json::from_str(&text)
            .map_err(|e| ApiError::other(format!("request {} failed: invalid json: serde_{} ({})", self.url(path), serde_error_class(&e), body_snippet(&text))))?;
        if parsed.ret != 1 {
            return Err(ApiError::other(format!("ret {} invalid", body_snippet(&text))));
        }
        Ok(parsed)
    }

    fn speed_limit_bps(&self, node_speedlimit: f64) -> u64 {
        if self.speed_limit > 0.0 {
            ((self.speed_limit * 1000000.0) / 8.0) as u64
        } else {
            ((node_speedlimit * 1000000.0) / 8.0) as u64
        }
    }

    fn version(&self) -> String {
        self.version.lock().unwrap().clone()
    }

    /// Validate the raw `/mod_mu/users` payload before it may influence the runtime's desired user set.
    /// Required identity fields depend on the credential the selected protocol actually uses.
    fn checked_user_list(&self, data: &Value) -> ApiResult<Vec<UserInfo>> {
        let raw_users = list_items(data, "sspanel data")?;
        let mut users: Vec<UserResponse> = Vec::with_capacity(raw_users.len());
        for (idx, item) in raw_users.iter().enumerate() {
            let what = format!("sspanel data[{}]", idx);
            let obj = list_item_object(item, "sspanel data", idx)?;
            let id = required_id(obj, "id", &what)?;
            let passwd = optional_string(obj, "passwd", &what)?.unwrap_or_default();
            let uuid = optional_string(obj, "uuid", &what)?.unwrap_or_default();
            let method = optional_string(obj, "method", &what)?.unwrap_or_default();
            match self.node_type.as_str() {
                "V2ray" | "Vmess" | "Vless" | "Trojan" => {
                    if uuid.is_empty() {
                        return Err(ApiError::other(format!("{}: missing required non-empty 'uuid'", what)));
                    }
                }
                "Shadowsocks" => {
                    if passwd.is_empty() {
                        return Err(ApiError::other(format!("{}: missing required non-empty 'passwd'", what)));
                    }
                }
                "Shadowsocks-Plugin" => {
                    if passwd.is_empty() {
                        return Err(ApiError::other(format!("{}: missing required non-empty 'passwd'", what)));
                    }
                    if method.is_empty() {
                        return Err(ApiError::other(format!("{}: missing required non-empty 'method'", what)));
                    }
                }
                _ => {}
            }
            let port = optional_u64(obj, "port", &what)?
                .map(|p| u32::try_from(p).map_err(|_| ApiError::other(format!("{}: 'port' is out of range", what))))
                .transpose()?
                .unwrap_or(0);
            let node_speedlimit = optional_f64(obj, "node_speedlimit", &what)?.unwrap_or(0.0);
            if node_speedlimit < 0.0 {
                return Err(ApiError::other(format!("{}: 'node_speedlimit' must not be negative", what)));
            }
            let node_iplimit = optional_i64(obj, "node_iplimit", &what)?.unwrap_or(0);
            let alive_ip = optional_i64(obj, "alive_ip", &what)?.unwrap_or(0);
            users.push(UserResponse {
                id,
                passwd,
                port,
                method,
                node_speedlimit,
                node_iplimit,
                uuid,
                alive_ip,
            });
        }
        Ok(self.parse_user_list_response(&users))
    }

    pub fn parse_user_list_response(&self, users: &[UserResponse]) -> Vec<UserInfo> {
        let mut last_map = self.last_report_online.lock().unwrap();
        let mut out = Vec::new();
        for user in users {
            let mut device_limit = if self.device_limit > 0 {
                self.device_limit
            } else {
                user.node_iplimit
            };
            if device_limit > 0 && user.alive_ip > 0 {
                let last_online = *last_map.get(&user.id).unwrap_or(&0);
                let local_device_limit = device_limit - user.alive_ip + last_online;
                if local_device_limit > 0 {
                    device_limit = local_device_limit;
                } else if last_online > 0 {
                    device_limit = last_online;
                } else {
                    continue;
                }
            }
            let speed_limit = self.speed_limit_bps(user.node_speedlimit);
            out.push(UserInfo {
                uid: user.id,
                uuid: user.uuid.clone(),
                passwd: user.passwd.clone(),
                speed_limit,
                device_limit,
                port: user.port,
                method: user.method.clone(),
                email: String::new(),
                alter_id: 0,
                kernel_alias: None,
            });
        }
        *last_map = HashMap::new();
        out
    }
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let path = format!("/mod_mu/nodes/{}/info", self.node_id);
        let etag = self.get_etag("node");
        let rb = self
            .with_key(self.http.client.get(self.url(&path)))
            .header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        self.set_etag_from("node", &resp);
        let parsed = self.parse_response(resp, &path).await?;
        let node_resp: NodeInfoResponse = serde_json::from_value(parsed.data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal NodeInfoResponse failed: serde_{} ({})", serde_error_class(&e), body_snippet(&parsed.data.to_string()))))?;

        *self.version.lock().unwrap() = node_resp.version.clone();
        let is_expired = compare_version(&node_resp.version, "2021.11") == -1;

        let result = if self.disable_custom_config || is_expired {
            if is_expired {
                tracing::info!("The panel version is expired, it is recommended to update immediately");
            }
            match self.node_type.as_str() {
                "V2ray" => self.parse_v2ray_node_response(&node_resp),
                "Trojan" => self.parse_trojan_node_response(&node_resp),
                "Shadowsocks" => self.parse_ss_node_response(&node_resp).await,
                "Shadowsocks-Plugin" => self.parse_ss_plugin_node_response(&node_resp),
                other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
            }
        } else {
            self.parse_sspanel_node_info(&node_resp)
        };
        result.map_err(|e| {
            ApiError::other(format!(
                "parse node info failed: {}, \nError: {}",
                body_snippet(&serde_json::to_string(&node_resp).unwrap_or_default()),
                e
            ))
        })
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        let path = "/mod_mu/users";
        let etag = self.get_etag("users");
        let rb = self
            .with_key(self.http.client.get(self.url(path)))
            .query(&[("node_id", self.node_id.to_string())])
            .header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(USER_NOT_MODIFIED));
        }
        // Rejected payloads (bad envelope, ret!=1, malformed items) must not be pinned behind a later 304.
        let response_etag = header_etag(&resp);
        let parsed = self.parse_response(resp, path).await?;
        let mapped = self.checked_user_list(&parsed.data)?;
        store_etag_header(&mut self.etags.lock().unwrap(), "users", response_etag);
        Ok(mapped)
    }

    async fn report_node_status(&self, status: &NodeStatus) -> ApiResult<()> {
        if compare_version(&self.version(), "2023.2") == -1 {
            let path = format!("/mod_mu/nodes/{}/info", self.node_id);
            let body = json!({
                "uptime": status.uptime.to_string(),
                "load": format!("{:.2} {:.2} {:.2}", status.cpu / 100.0, status.mem / 100.0, status.disk / 100.0),
            });
            let rb = self.with_key(self.http.client.post(self.url(&path)).json(&body));
            let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
            self.parse_response(resp, &path).await?;
        }
        Ok(())
    }

    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()> {
        let mut report_online: HashMap<i64, i64> = HashMap::new();
        let data: Vec<Value> = online
            .iter()
            .map(|u| {
                *report_online.entry(u.uid).or_insert(0) += 1;
                json!({"user_id": u.uid, "ip": u.ip})
            })
            .collect();
        *self.last_report_online.lock().unwrap() = report_online;
        let path = "/mod_mu/users/aliveip";
        let body = json!({ "data": data });
        let rb = self
            .with_key(self.http.client.post(self.url(path)))
            .query(&[("node_id", self.node_id.to_string())])
            .json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let data: Vec<Value> = traffic
            .iter()
            .map(|t| json!({"user_id": t.uid, "u": t.upload, "d": t.download}))
            .collect();
        let path = "/mod_mu/users/traffic";
        let body = json!({ "data": data });
        let rb = self
            .with_key(self.http.client.post(self.url(path)))
            .query(&[("node_id", self.node_id.to_string())])
            .json(&body);
        let resp = self.http.send_once(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        let mut rule_list = self.local_rule_list.clone();
        let path = "/mod_mu/func/detect_rules";
        let etag = self.get_etag("rules");
        let rb = self.with_key(self.http.client.get(self.url(path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(RULE_NOT_MODIFIED));
        }
        self.set_etag_from("rules", &resp);
        let parsed = self.parse_response(resp, path).await?;
        let items: Vec<RuleItem> = serde_json::from_value(parsed.data)
            .map_err(|e| ApiError::other(format!("unmarshal rule list failed: serde_{}", serde_error_class(&e))))?;
        for r in items {
            match DetectRule::new(r.id, &r.regex) {
                Ok(rule) => rule_list.push(rule),
                Err(e) => tracing::error!("Invalid regex rule id={} '{}': {}", r.id, r.regex, e),
            }
        }
        Ok(rule_list)
    }

    async fn report_illegal(&self, results: &[DetectResult]) -> ApiResult<()> {
        let data: Vec<Value> = results
            .iter()
            .map(|r| json!({"list_id": r.rule_id, "user_id": r.uid}))
            .collect();
        let path = "/mod_mu/users/detectlog";
        let body = json!({ "data": data });
        let rb = self
            .with_key(self.http.client.post(self.url(path)))
            .query(&[("node_id", self.node_id.to_string())])
            .json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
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
    fn base_node(&self) -> NodeInfo {
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            ..Default::default()
        }
    }

    /// Legacy V2ray `server` string parser: `host;port;alterId;net;security;path=..|host=..`.
    pub fn parse_v2ray_node_response(&self, r: &NodeInfoResponse) -> ApiResult<NodeInfo> {
        if r.server.is_empty() {
            return Err(ApiError::other("no server info in response"));
        }
        let conf: Vec<&str> = r.server.split(';').collect();
        if conf.len() < 6 {
            return Err(ApiError::other("server string format error: expected at least six fields"));
        }
        let port: u32 = conf[1]
            .parse::<i64>()
            .map_err(|_| ApiError::other("parse port failed: invalid integer"))? as u32;
        let alter_id: u16 = conf[2]
            .parse::<i64>()
            .map_err(|_| ApiError::other("parse alterId failed: invalid integer"))? as u16;

        let mut enable_tls = false;
        let mut transport_protocol = String::new();
        for value in &conf[3..5] {
            if *value == "tls" {
                enable_tls = true;
            } else if !value.is_empty() {
                transport_protocol = value.to_string();
            }
        }
        let mut path = String::new();
        let mut host = String::new();
        let mut service_name = String::new();
        let mut header_type = String::new();
        for item in conf[5].split('|') {
            let kv: Vec<&str> = item.split('=').collect();
            let key = kv[0];
            if key.is_empty() {
                continue;
            }
            let value = kv.get(1).copied().unwrap_or("");
            match key {
                "path" => path = kv[1..].join("="),
                "host" => host = value.to_string(),
                "servicename" => service_name = value.to_string(),
                "headerType" => header_type = value.to_string(),
                _ => {}
            }
        }
        let header = if header_type.is_empty() {
            None
        } else {
            Some(json!({ "type": header_type }))
        };
        let speed_limit = self.speed_limit_bps(r.node_speedlimit);
        Ok(NodeInfo {
            port,
            speed_limit,
            alter_id,
            transport_protocol,
            enable_tls,
            path,
            host,
            enable_vless: self.enable_vless,
            vless_flow: self.vless_flow.clone(),
            service_name,
            header,
            ..self.base_node()
        })
    }

    pub fn parse_ss_plugin_node_response(&self, r: &NodeInfoResponse) -> ApiResult<NodeInfo> {
        if r.server.is_empty() {
            return Err(ApiError::other("no server info in response"));
        }
        let conf: Vec<&str> = r.server.split(';').collect();
        if conf.len() < 6 {
            return Err(ApiError::other("server string format error: expected at least six fields"));
        }
        let mut port: i64 = conf[1]
            .parse::<i64>()
            .map_err(|_| ApiError::other("parse port failed: invalid integer"))?;
        port -= 1;
        if port <= 0 {
            return Err(ApiError::other("Shadowsocks-Plugin listen port must bigger than 1"));
        }
        let mut enable_tls = false;
        let mut transport_protocol = String::new();
        for value in &conf[3..5] {
            match *value {
                "tls" => enable_tls = true,
                "ws" => transport_protocol = "ws".into(),
                "obfs" => transport_protocol = "tcp".into(),
                _ => {}
            }
        }
        let mut path = String::new();
        let mut host = String::new();
        for item in conf[5].split('|') {
            let kv: Vec<&str> = item.split('=').collect();
            let key = kv[0];
            if key.is_empty() {
                continue;
            }
            let value = kv.get(1).copied().unwrap_or("");
            match key {
                "path" => path = kv[1..].join("="),
                "host" => host = value.to_string(),
                _ => {}
            }
        }
        let speed_limit = self.speed_limit_bps(r.node_speedlimit);
        Ok(NodeInfo {
            port: port as u32,
            speed_limit,
            transport_protocol,
            enable_tls,
            path,
            host,
            ..self.base_node()
        })
    }

    /// Trojan `server` string: `host;port=443#12345|host=hk.example.com|grpc|servicename=xx`.
    pub fn parse_trojan_node_response(&self, r: &NodeInfoResponse) -> ApiResult<NodeInfo> {
        if r.server.is_empty() {
            return Err(ApiError::other("no server info in response"));
        }
        let first_port_re = Regex::new(r"(?m)port=(\d+)#?").unwrap();
        let second_port_re = Regex::new(r"(?m)port=\d+#(\d+)").unwrap();
        let host_re = Regex::new(r"(?m)host=([\w.]+)\|?").unwrap();

        let outside_port = first_port_re
            .captures(&r.server)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let inside_port = second_port_re
            .captures(&r.server)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let host = host_re
            .captures(&r.server)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let p = if !inside_port.is_empty() { inside_port } else { outside_port };
        let port: u32 = p
            .parse::<i64>()
            .map_err(|_| ApiError::other("parse port failed: invalid integer"))? as u32;

        let conf: Vec<&str> = r.server.split(';').collect();
        let extra = if conf.len() > 1 { conf[1] } else { "" };
        let mut transport_protocol = "tcp".to_string();
        let mut service_name = String::new();
        for item in extra.split('|') {
            let kv: Vec<&str> = item.split('=').collect();
            let key = kv[0];
            if key.is_empty() {
                continue;
            }
            let value = kv.get(1).copied().unwrap_or("");
            match key {
                "grpc" => transport_protocol = "grpc".into(),
                "servicename" => service_name = value.to_string(),
                _ => {}
            }
        }
        let speed_limit = self.speed_limit_bps(r.node_speedlimit);
        Ok(NodeInfo {
            port,
            speed_limit,
            transport_protocol,
            enable_tls: true,
            host,
            service_name,
            ..self.base_node()
        })
    }

    /// Legacy Shadowsocks: the port is taken from the first user entry.
    pub async fn parse_ss_node_response(&self, r: &NodeInfoResponse) -> ApiResult<NodeInfo> {
        let path = "/mod_mu/users";
        let rb = self
            .with_key(self.http.client.get(self.url(path)))
            .query(&[("node_id", self.node_id.to_string())]);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        let parsed = self.parse_response(resp, path).await?;
        let users: Vec<UserResponse> = serde_json::from_value(parsed.data)
            .map_err(|e| ApiError::other(format!("unmarshal user list failed: serde_{}", serde_error_class(&e))))?;
        let mut port = 0u32;
        let mut method = String::new();
        if let Some(first) = users.first() {
            port = first.port;
            method = first.method.clone();
        }
        let speed_limit = self.speed_limit_bps(r.node_speedlimit);
        Ok(NodeInfo {
            port,
            speed_limit,
            transport_protocol: "tcp".into(),
            cypher_method: method,
            ..self.base_node()
        })
    }

    /// Modern SSPanel node info parsed from `custom_config`.
    pub fn parse_sspanel_node_info(&self, r: &NodeInfoResponse) -> ApiResult<NodeInfo> {
        let Some(custom) = &r.custom_config else {
            return Err(ApiError::other("custom_config is empty, disable custom config"));
        };
        if custom.is_null() {
            return Err(ApiError::other("custom_config is empty, disable custom config"));
        }
        let node_config: CustomConfig = serde_json::from_value(custom.clone())
            .map_err(|e| ApiError::other(format!("custom_config format error: serde_{}", serde_error_class(&e))))?;
        let speed_limit = self.speed_limit_bps(r.node_speedlimit);
        let port: u32 = node_config
            .offset_port_node
            .trim()
            .parse::<i64>()
            .map_err(|_| ApiError::other("parse offset_port_node failed: invalid integer"))?
            as u32;

        let mut enable_tls = false;
        let mut enable_vless = false;
        let transport_protocol;
        match self.node_type.as_str() {
            "Shadowsocks" => transport_protocol = "tcp".to_string(),
            "V2ray" => {
                transport_protocol = node_config.network.clone();
                if node_config.security == "tls" || node_config.security == "xtls" {
                    enable_tls = true;
                }
                if node_config.enable_vless == "1" {
                    enable_vless = true;
                }
            }
            "Trojan" => {
                enable_tls = true;
                transport_protocol = if node_config.network.is_empty() {
                    "tcp".to_string()
                } else {
                    node_config.network.clone()
                };
            }
            _ => transport_protocol = "tcp".to_string(),
        }

        let reality_config = node_config.reality_opts.as_ref().map(|ro| RealityConfig {
            dest: ro.dest.clone(),
            proxy_protocol_ver: ro.proxy_protocol_ver,
            server_names: ro.server_names.clone(),
            private_key: ro.private_key.clone(),
            min_client_ver: ro.min_client_ver.clone(),
            max_client_ver: ro.max_client_ver.clone(),
            max_time_diff: ro.max_time_diff,
            short_ids: ro.short_ids.clone(),
        });

        Ok(NodeInfo {
            port,
            speed_limit,
            alter_id: 0,
            transport_protocol,
            host: node_config.host.clone(),
            path: node_config.path.clone(),
            enable_tls,
            enable_vless,
            vless_flow: node_config.flow.clone(),
            cypher_method: node_config.method.clone(),
            service_name: node_config.servicename.clone(),
            header: node_config.header.clone(),
            enable_reality: node_config.enable_reality,
            reality_config,
            ..self.base_node()
        })
    }
}

/// Compare dotted version strings: v1 > v2 => 1, v1 < v2 => -1, equal => 0.
pub fn compare_version(version1: &str, version2: &str) -> i32 {
    let b1 = version1.as_bytes();
    let b2 = version2.as_bytes();
    let (n, m) = (b1.len(), b2.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < n || j < m {
        let mut x: i32 = 0;
        while i < n && b1[i] != b'.' {
            x = x.wrapping_mul(10).wrapping_add((b1[i] as i32).wrapping_sub('0' as i32));
            i += 1;
        }
        i += 1;
        let mut y: i32 = 0;
        while j < m && b2[j] != b'.' {
            y = y.wrapping_mul(10).wrapping_add((b2[j] as i32).wrapping_sub('0' as i32));
            j += 1;
        }
        j += 1;
        if x > y {
            return 1;
        }
        if x < y {
            return -1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ApiConfig {
        ApiConfig {
            api_host: "http://127.0.0.1:667".into(),
            node_id: 41,
            key: "123".into(),
            node_type: "V2ray".into(),
            speed_limit: 0.0,
            ..Default::default()
        }
    }

    #[test]
    fn version_compare() {
        assert_eq!(compare_version("2023.2", "2021.11"), 1);
        assert_eq!(compare_version("2021.11", "2023.2"), -1);
        assert_eq!(compare_version("2023.2", "2023.2"), 0);
        assert_eq!(compare_version("", "2023.2"), -1);
        assert_eq!(compare_version("2024.10.1", "2023.2"), 1);
    }

    #[test]
    fn legacy_v2ray_server_string() {
        let c = ApiClient::new(cfg());
        let r = NodeInfoResponse {
            server: "1.2.3.4;443;0;ws;tls;path=/ws?ed=2048|host=example.com|servicename=svc|headerType=http".into(),
            node_speedlimit: 100.0,
            ..Default::default()
        };
        let n = c.parse_v2ray_node_response(&r).unwrap();
        assert_eq!(n.port, 443);
        assert_eq!(n.transport_protocol, "ws");
        assert!(n.enable_tls);
        assert_eq!(n.path, "/ws?ed=2048");
        assert_eq!(n.host, "example.com");
        assert_eq!(n.service_name, "svc");
        assert_eq!(n.header, Some(json!({"type": "http"})));
        assert_eq!(n.speed_limit, 12_500_000);
    }

    #[test]
    fn legacy_trojan_server_string() {
        let mut c0 = cfg();
        c0.node_type = "Trojan".into();
        let c = ApiClient::new(c0);
        let r = NodeInfoResponse {
            server: "gz.aaa.com;port=443#12345|host=hk.aaa.com|grpc|servicename=grpcsvc".into(),
            ..Default::default()
        };
        let n = c.parse_trojan_node_response(&r).unwrap();
        assert_eq!(n.port, 12345);
        assert_eq!(n.host, "hk.aaa.com");
        assert_eq!(n.transport_protocol, "grpc");
        assert_eq!(n.service_name, "grpcsvc");
        assert!(n.enable_tls);
    }

    #[test]
    fn modern_custom_config() {
        let c = ApiClient::new(cfg());
        let r = NodeInfoResponse {
            custom_config: Some(json!({
                "offset_port_node": "8443",
                "host": "cdn.example.com",
                "network": "ws",
                "security": "tls",
                "path": "/ray",
                "enable_vless": "1",
                "flow": "xtls-rprx-vision",
                "enable_reality": true,
                "reality-opts": {
                    "dest": "www.amazon.com:443",
                    "server_names": ["www.amazon.com"],
                    "private_key": "priv",
                    "short_ids": ["", "0123"]
                }
            })),
            node_speedlimit: 50.0,
            ..Default::default()
        };
        let n = c.parse_sspanel_node_info(&r).unwrap();
        assert_eq!(n.port, 8443);
        assert_eq!(n.transport_protocol, "ws");
        assert!(n.enable_tls);
        assert!(n.enable_vless);
        assert_eq!(n.vless_flow, "xtls-rprx-vision");
        assert!(n.enable_reality);
        let rc = n.reality_config.unwrap();
        assert_eq!(rc.dest, "www.amazon.com:443");
        assert_eq!(rc.short_ids, vec!["", "0123"]);
    }

    #[test]
    fn user_list_device_limit_adjustment() {
        let mut c0 = cfg();
        c0.device_limit = 0;
        let c = ApiClient::new(c0);
        *c.last_report_online.lock().unwrap() = HashMap::from([(1, 1), (2, 2)]);
        let users = vec![
            UserResponse { id: 1, uuid: "u1".into(), node_iplimit: 3, alive_ip: 2, ..Default::default() },
            UserResponse { id: 2, uuid: "u2".into(), node_iplimit: 3, alive_ip: 5, ..Default::default() },
            UserResponse { id: 3, uuid: "u3".into(), node_iplimit: 3, alive_ip: 3, ..Default::default() },
        ];
        let parsed = c.parse_user_list_response(&users);
        // uid1: 3 - 2 + 1 = 2 available devices
        // uid2: 3 - 5 + 2 = 0, last_online > 0 => device_limit = 2 (kept)
        // uid3: 3 - 3 + 0 = 0, last_online == 0 => removed
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].uid, 1);
        assert_eq!(parsed[0].device_limit, 2);
        assert_eq!(parsed[1].uid, 2);
        assert_eq!(parsed[1].device_limit, 2);
        // LastReportOnline is cleared after parsing
        assert!(c.last_report_online.lock().unwrap().is_empty());
    }
}

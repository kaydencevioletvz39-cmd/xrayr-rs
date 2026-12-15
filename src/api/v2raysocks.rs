//! V2RaySocks (WHMCS) API client. Port of `api/v2raysocks/v2raysocks.go`.

use super::*;
use crate::config::ApiConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const SS2022_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

pub struct ApiClient {
    http: Http,
    api_host: String,
    node_id: i64,
    key: String,
    node_type: String,
    vless_flow: String,
    speed_limit: f64,
    device_limit: i64,
    local_rule_list: Vec<DetectRule>,
    config_resp: Mutex<Option<Value>>,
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
            vless_flow: cfg.vless_flow,
            speed_limit: cfg.speed_limit,
            device_limit: cfg.device_limit,
            local_rule_list,
            config_resp: Mutex::new(None),
            etags: Mutex::new(HashMap::new()),
            debug: AtomicBool::new(false),
        }
    }

    fn node_type_lower(&self) -> ApiResult<String> {
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" | "Trojan" | "Shadowsocks" => Ok(self.node_type.to_lowercase()),
            other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
        }
    }

    fn get_etag(&self, key: &str) -> String {
        self.etags.lock().unwrap().get(key).cloned().unwrap_or_default()
    }

    fn set_etag_from(&self, key: &str, resp: &reqwest::Response) {
        let mut map = self.etags.lock().unwrap();
        store_etag(&mut map, key, resp);
    }

    fn base_params(&self) -> Vec<(&'static str, String)> {
        vec![("node_id", self.node_id.to_string()), ("token", self.key.clone())]
    }

    async fn parse_response(&self, resp: reqwest::Response) -> ApiResult<Value> {
        let status = resp.status();
        let text = resp.text().await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        if status.as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        if status.as_u16() > 400 {
            return Err(ApiError::other(format!("request {} failed: {}", self.api_host, body_snippet(&text))));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|_| ApiError::other(format!("ret {} invalid", body_snippet(&text))))
    }

    fn first_inbound(resp: &Value) -> Value {
        resp.get("inbounds")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(Value::Null)
    }

    pub fn parse_trojan_node_response(&self, resp: &Value) -> NodeInfo {
        let inbound = Self::first_inbound(resp);
        let port = inbound.get("port").map(json_u64).unwrap_or(0) as u32;
        let host = inbound
            .get("streamSettings")
            .and_then(|s| s.get("tlsSettings"))
            .and_then(|t| t.get("serverName"))
            .map(json_str)
            .unwrap_or_default();
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port,
            transport_protocol: "tcp".into(),
            enable_tls: true,
            host,
            ..Default::default()
        }
    }

    pub fn parse_ss_node_response(&self, resp: &Value) -> NodeInfo {
        let inbound = Self::first_inbound(resp);
        let port = inbound.get("port").map(json_u64).unwrap_or(0) as u32;
        let method = inbound.get("settings").and_then(|s| s.get("method")).map(json_str).unwrap_or_default();
        let mut server_psk = String::new();
        if SS2022_METHODS.contains(&method.as_str()) {
            server_psk = inbound.get("settings").and_then(|s| s.get("password")).map(json_str).unwrap_or_default();
        }
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port,
            transport_protocol: "tcp".into(),
            cypher_method: method,
            server_key: server_psk,
            ..Default::default()
        }
    }

    pub fn parse_v2ray_node_response(&self, resp: &Value) -> NodeInfo {
        let inbound = Self::first_inbound(resp);
        let port = inbound.get("port").map(json_u64).unwrap_or(0) as u32;
        let stream = inbound.get("streamSettings").cloned().unwrap_or(Value::Null);
        let transport_protocol = stream.get("network").map(json_str).unwrap_or_default();
        let mut path = String::new();
        let mut host = String::new();
        let mut service_name = String::new();
        let mut header = None;
        match transport_protocol.as_str() {
            "ws" => {
                path = stream.get("wsSettings").and_then(|w| w.get("path")).map(json_str).unwrap_or_default();
                host = stream
                    .get("wsSettings")
                    .and_then(|w| w.get("headers"))
                    .and_then(|h| h.get("Host"))
                    .map(json_str)
                    .unwrap_or_default();
            }
            "grpc" => {
                service_name = stream
                    .get("grpcSettings")
                    .and_then(|g| g.get("serviceName"))
                    .map(json_str)
                    .unwrap_or_default();
            }
            "tcp" => {
                if let Some(h) = stream.get("tcpSettings").and_then(|t| t.get("header")) {
                    if !h.is_null() {
                        header = Some(h.clone());
                    }
                }
            }
            _ => {}
        }
        let security = stream.get("security").map(json_str).unwrap_or_default();
        let enable_tls = security == "tls";
        let enable_vless = security == "reality";
        let enable_reality = enable_vless;
        let reality_config = if enable_vless {
            let rs = stream.get("realitySettings").cloned().unwrap_or(Value::Null);
            Some(RealityConfig {
                dest: rs.get("dest").map(json_str).unwrap_or_default(),
                proxy_protocol_ver: rs.get("xver").map(json_u64).unwrap_or(0),
                server_names: rs.get("serverNames").and_then(|v| v.as_array()).map(|a| a.iter().map(json_str).collect()).unwrap_or_default(),
                private_key: rs.get("privateKey").map(json_str).unwrap_or_default(),
                min_client_ver: rs.get("minClientVer").map(json_str).unwrap_or_default(),
                max_client_ver: rs.get("maxClientVer").map(json_str).unwrap_or_default(),
                max_time_diff: rs.get("maxTimeDiff").map(json_u64).unwrap_or(0),
                short_ids: rs.get("shortIds").and_then(|v| v.as_array()).map(|a| a.iter().map(json_str).collect()).unwrap_or_default(),
            })
        } else {
            None
        };
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port,
            alter_id: 0,
            transport_protocol,
            enable_tls,
            path,
            host,
            enable_vless,
            vless_flow: self.vless_flow.clone(),
            service_name,
            header,
            enable_reality,
            reality_config,
            ..Default::default()
        }
    }
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let node_type = self.node_type_lower()?;
        let etag = self.get_etag("config");
        let mut params = self.base_params();
        params.push(("act", "config".into()));
        params.push(("nodetype", node_type));
        let rb = self.http.client.get(&self.api_host).query(&params).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        self.set_etag_from("config", &resp);
        let value = self.parse_response(resp).await?;
        *self.config_resp.lock().unwrap() = Some(value.clone());
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => Ok(self.parse_v2ray_node_response(&value)),
            "Trojan" => Ok(self.parse_trojan_node_response(&value)),
            "Shadowsocks" => Ok(self.parse_ss_node_response(&value)),
            other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
        }
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        let node_type = self.node_type_lower()?;
        let etag = self.get_etag("user");
        let mut params = self.base_params();
        params.push(("act", "user".into()));
        params.push(("nodetype", node_type));
        let rb = self.http.client.get(&self.api_host).query(&params).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(USER_NOT_MODIFIED));
        }
        self.set_etag_from("user", &resp);
        let value = self.parse_response(resp).await?;
        let data = value.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut user_list = Vec::with_capacity(data.len());
        for item in &data {
            let mut user = UserInfo {
                uid: item.get("id").map(json_i64).unwrap_or(0),
                ..Default::default()
            };
            match self.node_type.as_str() {
                "Shadowsocks" => {
                    let s = item.get("shadowsocks_user").cloned().unwrap_or(Value::Null);
                    user.email = s.get("secret").map(json_str).unwrap_or_default();
                    user.passwd = s.get("secret").map(json_str).unwrap_or_default();
                    user.method = s.get("cipher").map(json_str).unwrap_or_default();
                    user.speed_limit = (s.get("speed_limit").map(json_u64).unwrap_or(0) * 1000000) / 8;
                    user.device_limit = s.get("device_limit").map(json_i64).unwrap_or(0);
                }
                "Trojan" => {
                    let s = item.get("trojan_user").cloned().unwrap_or(Value::Null);
                    let pw = s.get("password").map(json_str).unwrap_or_default();
                    user.uuid = pw.clone();
                    user.email = pw;
                    user.speed_limit = (s.get("speed_limit").map(json_u64).unwrap_or(0) * 1000000) / 8;
                    user.device_limit = s.get("device_limit").map(json_i64).unwrap_or(0);
                }
                _ => {
                    let s = item.get("v2ray_user").cloned().unwrap_or(Value::Null);
                    user.uuid = s.get("uuid").map(json_str).unwrap_or_default();
                    user.email = s.get("email").map(json_str).unwrap_or_default();
                    user.alter_id = s.get("alter_id").map(json_u64).unwrap_or(0) as u16;
                    user.speed_limit = (s.get("speed_limit").map(json_u64).unwrap_or(0) * 1000000) / 8;
                    user.device_limit = s.get("device_limit").map(json_i64).unwrap_or(0);
                }
            }
            if self.speed_limit > 0.0 {
                user.speed_limit = ((self.speed_limit * 1000000.0) / 8.0) as u64;
            }
            if self.device_limit > 0 {
                user.device_limit = self.device_limit;
            }
            user_list.push(user);
        }
        Ok(user_list)
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let node_type = self.node_type_lower()?;
        let mut params = self.base_params();
        params.push(("act", "submit".into()));
        params.push(("nodetype", node_type));
        let body: Vec<Value> = traffic.iter().map(|t| json!({"user_id": t.uid, "u": t.upload, "d": t.download})).collect();
        let rb = self.http.client.post(&self.api_host).query(&params).json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        self.parse_response(resp).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        let mut rule_list = self.local_rule_list.clone();
        let cfg = self.config_resp.lock().unwrap().clone();
        if let Some(cfg) = cfg {
            let domains = cfg
                .get("routing")
                .and_then(|r| r.get("rules"))
                .and_then(|r| r.get(1))
                .and_then(|r| r.get("domain"))
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            for (i, d) in domains.iter().enumerate() {
                let rule = json_str(d);
                let rule = rule.strip_prefix("regexp:").unwrap_or(&rule);
                match DetectRule::new(i as i32, rule) {
                    Ok(r) => rule_list.push(r),
                    Err(e) => tracing::error!("Invalid regex rule id={} '{}': {}", i, rule, e),
                }
            }
        }
        Ok(rule_list)
    }

    async fn report_node_status(&self, status: &NodeStatus) -> ApiResult<()> {
        let node_type = self.node_type_lower()?;
        let mut params = self.base_params();
        params.push(("act", "nodestatus".into()));
        params.push(("nodetype", node_type));
        let body = json!({
            "cpu": format!("{}%", status.cpu as i64),
            "mem": format!("{}%", status.mem as i64),
            "net": "",
            "disk": format!("{}%", status.disk as i64),
            "uptime": status.uptime as i64,
        });
        let rb = self.http.client.post(&self.api_host).query(&params).json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        self.parse_response(resp).await?;
        Ok(())
    }

    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()> {
        let node_type = self.node_type_lower()?;
        let mut params = self.base_params();
        params.push(("act", "onlineusers".into()));
        params.push(("nodetype", node_type));
        let body: Vec<Value> = online.iter().map(|u| json!({"uid": u.uid, "ip": u.ip})).collect();
        let rb = self.http.client.post(&self.api_host).query(&params).json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.api_host, e)))?;
        self.parse_response(resp).await?;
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

#[allow(dead_code)]
fn _keep<T: for<'de> Deserialize<'de>>() {}

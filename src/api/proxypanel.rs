//! ProxyPanel API client. Port of `api/proxypanel/proxypanel.go`.

use super::*;
use crate::config::ApiConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Deserialize, Default)]
struct Response {
    #[serde(default)]
    status: String,
    #[serde(default)]
    code: i64,
    #[serde(default)]
    data: Value,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct V2rayNodeInfo {
    #[serde(default, deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_udp: bool,
    #[serde(default, deserialize_with = "de_u64")]
    pub speed_limit: u64,
    #[serde(default, deserialize_with = "de_i64")]
    pub client_limit: i64,
    #[serde(default, deserialize_with = "de_i64")]
    pub push_port: i64,
    #[serde(default, deserialize_with = "de_string")]
    pub secret: String,
    #[serde(default, deserialize_with = "de_string")]
    pub key: String,
    #[serde(default, deserialize_with = "de_string")]
    pub pem: String,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_license: String,
    #[serde(default, deserialize_with = "de_u64")]
    pub v2_alter_id: u64,
    #[serde(default, deserialize_with = "de_u64")]
    pub v2_port: u64,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_method: String,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_net: String,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_type: String,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_host: String,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_path: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub v2_tls: bool,
    #[serde(default, deserialize_with = "de_bool")]
    pub v2_cdn: bool,
    #[serde(default, deserialize_with = "de_string")]
    pub v2_tls_provider: String,
    #[serde(default, deserialize_with = "de_string")]
    pub redirect_url: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ShadowsocksNodeInfo {
    #[serde(default, deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_u64")]
    pub speed_limit: u64,
    #[serde(default, deserialize_with = "de_i64")]
    pub client_limit: i64,
    #[serde(default, deserialize_with = "de_string")]
    pub method: String,
    #[serde(default, deserialize_with = "de_u64")]
    pub port: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TrojanNodeInfo {
    #[serde(default, deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_bool")]
    pub is_udp: bool,
    #[serde(default, deserialize_with = "de_u64")]
    pub speed_limit: u64,
    #[serde(default, deserialize_with = "de_i64")]
    pub client_limit: i64,
    #[serde(default, deserialize_with = "de_i64")]
    pub push_port: i64,
    #[serde(default, deserialize_with = "de_u64")]
    pub trojan_port: u64,
}

#[derive(Clone, Deserialize, Default)]
struct VMessUser {
    #[serde(default, deserialize_with = "de_i64")]
    uid: i64,
    #[serde(default, deserialize_with = "de_string")]
    vmess_uid: String,
    #[serde(default, deserialize_with = "de_u64")]
    speed_limit: u64,
}

#[derive(Clone, Deserialize, Default)]
struct TrojanUser {
    #[serde(default, deserialize_with = "de_i64")]
    uid: i64,
    #[serde(default, deserialize_with = "de_string")]
    password: String,
    #[serde(default, deserialize_with = "de_u64")]
    speed_limit: u64,
}

#[derive(Clone, Deserialize, Default)]
struct SSUser {
    #[serde(default, deserialize_with = "de_i64")]
    uid: i64,
    #[serde(default, deserialize_with = "de_string")]
    passwd: String,
    #[serde(default, deserialize_with = "de_u64")]
    speed_limit: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct NodeRule {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    rules: Vec<NodeRuleItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct NodeRuleItem {
    #[serde(default, deserialize_with = "de_i64")]
    id: i64,
    #[serde(rename = "type", default, deserialize_with = "de_string")]
    rule_type: String,
    #[serde(default, deserialize_with = "de_string")]
    pattern: String,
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
    device_limit: AtomicI64,
    local_rule_list: Vec<DetectRule>,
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
            device_limit: AtomicI64::new(cfg.device_limit),
            local_rule_list,
            debug: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn kind(&self) -> ApiResult<&'static str> {
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => Ok("v2ray"),
            "Trojan" => Ok("trojan"),
            "Shadowsocks" => Ok("ss"),
            other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
        }
    }

    fn common_request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.http
            .client
            .request(method, url)
            .header("key", &self.key)
            .header("timestamp", ts.to_string())
    }

    async fn parse_response(&self, resp: reqwest::Response, path: &str) -> ApiResult<Response> {
        let status = resp.status();
        let text = resp.text().await.map_err(|_| ApiError::other(format!("request {} failed: response body read failed", self.url(path))))?;
        if status.as_u16() >= 400 {
            return Err(ApiError::other(format!("request {} failed: {}", self.url(path), body_snippet(&text))));
        }
        let parsed: Response = serde_json::from_str(&text)
            .map_err(|_| ApiError::other(format!("ret {} invalid", body_snippet(&text))))?;
        if parsed.status != "success" || !matches!(parsed.code, 0 | 200) {
            // `message` is free-form panel-controlled text and may echo a raw user record. Keep only
            // the numeric business code and a non-content body summary.
            return Err(ApiError::other(format!(
                "ret {} invalid (code={})",
                body_snippet(&text),
                parsed.code
            )));
        }
        Ok(parsed)
    }

    fn speed_limit_bps(&self, node_speed_limit: u64) -> u64 {
        if self.speed_limit > 0.0 {
            ((self.speed_limit * 1000000.0) / 8.0) as u64
        } else {
            (node_speed_limit * 1000000) / 8
        }
    }

    fn effective_device_limit(&self, client_limit: i64) -> i64 {
        if self.device_limit.load(Ordering::Relaxed) == 0 && client_limit > 0 {
            self.device_limit.store(client_limit, Ordering::Relaxed);
        }
        self.device_limit.load(Ordering::Relaxed)
    }

    pub fn parse_v2ray_node_response(&self, data: &Value) -> ApiResult<NodeInfo> {
        let v: V2rayNodeInfo = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal v2ray node info failed: serde_{}", serde_error_class(&e))))?;
        let _ = self.effective_device_limit(v.client_limit);
        Ok(NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: v.v2_port as u32,
            speed_limit: self.speed_limit_bps(v.speed_limit),
            alter_id: v.v2_alter_id as u16,
            transport_protocol: v.v2_net,
            fake_type: v.v2_type,
            enable_tls: v.v2_tls,
            path: v.v2_path,
            host: v.v2_host,
            enable_vless: self.enable_vless,
            vless_flow: self.vless_flow.clone(),
            ..Default::default()
        })
    }

    pub fn parse_ss_node_response(&self, data: &Value) -> ApiResult<NodeInfo> {
        let v: ShadowsocksNodeInfo = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal shadowsocks node info failed: serde_{}", serde_error_class(&e))))?;
        let _ = self.effective_device_limit(v.client_limit);
        Ok(NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: v.port as u32,
            speed_limit: self.speed_limit_bps(v.speed_limit),
            transport_protocol: "tcp".into(),
            cypher_method: v.method,
            ..Default::default()
        })
    }

    pub fn parse_trojan_node_response(&self, data: &Value) -> ApiResult<NodeInfo> {
        let v: TrojanNodeInfo = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal trojan node info failed: serde_{}", serde_error_class(&e))))?;
        let _ = self.effective_device_limit(v.client_limit);
        Ok(NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: v.trojan_port as u32,
            speed_limit: self.speed_limit_bps(v.speed_limit),
            transport_protocol: "tcp".into(),
            enable_tls: true,
            ..Default::default()
        })
    }

    fn user_speed_limit(&self, node_speed_limit: u64) -> u64 {
        if self.speed_limit > 0.0 {
            ((self.speed_limit * 1000000.0) / 8.0) as u64
        } else {
            (node_speed_limit * 1000000) / 8
        }
    }

    pub fn parse_v2ray_user_list(&self, data: &Value) -> ApiResult<Vec<UserInfo>> {
        let list: Vec<VMessUser> = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal v2ray user list failed: serde_{}", serde_error_class(&e))))?;
        Ok(list
            .iter()
            .map(|u| UserInfo {
                uid: u.uid,
                uuid: u.vmess_uid.clone(),
                device_limit: self.device_limit.load(Ordering::Relaxed),
                speed_limit: self.user_speed_limit(u.speed_limit),
                ..Default::default()
            })
            .collect())
    }

    pub fn parse_trojan_user_list(&self, data: &Value) -> ApiResult<Vec<UserInfo>> {
        let list: Vec<TrojanUser> = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal trojan user list failed: serde_{}", serde_error_class(&e))))?;
        Ok(list
            .iter()
            .map(|u| UserInfo {
                uid: u.uid,
                uuid: u.password.clone(),
                device_limit: self.device_limit.load(Ordering::Relaxed),
                speed_limit: self.user_speed_limit(u.speed_limit),
                ..Default::default()
            })
            .collect())
    }

    pub fn parse_ss_user_list(&self, data: &Value) -> ApiResult<Vec<UserInfo>> {
        let list: Vec<SSUser> = serde_json::from_value(data.clone())
            .map_err(|e| ApiError::other(format!("unmarshal ss user list failed: serde_{}", serde_error_class(&e))))?;
        Ok(list
            .iter()
            .map(|u| UserInfo {
                uid: u.uid,
                passwd: u.passwd.clone(),
                device_limit: self.device_limit.load(Ordering::Relaxed),
                speed_limit: self.user_speed_limit(u.speed_limit),
                ..Default::default()
            })
            .collect())
    }
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/node/{}", kind, self.node_id);
        let rb = self.common_request(reqwest::Method::GET, &self.url(&path));
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        let parsed = self.parse_response(resp, &path).await?;
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => self.parse_v2ray_node_response(&parsed.data),
            "Trojan" => self.parse_trojan_node_response(&parsed.data),
            "Shadowsocks" => self.parse_ss_node_response(&parsed.data),
            other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
        }
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/userList/{}", kind, self.node_id);
        let rb = self.common_request(reqwest::Method::GET, &self.url(&path));
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        let parsed = self.parse_response(resp, &path).await?;
        // Validate the raw list before either protocol-specific mapper (which uses permissive serde defaults)
        // can turn a damaged item into a zero-value user.
        let raw_users = list_items(&parsed.data, "proxypanel data")?;
        for (idx, item) in raw_users.iter().enumerate() {
            let what = format!("proxypanel data[{}]", idx);
            let obj = list_item_object(item, "proxypanel data", idx)?;
            match self.node_type.as_str() {
                "V2ray" | "Vmess" | "Vless" => {
                    let _ = required_id(obj, "uid", &what)?;
                    let _ = required_string(obj, "vmess_uid", &what)?;
                }
                "Trojan" => {
                    let _ = required_id(obj, "uid", &what)?;
                    let _ = required_string(obj, "password", &what)?;
                }
                "Shadowsocks" => {
                    let _ = required_id(obj, "uid", &what)?;
                    let _ = required_string(obj, "passwd", &what)?;
                }
                other => return Err(ApiError::other(format!("unsupported Node type: {}", other))),
            }
            let _ = optional_u64(obj, "speed_limit", &what)?;
        }
        match self.node_type.as_str() {
            "V2ray" | "Vmess" | "Vless" => self.parse_v2ray_user_list(&parsed.data),
            "Trojan" => self.parse_trojan_user_list(&parsed.data),
            "Shadowsocks" => self.parse_ss_user_list(&parsed.data),
            other => Err(ApiError::other(format!("unsupported Node type: {}", other))),
        }
    }

    async fn report_node_status(&self, status: &NodeStatus) -> ApiResult<()> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/nodeStatus/{}", kind, self.node_id);
        let body = json!({
            "cpu": format!("{}%", status.cpu as i64),
            "mem": format!("{}%", status.mem as i64),
            "net": "",
            "disk": format!("{}%", status.disk as i64),
            "uptime": status.uptime as i64,
        });
        let rb = self.common_request(reqwest::Method::POST, &self.url(&path)).json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        self.parse_response(resp, &path).await?;
        Ok(())
    }

    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/nodeOnline/{}", kind, self.node_id);
        let body: Vec<Value> = online.iter().map(|u| json!({"uid": u.uid, "ip": u.ip})).collect();
        let rb = self.common_request(reqwest::Method::POST, &self.url(&path)).json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        self.parse_response(resp, &path).await?;
        Ok(())
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/userTraffic/{}", kind, self.node_id);
        let body: Vec<Value> = traffic
            .iter()
            .map(|t| json!({"uid": t.uid, "upload": t.upload, "download": t.download}))
            .collect();
        let rb = self.common_request(reqwest::Method::POST, &self.url(&path)).json(&body);
        let resp = self.http.send_once(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        self.parse_response(resp, &path).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/nodeRule/{}", kind, self.node_id);
        let rb = self.common_request(reqwest::Method::GET, &self.url(&path));
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        let parsed = self.parse_response(resp, &path).await?;
        let rule_resp: NodeRule = serde_json::from_value(parsed.data)
            .map_err(|e| ApiError::other(format!("unmarshal node rule failed: serde_{}", serde_error_class(&e))))?;
        let mut rule_list = self.local_rule_list.clone();
        if rule_resp.mode == "reject" {
            for r in rule_resp.rules {
                if r.rule_type == "reg" {
                    match DetectRule::new(r.id as i32, &r.pattern) {
                        Ok(rule) => rule_list.push(rule),
                        Err(e) => tracing::error!("Invalid regex rule id={} '{}': {}", r.id, r.pattern, e),
                    }
                }
            }
        }
        Ok(rule_list)
    }

    async fn report_illegal(&self, results: &[DetectResult]) -> ApiResult<()> {
        let kind = self.kind()?;
        let path = format!("/api/{}/v1/trigger/{}", kind, self.node_id);
        for r in results {
            let body = json!({"uid": r.uid, "rule_id": r.rule_id, "reason": "XrayR cannot save reason"});
            let rb = self.common_request(reqwest::Method::POST, &self.url(&path)).json(&body);
            let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
            self.parse_response(resp, &path).await?;
        }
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

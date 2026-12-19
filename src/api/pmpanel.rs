//! PMPanel API client. Port of `api/pmpanel/pmpanel.go`.

use super::*;
use crate::config::ApiConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NodeInfoResponse {
    #[serde(default, rename = "clazz", deserialize_with = "de_i64")]
    pub class: i64,
    #[serde(default, deserialize_with = "de_f64")]
    pub speedlimit: f64,
    #[serde(default, deserialize_with = "de_string")]
    pub method: String,
    #[serde(default, rename = "trafficRate", deserialize_with = "de_f64")]
    pub traffic_rate: f64,
    #[serde(default, rename = "outServer", deserialize_with = "de_string")]
    pub out_server: String,
    #[serde(default, rename = "outPort", deserialize_with = "de_u64")]
    pub out_port: u64,
    #[serde(default, rename = "alterId", deserialize_with = "de_u64")]
    pub alter_id: u64,
    #[serde(default, deserialize_with = "de_string")]
    pub network: String,
    #[serde(default, deserialize_with = "de_string")]
    pub security: String,
    #[serde(default, deserialize_with = "de_string")]
    pub host: String,
    #[serde(default, deserialize_with = "de_string")]
    pub path: String,
    #[serde(default, deserialize_with = "de_bool")]
    pub grpc: bool,
    #[serde(default, deserialize_with = "de_string")]
    pub sni: String,
}

#[derive(Clone, Deserialize, Default)]
pub struct UserResponse {
    #[serde(default, deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_string")]
    pub passwd: String,
    #[serde(default, deserialize_with = "de_f64")]
    pub node_speedlimit: f64,
    #[serde(default, deserialize_with = "de_i64")]
    pub node_connector: i64,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct Response {
    #[serde(default)]
    ret: u64,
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
            device_limit: cfg.device_limit,
            local_rule_list,
            debug: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn node_type_str(&self) -> ApiResult<&'static str> {
        match self.node_type.as_str() {
            "Shadowsocks" => Ok("ss"),
            "V2ray" => Ok("v2ray"),
            "Trojan" => Ok("trojan"),
            other => Err(ApiError::other(format!("NodeType Error: {}", other))),
        }
    }

    fn get(&self, path: &str, query: &[(&str, String)]) -> reqwest::RequestBuilder {
        self.http.client.get(self.url(path)).header("key", &self.key).query(query)
    }

    fn post(&self, path: &str, body: &Value) -> reqwest::RequestBuilder {
        self.http.client.post(self.url(path)).header("key", &self.key).json(body)
    }

    async fn parse_response(&self, resp: reqwest::Response, path: &str) -> ApiResult<Response> {
        let status = resp.status();
        let text = resp.text().await.map_err(|_| ApiError::other(format!("request {} failed: response body read failed", self.url(path))))?;
        if status.as_u16() >= 400 {
            return Err(ApiError::other(format!("request {} failed: {}", self.url(path), body_snippet(&text))));
        }
        let parsed: Response = serde_json::from_str(&text)
            .map_err(|_| ApiError::other(format!("ret {} invalid", body_snippet(&text))))?;
        if parsed.ret != 200 {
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

    pub fn parse_v2ray_node_response(&self, r: &NodeInfoResponse) -> NodeInfo {
        let mut enable_tls = false;
        let mut path = String::new();
        let mut host = String::new();
        let mut service_name = String::new();
        let transport_protocol = r.network.clone();
        match transport_protocol.as_str() {
            "ws" => {
                host = r.host.clone();
                path = r.path.clone();
            }
            "grpc" => service_name = r.sni.clone(),
            _ => {}
        }
        if r.security == "tls" {
            enable_tls = true;
        }
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: r.out_port as u32,
            speed_limit: self.speed_limit_bps(r.speedlimit),
            alter_id: r.alter_id as u16,
            transport_protocol,
            enable_tls,
            path,
            host,
            enable_vless: self.enable_vless,
            vless_flow: self.vless_flow.clone(),
            service_name,
            ..Default::default()
        }
    }

    pub fn parse_ss_node_response(&self, r: &NodeInfoResponse) -> NodeInfo {
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: r.out_port as u32,
            speed_limit: self.speed_limit_bps(r.speedlimit),
            transport_protocol: "tcp".into(),
            cypher_method: r.method.clone(),
            ..Default::default()
        }
    }

    pub fn parse_trojan_node_response(&self, r: &NodeInfoResponse) -> NodeInfo {
        let mut transport_protocol = "tcp";
        if r.grpc {
            transport_protocol = "grpc";
        }
        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: r.out_port as u32,
            speed_limit: self.speed_limit_bps(r.speedlimit),
            transport_protocol: transport_protocol.into(),
            enable_tls: true,
            host: r.host.clone(),
            service_name: r.sni.clone(),
            ..Default::default()
        }
    }

    pub fn parse_user_list_response(&self, users: &[UserResponse]) -> Vec<UserInfo> {
        users
            .iter()
            .map(|u| {
                let device_limit = if self.device_limit > 0 { self.device_limit } else { u.node_connector };
                let speed_limit = self.speed_limit_bps(u.node_speedlimit);
                UserInfo {
                    uid: u.id,
                    passwd: u.passwd.clone(),
                    uuid: u.passwd.clone(),
                    speed_limit,
                    device_limit,
                    ..Default::default()
                }
            })
            .collect()
    }
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let node_type = self.node_type_str()?;
        let path = "/api/node";
        let rb = self.get(path, &[("type", node_type.to_string()), ("nodeId", self.node_id.to_string())]);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        let parsed = self.parse_response(resp, path).await?;
        let node_resp: NodeInfoResponse = serde_json::from_value(parsed.data)
            .map_err(|e| ApiError::other(format!("unmarshal node info failed: serde_{}", serde_error_class(&e))))?;
        Ok(match self.node_type.as_str() {
            "V2ray" => self.parse_v2ray_node_response(&node_resp),
            "Trojan" => self.parse_trojan_node_response(&node_resp),
            "Shadowsocks" => self.parse_ss_node_response(&node_resp),
            other => return Err(ApiError::other(format!("unsupported Node type: {}", other))),
        })
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        let node_type = self.node_type_str()?;
        let path = "/api/users";
        let rb = self.get(
            path,
            &[
                ("type", node_type.to_string()),
                ("nodeId", self.node_id.to_string()),
                ("all", "true".to_string()),
            ],
        );
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        let parsed = self.parse_response(resp, path).await?;
        let raw_users = list_items(&parsed.data, "pmpanel data")?;
        let mut users: Vec<UserResponse> = Vec::with_capacity(raw_users.len());
        for (idx, item) in raw_users.iter().enumerate() {
            let what = format!("pmpanel data[{}]", idx);
            let obj = list_item_object(item, "pmpanel data", idx)?;
            let id = required_id(obj, "id", &what)?;
            let passwd = required_string(obj, "passwd", &what)?.to_string();
            let node_speedlimit = optional_f64(obj, "node_speedlimit", &what)?.unwrap_or(0.0);
            if node_speedlimit < 0.0 {
                return Err(ApiError::other(format!("{}: 'node_speedlimit' must not be negative", what)));
            }
            let node_connector = optional_i64(obj, "node_connector", &what)?.unwrap_or(0);
            users.push(UserResponse { id, passwd, node_speedlimit, node_connector });
        }
        Ok(self.parse_user_list_response(&users))
    }

    async fn report_node_status(&self, _status: &NodeStatus) -> ApiResult<()> {
        Ok(())
    }

    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()> {
        let node_type = self.node_type_str()?;
        let data: Vec<Value> = online.iter().map(|u| json!({"user_id": u.uid, "ip": u.ip})).collect();
        let body = json!({"type": node_type, "nodeId": self.node_id, "users": Value::Null, "onlines": data});
        let path = "/api/online";
        let rb = self.post(path, &body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let node_type = self.node_type_str()?;
        let data: Vec<Value> = traffic
            .iter()
            .map(|t| json!({"id": t.uid, "up": t.upload, "down": t.download, "ip": ""}))
            .collect();
        let body = json!({"type": node_type, "nodeId": self.node_id, "users": data, "onlines": Value::Null});
        let path = "/api/traffic";
        let rb = self.post(path, &body);
        let resp = self.http.send_once(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        let node_type = self.node_type_str()?;
        let mut rule_list = self.local_rule_list.clone();
        let path = "/api/rules";
        let rb = self.get(path, &[("type", node_type.to_string()), ("nodeId", self.node_id.to_string())]);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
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

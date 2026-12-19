//! BunPanel API client. Port of `api/bunpanel/bunpanel.go`.

use super::*;
use crate::config::ApiConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Server {
    #[serde(default, rename = "serverPort", deserialize_with = "de_i64")]
    pub server_port: i64,
    #[serde(default, deserialize_with = "de_string")]
    pub network: String,
    #[serde(default, deserialize_with = "de_string")]
    pub method: String,
    #[serde(default, deserialize_with = "de_string")]
    pub security: String,
    #[serde(default, deserialize_with = "de_string")]
    pub flow: String,
    #[serde(default, rename = "wsSettings")]
    pub ws_settings: Option<Value>,
    #[serde(default, rename = "realitySettings")]
    pub reality_settings: Option<Value>,
    #[serde(default, rename = "grpcSettings")]
    pub grpc_settings: Option<Value>,
    #[serde(default, rename = "tcpSettings")]
    pub tcp_settings: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct WsSettings {
    #[serde(default, deserialize_with = "de_string")]
    path: String,
    #[serde(default)]
    headers: WsHeaders,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct WsHeaders {
    #[serde(default, rename = "Host", deserialize_with = "de_string")]
    host: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct GrpcSettings {
    #[serde(default, rename = "serviceName", deserialize_with = "de_string")]
    service_name: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct TcpSettings {
    #[serde(default)]
    header: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RealitySettings {
    #[serde(default, deserialize_with = "de_string")]
    dest: String,
    #[serde(default, deserialize_with = "de_u64")]
    xver: u64,
    #[serde(default, rename = "serverNames")]
    server_names: Vec<String>,
    #[serde(default, rename = "privateKey", deserialize_with = "de_string")]
    private_key: String,
    #[serde(default, rename = "minClientVer", deserialize_with = "de_string")]
    min_client_ver: String,
    #[serde(default, rename = "maxClientVer", deserialize_with = "de_string")]
    max_client_ver: String,
    #[serde(default, rename = "maxTimeDiff", deserialize_with = "de_u64")]
    max_time_diff: u64,
    #[serde(default, rename = "proxyProtocolVer", deserialize_with = "de_u64")]
    proxy_protocol_ver: u64,
    #[serde(default, rename = "shortIds")]
    short_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Default)]
pub struct User {
    #[serde(default, deserialize_with = "de_i64")]
    id: i64,
    #[serde(default, deserialize_with = "de_string")]
    uuid: String,
    #[serde(default, rename = "speedLimit", deserialize_with = "de_f64")]
    speed_limit: f64,
    #[serde(default, rename = "ipLimit", deserialize_with = "de_i64")]
    device_limit: i64,
    #[serde(default, rename = "onlineIp", deserialize_with = "de_i64")]
    alive_ip: i64,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct Response {
    #[serde(default, rename = "statusCode", deserialize_with = "de_i64")]
    status_code: i64,
    #[serde(default, deserialize_with = "de_opt_value")]
    datas: Option<Value>,
}

fn de_opt_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    let v = Option::<Value>::deserialize(d)?;
    Ok(v)
}

pub struct ApiClient {
    http: Http,
    api_host: String,
    node_id: i64,
    key: String,
    node_type: String,
    speed_limit: f64,
    device_limit: i64,
    local_rule_list: Vec<DetectRule>,
    last_report_online: Mutex<HashMap<i64, i64>>,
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
            speed_limit: cfg.speed_limit,
            device_limit: cfg.device_limit,
            local_rule_list,
            last_report_online: Mutex::new(HashMap::new()),
            etags: Mutex::new(HashMap::new()),
            debug: AtomicBool::new(false),
        }
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.api_host, path)
    }

    fn with_query(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.query(&[
            ("serverId", self.node_id.to_string()),
            ("nodeType", self.node_type.to_lowercase()),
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

    async fn parse_response(&self, resp: reqwest::Response, path: &str) -> ApiResult<Response> {
        let status = resp.status();
        let text = resp.text().await.map_err(|_| ApiError::other(format!("request {} failed: response body read failed", self.url(path))))?;
        if status.as_u16() >= 400 {
            return Err(ApiError::other(format!("request {} failed: {}", self.url(path), body_snippet(&text))));
        }
        let parsed: Response = serde_json::from_str(&text)
            .map_err(|_| ApiError::other(format!("statusCode {} invalid", body_snippet(&text))))?;
        if parsed.status_code != 200 {
            return Err(ApiError::other(format!("statusCode {} invalid", body_snippet(&text))));
        }
        Ok(parsed)
    }

    pub fn parse_node_info(&self, s: &Server) -> NodeInfo {
        let mut enable_tls = false;
        let mut enable_vless = false;
        let mut enable_reality = false;
        let transport_protocol;
        match self.node_type.as_str() {
            "Shadowsocks" => transport_protocol = "tcp".to_string(),
            "V2ray" => {
                transport_protocol = s.network.clone();
                match s.security.as_str() {
                    "tls" | "xtls" => enable_tls = true,
                    "reality" => {
                        enable_reality = true;
                        enable_vless = true;
                    }
                    _ => {}
                }
            }
            "Trojan" => {
                enable_tls = true;
                transport_protocol = "tcp".to_string();
            }
            _ => transport_protocol = "tcp".to_string(),
        }

        let reality_config = s
            .reality_settings
            .as_ref()
            .and_then(|v| serde_json::from_value::<RealitySettings>(v.clone()).ok())
            .map(|r| RealityConfig {
                dest: r.dest,
                proxy_protocol_ver: if r.proxy_protocol_ver != 0 { r.proxy_protocol_ver } else { r.xver },
                server_names: r.server_names,
                private_key: r.private_key,
                min_client_ver: r.min_client_ver,
                max_client_ver: r.max_client_ver,
                max_time_diff: r.max_time_diff,
                short_ids: r.short_ids,
            });

        let ws = s
            .ws_settings
            .as_ref()
            .and_then(|v| serde_json::from_value::<WsSettings>(v.clone()).ok())
            .unwrap_or_default();
        let grpc = s
            .grpc_settings
            .as_ref()
            .and_then(|v| serde_json::from_value::<GrpcSettings>(v.clone()).ok())
            .unwrap_or_default();
        let tcp = s
            .tcp_settings
            .as_ref()
            .and_then(|v| serde_json::from_value::<TcpSettings>(v.clone()).ok())
            .unwrap_or_default();

        NodeInfo {
            node_type: self.node_type.clone(),
            node_id: self.node_id,
            port: s.server_port as u32,
            alter_id: 0,
            transport_protocol,
            host: ws.headers.host,
            path: ws.path,
            enable_tls,
            enable_vless,
            vless_flow: s.flow.clone(),
            cypher_method: s.method.clone(),
            service_name: grpc.service_name,
            header: tcp.header,
            enable_reality,
            reality_config,
            ..Default::default()
        }
    }

    pub fn parse_user_list_response(&self, users: &[User]) -> Vec<UserInfo> {
        let mut last_map = self.last_report_online.lock().unwrap();
        let mut out = Vec::new();
        for user in users {
            let mut device_limit = if self.device_limit > 0 { self.device_limit } else { user.device_limit };
            if device_limit > 0 && user.alive_ip > 0 {
                let last_online = *last_map.get(&user.id).unwrap_or(&0);
                let local = device_limit - user.alive_ip + last_online;
                if local > 0 {
                    device_limit = local;
                } else if last_online > 0 {
                    device_limit = last_online;
                } else {
                    continue;
                }
            }
            let speed_limit = if self.speed_limit > 0.0 {
                ((self.speed_limit * 1000000.0) / 8.0) as u64
            } else {
                ((user.speed_limit * 1000000.0) / 8.0) as u64
            };
            out.push(UserInfo {
                uid: user.id,
                uuid: user.uuid.clone(),
                passwd: user.uuid.clone(),
                email: format!("{}@bunpanel.user", user.uuid),
                speed_limit,
                device_limit,
                ..Default::default()
            });
        }
        *last_map = HashMap::new();
        out
    }
}

#[async_trait]
impl Api for ApiClient {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        let path = format!("/v2/server/{}/get", self.node_id);
        let etag = self.get_etag("node");
        let rb = self.with_query(self.http.client.get(self.url(&path))).header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(&path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(NODE_NOT_MODIFIED));
        }
        self.set_etag_from("node", &resp);
        let parsed = self.parse_response(resp, &path).await?;
        let datas = parsed.datas.unwrap_or(Value::Null);
        let server: Server = serde_json::from_value(datas)
            .map_err(|e| ApiError::other(format!("unmarshal node info failed: serde_{}", serde_error_class(&e))))?;
        Ok(self.parse_node_info(&server))
    }

    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        let path = "/v2/user/get";
        let etag = self.get_etag("users");
        let rb = self
            .with_query(self.http.client.get(self.url(path)))
            .query(&[("serverId", self.node_id.to_string())])
            .header("If-None-Match", etag);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        if resp.status().as_u16() == 304 {
            return Err(ApiError::NotModified(USER_NOT_MODIFIED));
        }
        // Commit the ETag only after the business status and every user item have been accepted.
        let response_etag = header_etag(&resp);
        let parsed = self.parse_response(resp, path).await?;
        let datas = parsed
            .datas
            .ok_or_else(|| ApiError::other("unmarshal user list failed: missing 'datas' array"))?;
        let raw_users = list_items(&datas, "bunpanel datas")?;
        let mut users: Vec<User> = Vec::with_capacity(raw_users.len());
        for (idx, item) in raw_users.iter().enumerate() {
            let what = format!("bunpanel datas[{}]", idx);
            let obj = list_item_object(item, "bunpanel datas", idx)?;
            let id = required_id(obj, "id", &what)?;
            let uuid = required_string(obj, "uuid", &what)?.to_string();
            let speed_limit = optional_f64(obj, "speedLimit", &what)?.unwrap_or(0.0);
            let device_limit = optional_i64(obj, "ipLimit", &what)?.unwrap_or(0);
            let alive_ip = optional_i64(obj, "onlineIp", &what)?.unwrap_or(0);
            users.push(User { id, uuid, speed_limit, device_limit, alive_ip });
        }
        let mapped = self.parse_user_list_response(&users);
        store_etag_header(&mut self.etags.lock().unwrap(), "users", response_etag);
        Ok(mapped)
    }

    async fn report_node_online_users(&self, online: &[OnlineUser]) -> ApiResult<()> {
        let mut report_online: HashMap<i64, i64> = HashMap::new();
        let data: Vec<Value> = online
            .iter()
            .map(|u| {
                *report_online.entry(u.uid).or_insert(0) += 1;
                json!({"userId": u.uid, "ip": u.ip})
            })
            .collect();
        *self.last_report_online.lock().unwrap() = report_online;
        let path = "/v2/user/online/create";
        let body = json!({ "data": data });
        let rb = self
            .with_query(self.http.client.post(self.url(path)))
            .query(&[("serverId", self.node_id.to_string())])
            .json(&body);
        let resp = self.http.send(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        let path = "/v2/user/data-usage/create";
        let data: Vec<Value> = traffic
            .iter()
            .map(|t| json!({"userId": t.uid, "u": t.upload, "d": t.download}))
            .collect();
        let body = json!({ "data": data });
        let rb = self
            .with_query(self.http.client.post(self.url(path)))
            .query(&[("serverId", self.node_id.to_string())])
            .json(&body);
        let resp = self.http.send_once(rb).await.map_err(|e| ApiError::other(format!("request {} failed: {}", self.url(path), e)))?;
        self.parse_response(resp, path).await?;
        Ok(())
    }

    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> {
        Ok(self.local_rule_list.clone())
    }

    async fn report_node_status(&self, _status: &NodeStatus) -> ApiResult<()> {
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

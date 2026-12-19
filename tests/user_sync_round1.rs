#![cfg(feature = "test-utils")]
//! P0-1 regression tests: authoritative panel user lists and kernel-confirmed user reconciliation.
//!
//! Run with: cargo test --locked --features test-utils --test user_sync_round1 -- --nocapture
//!
//! Kernel faults are deterministic scripts consumed by `fake-xray` (see `FAKE_XRAY_CONTROL_DIR`); tests only
//! poll for observable state with a bounded timeout and never sleep to order a failure.

use prost::Message as ProstMessage;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::api::{build_api, UserInfo};
use xrayr::config::{ApiConfig, PanelConfig};
use xrayr::xray::user::derive_kernel_alias;
use xrayr::runtime::App;
use xrayr::xray::proto::VmessAccount;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        // Cargo-provided scratch directory inside the workspace target tree (writable in restricted sandboxes).
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("xrayr-p01-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Clone)]
struct MockResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl MockResp {
    fn json(body: impl Into<String>) -> Self {
        Self { status: 200, headers: vec![("Content-Type".into(), "application/json".into())], body: body.into() }
    }
    fn json_etag(body: impl Into<String>, etag: &str) -> Self {
        let mut r = Self::json(body);
        r.headers.push(("ETag".into(), etag.into()));
        r
    }
    fn status(status: u16, body: impl Into<String>) -> Self {
        Self { status, headers: vec![("Content-Type".into(), "application/json".into())], body: body.into() }
    }
    fn status_etag(status: u16, body: impl Into<String>, etag: &str) -> Self {
        let mut r = Self::status(status, body);
        r.headers.push(("ETag".into(), etag.into()));
        r
    }
}

struct HttpScript {
    queue: VecDeque<MockResp>,
    /// If a request sends exactly this `If-None-Match`, answer 304 (simulates a real ETag cache).
    sticky_304_tag: Option<String>,
    requests: Vec<Value>,
}

async fn start_http_script() -> (String, Arc<Mutex<HttpScript>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock HTTP");
    let addr = listener.local_addr().unwrap();
    let script = Arc::new(Mutex::new(HttpScript { queue: VecDeque::new(), sticky_304_tag: None, requests: Vec::new() }));
    let script_ref = script.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let script = script_ref.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                                break pos;
                            }
                        }
                        Err(_) => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = serde_json::Map::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), Value::String(v.trim().to_string()));
                    }
                }
                let if_none_match = headers.get("if-none-match").and_then(|v| v.as_str()).map(str::to_string);
                let (response, record) = {
                    let mut state = script.lock().unwrap();
                    let record = json!({
                        "method": method,
                        "path": path,
                        "if_none_match": if_none_match.clone(),
                    });
                    state.requests.push(record.clone());
                    let response = if state.sticky_304_tag.is_some() && state.sticky_304_tag == if_none_match {
                        MockResp::status(304, "")
                    } else {
                        state.queue.pop_front().unwrap_or_else(|| MockResp::status(500, "no scripted response"))
                    };
                    (response, record)
                };
                let _ = record;
                let reason = match response.status {
                    200 => "OK",
                    304 => "Not Modified",
                    400 => "Bad Request",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let mut out = format!("HTTP/1.1 {} {}\r\n", response.status, reason);
                for (k, v) in &response.headers {
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", response.body.len()));
                out.push_str(&response.body);
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{}", addr), script)
}

async fn call_user_list(panel: &str, base: &str, node_type: &str) -> Result<Vec<UserInfo>, xrayr::api::ApiError> {
    let cfg = ApiConfig {
        api_host: base.to_string(),
        node_id: 7,
        key: "token".into(),
        node_type: node_type.into(),
        timeout: 3,
        ..Default::default()
    };
    let api = build_api(panel, cfg).expect("supported panel");
    api.get_user_list().await
}

// ---------------------------------------------------------------------------
// C) get_user_list input boundary: all seven clients
// ---------------------------------------------------------------------------

struct ApiCase {
    panel: &'static str,
    node_type: &'static str,
    valid: &'static str,
    valid_uid: i64,
    uses_etag: bool,
    explicit_empty_ok: bool,
    bad: Vec<(&'static str, String)>,
}

fn api_cases() -> Vec<ApiCase> {
    vec![
        ApiCase {
            panel: "SSpanel",
            node_type: "V2ray",
            valid: r#"{"ret":1,"data":[{"id":41,"passwd":"pw","port":0,"method":"aes-256-gcm","node_speedlimit":10,"node_iplimit":0,"uuid":"uuid-ok","alive_ip":0}]}"#,
            valid_uid: 41,
            uses_etag: true,
            explicit_empty_ok: true,
            bad: vec![
                ("business ret=0", r#"{"ret":0,"data":[{"id":41,"uuid":"uuid-evil"}]}"#.into()),
                ("missing data", r#"{"ret":1}"#.into()),
                ("null data", r#"{"ret":1,"data":null}"#.into()),
                ("object data", r#"{"ret":1,"data":{"id":41}}"#.into()),
                ("string data", r#"{"ret":1,"data":"oops"}"#.into()),
                ("bad item", r#"{"ret":1,"data":[null]}"#.into()),
                ("missing id", r#"{"ret":1,"data":[{"uuid":"uuid-evil","passwd":"pw"}]}"#.into()),
                ("missing uuid", r#"{"ret":1,"data":[{"id":41,"passwd":"pw"}]}"#.into()),
                ("uuid wrong type", r#"{"ret":1,"data":[{"id":41,"uuid":123}]}"#.into()),
                ("id wrong type", r#"{"ret":1,"data":[{"id":"abc","uuid":"uuid-evil"}]}"#.into()),
                ("unknown/malformed fields", r#"{"ret":1,"data":[{"id":41,"uuid":"uuid-evil","node_iplimit":"many"}]}"#.into()),
                ("truncated", r#"{"ret":1,"data":[{"id":41,"uuid":"u"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "V2board",
            node_type: "V2ray",
            valid: r#"{"users":[{"id":7,"uuid":"uuid-ok","speed_limit":10,"device_limit":2}]}"#,
            valid_uid: 7,
            uses_etag: true,
            explicit_empty_ok: false,
            bad: vec![
                ("users null", r#"{"users":null}"#.into()),
                ("users missing", r#"{}"#.into()),
                ("users object", r#"{"users":{"id":7}}"#.into()),
                ("users string", r#"{"users":"oops"}"#.into()),
                ("bad item", r#"{"users":[null]}"#.into()),
                ("missing id", r#"{"users":[{"uuid":"uuid-evil"}]}"#.into()),
                ("missing uuid", r#"{"users":[{"id":7,"speed_limit":0}]}"#.into()),
                ("empty uuid", r#"{"users":[{"id":7,"uuid":""}]}"#.into()),
                ("id wrong type", r#"{"users":[{"id":{},"uuid":"uuid-evil"}]}"#.into()),
                ("speed wrong type", r#"{"users":[{"id":7,"uuid":"uuid-evil","speed_limit":"fast"}]}"#.into()),
                ("truncated", r#"{"users":[{"id":7,"uuid":"u"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "GoV2Panel",
            node_type: "V2ray",
            valid: r#"{"users":[{"id":8,"uuid":"uuid-ok","speed_limit":10}]}"#,
            valid_uid: 8,
            uses_etag: true,
            explicit_empty_ok: false,
            bad: vec![
                ("users null", r#"{"users":null}"#.into()),
                ("users missing", r#"{}"#.into()),
                ("users object", r#"{"users":{"id":8}}"#.into()),
                ("users string", r#"{"users":"oops"}"#.into()),
                ("bad item", r#"{"users":[null]}"#.into()),
                ("missing id", r#"{"users":[{"uuid":"uuid-evil"}]}"#.into()),
                ("missing uuid", r#"{"users":[{"id":8,"speed_limit":0}]}"#.into()),
                ("empty uuid", r#"{"users":[{"id":8,"uuid":""}]}"#.into()),
                ("uuid wrong type", r#"{"users":[{"id":8,"uuid":12}]}"#.into()),
                ("speed wrong type", r#"{"users":[{"id":8,"uuid":"uuid-evil","speed_limit":"fast"}]}"#.into()),
                ("truncated", r#"{"users":[{"id":8,"uuid":"u"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "BunPanel",
            node_type: "V2ray",
            valid: r#"{"statusCode":200,"datas":[{"id":9,"uuid":"uuid-ok","speedLimit":10,"ipLimit":0,"onlineIp":0}]}"#,
            valid_uid: 9,
            uses_etag: true,
            explicit_empty_ok: true,
            bad: vec![
                ("business statusCode=500", r#"{"statusCode":500,"datas":[{"id":9,"uuid":"uuid-evil"}]}"#.into()),
                ("statusCode missing", r#"{"datas":[{"id":9,"uuid":"uuid-evil"}]}"#.into()),
                ("datas missing", r#"{"statusCode":200}"#.into()),
                ("datas null", r#"{"statusCode":200,"datas":null}"#.into()),
                ("datas object", r#"{"statusCode":200,"datas":{"id":9}}"#.into()),
                ("datas string", r#"{"statusCode":200,"datas":"oops"}"#.into()),
                ("bad item", r#"{"statusCode":200,"datas":[null]}"#.into()),
                ("missing id", r#"{"statusCode":200,"datas":[{"uuid":"uuid-evil"}]}"#.into()),
                ("missing uuid", r#"{"statusCode":200,"datas":[{"id":9}]}"#.into()),
                ("empty uuid", r#"{"statusCode":200,"datas":[{"id":9,"uuid":""}]}"#.into()),
                ("speed wrong type", r#"{"statusCode":200,"datas":[{"id":9,"uuid":"uuid-evil","speedLimit":"fast"}]}"#.into()),
                ("truncated", r#"{"statusCode":200,"datas":[{"id":9"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "V2RaySocks",
            node_type: "V2ray",
            valid: r#"{"ret":1,"data":[{"id":10,"v2ray_user":{"uuid":"uuid-ok","email":"ok@example.com","alter_id":0,"speed_limit":10,"device_limit":0}}]}"#,
            valid_uid: 10,
            uses_etag: true,
            explicit_empty_ok: true,
            bad: vec![
                ("business ret=0", r#"{"ret":0,"data":[{"id":10,"v2ray_user":{"uuid":"uuid-evil","email":"bad@example.com"}}]}"#.into()),
                ("business status=error", r#"{"status":"error","data":[{"id":10,"v2ray_user":{"uuid":"uuid-evil","email":"bad@example.com"}}]}"#.into()),
                ("data-only empty list is ambiguous", r#"{"data":[]}"#.into()),
                ("contradictory success markers", r#"{"success":true,"ret":1,"code":500,"data":[{"id":10,"v2ray_user":{"uuid":"uuid-evil","email":"bad@example.com"}}]}"#.into()),
                ("explicit success with failing code", r#"{"ret":1,"code":500,"data":[]}"#.into()),
                ("data missing", r#"{"ret":1}"#.into()),
                ("data null", r#"{"ret":1,"data":null}"#.into()),
                ("data object", r#"{"ret":1,"data":{"id":10}}"#.into()),
                ("data string", r#"{"ret":1,"data":"oops"}"#.into()),
                ("bad item", r#"{"ret":1,"data":[null]}"#.into()),
                ("missing id", r#"{"ret":1,"data":[{"v2ray_user":{"uuid":"uuid-evil","email":"bad@example.com"}}]}"#.into()),
                ("missing v2ray_user", r#"{"ret":1,"data":[{"id":10}]}"#.into()),
                ("missing uuid", r#"{"ret":1,"data":[{"id":10,"v2ray_user":{"email":"bad@example.com"}}]}"#.into()),
                ("missing email", r#"{"ret":1,"data":[{"id":10,"v2ray_user":{"uuid":"uuid-evil"}}]}"#.into()),
                ("uuid wrong type", r#"{"ret":1,"data":[{"id":10,"v2ray_user":{"uuid":5,"email":"bad@example.com"}}]}"#.into()),
                ("truncated", r#"{"ret":1,"data":[{"id":10"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "PMpanel",
            node_type: "V2ray",
            valid: r#"{"ret":200,"data":[{"id":11,"passwd":"pw-ok","node_speedlimit":10,"node_connector":0}]}"#,
            valid_uid: 11,
            uses_etag: false,
            explicit_empty_ok: true,
            bad: vec![
                ("business ret=500", r#"{"ret":500,"data":[{"id":11,"passwd":"pw-evil"}]}"#.into()),
                ("data missing", r#"{"ret":200}"#.into()),
                ("data null", r#"{"ret":200,"data":null}"#.into()),
                ("data object", r#"{"ret":200,"data":{"id":11}}"#.into()),
                ("bad item", r#"{"ret":200,"data":[null]}"#.into()),
                ("missing id", r#"{"ret":200,"data":[{"passwd":"pw-evil"}]}"#.into()),
                ("missing passwd", r#"{"ret":200,"data":[{"id":11}]}"#.into()),
                ("null passwd", r#"{"ret":200,"data":[{"id":11,"passwd":null}]}"#.into()),
                ("passwd wrong type", r#"{"ret":200,"data":[{"id":11,"passwd":123}]}"#.into()),
                ("speed wrong type", r#"{"ret":200,"data":[{"id":11,"passwd":"pw-evil","node_speedlimit":"fast"}]}"#.into()),
                ("truncated", r#"{"ret":200,"data":[{"id":11"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
        ApiCase {
            panel: "Proxypanel",
            node_type: "V2ray",
            valid: r#"{"status":"success","code":0,"message":"ok","data":[{"uid":12,"vmess_uid":"uuid-ok","speed_limit":10}]}"#,
            valid_uid: 12,
            uses_etag: false,
            explicit_empty_ok: true,
            bad: vec![
                ("business status=error", r#"{"status":"error","code":500,"message":"boom","data":[{"uid":12,"vmess_uid":"uuid-evil"}]}"#.into()),
                ("business status=success but contradictory code=500", r#"{"status":"success","code":500,"message":"boom","data":[{"uid":12,"vmess_uid":"uuid-evil"}]}"#.into()),
                ("business status missing", r#"{"code":0,"data":[{"uid":12,"vmess_uid":"uuid-evil"}]}"#.into()),
                ("data missing", r#"{"status":"success","code":0}"#.into()),
                ("data null", r#"{"status":"success","code":0,"data":null}"#.into()),
                ("data object", r#"{"status":"success","code":0,"data":{"uid":12}}"#.into()),
                ("bad item", r#"{"status":"success","code":0,"data":[null]}"#.into()),
                ("missing uid", r#"{"status":"success","code":0,"data":[{"vmess_uid":"uuid-evil"}]}"#.into()),
                ("missing vmess_uid", r#"{"status":"success","code":0,"data":[{"uid":12}]}"#.into()),
                ("vmess_uid wrong type", r#"{"status":"success","code":0,"data":[{"uid":12,"vmess_uid":77}]}"#.into()),
                ("speed wrong type", r#"{"status":"success","code":0,"data":[{"uid":12,"vmess_uid":"uuid-evil","speed_limit":"fast"}]}"#.into()),
                ("truncated", r#"{"status":"success","code":0,"data":[{"uid":12"#.into()),
                ("garbage", "not-json".into()),
            ],
        },
    ]
}

#[tokio::test]
async fn api_bad_user_lists_are_rejected_and_do_not_poison_etag() {
    let mut failures = Vec::new();
    for case in api_cases() {
        for (label, bad_body) in &case.bad {
            let (base, script) = start_http_script().await;
            {
                let mut st = script.lock().unwrap();
                if case.uses_etag {
                    st.queue.push_back(MockResp::json_etag(bad_body.clone(), "\"poison\""));
                    st.sticky_304_tag = Some("\"poison\"".into());
                } else {
                    st.queue.push_back(MockResp::json(bad_body.clone()));
                }
                st.queue.push_back(MockResp::json_etag(case.valid, "\"good\""));
            }
            match call_user_list(case.panel, &base, case.node_type).await {
                Ok(users) => failures.push(format!("{} / {}: bad list was accepted as {} users", case.panel, label, users.len())),
                Err(_) => {
                    // A rejected response must not have committed its ETag. With the sticky 304 rule a poisoned
                    // ETag makes the corrected follow-up come back as NotModified instead of valid data.
                    match call_user_list(case.panel, &base, case.node_type).await {
                        Ok(users) if users.len() == 1 && users[0].uid == case.valid_uid => {}
                        Ok(users) => failures.push(format!("{} / {}: corrected list returned wrong users {:?}", case.panel, label, users)),
                        Err(e) => failures.push(format!("{} / {}: corrected response was not accepted after rejected one (poisoned ETag or parser): {}", case.panel, label, e)),
                    }
                }
            }
        }
        // HTTP-level failures (including 400, with an ETag on the error response): rejected, and cannot poison
        // the corrected follow-up.
        for http_status in [400u16, 500] {
            let (base, script) = start_http_script().await;
            {
                let mut st = script.lock().unwrap();
                st.queue.push_back(MockResp::status_etag(http_status, r#"{"error":"upstream failure"}"#, "\"poison\""));
                st.queue.push_back(MockResp::json_etag(case.valid, "\"good\""));
                if case.uses_etag {
                    st.sticky_304_tag = Some("\"poison\"".into());
                }
            }
            match call_user_list(case.panel, &base, case.node_type).await {
                Ok(users) => failures.push(format!("{} / HTTP {}: error response was accepted as {} users", case.panel, http_status, users.len())),
                Err(_) => match call_user_list(case.panel, &base, case.node_type).await {
                    Ok(users) if users.len() == 1 && users[0].uid == case.valid_uid => {}
                    Ok(users) => failures.push(format!("{} / HTTP {}: corrected list returned wrong users {:?}", case.panel, http_status, users)),
                    Err(e) => failures.push(format!("{} / HTTP {}: corrected list rejected after HTTP error: {}", case.panel, http_status, e)),
                },
            }
        }
        // Explicit protocol success with a structurally valid empty list.
        let (base, script) = start_http_script().await;
        let empty_body = match case.panel {
            "SSpanel" | "V2RaySocks" => r#"{"ret":1,"data":[]}"#.to_string(),
            "PMpanel" => r#"{"ret":200,"data":[]}"#.to_string(),
            "Proxypanel" => r#"{"status":"success","code":0,"message":"ok","data":[]}"#.to_string(),
            "BunPanel" => r#"{"statusCode":200,"datas":[]}"#.to_string(),
            _ => r#"{"users":[]}"#.to_string(),
        };
        script.lock().unwrap().queue.push_back(MockResp::json(empty_body));
        match (call_user_list(case.panel, &base, case.node_type).await, case.explicit_empty_ok) {
            (Ok(users), true) if users.is_empty() => {}
            (Err(_), false) => {}
            (Ok(users), false) => failures.push(format!("{}: conservative empty rejection was relaxed ({} users)", case.panel, users.len())),
            (Err(e), true) => failures.push(format!("{}: explicit successful empty list rejected: {}", case.panel, e)),
            (Ok(users), true) => failures.push(format!("{}: empty list mapped to {} users", case.panel, users.len())),
        }
    }
    // Legacy V2RaySocks backend used by this port returns data only, without a status envelope. A non-empty,
    // structurally valid list must keep working; lack of a status only makes an empty list ambiguous.
    {
        let (base, script) = start_http_script().await;
        script.lock().unwrap().queue.push_back(MockResp::json_etag(
            r#"{"data":[{"id":10,"v2ray_user":{"uuid":"uuid-legacy","email":"legacy@example.com","alter_id":0,"speed_limit":10,"device_limit":0}}]}"#,
            "\"legacy-good\"",
        ));
        match call_user_list("V2RaySocks", &base, "V2ray").await {
            Ok(users) if users.len() == 1 && users[0].uid == 10 && users[0].uuid == "uuid-legacy" => {}
            Ok(users) => failures.push(format!("V2RaySocks / legacy data-only valid list mapped incorrectly: {:?}", users)),
            Err(e) => failures.push(format!("V2RaySocks / legacy data-only valid list was rejected: {}", e)),
        }
    }
    assert!(failures.is_empty(), "get_user_list boundary failures:\n{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------
// A/B) Runtime reconciliation against the scripted kernel
// ---------------------------------------------------------------------------

static RUNTIME_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TAG: &str = "V2ray_0.0.0.0_443";
const RUNTIME_API_KEY: &str = "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046";

#[derive(Clone)]
struct TestUser {
    uid: i64,
    uuid: String,
    speed: f64,
}

fn users_json(users: &[TestUser]) -> String {
    let data: Vec<Value> = users
        .iter()
        .map(|u| {
            json!({
                "id": u.uid,
                "passwd": format!("pw-{}", u.uid),
                "port": 0,
                "method": "aes-256-gcm",
                "node_speedlimit": u.speed,
                "node_iplimit": 0,
                "uuid": u.uuid,
                "alive_ip": 0
            })
        })
        .collect();
    json!({"ret": 1, "data": data}).to_string()
}

fn kernel_email(uid: i64) -> String {
    // P1-15: the fake kernel only ever sees the controller-bound, keyed alias label.
    let alias = derive_kernel_alias(RUNTIME_API_KEY, "SSpanel", 41, uid).expect("strong synthetic test key");
    format!("{}|{}|{}", TAG, alias.as_str(), uid)
}

fn kernel_email_v2board(uid: i64) -> String {
    let alias = derive_kernel_alias(RUNTIME_API_KEY, "V2board", 41, uid).expect("strong synthetic test key");
    format!("{}|{}|{}", TAG, alias.as_str(), uid)
}

fn vmess_account_hex(uuid: &str) -> String {
    let account = VmessAccount { id: uuid.to_string() };
    hex::encode(account.encode_to_vec())
}

struct PanelState {
    users_body: String,
    users_etag: String,
    user_list_requests: u64,
}

fn v2board_users_json(users: &[TestUser]) -> String {
    let list: Vec<Value> = users
        .iter()
        .map(|u| json!({"id": u.uid, "uuid": u.uuid, "speed_limit": u.speed as i64, "device_limit": 0}))
        .collect();
    json!({"users": list}).to_string()
}

async fn start_panel_kind(initial_users: Vec<TestUser>, v2board: bool) -> (u16, Arc<Mutex<PanelState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind panel");
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(PanelState {
        users_body: if v2board { v2board_users_json(&initial_users) } else { users_json(&initial_users) },
        users_etag: "\"users-v1\"".into(),
        user_list_requests: 0,
    }));
    let state_ref = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let state = state_ref.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                                break pos;
                            }
                        }
                        Err(_) => return,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path_full = parts.next().unwrap_or("").to_string();
                let path = path_full.split('?').next().unwrap_or("").to_string();
                let mut content_length = 0usize;
                let mut if_none_match = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                        if k.eq_ignore_ascii_case("if-none-match") {
                            if_none_match = v.trim().to_string();
                        }
                    }
                }
                let body_start = header_end + 4;
                while buf.len() < body_start + content_length {
                    match stream.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                enum Reply {
                    Status(u16, Vec<(&'static str, String)>, String),
                }
                let reply: Reply = if method == "GET" && path == if v2board { "/api/v1/server/UniProxy/user" } else { "/mod_mu/users" } {
                    let mut st = state.lock().unwrap();
                    st.user_list_requests += 1;
                    if !if_none_match.is_empty() && if_none_match == st.users_etag {
                        Reply::Status(304, vec![("ETag", st.users_etag.clone())], String::new())
                    } else {
                        Reply::Status(200, vec![("Content-Type", "application/json".into()), ("ETag", st.users_etag.clone())], st.users_body.clone())
                    }
                } else if v2board && method == "GET" && path == "/api/v1/server/UniProxy/config" {
                    Reply::Status(
                        200,
                        vec![("Content-Type", "application/json".into())],
                        r#"{"server_port":"443","network":"tcp","tls":0}"#.to_string(),
                    )
                } else if !v2board && method == "GET" && path == "/mod_mu/nodes/41/info" {
                    let node = json!({
                        "ret": 1,
                        "data": {
                            "node_group": 1, "node_class": 1, "node_speedlimit": 100, "traffic_rate": 1, "sort": 1,
                            "server": "", "type": "v2ray", "version": "2023.2",
                            "custom_config": {
                                "offset_port_node": "443", "host": "", "network": "tcp", "security": "none",
                                "enable_vless": "0", "path": ""
                            }
                        }
                    });
                    Reply::Status(200, vec![("Content-Type", "application/json".into())], node.to_string())
                } else if method == "POST" {
                    Reply::Status(200, vec![("Content-Type", "application/json".into())], r#"{"ret":1,"data":null}"#.to_string())
                } else {
                    Reply::Status(200, vec![("Content-Type", "application/json".into())], r#"{"ret":1,"data":[]}"#.to_string())
                };
                let Reply::Status(status, headers, body) = reply;
                let reason = if status == 304 { "Not Modified" } else { "OK" };
                let mut out = format!("HTTP/1.1 {} {}\r\n", status, reason);
                for (k, v) in headers {
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body));
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, state)
}

fn set_panel_users(panel: &Arc<Mutex<PanelState>>, users: &[TestUser], etag: &str) {
    let mut st = panel.lock().unwrap();
    st.users_body = users_json(users);
    st.users_etag = etag.to_string();
}

fn set_panel_raw(panel: &Arc<Mutex<PanelState>>, body: &str, etag: &str) {
    let mut st = panel.lock().unwrap();
    st.users_body = body.to_string();
    st.users_etag = etag.to_string();
}

fn set_v2board_users(panel: &Arc<Mutex<PanelState>>, users: &[TestUser], etag: &str) {
    let mut st = panel.lock().unwrap();
    st.users_body = v2board_users_json(users);
    st.users_etag = etag.to_string();
}

async fn wait_for_panel_requests(panel: &Arc<Mutex<PanelState>>, at_least: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let seen = panel.lock().unwrap().user_list_requests;
        if seen >= at_least {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for panel polls: saw {} want {}", seen, at_least);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn start_runtime(
    test_name: &str,
    control: Value,
    initial_users: Vec<TestUser>,
) -> (Arc<App>, Arc<Mutex<PanelState>>, TempDir, PathBuf) {
    start_runtime_kind(test_name, control, initial_users, false).await
}

async fn start_runtime_kind(
    test_name: &str,
    control: Value,
    initial_users: Vec<TestUser>,
    v2board: bool,
) -> (Arc<App>, Arc<Mutex<PanelState>>, TempDir, PathBuf) {
    let dir = TempDir::new(test_name);
    let control_dir = dir.path().join("control");
    std::fs::create_dir_all(&control_dir).unwrap();
    std::fs::write(control_dir.join("control.json"), serde_json::to_vec(&control).unwrap()).unwrap();
    std::fs::write(dir.path().join("rules.txt"), "").unwrap();
    std::env::set_var("FAKE_XRAY_CONTROL_DIR", &control_dir);
    std::env::set_var("FAKE_XRAY_NO_ACCESS", "1");
    let (panel_port, panel) = start_panel_kind(initial_users, v2board).await;
    let panel_type = if v2board { "V2board" } else { "SSpanel" };
    let yaml = format!(
        r#"
Log:
  Level: info
  AccessPath: {dir}/access.log
Nodes:
  - PanelType: "{panel_type}"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel_port}"
      ApiKey: "{RUNTIME_API_KEY}"
      NodeID: 41
      NodeType: V2ray
      Timeout: 5
    ControllerConfig:
      ListenIP: 0.0.0.0
      UpdatePeriodic: 1
      DisableGetRule: true
"#,
        dir = dir.path().display().to_string().replace('\\', "/"),
        panel_port = panel_port,
        panel_type = panel_type,
        RUNTIME_API_KEY = RUNTIME_API_KEY
    );
    let config_path = dir.path().join("config.yml");
    std::fs::write(&config_path, yaml).unwrap();
    let cfg = PanelConfig::load(&config_path).expect("load runtime config");
    let xray_bin = PathBuf::from(env!("CARGO_BIN_EXE_fake-xray"));
    let app = App::start(cfg, xray_bin).await.expect("start runtime with fake xray");
    (app, panel, dir, control_dir)
}

fn read_kernel_state(control_dir: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(control_dir.join("state.json")).ok()?;
    serde_json::from_str(&text).ok()
}

async fn wait_for_kernel<F>(control_dir: &Path, timeout: Duration, what: &str, mut predicate: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut last = None;
    loop {
        if let Some(state) = read_kernel_state(control_dir) {
            if predicate(&state) {
                return state;
            }
            last = Some(state);
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for kernel condition: {}; last state: {}", what, last.map(|v| v.to_string()).unwrap_or_else(|| "<none>".into()));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn kernel_account(state: &Value, uid: i64) -> Option<String> {
    kernel_account_identity(state, &kernel_email(uid))
}

fn kernel_account_identity(state: &Value, identity: &str) -> Option<String> {
    state
        .get("users")?
        .get(TAG)?
        .get(identity)?
        .get("account_hex")?
        .as_str()
        .map(str::to_string)
}

fn kernel_identities(state: &Value) -> Vec<String> {
    state
        .get("users")
        .and_then(|u| u.get(TAG))
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn kernel_user_count(state: &Value) -> usize {
    state.get("users").and_then(|u| u.get(TAG)).and_then(|m| m.as_object()).map(|m| m.len()).unwrap_or(0)
}

fn action_count(state: &Value, action: &str, uid: i64) -> u64 {
    action_count_identity(state, action, &kernel_email(uid))
}

fn action_count_identity(state: &Value, action: &str, identity: &str) -> u64 {
    state
        .get("counts")
        .and_then(|c| c.get(format!("{}:{}", action, identity)))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_failure_is_retried_when_panel_keeps_returning_304() {
    let _guard = RUNTIME_GUARD.lock().await;
    let u1 = TestUser { uid: 1, uuid: "uuid-1".into(), speed: 100.0 };
    let u2 = TestUser { uid: 2, uuid: "uuid-2".into(), speed: 100.0 };
    let mut control = json!({});
    control["remove"] = json!({ kernel_email(2): ["definite"] });
    let (app, panel, _dir, control_dir) = start_runtime("remove-retry", control, vec![u1.clone(), u2.clone()]).await;
    // Both users were registered during startup.
    wait_for_kernel(&control_dir, Duration::from_secs(2), "initial two users", |s| kernel_user_count(s) == 2).await;
    // The panel removes uid 2. Its ETag changes, then stays stable (subsequent polls are 304 / unchanged).
    set_panel_users(&panel, &[u1], "\"users-v2\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(5), "uid 2 removed after transient RemoveUser failure", |s| {
        kernel_account(s, 2).is_none()
    })
    .await;
    assert!(kernel_account(&state, 1).is_some(), "the surviving user must remain registered");
    assert!(action_count(&state, "remove", 2) >= 2, "RemoveUser must be retried, got {}", action_count(&state, "remove", 2));
    assert!(panel.lock().unwrap().user_list_requests >= 2, "panel should have served further polls, including 304s");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 1 && report.applied == 1 && report.pending == 0, "unexpected report: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_add_failures_are_retried_and_do_not_block_other_users() {
    let _guard = RUNTIME_GUARD.lock().await;
    let users = vec![
        TestUser { uid: 1, uuid: "uuid-1".into(), speed: 100.0 },
        TestUser { uid: 2, uuid: "uuid-2".into(), speed: 100.0 },
        TestUser { uid: 3, uuid: "uuid-3".into(), speed: 100.0 },
    ];
    let mut control = json!({});
    control["add"] = json!({
        kernel_email(2): ["definite", "definite"],
        kernel_email(3): ["ambiguous", "definite"],
    });
    let (app, _panel, _dir, control_dir) = start_runtime("startup-add-retry", control, users).await;
    let state = wait_for_kernel(&control_dir, Duration::from_secs(7), "all three users converge", |s| {
        kernel_user_count(s) == 3 && (1..=3).all(|uid| kernel_account(s, uid).as_deref() == Some(vmess_account_hex(&format!("uuid-{}", uid)).as_str()))
    })
    .await;
    assert_eq!(action_count(&state, "add", 1), 1, "already-applied user must not be churned");
    assert!(action_count(&state, "add", 2) >= 3, "uid 2 must be retried until success, got {}", action_count(&state, "add", 2));
    // uid 3 first had an ambiguous Add. Compensation removes the possibly-present user; the fake kernel reports
    // not-found (already absent), which must be treated as convergence rather than blocking forever.
    assert!(action_count(&state, "add", 3) >= 2, "uid 3 must be retried, got {}", action_count(&state, "add", 3));
    assert!(action_count(&state, "remove", 3) >= 1, "ambiguous Add must be compensated before re-adding");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 3 && report.applied == 3 && report.pending == 0, "unexpected report: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_and_speed_updates_converge_after_remove_and_add_failures() {
    let _guard = RUNTIME_GUARD.lock().await;
    let v1 = TestUser { uid: 1, uuid: "uuid-v1".into(), speed: 100.0 };
    let mut control = json!({});
    // First RemoveUser of the credential update fails once. First AddUser calls: initial(v1)=normal,
    // credential update(v2)=normal, speed update(v3)=definite failure once, then success.
    control["remove"] = json!({ kernel_email(1): ["definite"] });
    control["add"] = json!({ kernel_email(1): ["normal", "normal", "definite"] });
    let (app, panel, _dir, control_dir) = start_runtime("update-converge", control, vec![v1]).await;
    wait_for_kernel(&control_dir, Duration::from_secs(2), "initial user", |s| kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v1").as_str())).await;

    // Credential rotation: the first RemoveUser fails; old applied must remain authoritative and new config pending.
    let v2 = TestUser { uid: 1, uuid: "uuid-v2".into(), speed: 100.0 };
    set_panel_users(&panel, &[v2.clone()], "\"users-v2\"");
    wait_for_kernel(&control_dir, Duration::from_secs(3), "first RemoveUser rejection observed", |s| action_count(s, "remove", 1) >= 1).await;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let report = app.controllers[0].user_sync_snapshot();
        if report.pending > 0 {
            assert_eq!(report.desired, 1, "{}", report.summary());
            assert_eq!(report.applied, 1, "old config must stay applied until RemoveUser is confirmed: {}", report.summary());
            assert_eq!(report.pending_items[0].action, "replace", "{}", report.summary());
            assert_eq!(report.pending_items[0].attempts, 1, "{}", report.summary());
            assert_eq!(report.pending_items[0].last_failure.as_deref(), Some("definite"), "{}", report.summary());
            assert!(!report.converged, "partial update must not claim convergence");
            break;
        }
        assert!(Instant::now() < deadline, "pending replace not visible: {}", report.summary());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state = wait_for_kernel(&control_dir, Duration::from_secs(7), "credential rotation confirmed", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v2").as_str()) && action_count(s, "add", 1) >= 2 && action_count(s, "remove", 1) >= 2
    })
    .await;
    assert!(action_count(&state, "remove", 1) >= 2, "failed RemoveUser during rotation must be retried");
    assert!(action_count(&state, "add", 1) >= 2, "new credential must be added only after confirmed removal");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.applied == 1 && report.pending == 0, "rotation should converge: {}", report.summary());

    // Speed-only update: old config removed successfully, first AddUser of the new config fails definitely.
    // The user must not stay missing even though the panel keeps returning the same (new) list afterwards.
    let v3 = TestUser { uid: 1, uuid: "uuid-v2".into(), speed: 300.0 };
    set_panel_users(&panel, &[v3], "\"users-v3\"");
    wait_for_kernel(&control_dir, Duration::from_secs(4), "speed update AddUser rejection observed", |s| {
        action_count(s, "remove", 1) >= 3 && action_count(s, "add", 1) >= 3
    })
    .await;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let report = app.controllers[0].user_sync_snapshot();
        if report.pending > 0 {
            assert_eq!(report.desired, 1, "{}", report.summary());
            assert_eq!(report.applied, 0, "new config must not be marked applied after a failed AddUser: {}", report.summary());
            assert_eq!(report.pending_items[0].action, "add", "{}", report.summary());
            assert_eq!(report.pending_items[0].attempts, 1, "{}", report.summary());
            assert_eq!(report.pending_items[0].last_failure.as_deref(), Some("definite"), "{}", report.summary());
            assert!(!report.converged, "failed update must not claim convergence");
            break;
        }
        assert!(Instant::now() < deadline, "pending add not visible: {}", report.summary());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state = wait_for_kernel(&control_dir, Duration::from_secs(8), "speed update re-added after failed AddUser", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v2").as_str()) && action_count(s, "add", 1) >= 4
    })
    .await;
    assert!(action_count(&state, "add", 1) >= 4, "failed AddUser for the updated user must be retried, got {}", action_count(&state, "add", 1));
    assert!(action_count(&state, "remove", 1) >= 3, "update path must confirm old removal for each replacement, got {}", action_count(&state, "remove", 1));
    assert_eq!(kernel_user_count(&state), 1, "no duplicate kernel users after updates");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 1 && report.applied == 1 && report.pending == 0, "speed update should converge: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_add_that_was_applied_is_compensated_before_using_new_credentials() {
    let _guard = RUNTIME_GUARD.lock().await;
    let v1 = TestUser { uid: 1, uuid: "uuid-v1".into(), speed: 100.0 };
    let mut control = json!({});
    // The first Add actually reaches the kernel but the response is lost (ambiguous_applied).
    control["add"] = json!({ kernel_email(1): ["ambiguous_applied"] });
    let (app, panel, _dir, control_dir) = start_runtime("ambiguous-compensate", control, vec![v1]).await;
    // The kernel really contains v1 even though the caller only saw a timeout.
    wait_for_kernel(&control_dir, Duration::from_secs(2), "ambiguous add landed in kernel", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v1").as_str())
    })
    .await;
    // Before the next retry the panel rotates the credential. A blind Add would get "already exists" and a naive
    // implementation would either mark v2 applied (false) or loop forever. Compensation must remove v1, then add v2.
    let v2 = TestUser { uid: 1, uuid: "uuid-v2".into(), speed: 100.0 };
    set_panel_users(&panel, &[v2], "\"users-v2\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(6), "kernel converges to v2 only", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v2").as_str())
    })
    .await;
    assert!(action_count(&state, "remove", 1) >= 1, "ambiguous prior Add must be compensated with RemoveUser first");
    assert!(action_count(&state, "add", 1) >= 2, "new credential must be added after compensation");
    assert_eq!(kernel_user_count(&state), 1);
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 1 && report.applied == 1 && report.pending == 0, "ambiguous retry should converge: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn already_exists_answer_is_compensated_before_it_counts_as_applied() {
    let _guard = RUNTIME_GUARD.lock().await;
    let user = TestUser { uid: 1, uuid: "uuid-1".into(), speed: 100.0 };
    let mut control = json!({});
    // The kernel answers "already exists" and has an account under this identity, but that answer alone
    // does not prove the stored credential/config equals the desired one. It must stay pending until a
    // confirmed RemoveUser clears the slot and the desired config is added with an explicit success.
    control["add"] = json!({ kernel_email(1): ["already_exists_applied"] });
    let (app, panel, _dir, control_dir) = start_runtime("already-exists", control, vec![user]).await;
    let state = wait_for_kernel(&control_dir, Duration::from_secs(5), "already exists compensated and desired config confirmed", |s| {
        action_count(s, "add", 1) >= 2
            && action_count(s, "remove", 1) >= 1
            && kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-1").as_str())
    })
    .await;
    assert_eq!(action_count(&state, "remove", 1), 1, "existing slot must be explicitly cleared once");
    assert_eq!(action_count(&state, "add", 1), 2, "the first already-exists answer is not counted as success");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 1 && report.applied == 1 && report.pending == 0, "compensated add must converge: {}", report.summary());
    // Let several further monitor cycles run: once explicitly confirmed, the user must not churn again.
    let seen = panel.lock().unwrap().user_list_requests;
    wait_for_panel_requests(&panel, seen + 2).await;
    let state = read_kernel_state(&control_dir).unwrap();
    assert_eq!(action_count(&state, "add", 1), 2, "confirmed config must be recorded in applied, not retried: {}", state);
    assert_eq!(action_count(&state, "remove", 1), 1);
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_bad_user_list_causes_no_destructive_rpc_and_corrected_list_is_applied() {
    let _guard = RUNTIME_GUARD.lock().await;
    let u1 = TestUser { uid: 1, uuid: "uuid-1".into(), speed: 100.0 };
    let u2 = TestUser { uid: 2, uuid: "uuid-2".into(), speed: 100.0 };
    let (app, panel, _dir, control_dir) = start_runtime("bad-list-runtime", json!({}), vec![u1.clone(), u2.clone()]).await;
    wait_for_kernel(&control_dir, Duration::from_secs(2), "initial two users", |s| kernel_user_count(s) == 2).await;
    let before = panel.lock().unwrap().user_list_requests;
    // Structurally broken authoritative list: uid 2 is incomplete (no uuid). Old behavior accepted it as an empty
    // credential and replaced/deleted the healthy kernel user. It must be rejected and pinned by no ETag.
    set_panel_raw(
        &panel,
        r#"{"ret":1,"data":[{"id":1,"passwd":"pw-1","uuid":"uuid-1","node_speedlimit":100,"node_iplimit":0},{"id":2}]}"#,
        "\"users-bad\"",
    );
    wait_for_panel_requests(&panel, before + 3).await;
    let state = read_kernel_state(&control_dir).unwrap();
    assert_eq!(kernel_user_count(&state), 2, "bad list must not remove either healthy user: {}", state);
    assert_eq!(kernel_account(&state, 1).as_deref(), Some(vmess_account_hex("uuid-1").as_str()), "{}", state);
    assert_eq!(kernel_account(&state, 2).as_deref(), Some(vmess_account_hex("uuid-2").as_str()), "{}", state);
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 2 && report.applied == 2 && report.pending == 0, "old state must stay intact: {}", report.summary());

    // Panel repair: the corrected representation must be accepted (a rejected ETag cannot pin a 304).
    set_panel_users(&panel, &[u1], "\"users-good\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(4), "corrected list applied", |s| kernel_user_count(s) == 1).await;
    assert!(kernel_account(&state, 1).is_some());
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 1 && report.applied == 1 && report.pending == 0, "corrected list should converge: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_operations_keep_retrying_even_while_panel_list_payload_is_rejected() {
    let _guard = RUNTIME_GUARD.lock().await;
    let u1 = TestUser { uid: 1, uuid: "uuid-1".into(), speed: 100.0 };
    let u2 = TestUser { uid: 2, uuid: "uuid-2".into(), speed: 100.0 };
    let mut control = json!({});
    control["add"] = json!({ kernel_email(2): ["definite", "definite", "definite"] });
    let (app, panel, _dir, control_dir) = start_runtime("retry-while-bad", control, vec![u1, u2]).await;
    // Startup confirmed uid 1 and left uid 2 pending. From now on the panel returns truncated JSON for the list.
    assert!(action_count(&read_kernel_state(&control_dir).unwrap(), "add", 2) >= 1);
    set_panel_raw(&panel, r#"{"ret":1,"data":[{"id":1"#, "\"users-broken\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(8), "pending uid 2 converges while list payload stays rejected", |s| {
        action_count(s, "add", 2) >= 4 && kernel_account(s, 2).as_deref() == Some(vmess_account_hex("uuid-2").as_str())
    })
    .await;
    assert!(kernel_account(&state, 1).is_some(), "already applied uid 1 must stay untouched");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(report.converged && report.desired == 2 && report.applied == 2 && report.pending == 0, "pending work should converge on old desired state: {}", report.summary());
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_user_with_uncertain_add_is_explicitly_removed_not_forgotten() {
    let _guard = RUNTIME_GUARD.lock().await;
    let user = TestUser { uid: 1, uuid: "uuid-orphan".into(), speed: 100.0 };
    let mut control = json!({});
    // The first Add really landed but its response was lost. Keep the first compensating Remove failing so the
    // user is still in the uncertain set when the panel revokes it.
    control["add"] = json!({ kernel_email(1): ["ambiguous_applied"] });
    control["remove"] = json!({ kernel_email(1): ["definite"] });
    let (app, panel, _dir, control_dir) = start_runtime("revoke-uncertain", control, vec![user]).await;
    let state = wait_for_kernel(&control_dir, Duration::from_secs(2), "uncertain Add landed in kernel", |s| {
        kernel_account_identity(s, &kernel_email(1)).as_deref() == Some(vmess_account_hex("uuid-orphan").as_str())
    })
    .await;
    assert_eq!(action_count_identity(&state, "add", &kernel_email(1)), 1);
    let report = app.controllers[0].user_sync_snapshot();
    assert!(!report.converged && report.desired == 1 && report.applied == 0 && report.pending == 1, "{}", report.summary());

    // Explicit successful empty list revokes the user. The possibly-landed credential is now an orphan from the
    // desired list's point of view, but it must still be explicitly removed by a compensating RPC.
    set_panel_users(&panel, &[], "\"users-revoked\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(8), "orphan credential explicitly removed", |s| {
        kernel_user_count(s) == 0 && action_count_identity(s, "remove", &kernel_email(1)) >= 2
    })
    .await;
    assert_eq!(action_count_identity(&state, "add", &kernel_email(1)), 1, "revoked user must not be re-added");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let report = app.controllers[0].user_sync_snapshot();
        if report.converged {
            assert_eq!((report.desired, report.applied, report.pending), (0, 0, 0), "{}", report.summary());
            break;
        }
        assert!(Instant::now() < deadline, "orphan removal must converge once confirmed: {}", report.summary());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2board_identity_rotation_withholds_new_credential_until_old_identity_is_confirmed_removed() {
    let _guard = RUNTIME_GUARD.lock().await;
    let uid = 7;
    let old = TestUser { uid, uuid: "old-uuid".into(), speed: 100.0 };
    let new = TestUser { uid, uuid: "new-uuid".into(), speed: 100.0 };
    // P1-15裁定：V2board 的原始 email 曾嵌入 rotating UUID；现在 kernel identity 只依赖
    // panel/key/node/uid，因此换 UUID 后 old_identity == new_identity。P0-1 仍必须按完整
    // UserInfo 不等先移除旧账户，确认后才添加新凭据；不能因 label 相同而误判 unchanged。
    let old_identity = kernel_email_v2board(uid);
    let new_identity = old_identity.clone();
    let mut control = json!({});
    // Reject the old account's removal for several cycles. Its stable pseudonymous label is already
    // present in the kernel with the old credential; the new credential must not be added (and must
    // not trigger an already-exists/compensating churn) during that window.
    control["remove"] = json!({ old_identity.clone(): ["definite", "definite", "definite", "definite"] });
    let (app, panel, _dir, control_dir) = start_runtime_kind("v2board-identity-rotate", control, vec![old.clone()], true).await;
    wait_for_kernel(&control_dir, Duration::from_secs(2), "old v2board identity registered", |s| {
        kernel_account_identity(s, &old_identity).as_deref() == Some(vmess_account_hex("old-uuid").as_str())
    })
    .await;
    set_v2board_users(&panel, &[new.clone()], "\"v2users-v2\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(4), "old account removal rejected", |s| {
        action_count_identity(s, "remove", &old_identity) >= 1
    })
    .await;
    assert_eq!(action_count_identity(&state, "add", &new_identity), 1, "only the original account add may be visible while old removal is failing; new credential must not be added: {state}");
    assert_eq!(kernel_account_identity(&state, &old_identity).as_deref(), Some(vmess_account_hex("old-uuid").as_str()));
    assert_eq!(kernel_identities(&state), vec![old_identity.clone()], "only the old credential may exist at this point");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(!report.converged && report.desired == 1 && report.applied == 1, "{}", report.summary());
    assert_eq!(report.pending_items.len(), 1, "{}", report.summary());
    assert_eq!(report.pending_items[0].action, "replace", "{}", report.summary());
    assert_eq!(report.pending_items[0].identity, old_identity, "{}", report.summary());

    // After the transient rejections clear, old removal is confirmed first and only then is the new identity added.
    let state = wait_for_kernel(&control_dir, Duration::from_secs(10), "rotation converges to new credential only under the stable alias", |s| {
        kernel_account_identity(s, &new_identity).as_deref() == Some(vmess_account_hex("new-uuid").as_str())
            // Same stable alias now holds the new credential; the old credential is gone iff the
            // account value is exactly the new one (checked above) and only one identity exists.
            && kernel_identities(s) == vec![new_identity.clone()]
            && action_count_identity(s, "remove", &old_identity) >= 5
            && action_count_identity(s, "add", &new_identity) >= 2
    })
    .await;
    assert_eq!(action_count_identity(&state, "add", &new_identity), 2, "initial old-credential add + confirmed new-credential add");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let report = app.controllers[0].user_sync_snapshot();
        if report.converged {
            assert_eq!((report.desired, report.applied, report.pending), (1, 1, 0), "{}", report.summary());
            break;
        }
        assert!(Instant::now() < deadline, "rotation must not leave pending work: {}", report.summary());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    app.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_remove_is_not_reported_present_when_desired_rolls_back_to_old_config() {
    let _guard = RUNTIME_GUARD.lock().await;
    let v1 = TestUser { uid: 1, uuid: "uuid-v1".into(), speed: 100.0 };
    let v2 = TestUser { uid: 1, uuid: "uuid-v2".into(), speed: 100.0 };
    let mut control = json!({});
    // Each early Remove is reported as an ambiguous timeout after the kernel actually deleted the credential.
    control["remove"] = json!({ kernel_email(1): ["ambiguous_removed", "ambiguous_removed", "ambiguous_removed", "ambiguous_removed"] });
    let (app, panel, _dir, control_dir) = start_runtime("ambiguous-remove-rollback", control, vec![v1.clone()]).await;
    wait_for_kernel(&control_dir, Duration::from_secs(2), "initial v1 applied", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v1").as_str())
    })
    .await;
    assert_eq!(action_count(&read_kernel_state(&control_dir).unwrap(), "add", 1), 1);

    set_panel_users(&panel, &[v2], "\"users-v2\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(4), "ambiguous removal never confirmed", |s| {
        action_count(s, "remove", 1) >= 2
    })
    .await;
    assert_eq!(kernel_user_count(&state), 0, "fake kernel deleted on the ambiguous Remove: {state}");
    assert_eq!(action_count(&state, "add", 1), 1, "replacement must not be added while old removal is unconfirmed");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(!report.converged && report.desired == 1 && report.applied == 0 && report.pending >= 1, "{}", report.summary());
    assert!(report.pending_items.iter().any(|p| p.last_failure.as_deref() == Some("ambiguous")), "{}", report.summary());

    // The panel reverts to v1 before removal is confirmed. The old applied entry was uncertain, so it must not
    // simply become "present" again; the controller must keep retrying and actually re-add the credential.
    set_panel_users(&panel, &[v1.clone()], "\"users-v3\"");
    let state = wait_for_kernel(&control_dir, Duration::from_secs(4), "post-rollback removal still unconfirmed", |s| {
        action_count(s, "remove", 1) >= 3
    })
    .await;
    assert_eq!(kernel_user_count(&state), 0, "{state}");
    assert_eq!(action_count(&state, "add", 1), 1, "rollback must not claim the never-confirmed presence; real re-add is required");
    let report = app.controllers[0].user_sync_snapshot();
    assert!(!report.converged && report.applied == 0 && report.pending >= 1, "rollback falsely converged: {}", report.summary());

    let state = wait_for_kernel(&control_dir, Duration::from_secs(10), "v1 actually re-added after confirmed absence", |s| {
        kernel_account(s, 1).as_deref() == Some(vmess_account_hex("uuid-v1").as_str())
            && kernel_user_count(s) == 1
            && action_count(s, "add", 1) >= 2
            && action_count(s, "remove", 1) >= 5
    })
    .await;
    assert_eq!(kernel_user_count(&state), 1);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let report = app.controllers[0].user_sync_snapshot();
        if report.converged {
            assert_eq!((report.desired, report.applied, report.pending), (1, 1, 0), "{}", report.summary());
            break;
        }
        assert!(Instant::now() < deadline, "re-added user must converge: {}", report.summary());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    app.shutdown().await;
}

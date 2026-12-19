//! Fake xray-core binary used by the runtime smoke test (`--features test-utils`).
//! It accepts `run -c <config.json>`, serves the subset of the Xray gRPC API used by XrayR-rs
//! (AlterInbound add/remove user, StatsService GetStats, LoggerService RestartLogger) and optionally appends
//! synthetic access-log lines so that the full monitoring pipeline can be exercised without a real
//! xray-core binary.
//!
//! P0-1 fault-injection harness (opt-in, only when `FAKE_XRAY_CONTROL_DIR` is set): the directory may
//! contain `control.json` with per-email scripted outcomes for AddUser / RemoveUser. The fake keeps an
//! in-memory kernel user table and writes it, together with every AlterInbound call, to `state.json`.
//! Without the environment variable this binary behaves like the original smoke-test helper.

use bytes::Bytes;
use h2::server;
use prost::Message;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use xrayr::xray::proto::*;

fn grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let data = msg.encode_to_vec();
    let mut out = Vec::with_capacity(5 + data.len());
    out.push(0);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

/// Result of one AlterInbound mutation. `status == "0"` is gRPC OK.
struct AlterOutcome {
    status: &'static str,
    message: Option<&'static str>,
}

impl AlterOutcome {
    fn ok() -> Self {
        Self { status: "0", message: None }
    }
    fn err(status: &'static str, message: &'static str) -> Self {
        Self { status, message: Some(message) }
    }
}

#[derive(Default)]
struct KernelState {
    /// inbound tag -> kernel email -> {"type": ..., "account_hex": ...}
    users: HashMap<String, HashMap<String, serde_json::Value>>,
    /// "add:<email>" or "remove:<email>" -> scripted modes consumed in order
    rules: HashMap<String, Vec<String>>,
    consumed: HashMap<String, usize>,
    calls: Vec<serde_json::Value>,
    counts: HashMap<String, u64>,
}

impl KernelState {
    fn load_rules(control_dir: Option<&Path>) -> HashMap<String, Vec<String>> {
        let mut rules = HashMap::new();
        let Some(dir) = control_dir else { return rules };
        let Ok(text) = std::fs::read_to_string(dir.join("control.json")) else { return rules };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { return rules };
        for action in ["add", "remove"] {
            if let Some(map) = value.get(action).and_then(|v| v.as_object()) {
                for (email, modes) in map {
                    if let Some(arr) = modes.as_array() {
                        rules.insert(
                            format!("{}:{}", action, email),
                            arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                        );
                    }
                }
            }
        }
        rules
    }

    fn next_mode(&mut self, action: &str, email: &str) -> String {
        let key = format!("{}:{}", action, email);
        let Some(list) = self.rules.get(&key) else { return "normal".to_string() };
        let idx = self.consumed.entry(key).or_insert(0);
        let mode = list.get(*idx).cloned().unwrap_or_else(|| "normal".to_string());
        *idx += 1;
        mode
    }

    fn note_call(&mut self, action: &str, tag: &str, email: &str, mode: &str, outcome: &str) -> u64 {
        let key = format!("{}:{}", action, email);
        let attempt = self.counts.entry(key).or_insert(0);
        *attempt += 1;
        self.calls.push(serde_json::json!({
            "action": action,
            "tag": tag,
            "email": email,
            "mode": mode,
            "outcome": outcome,
            "attempt": *attempt,
        }));
        *attempt
    }

    fn write_snapshot(&self, control_dir: Option<&Path>) {
        let Some(dir) = control_dir else { return };
        let value = serde_json::json!({
            "users": self.users,
            "calls": self.calls,
            "counts": self.counts,
        });
        let Ok(bytes) = serde_json::to_vec(&value) else { return };
        let tmp = dir.join("state.json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("state.json"));
        }
    }

    fn add_user(&mut self, tag: &str, email: &str, account: serde_json::Value, control_dir: Option<&Path>) -> AlterOutcome {
        let mode = self.next_mode("add", email);
        let exists = self.users.get(tag).map(|m| m.contains_key(email)).unwrap_or(false);
        let outcome = match mode.as_str() {
            "definite" => {
                self.note_call("add", tag, email, &mode, "definite_error");
                AlterOutcome::err("3", "invalid_argument: simulated_definite_rejection")
            }
            "ambiguous" => {
                self.note_call("add", tag, email, &mode, "ambiguous_not_applied");
                AlterOutcome::err("4", "simulated_timeout: response_lost")
            }
            "ambiguous_applied" => {
                self.users.entry(tag.to_string()).or_default().insert(email.to_string(), account);
                self.note_call("add", tag, email, &mode, "ambiguous_applied");
                AlterOutcome::err("4", "simulated_timeout: response_lost")
            }
            "already_exists_applied" => {
                self.users.entry(tag.to_string()).or_default().insert(email.to_string(), account);
                self.note_call("add", tag, email, &mode, "already_exists");
                AlterOutcome::err("6", "user_already_exists")
            }
            _ => {
                if exists {
                    self.note_call("add", tag, email, &mode, "already_exists");
                    AlterOutcome::err("6", "user_already_exists")
                } else {
                    self.users.entry(tag.to_string()).or_default().insert(email.to_string(), account);
                    self.note_call("add", tag, email, &mode, "ok");
                    AlterOutcome::ok()
                }
            }
        };
        self.write_snapshot(control_dir);
        outcome
    }

    fn remove_user(&mut self, tag: &str, email: &str, control_dir: Option<&Path>) -> AlterOutcome {
        let mode = self.next_mode("remove", email);
        let current = self
            .users
            .get(tag)
            .and_then(|m| m.get(email))
            .cloned();
        let outcome = match mode.as_str() {
            "definite" => {
                // A definite rejection must not mutate the kernel.
                self.note_call("remove", tag, email, &mode, if current.is_some() { "definite_error" } else { "definite_error_absent" });
                AlterOutcome::err("3", "invalid_argument: simulated_definite_rejection")
            }
            "ambiguous" => {
                // Unknown outcome without mutating here: the caller must not assume removal succeeded.
                self.note_call("remove", tag, email, &mode, "ambiguous_not_applied");
                AlterOutcome::err("4", "simulated_timeout: response_lost")
            }
            "ambiguous_removed" => {
                let existed = self.users.get_mut(tag).and_then(|m| m.remove(email)).is_some();
                self.note_call("remove", tag, email, &mode, if existed { "ambiguous_removed" } else { "already_absent" });
                AlterOutcome::err("4", "simulated_timeout: response_lost")
            }
            "success" => {
                let _ = self.users.get_mut(tag).and_then(|m| m.remove(email));
                self.note_call("remove", tag, email, &mode, "ok");
                AlterOutcome::ok()
            }
            _ => {
                let existed = self.users.get_mut(tag).and_then(|m| m.remove(email)).is_some();
                if existed {
                    self.note_call("remove", tag, email, &mode, "ok");
                    AlterOutcome::ok()
                } else {
                    self.note_call("remove", tag, email, &mode, "not_found");
                    AlterOutcome::err("5", "user_not_found")
                }
            }
        };
        self.write_snapshot(control_dir);
        outcome
    }
}

fn load_kernel(control_dir: Option<&Path>) -> KernelState {
    let rules = KernelState::load_rules(control_dir);
    KernelState { rules, ..Default::default() }
}

#[tokio::main]
async fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let mut config_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-c" && i + 1 < args.len() {
            config_path = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    let path = config_path.expect("fake-xray: usage: fake-xray run -c <config.json>");
    let text = std::fs::read_to_string(&path).expect("fake-xray: read config");
    let cfg: serde_json::Value = serde_json::from_str(&text).expect("fake-xray: parse config");
    let api_port = cfg["inbounds"][0]["port"].as_u64().expect("fake-xray: api inbound port") as u16;
    let tag = cfg["inbounds"]
        .get(1)
        .and_then(|v| v["tag"].as_str())
        .unwrap_or("tag")
        .to_string();
    let access_log = cfg["log"]["access"].as_str().unwrap_or("").to_string();
    let control_dir: Option<Arc<PathBuf>> = std::env::var("FAKE_XRAY_CONTROL_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| Arc::new(PathBuf::from(s)));

    let uplink: i64 = std::env::var("FAKE_XRAY_UPLINK").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
    let downlink: i64 = std::env::var("FAKE_XRAY_DOWNLINK").ok().and_then(|v| v.parse().ok()).unwrap_or(1400);
    let counters: Arc<Mutex<HashMap<String, i64>>> = Arc::new(Mutex::new(HashMap::new()));
    // P1-15: the test kernel must use the exact email XrayR actually bound and AddUser'ed, never a
    // guessed raw `tag||1` identity. Counters/access lines therefore start only after a successful
    // AddUser of the controller's pseudonymous label.
    let active_email: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let kernel: Arc<Mutex<KernelState>> = Arc::new(Mutex::new(load_kernel(control_dir.as_deref().map(|p| p.as_path()))));
    {
        let k = kernel.lock().unwrap();
        k.write_snapshot(control_dir.as_deref().map(|p| p.as_path()));
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", api_port))
        .await
        .expect("fake-xray: bind api port");
    println!("fake-xray listening on 127.0.0.1:{} (tag={})", api_port, tag);

    // Synthetic access log writer (first line hits the blacklist/audit regex "torrent").
    if std::env::var("FAKE_XRAY_NO_ACCESS").is_err() && !access_log.is_empty() {
        // Like real xray-core, create the access log file at startup before any line is written.
        let _ = std::fs::OpenOptions::new().create(true).append(true).open(&access_log);
        let access_log = access_log.clone();
        let tag = tag.clone();
        let active_email = active_email.clone();
        tokio::spawn(async move {
            let mut n = 0u64;
            loop {
                tokio::time::sleep(Duration::from_millis(700)).await;
                n += 1;
                let Some(email) = active_email.lock().unwrap().clone() else { continue };
                let ip = if n % 2 == 0 { "9.9.9.9" } else { "9.9.9.8" };
                let dest = if n == 1 { "tracker.torrent.org" } else { "example.com" };
                let line = format!(
                    "2026/12/15 15:04:05 from {}:12345 accepted tcp:{}:443 [{} >> freedom] email: {}\n",
                    ip, dest, tag, email
                );
                if let Ok(mut f) = tokio::fs::OpenOptions::new().create(true).append(true).open(&access_log).await {
                    let _ = f.write_all(line.as_bytes()).await;
                    let _ = f.flush().await;
                }
            }
        });
    }

    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
                    let counters = counters.clone();
                    let control_dir = control_dir.clone();
                    let kernel = kernel.clone();
                    let active_email = active_email.clone();
                    tokio::spawn(async move {
            let Ok(mut conn) = server::handshake(stream).await else { return };
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let counters = counters.clone();
                let control_dir = control_dir.clone();
                let kernel = kernel.clone();
                let active_email = active_email.clone();
                tokio::spawn(async move {
                    let path = req.uri().path().to_string();
                    let mut body = req.into_body();
                    let mut buf: Vec<u8> = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        buf.extend_from_slice(&chunk);
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let payload: &[u8] = if buf.len() >= 5 { &buf[5..] } else { &[] };
                    let mut outcome = AlterOutcome::ok();
                    let response_bytes: Vec<u8> = match path.as_str() {
                        "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                            if let Ok(req) = AlterInboundRequest::decode(payload) {
                                if let Some(op) = req.operation {
                                    if op.r#type == TYPE_ADD_USER {
                                        if let Ok(add) = AddUserOperation::decode(op.value.as_slice()) {
                                            if let Some(u) = add.user {
                                                println!("fake-xray: AddUser {} -> {}", u.email, req.tag);
                                                let account = u.account.clone().map(|a| {
                                                    serde_json::json!({"type": a.r#type, "account_hex": hex::encode(&a.value)})
                                                });
                                                if let Some(account) = account {
                                                    let dir = control_dir.as_deref().map(|p| p.as_path());
                                                    outcome = kernel.lock().unwrap().add_user(&req.tag, &u.email, account, dir);
                                                    if outcome.status == "0" {
                                                        // Mirror a real kernel: a newly accepted account gets per-user
                                                        // stats under the exact bound label; no raw panel email is known here.
                                                        *active_email.lock().unwrap() = Some(u.email.clone());
                                                        let mut c = counters.lock().unwrap();
                                                        c.insert(format!("user>>>{}>>>traffic>>>uplink", u.email), uplink);
                                                        c.insert(format!("user>>>{}>>>traffic>>>downlink", u.email), downlink);
                                                    }
                                                }
                                            }
                                        }
                                    } else if op.r#type == TYPE_REMOVE_USER {
                                        if let Ok(rm) = RemoveUserOperation::decode(op.value.as_slice()) {
                                            println!("fake-xray: RemoveUser {} <- {}", rm.email, req.tag);
                                            let dir = control_dir.as_deref().map(|p| p.as_path());
                                            outcome = kernel.lock().unwrap().remove_user(&req.tag, &rm.email, dir);
                                        }
                                    }
                                }
                            }
                            grpc_frame(&AlterInboundResponse {})
                        }
                        "/xray.app.stats.command.StatsService/GetStats" => {
                            let req = GetStatsRequest::decode(payload).unwrap_or(GetStatsRequest {
                                name: String::new(),
                                reset: false,
                            });
                            let value = {
                                let mut c = counters.lock().unwrap();
                                let v = c.get(&req.name).copied().unwrap_or(0);
                                if req.reset {
                                    c.insert(req.name.clone(), 0);
                                }
                                v
                            };
                            grpc_frame(&GetStatsResponse {
                                stat: Some(Stat {
                                    name: req.name,
                                    value,
                                }),
                            })
                        }
                        "/xray.app.log.command.LoggerService/RestartLogger" => grpc_frame(&RestartLoggerResponse {}),
                        _ => Vec::new(),
                    };
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let Ok(mut send) = respond.send_response(resp, false) else { return };
                    let mut trailers = http::HeaderMap::new();
                    if outcome.status == "0" {
                        let _ = send.send_data(Bytes::from(response_bytes), false);
                        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    } else {
                        trailers.insert("grpc-status", http::HeaderValue::from_static(outcome.status));
                        if let Some(message) = outcome.message {
                            if let Ok(value) = http::HeaderValue::from_str(message) {
                                trailers.insert("grpc-message", value);
                            }
                        }
                    }
                    let _ = send.send_trailers(trailers);
                });
            }
        });
    }
}

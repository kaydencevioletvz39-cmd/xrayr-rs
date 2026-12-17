//! Fake xray-core binary used by the runtime smoke test (`--features test-utils`).
//!
//! It accepts `run -c <config.json>`, serves the subset of the Xray gRPC API used by XrayR-rs
//! (AlterInbound add/remove user, StatsService GetStats, RestartLogger) and optionally appends
//! synthetic access-log lines so the full monitoring pipeline can be exercised without a real
//! xray-core binary.

use bytes::Bytes;
use h2::server;
use prost::Message;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use xrayr::xray::proto::*;

fn grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let data = msg.encode_to_vec();
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(0);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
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

    let uplink: i64 = std::env::var("FAKE_XRAY_UPLINK").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
    let downlink: i64 = std::env::var("FAKE_XRAY_DOWNLINK").ok().and_then(|v| v.parse().ok()).unwrap_or(1400);
    // Optional failure injection for the runtime user-sync test:
    // reject the first N AddUser calls whose email contains
    // FAKE_XRAY_FAIL_ADD_MATCH (and likewise RemoveUser with
    // FAKE_XRAY_FAIL_REMOVE_MATCH / FAKE_XRAY_FAIL_REMOVES) with an explicit
    // gRPC error. Later calls succeed, so the test can observe pending ->
    // retry -> recovered without the panel changing its user list again.
    let fail_add_match = std::env::var("FAKE_XRAY_FAIL_ADD_MATCH").unwrap_or_default();
    let fail_remove_match = std::env::var("FAKE_XRAY_FAIL_REMOVE_MATCH").unwrap_or_default();
    let fail_adds: usize = std::env::var("FAKE_XRAY_FAIL_ADDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let fail_removes: usize = std::env::var("FAKE_XRAY_FAIL_REMOVES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let add_failures_left = Arc::new(AtomicUsize::new(fail_adds));
    let remove_failures_left = Arc::new(AtomicUsize::new(fail_removes));
    let email = format!("{}||1", tag);
    let counters: Arc<Mutex<HashMap<String, i64>>> = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut c = counters.lock().unwrap();
        c.insert(format!("user>>>{}>>>traffic>>>uplink", email), uplink);
        c.insert(format!("user>>>{}>>>traffic>>>downlink", email), downlink);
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
        let email = email.clone();
        tokio::spawn(async move {
            let mut n = 0u64;
            loop {
                tokio::time::sleep(Duration::from_millis(700)).await;
                n += 1;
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
        let add_failures_left = add_failures_left.clone();
        let remove_failures_left = remove_failures_left.clone();
        let fail_add_match = fail_add_match.clone();
        let fail_remove_match = fail_remove_match.clone();
        tokio::spawn(async move {
            let Ok(mut conn) = server::handshake(stream).await else { return };
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let counters = counters.clone();
                let fail_add_match = fail_add_match.clone();
                let fail_remove_match = fail_remove_match.clone();
                let add_failures_left = add_failures_left.clone();
                let remove_failures_left = remove_failures_left.clone();
                tokio::spawn(async move {
                    let path = req.uri().path().to_string();
                    let mut body = req.into_body();
                    let mut buf: Vec<u8> = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        buf.extend_from_slice(&chunk);
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let payload: &[u8] = if buf.len() >= 5 { &buf[5..] } else { &[] };
                    let mut grpc_status: u32 = 0;
                    let mut grpc_message = String::new();
                    let response_bytes: Vec<u8> = match path.as_str() {
                        "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                            if let Ok(req) = AlterInboundRequest::decode(payload) {
                                if let Some(op) = req.operation {
                                    if op.r#type == TYPE_ADD_USER {
                                        if let Ok(add) = AddUserOperation::decode(op.value.as_slice()) {
                                            if let Some(u) = add.user {
                                                if !fail_add_match.is_empty()
                                                    && u.email.contains(&fail_add_match)
                                                    && add_failures_left.load(Ordering::SeqCst) > 0
                                                {
                                                    add_failures_left.fetch_sub(1, Ordering::SeqCst);
                                                    println!("fake-xray: REJECT AddUser {} -> {}", u.email, req.tag);
                                                    grpc_status = 13; // INTERNAL
                                                    grpc_message = format!("injected AddUser failure for {}", u.email);
                                                } else {
                                                    println!("fake-xray: AddUser {} -> {}", u.email, req.tag);
                                                    // Synthetic per-user counters for confirmed users.
                                                    let mut c = counters.lock().unwrap();
                                                    c.entry(format!("user>>>{}>>>traffic>>>uplink", u.email)).or_insert(uplink);
                                                    c.entry(format!("user>>>{}>>>traffic>>>downlink", u.email)).or_insert(downlink);
                                                    drop(c);
                                                }
                                            }
                                        }
                                    } else if op.r#type == TYPE_REMOVE_USER {
                                        if let Ok(rm) = RemoveUserOperation::decode(op.value.as_slice()) {
                                            if !fail_remove_match.is_empty()
                                                && rm.email.contains(&fail_remove_match)
                                                && remove_failures_left.load(Ordering::SeqCst) > 0
                                            {
                                                remove_failures_left.fetch_sub(1, Ordering::SeqCst);
                                                println!("fake-xray: REJECT RemoveUser {} <- {}", rm.email, req.tag);
                                                grpc_status = 13; // INTERNAL
                                                grpc_message = format!("injected RemoveUser failure for {}", rm.email);
                                            } else {
                                                println!("fake-xray: RemoveUser {} <- {}", rm.email, req.tag);
                                                let mut c = counters.lock().unwrap();
                                                c.remove(&format!("user>>>{}>>>traffic>>>uplink", rm.email));
                                                c.remove(&format!("user>>>{}>>>traffic>>>downlink", rm.email));
                                            }
                                        }
                                    }
                                }
                            }
                            if grpc_status == 0 {
                                grpc_frame(&AlterInboundResponse {})
                            } else {
                                Vec::new()
                            }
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
                    let _ = send.send_data(Bytes::from(response_bytes), false);
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    if grpc_status != 0 {
                        if let Ok(v) = http::HeaderValue::from_str(&grpc_status.to_string()) {
                            trailers.insert("grpc-status", v);
                        }
                        // gRPC percent-encodes the status message; the test
                        // messages are plain ASCII words and spaces.
                        let encoded: String = grpc_message
                            .bytes()
                            .map(|b| {
                                if b.is_ascii_alphanumeric() {
                                    (b as char).to_string()
                                } else {
                                    format!("%{:02X}", b)
                                }
                            })
                            .collect();
                        if let Ok(v) = http::HeaderValue::from_str(&encoded) {
                            trailers.insert("grpc-message", v);
                        }
                    }
                    let _ = send.send_trailers(trailers);
                });
            }
        });
    }
}

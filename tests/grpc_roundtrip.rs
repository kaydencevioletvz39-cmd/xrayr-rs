//! End-to-end gRPC roundtrip tests: runs a tiny HTTP/2 gRPC mock server (h2) and drives the real
//! `XrayClient` against it, decoding the protobuf payloads on the server side.
//!
//! P0-2 slice 1: `read_stat` is non-destructive and classifies Value (including a legitimate zero),
//! pinned-v1.8.20 Missing, TransportAmbiguous and OtherError. Every GetStats request sent by the
//! client, including the readiness probe, must carry `reset=false`.

use bytes::Bytes;
use h2::server;
use prost::Message;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use xrayr::xray::grpc::{StatRead, XrayClient};
use xrayr::xray::proto::*;

fn grpc_frame<M: Message>(msg: &M) -> Vec<u8> {
    let data = msg.encode_to_vec();
    let mut out = Vec::with_capacity(data.len() + 5);
    out.push(0);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&data);
    out
}

type SharedLog = Arc<Mutex<Vec<String>>>;

struct MockReply {
    status: &'static str,
    message: Option<String>,
    payload: Vec<u8>,
}

impl MockReply {
    fn ok(payload: Vec<u8>) -> Self {
        Self {
            status: "0",
            message: None,
            payload,
        }
    }
    fn err(status: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            message: Some(message.into()),
            payload: Vec::new(),
        }
    }
}

fn ok_stat(name: &str, value: i64) -> MockReply {
    MockReply::ok(grpc_frame(&GetStatsResponse {
        stat: Some(Stat {
            name: name.to_string(),
            value,
        }),
    }))
}

fn scripted_get_stats(name: &str) -> MockReply {
    match name {
        "zero" => ok_stat(name, 0),
        "negative" => ok_stat(name, -7),
        // Observed pinned Xray-core v1.8.20 missing-counter answer: Unknown + fixed prefix + exact name.
        "missing" => MockReply::err("2", format!("app/stats/command: {} not found.", name)),
        "missing-bare" => MockReply::err("2", format!("{} not found.", name)),
        // Anything less than the exact pinned answer must NOT be folded to Missing/zero.
        "other-name-not-found" => MockReply::err("2", "app/stats/command: some other counter not found."),
        "suffix-not-found" => MockReply::err("2", format!("app/stats/command: {} not found. extra", name)),
        "wrong-code-not-found" => MockReply::err("5", format!("app/stats/command: {} not found.", name)),
        // Observed client-side transport failure text from the real gRPC experiment.
        "unknown-transport" => MockReply::err("2", "transport error"),
        "h2-protocol" => MockReply::err("2", "h2 protocol error: connection reset"),
        "unavailable" => MockReply::err("14", "upstream unavailable"),
        "deadline" => MockReply::err("4", "deadline exceeded"),
        "cancelled" => MockReply::err("1", "call cancelled"),
        "aborted" => MockReply::err("10", "call aborted"),
        "internal" => MockReply::err("13", "internal boom not found."),
        "invalid-argument" => MockReply::err("3", "invalid argument"),
        "stat-none" => MockReply::ok(grpc_frame(&GetStatsResponse { stat: None })),
        "stat-mismatch" => ok_stat("different-counter", 5),
        _ => ok_stat(name, 1234),
    }
}

async fn start_mock() -> (u16, SharedLog) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: SharedLog = Arc::new(Mutex::new(Vec::new()));
    let log_clone = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let log = log_clone.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = server::handshake(stream).await else { return };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let log = log.clone();
                    tokio::spawn(async move {
                        let path = req.uri().path().to_string();
                        let mut body = req.into_body();
                        let mut buf: Vec<u8> = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            buf.extend_from_slice(&chunk);
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        // Strip the 5-byte gRPC frame header.
                        let payload: &[u8] = if buf.len() >= 5 { &buf[5..] } else { &[] };
                        let reply: MockReply = match path.as_str() {
                            "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                                let req = AlterInboundRequest::decode(payload).unwrap();
                                let op = req.operation.unwrap();
                                if op.r#type == TYPE_ADD_USER {
                                    let add = AddUserOperation::decode(op.value.as_slice()).unwrap();
                                    let user = add.user.unwrap();
                                    let acc = user.account.unwrap();
                                    log.lock().unwrap().push(format!(
                                        "add:{}:{}:{}:{}",
                                        req.tag, op.r#type, user.email, acc.r#type
                                    ));
                                    if acc.r#type == TYPE_TROJAN_ACCOUNT {
                                        let t = TrojanAccount::decode(acc.value.as_slice()).unwrap();
                                        log.lock().unwrap().push(format!("trojan_password:{}", t.password));
                                    }
                                } else if op.r#type == TYPE_REMOVE_USER {
                                    let rm = RemoveUserOperation::decode(op.value.as_slice()).unwrap();
                                    log.lock().unwrap().push(format!("remove:{}:{}", req.tag, rm.email));
                                } else {
                                    log.lock().unwrap().push(format!("unknown_op:{}", op.r#type));
                                }
                                MockReply::ok(grpc_frame(&AlterInboundResponse {}))
                            }
                            "/xray.app.stats.command.StatsService/GetStats" => {
                                let req = GetStatsRequest::decode(payload).unwrap();
                                log.lock().unwrap().push(format!("stats:{}:{}", req.name, req.reset));
                                scripted_get_stats(&req.name)
                            }
                            "/xray.app.log.command.LoggerService/RestartLogger" => {
                                let _ = RestartLoggerRequest::decode(payload).unwrap();
                                log.lock().unwrap().push("restart_logger".to_string());
                                MockReply::ok(grpc_frame(&RestartLoggerResponse {}))
                            }
                            _ => {
                                log.lock().unwrap().push(format!("unexpected_path:{}", path));
                                MockReply::ok(Vec::new())
                            }
                        };

                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else { return };
                        let mut trailers = http::HeaderMap::new();
                        if reply.status == "0" {
                            let _ = send.send_data(Bytes::from(reply.payload), false);
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                        } else {
                            trailers.insert("grpc-status", http::HeaderValue::from_static(reply.status));
                            if let Some(message) = reply.message {
                                if let Ok(value) = http::HeaderValue::from_str(&message) {
                                    trailers.insert("grpc-message", value);
                                }
                            }
                        }
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (port, log)
}

#[tokio::test]
async fn xray_client_grpc_roundtrip() {
    let (port, log) = start_mock().await;
    let client = XrayClient::new(port, Duration::from_secs(5)).unwrap();
    assert!(client.is_ready().await);

    let user = User {
        level: 0,
        email: "V2ray_0.0.0.0_443|u@x.com|1".to_string(),
        account: Some(TypedMessage {
            r#type: TYPE_TROJAN_ACCOUNT.to_string(),
            value: TrojanAccount { password: "pw".to_string() }.encode_to_vec(),
        }),
    };
    client.add_user("V2ray_0.0.0.0_443", user).await.unwrap();
    client
        .remove_user("V2ray_0.0.0.0_443", "V2ray_0.0.0.0_443|u@x.com|1")
        .await
        .unwrap();
    assert_eq!(client.read_stat("user>>>x>>>traffic>>>uplink").await, StatRead::Value(1234));
    // Values are cumulative snapshots; a second read is identical because nothing was reset.
    assert_eq!(client.read_stat("user>>>x>>>traffic>>>uplink").await, StatRead::Value(1234));
    client.restart_logger().await.unwrap();

    let entries = log.lock().unwrap().clone();
    assert!(entries.iter().any(|e| e == "add:V2ray_0.0.0.0_443:xray.app.proxyman.command.AddUserOperation:V2ray_0.0.0.0_443|u@x.com|1:xray.proxy.trojan.Account"), "{:?}", entries);
    assert!(entries.contains(&"trojan_password:pw".to_string()));
    assert!(entries.contains(&"remove:V2ray_0.0.0.0_443:V2ray_0.0.0.0_443|u@x.com|1".to_string()));
    assert!(entries.contains(&"stats:__xrayr_probe__:false".to_string()), "{:?}", entries);
    assert!(entries.contains(&"stats:user>>>x>>>traffic>>>uplink:false".to_string()), "{:?}", entries);
    assert!(entries.contains(&"restart_logger".to_string()));
    assert!(!entries.iter().any(|e| e.starts_with("unexpected_path")));
    // Every GetStats request this client can emit carries reset=false.
    let stats_lines: Vec<&String> = entries.iter().filter(|e| e.starts_with("stats:")).collect();
    assert_eq!(stats_lines.len(), 3, "{:?}", entries);
    assert!(stats_lines.iter().all(|e| e.ends_with(":false")), "a GetStats request used reset=true: {:?}", entries);
    assert!(!entries.iter().any(|e| e.ends_with(":true")), "reset=true observed in {:?}", entries);
}

#[tokio::test]
async fn stat_read_classification_matches_pinned_v1_8_20() {
    let (port, log) = start_mock().await;
    let client = XrayClient::new(port, Duration::from_secs(5)).unwrap();

    // Existing counter, including legitimate zero and negative anomaly value.
    assert_eq!(client.read_stat("zero").await, StatRead::Value(0));
    assert_eq!(client.read_stat("negative").await, StatRead::Value(-7));

    // Missing: only code Unknown + exact pinned-v1.8.20 text for this exact counter name.
    assert_eq!(client.read_stat("missing").await, StatRead::Missing);
    assert_eq!(client.read_stat("missing-bare").await, StatRead::Missing);
    for name in ["other-name-not-found", "suffix-not-found", "wrong-code-not-found", "internal", "invalid-argument"] {
        let got = client.read_stat(name).await;
        assert!(matches!(got, StatRead::OtherError(_)), "{name}: expected OtherError, got {got:?}");
    }

    // Transport-ambiguous outcomes keep the old watermark upstream; they are never zero.
    for name in ["unknown-transport", "h2-protocol", "unavailable", "deadline", "cancelled", "aborted"] {
        let got = client.read_stat(name).await;
        assert!(matches!(got, StatRead::TransportAmbiguous(_)), "{name}: expected TransportAmbiguous, got {got:?}");
    }

    // Malformed successful responses are errors, never numeric zero.
    for name in ["stat-none", "stat-mismatch"] {
        let got = client.read_stat(name).await;
        assert!(matches!(got, StatRead::OtherError(_)), "{name}: expected OtherError, got {got:?}");
    }

    let entries = log.lock().unwrap().clone();
    let stats_lines: Vec<&String> = entries.iter().filter(|e| e.starts_with("stats:")).collect();
    assert!(!stats_lines.is_empty());
    assert!(stats_lines.iter().all(|e| e.ends_with(":false")), "a GetStats request used reset=true: {:?}", stats_lines);
}

#[tokio::test]
async fn xray_client_reports_transport_ambiguous_when_no_server() {
    // Port 1 is virtually never a gRPC server.
    let client = XrayClient::new(1, Duration::from_millis(500)).unwrap();
    assert!(!client.is_ready().await);
    let got = client.read_stat("x").await;
    assert!(matches!(got, StatRead::TransportAmbiguous(_)), "expected transport ambiguity, got {got:?}");
}

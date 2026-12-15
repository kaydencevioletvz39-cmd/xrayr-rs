//! End-to-end gRPC roundtrip test: runs a tiny HTTP/2 gRPC mock server (h2) and drives the real
//! `XrayClient` against it, decoding the protobuf payloads on the server side.

use bytes::Bytes;
use h2::server;
use prost::Message;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use xrayr::xray::grpc::XrayClient;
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
                        let response_bytes: Vec<u8> = match path.as_str() {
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
                                grpc_frame(&AlterInboundResponse {})
                            }
                            "/xray.app.stats.command.StatsService/GetStats" => {
                                let req = GetStatsRequest::decode(payload).unwrap();
                                log.lock().unwrap().push(format!("stats:{}:{}", req.name, req.reset));
                                grpc_frame(&GetStatsResponse {
                                    stat: Some(Stat {
                                        name: req.name,
                                        value: 1234,
                                    }),
                                })
                            }
                            "/xray.app.log.command.LoggerService/RestartLogger" => {
                                let _ = RestartLoggerRequest::decode(payload).unwrap();
                                log.lock().unwrap().push("restart_logger".to_string());
                                grpc_frame(&RestartLoggerResponse {})
                            }
                            _ => {
                                log.lock().unwrap().push(format!("unexpected_path:{}", path));
                                Vec::new()
                            }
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
    assert_eq!(client.get_stat("user>>>x>>>traffic>>>uplink", false).await.unwrap(), 1234);
    assert_eq!(client.get_stat("user>>>x>>>traffic>>>uplink", true).await.unwrap(), 1234);
    client.restart_logger().await.unwrap();

    let entries = log.lock().unwrap().clone();
    assert!(entries.iter().any(|e| e == "add:V2ray_0.0.0.0_443:xray.app.proxyman.command.AddUserOperation:V2ray_0.0.0.0_443|u@x.com|1:xray.proxy.trojan.Account"), "{:?}", entries);
    assert!(entries.contains(&"trojan_password:pw".to_string()));
    assert!(entries.contains(&"remove:V2ray_0.0.0.0_443:V2ray_0.0.0.0_443|u@x.com|1".to_string()));
    assert!(entries.contains(&"stats:user>>>x>>>traffic>>>uplink:false".to_string()));
    assert!(entries.contains(&"stats:user>>>x>>>traffic>>>uplink:true".to_string()));
    assert!(entries.contains(&"restart_logger".to_string()));
    assert!(!entries.iter().any(|e| e.starts_with("unexpected_path")));
}

#[tokio::test]
async fn xray_client_reports_unavailable_when_no_server() {
    // Port 1 is virtually never a gRPC server.
    let client = XrayClient::new(1, Duration::from_millis(500)).unwrap();
    assert!(!client.is_ready().await);
    assert!(client.get_stat("x", false).await.is_err());
}

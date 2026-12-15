#![cfg(feature = "test-utils")]
//! Full-pipeline smoke test: mock SSpanel HTTP server + fake xray binary + real runtime.
//! Run with: cargo test --features test-utils --test runtime_smoke -- --nocapture

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::config::PanelConfig;
use xrayr::runtime::App;

#[derive(Default)]
struct PanelLog {
    traffic: Vec<String>,
    online: Vec<String>,
    illegal: Vec<String>,
    status_reports: usize,
    node_info_calls: usize,
    user_list_calls: usize,
    rule_calls: usize,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn start_panel() -> (u16, Arc<Mutex<PanelLog>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<PanelLog>> = Arc::new(Mutex::new(PanelLog::default()));
    let log_clone = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let log = log_clone.clone();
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
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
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
                let end = buf.len().min(body_start + content_length);
                let body = String::from_utf8_lossy(&buf[body_start..end]).to_string();
                let resp_body = {
                    let mut lg = log.lock().unwrap();
                    match (method.as_str(), path.as_str()) {
                        ("GET", "/mod_mu/nodes/41/info") => {
                            lg.node_info_calls += 1;
                            r#"{"ret":1,"data":{"node_group":1,"node_class":1,"node_speedlimit":100,"traffic_rate":1,"sort":1,"server":"1.2.3.4;443;0;ws;tls;path=/ws|host=example.com","type":"v2ray","version":"2023.2","custom_config":{"offset_port_node":"443","host":"example.com","network":"ws","security":"tls","path":"/ws","enable_vless":"0"}}}"#.to_string()
                        }
                        ("POST", "/mod_mu/nodes/41/info") => {
                            lg.status_reports += 1;
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("GET", "/mod_mu/users") => {
                            lg.user_list_calls += 1;
                            r#"{"ret":1,"data":[{"id":1,"passwd":"pw","port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"uuid-1","alive_ip":0}]}"#.to_string()
                        }
                        ("POST", "/mod_mu/users/traffic") => {
                            lg.traffic.push(body);
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("POST", "/mod_mu/users/aliveip") => {
                            lg.online.push(body);
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("POST", "/mod_mu/users/detectlog") => {
                            lg.illegal.push(body);
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("GET", "/mod_mu/func/detect_rules") => {
                            lg.rule_calls += 1;
                            r#"{"ret":1,"data":[{"id":7,"regex":"(?i)torrent"}]}"#.to_string()
                        }
                        _ => r#"{"ret":0,"data":null}"#.to_string(),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_smoke_full_pipeline() {
    let (panel_port, log) = start_panel().await;
    let dir = std::env::temp_dir().join(format!("xrayr-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir_s = dir.display().to_string().replace('\\', "/");

    std::fs::write(dir.join("rules.txt"), "(?i)torrent\n").unwrap();
    std::fs::write(dir.join("dummy.crt"), "x").unwrap();
    std::fs::write(dir.join("dummy.key"), "x").unwrap();
    let yaml = format!(
        r#"
Log:
  Level: info
  AccessPath: {dir}/access.log
SubGate:
  Enable: true
  DataPath: {dir}/subgate.json
  UserLogPath: {dir}/subgate
  Token: "smoke-test-token-123456"
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel_port}"
      ApiKey: "123"
      NodeID: 41
      NodeType: V2ray
      Timeout: 5
      RuleListPath: {dir}/rules.txt
    ControllerConfig:
      ListenIP: 0.0.0.0
      SendIP: 0.0.0.0
      UpdatePeriodic: 1
      CertConfig:
        CertMode: file
        CertFile: {dir}/dummy.crt
        KeyFile: {dir}/dummy.key
"#,
        dir = dir_s,
        panel_port = panel_port
    );
    let config_path = dir.join("config.yml");
    std::fs::write(&config_path, yaml).unwrap();
    std::env::set_var("SUBSCRIBE_BLACKLIST", "(?i)torrent");

    let cfg = PanelConfig::load(&config_path).unwrap();
    assert_eq!(cfg.nodes.len(), 1);
    let xray_bin = PathBuf::from(env!("CARGO_BIN_EXE_fake-xray"));
    let app = App::start(cfg, xray_bin).await.expect("app start");

    tokio::time::sleep(Duration::from_millis(4500)).await;

    {
        let lg = log.lock().unwrap();
        assert!(lg.node_info_calls >= 1, "node info never fetched");
        assert!(lg.user_list_calls >= 1, "user list never fetched");
        assert!(lg.rule_calls >= 1, "rules never fetched");
        assert!(
            !lg.traffic.is_empty(),
            "no traffic reported (traffic={:?}, illegal={:?}, online={:?}, status={})",
            lg.traffic,
            lg.illegal,
            lg.online,
            lg.status_reports
        );
        assert!(
            lg.traffic
                .iter()
                .any(|t| t.contains("\"user_id\":1") && t.contains("\"u\":600") && t.contains("\"d\":1400")),
            "traffic bodies: {:?}",
            lg.traffic
        );
        // Local rule list entries come first (id -1), remote panel rules keep their id (7).
        assert!(
            lg.illegal.iter().any(|t| {
                t.contains("\"user_id\":1") && (t.contains("\"list_id\":-1") || t.contains("\"list_id\":7"))
            }),
            "illegal bodies: {:?}",
            lg.illegal
        );
        assert!(!lg.online.is_empty(), "no online users reported");
        assert!(
            lg.online.iter().any(|t| t.contains("\"user_id\":1")),
            "online bodies: {:?}",
            lg.online
        );
    }

    // Access log and generated xray config exist and look right.
    assert!(dir.join("access.log").exists());
    let xray_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(xray_cfg["inbounds"][1]["tag"], "V2ray_0.0.0.0_443");
    assert_eq!(xray_cfg["inbounds"][1]["streamSettings"]["security"], "tls");
    assert_eq!(xray_cfg["inbounds"][1]["streamSettings"]["wsSettings"]["path"], "/ws");

    app.shutdown().await;
    // SubGate state persisted with the blacklist hit for the user.
    let sg_text = std::fs::read_to_string(dir.join("subgate.json")).unwrap();
    assert!(sg_text.contains("tracker.torrent.org"), "subgate state: {}", sg_text);
    let sg: serde_json::Value = serde_json::from_str(&sg_text).unwrap();
    let hits = sg["hits"].as_object().unwrap();
    assert!(hits.values().any(|h| h["count"].as_u64().unwrap_or(0) >= 1), "hits: {}", sg_text);

    std::env::remove_var("SUBSCRIBE_BLACKLIST");
    let _ = std::fs::remove_dir_all(&dir);
}

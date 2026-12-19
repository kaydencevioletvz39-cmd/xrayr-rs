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
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel_port}"
      ApiKey: "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046"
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
    let _ = std::fs::remove_dir_all(&dir);
}

fn p02_yaml(dir: &std::path::Path, panel_port: u16, disable_upload_traffic: bool) -> String {
    let dir_s = dir.display().to_string().replace('\\', "/");
    format!(
        r#"
Log:
  Level: info
  AccessPath: {dir}/access.log
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel_port}"
      ApiKey: "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046"
      NodeID: 41
      NodeType: V2ray
      Timeout: 5
      RuleListPath: {dir}/rules.txt
    ControllerConfig:
      ListenIP: 0.0.0.0
      SendIP: 0.0.0.0
      UpdatePeriodic: 1
      DisableUploadTraffic: {disable}
      CertConfig:
        CertMode: file
        CertFile: {dir}/dummy.crt
        KeyFile: {dir}/dummy.key
"#,
        dir = dir_s,
        panel_port = panel_port,
        disable = if disable_upload_traffic { "true" } else { "false" },
    )
}

fn p02_prepare_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xrayr-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("rules.txt"), "(?i)torrent\n").unwrap();
    std::fs::write(dir.join("dummy.crt"), "x").unwrap();
    std::fs::write(dir.join("dummy.key"), "x").unwrap();
    dir
}

/// P0-2 integration: a corrupt ledger never aborts App startup; the service keeps doing node/user
/// work but traffic reporting fails closed (no HTTP report, corrupt bytes preserved).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p02_corrupt_ledger_keeps_service_alive_and_reporting_fail_closed() {
    let (panel_port, log) = start_panel().await;
    let dir = p02_prepare_dir("p02-corrupt-ledger");
    let corrupt = b"{\"v\":1,\"seq\":1,\"checksum\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"event\":{\"kind\":\"commit\",\"generation\":\"x\",\"records\":[],\"watermarks\":[],\"frozen\":[]}}\n".to_vec();
    std::fs::write(dir.join("traffic-ledger.jsonl"), &corrupt).unwrap();
    let config_path = dir.join("config.yml");
    std::fs::write(&config_path, p02_yaml(&dir, panel_port, false)).unwrap();
    let cfg = PanelConfig::load(&config_path).unwrap();
    let xray_bin = PathBuf::from(env!("CARGO_BIN_EXE_fake-xray"));
    let app = App::start(cfg, xray_bin).await.expect("corrupt ledger must not abort App::start");
    tokio::time::sleep(Duration::from_millis(4500)).await;
    {
        let lg = log.lock().unwrap();
        // Illegal/online reports are emitted after the traffic step of the same user_monitor cycle,
        // so their presence proves the cycle kept running despite the corrupted ledger.
        assert!(!lg.illegal.is_empty(), "user_monitor cycle should still run with a fail-closed ledger");
        assert!(lg.traffic.is_empty(), "fail-closed ledger must not send traffic reports: {:?}", lg.traffic);
    }
    let snapshot = app.traffic.snapshot();
    assert!(snapshot.ledger_error.as_deref().unwrap_or("").contains("checksum mismatch"), "{:?}", snapshot.ledger_error);
    assert!(snapshot.records.is_empty());
    app.shutdown().await;
    drop(app);
    // The manager holds an exclusive OS lock while alive (mandatory on Windows); inspect raw bytes
    // only after the owner is dropped.
    assert_eq!(std::fs::read(dir.join("traffic-ledger.jsonl")).unwrap(), corrupt, "corrupt ledger must be preserved");
    let _ = std::fs::remove_dir_all(&dir);
}

/// P0-2 integration: `DisableUploadTraffic: true` performs no traffic POST at all, keeps durable
/// watermark progress with zero obligations/records (no suppressed state in this slice).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p02_disable_upload_traffic_stops_only_reporting_and_advances_watermarks() {
    let (panel_port, log) = start_panel().await;
    let dir = p02_prepare_dir("p02-disabled-upload");
    let config_path = dir.join("config.yml");
    std::fs::write(&config_path, p02_yaml(&dir, panel_port, true)).unwrap();
    let cfg = PanelConfig::load(&config_path).unwrap();
    let xray_bin = PathBuf::from(env!("CARGO_BIN_EXE_fake-xray"));
    let app = App::start(cfg, xray_bin).await.expect("app start");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    {
        let lg = log.lock().unwrap();
        assert!(lg.traffic.is_empty(), "disabled upload must not POST traffic: {:?}", lg.traffic);
    }
    let snapshot = app.traffic.snapshot();
    assert!(snapshot.ledger_error.is_none(), "{:?}", snapshot.ledger_error);
    assert!(snapshot.records.is_empty(), "no obligations/records may be created while reporting is disabled");
    let mut marks: Vec<i64> = snapshot.watermarks.iter().map(|w| w.value).collect();
    marks.sort_unstable();
    assert_eq!(marks, vec![600, 1400], "non-destructive reads still advanced durable watermarks");
    app.shutdown().await;
    drop(app);
    // Raw ledger inspection happens only after the exclusive owner handle/lock is released.
    let ledger = std::fs::read_to_string(dir.join("traffic-ledger.jsonl")).unwrap();
    assert!(ledger.contains("\"kind\":\"commit\""), "{}", ledger);
    assert!(ledger.contains("\"records\":[]"), "disabled frame must have empty records: {}", ledger);
    assert!(!ledger.contains("suppressed"), "this slice adds no suppressed state: {}", ledger);
    let _ = std::fs::remove_dir_all(&dir);
}

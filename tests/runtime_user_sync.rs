#![cfg(feature = "test-utils")]
//! End-to-end runtime test: real App + fake-xray gRPC with injected AddUser /
//! RemoveUser failures + mock SSpanel HTTP. Proves that kernel failures no
//! longer stop at a WARN line: the user list reported to the panel, the
//! traffic accounting and the local health snapshot keep the kernel's real
//! state, failures are retried without the panel list changing, and a later
//! success recovers without a restart.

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
    user_list_calls: usize,
}

/// Mock SSpanel. `users_json` is switchable at runtime; every `/mod_mu/users`
/// answer carries a new ETag so the client always parses it.
async fn start_panel(users: Arc<Mutex<String>>) -> (u16, Arc<Mutex<PanelLog>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<PanelLog>> = Arc::new(Mutex::new(PanelLog::default()));
    let log_clone = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let log = log_clone.clone();
            let users = users.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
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
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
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
                let end = buf.len().min(body_start + content_length);
                let body = String::from_utf8_lossy(&buf[body_start..end]).to_string();
                let mut extra_headers = String::new();
                let resp_body = {
                    let mut lg = log.lock().unwrap();
                    match (method.as_str(), path.as_str()) {
                        ("GET", "/mod_mu/nodes/41/info") => {
                            r#"{"ret":1,"data":{"node_group":1,"node_class":1,"node_speedlimit":0,"traffic_rate":1,"sort":1,"server":"1.2.3.4;443;0;tcp;none;","type":"v2ray","version":"2023.2","custom_config":{"offset_port_node":"443","network":"tcp","security":"none","enable_vless":"0"}}}"#.to_string()
                        }
                        ("GET", "/mod_mu/users") => {
                            lg.user_list_calls += 1;
                            let n = lg.user_list_calls;
                            // A new ETag per response; the panel list itself
                            // only changes when the test replaces `users`.
                            let _ = &if_none_match;
                            extra_headers.push_str(&format!("ETag: \"users-{}\"\r\n", n));
                            format!(r#"{{"ret":1,"data":{}}}"#, users.lock().unwrap())
                        }
                        ("POST", "/mod_mu/users/traffic") => {
                            lg.traffic.push(body);
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("POST", "/mod_mu/users/aliveip") | ("POST", "/mod_mu/users/detectlog") => {
                            r#"{"ret":1,"data":null}"#.to_string()
                        }
                        ("GET", "/mod_mu/func/detect_rules") => r#"{"ret":1,"data":[]}"#.to_string(),
                        _ => r#"{"ret":1,"data":null}"#.to_string(),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
                    resp_body.len(),
                    extra_headers,
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, log)
}

fn ss_user(id: i64, passwd: &str) -> String {
    // SSpanel user records have no email; XrayR-rs builds `tag||uid`.
    format!(
        r#"{{"id":{id},"passwd":"{passwd}","port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"uuid-{id}","alive_ip":0}}"#
    )
}

async fn wait_until<F: Fn() -> bool>(what: &str, timeout: Duration, cond: F) {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn read_health(dir: &std::path::Path) -> serde_json::Value {
    let text = std::fs::read_to_string(dir.join("user-sync-status.json")).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_and_remove_failures_are_retried_visible_and_recover_without_panel_change() {
    // u1: live from start. u2: AddUser is rejected twice, then succeeds.
    // u3: added normally, later removed from the panel while RemoveUser is
    // rejected twice, then succeeds.
    let users_json = Arc::new(Mutex::new(format!("[{},{}]", ss_user(1, "pw-1"), ss_user(2, "pw-2"))));
    let (panel_port, log) = start_panel(users_json.clone()).await;
    let dir = std::env::temp_dir().join(format!("xrayr-user-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir_s = dir.display().to_string().replace('\\', "/");
    let yaml = format!(
        r#"
Log:
  Level: info
  AccessPath: {dir}/access.log
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel_port}"
      ApiKey: "123"
      NodeID: 41
      NodeType: V2ray
      Timeout: 5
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
    let xray_bin = PathBuf::from(env!("CARGO_BIN_EXE_fake-xray"));
    // Same process env is read by the spawned fake-xray child.
    std::env::set_var("FAKE_XRAY_NO_ACCESS", "1");
    std::env::set_var("FAKE_XRAY_UPLINK", "600");
    std::env::set_var("FAKE_XRAY_DOWNLINK", "1400");
    // u2's email is "||2" (SSpanel users have empty email), so match the uid suffix.
    std::env::set_var("FAKE_XRAY_FAIL_ADD_MATCH", "||2");
    std::env::set_var("FAKE_XRAY_FAIL_ADDS", "2");
    std::env::set_var("FAKE_XRAY_FAIL_REMOVE_MATCH", "||3");
    std::env::set_var("FAKE_XRAY_FAIL_REMOVES", "2");

    let app = App::start(cfg, xray_bin).await.expect("app start");
    let ctrl = app.controllers[0].clone();

    // Startup pass: u1 applied, u2 pending (first injected failure).
    wait_until("initial degraded health snapshot", Duration::from_secs(3), || {
        let h = read_health(&dir);
        h["user_sync"]["desired"] == 2 && h["user_sync"]["applied"] == 1 && h["user_sync"]["pending_adds"] == 1
    })
    .await;
    let h = read_health(&dir);
    assert_eq!(h["user_sync"]["ok"], false);
    assert_eq!(h["user_sync"]["pending_users"][0]["uid"], 2);
    assert_eq!(h["user_sync"]["pending_users"][0]["action"], "add");
    assert_eq!(h["user_sync"]["pending_users"][0]["error_kind"], "internal");
    let text = h.to_string();
    assert!(!text.contains("pw-2"), "health file leaked credential: {text}");
    assert!(!text.contains("uuid-2"), "health file leaked uuid: {text}");
    // Applied ledger: only u1, so traffic must only ever carry user 1 while u2 fails.
    assert_eq!(ctrl.current_users().len(), 1);
    assert_eq!(ctrl.current_users()[0].uid, 1);
    assert!(app.limiter.inbound_user_limit(&ctrl.current_tag(), "", 1).is_some());
    assert!(app.limiter.inbound_user_limit(&ctrl.current_tag(), "", 2).is_none());

    // After the two injected failures are exhausted, u2 is confirmed without
    // any panel list change and becomes visible/billable.
    wait_until("u2 recovered", Duration::from_secs(16), || ctrl.current_users().len() == 2).await;
    wait_until("health ok after add recovery", Duration::from_secs(5), || {
        let h = read_health(&dir);
        h["user_sync"]["ok"] == true && h["user_sync"]["pending"] == 0
    })
    .await;
    let h = read_health(&dir);
    assert_eq!(h["user_sync"]["desired"], 2);
    assert_eq!(h["user_sync"]["applied"], 2);
    assert!(app.limiter.inbound_user_limit(&ctrl.current_tag(), "", 2).is_some());
    wait_until("u2 traffic reported", Duration::from_secs(8), || {
        log.lock().unwrap().traffic.iter().any(|t| t.contains("\"user_id\":2"))
    })
    .await;
    eprintln!("phase 1 OK: failed AddUser stayed pending, was retried and recovered");

    // Panel adds u3; then removes u3 while RemoveUser is rejected twice.
    *users_json.lock().unwrap() =
        format!("[{},{},{}]", ss_user(1, "pw-1"), ss_user(2, "pw-2"), ss_user(3, "pw-3"));
    wait_until("u3 added", Duration::from_secs(10), || ctrl.current_users().len() == 3).await;
    *users_json.lock().unwrap() = format!("[{},{}]", ss_user(1, "pw-1"), ss_user(2, "pw-2"));
    // The first RemoveUser attempt is rejected: the failure must be visible
    // in the snapshot written to disk and the old credential must stay in
    // the applied ledger and limiter while it can still connect.
    wait_until("u3 removal pending after injected failure", Duration::from_secs(10), || {
        let h = read_health(&dir);
        h["user_sync"]["pending_removes"] == 1 && h["user_sync"]["ok"] == false
    })
    .await;
    {
        let h = read_health(&dir);
        assert_eq!(h["user_sync"]["desired"], 2);
        assert_eq!(h["user_sync"]["applied"], 3);
        assert_eq!(h["user_sync"]["pending_users"][0]["uid"], 3);
        assert_eq!(h["user_sync"]["pending_users"][0]["action"], "remove");
        assert!(h["user_sync"]["pending_users"][0]["attempts"].as_u64().unwrap() >= 1);
        assert_eq!(h["user_sync"]["pending_users"][0]["error_kind"], "internal");
    }
    assert!(ctrl.current_users().iter().any(|u| u.uid == 3), "failed removal must stay applied");
    assert!(app.limiter.inbound_user_limit(&ctrl.current_tag(), "", 3).is_some());
    // Traffic reported while removal is still failing includes the old user
    // (it can still connect, so it is still billable).
    {
        let lg = log.lock().unwrap();
        assert!(
            lg.traffic.iter().any(|t| t.contains("\"user_id\":3")),
            "u3 traffic must still be reported while RemoveUser fails: {:?}",
            lg.traffic.iter().rev().take(4).collect::<Vec<_>>()
        );
    }
    let count = log.lock().unwrap().user_list_calls;

    // Retry succeeds without any further panel list change.
    wait_until("u3 confirmed removed", Duration::from_secs(20), || ctrl.current_users().len() == 2).await;
    wait_until("health ok after remove recovery", Duration::from_secs(5), || {
        let h = read_health(&dir);
        h["user_sync"]["ok"] == true && h["user_sync"]["pending_removes"] == 0
    })
    .await;
    let h = read_health(&dir);
    assert_eq!(h["user_sync"]["desired"], 2);
    assert_eq!(h["user_sync"]["applied"], 2);
    assert!(app.limiter.inbound_user_limit(&ctrl.current_tag(), "", 3).is_none());
    assert!(log.lock().unwrap().user_list_calls > count, "retries must continue across monitor cycles");

    // After confirmed removal no more u3 traffic is reported.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    log.lock().unwrap().traffic.clear();
    tokio::time::sleep(Duration::from_millis(2600)).await;
    {
        // fake-xray zeroes counters after a successful push, so silence here
        // means "nothing billable left", which is exactly what we want to see
        // for the removed user. A lingering applied u3 would have been seeded
        // with non-zero counters again on every report attempt.
        let lg = log.lock().unwrap();
        assert!(!lg.traffic.iter().any(|t| t.contains("\"user_id\":3")), "removed user still billed: {:?}", lg.traffic);
    }
    eprintln!("phase 2 OK: failed RemoveUser stayed applied/billed, was retried and recovered");

    app.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#![cfg(feature = "test-utils")]
//! S5 real official-Xray integration smoke: production executor triggered through the same
//! observe entry the main ticker uses, with real S3 authority, real S4 process primitives and
//! the official xray.exe binary.
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::config::PanelConfig;
use xrayr::reload::s5::{S5TestHooks, S5TestOptions};
use xrayr::reload::{S5State, S5Status};
use xrayr::runtime::App;

pub fn official() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("XRAYR_TEST_XRAY") {
        if !p.is_empty() {
            return Some(p.into());
        }
    }
    let p = PathBuf::from(r"D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe");
    p.is_file().then_some(p)
}
pub fn port() -> u16 {
    // All S5 tests in this integration binary share one process. Allocate distinct, non-ephemeral
    // ports from one monotonic sequence so concurrently running official tests never race on a
    // just-released OS ephemeral port (their child SOCKS/echo/service endpoints remain disjoint).
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = 22000u64 + (std::process::id() as u64 % 6000);
    loop {
        let p = (base + NEXT.fetch_add(1, Ordering::SeqCst)).min(60000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}
pub struct Temp(pub PathBuf);
impl Temp {
    pub fn new(s: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("s5-test-tmp"));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join(format!("xrayr-s5-{}-{}-{}", std::process::id(), s, N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if std::env::var_os("XRAYR_S5_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
pub struct Panel {
    pub port: u16,
    pub task: tokio::task::JoinHandle<()>,
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub async fn panel(svc: u16) -> Panel {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut t = [0u8; 4096];
                let mut need = 0usize;
                loop {
                    let Ok(n) = s.read(&mut t).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&t[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        if need == 0 {
                            let h = String::from_utf8_lossy(&buf[..pos]);
                            for line in h.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        need = v.trim().parse().unwrap_or(0)
                                    }
                                }
                            }
                        }
                        if buf.len() >= pos + 4 + need {
                            break;
                        }
                    }
                }
                let first = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
                let mut it = first.split_whitespace();
                let method = it.next().unwrap_or("");
                let path = it.next().unwrap_or("").split('?').next().unwrap_or("");
                let data = match (method, path) {
                    ("GET", "/mod_mu/nodes/41/info") => json!({"node_group":1,"node_class":1,"node_speedlimit":0,"traffic_rate":1,"sort":1,"server":format!("127.0.0.1;{svc};0;tcp;none;"),"type":"shadowsocks","version":"2023.2","custom_config":{"offset_port_node":svc.to_string(),"method":"aes-256-gcm","network":"tcp","security":"none"}}),
                    ("GET", "/mod_mu/users") => json!([{"id":1,"passwd":"s5-password","port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0}]),
                    ("GET", "/mod_mu/func/detect_rules") => json!([]),
                    _ => Value::Null,
                };
                let body = json!({"ret":1,"data":data}).to_string();
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Panel { port, task }
}
pub fn yaml(tmp: &std::path::Path, panel_port: u16, level: &str) -> String {
    format!(
        r#"Log:
  Level: {level}
  AccessPath: {}/access.log
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      ApiHost: "http://127.0.0.1:{}"
      ApiKey: "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046"
      NodeID: 41
      NodeType: "Shadowsocks"
      Timeout: 3
    ControllerConfig:
      ListenIP: "127.0.0.1"
      SendIP: "127.0.0.1"
      UpdatePeriodic: 60
"#,
        tmp.display().to_string().replace('\\', "/"),
        panel_port
    )
}
pub async fn start(tmp: &Temp, panel_port: u16, options: S5TestOptions) -> (Arc<App>, PathBuf) {
    let xray = official().expect("official xray in S5 tests");
    let path = tmp.0.join("config.yml");
    let text = yaml(&tmp.0, panel_port, "warning");
    std::fs::write(&path, &text).unwrap();
    let cfg = PanelConfig::load(&path).unwrap();
    let app = App::start_with_reload_for_test(cfg, xray, text.as_bytes(), &path, options).await.expect("App with S5 real official");
    (app, path)
}
pub async fn wait_state(app: &App, want: &[S5State], ms: u64) -> S5Status {
    let start = Instant::now();
    let mut last = app.s5_status().unwrap_or_default();
    while start.elapsed() < Duration::from_millis(ms) {
        last = app.s5_status().unwrap_or_default();
        if want.contains(&last.state) || last.unconfirmed || last.p0_2_unresolved {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("S5 state timeout: want {:?} last {:?}", want, last);
}
pub async fn wait_until<F: Fn(&S5Status) -> bool>(app: &App, label: &str, ms: u64, pred: F) -> S5Status {
    let start = Instant::now();
    let mut last = app.s5_status().unwrap_or_default();
    while start.elapsed() < Duration::from_millis(ms) {
        last = app.s5_status().unwrap_or_default();
        if pred(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("S5 wait timeout {}: last {:?}", label, last);
}
pub async fn wait_plane_generation(app: &App, old: &str, ms: u64) -> Arc<xrayr::runtime::ActivePlane> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(ms) {
        let p = app.current_plane();
        if p.generation != old {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no new plane committed; status {:?}", app.s5_status());
}
pub fn observe_file(app: &App, path: &std::path::Path, now_ms: u64) {
    app.observe_reload_sample(now_ms, xrayr::reload::read_config_sample(path));
}

struct OwnedPid(Option<u32>);
impl Drop for OwnedPid {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::process::Command::new("taskkill").args(["/PID", &p.to_string(), "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
        }
    }
}

/// Real official SOCKS client round-trips 32 KiB through the active official Shadowsocks inbound.
pub async fn real_socks_transfer(xray: &std::path::Path, tmp: &std::path::Path, svc: u16) -> (u32, usize) {
    static N: AtomicU64 = AtomicU64::new(0);
    let socks = port();
    let client_cfg = tmp.join(format!("real-client-{}.json", N.fetch_add(1, Ordering::SeqCst)));
    let cfg = json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"127.0.0.1","port":svc,"method":"aes-256-gcm","password":"s5-password"}]}}]});
    std::fs::write(&client_cfg, serde_json::to_string(&cfg).unwrap()).unwrap();
    let child = tokio::process::Command::new(xray)
        .arg("run")
        .arg("-c")
        .arg(&client_cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("official client spawn");
    let pid = child.id().expect("client pid");
    let mut guard = OwnedPid(Some(pid));
    std::mem::forget(child);
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let payload: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let server = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = vec![0u8; 32768];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        buf
    });
    let mut s = None;
    for _ in 0..200 {
        match tokio::net::TcpStream::connect(("127.0.0.1", socks)).await {
            Ok(v) => {
                s = Some(v);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    let mut s = s.expect("official SOCKS client reachable");
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await.unwrap();
    assert_eq!(h, [5, 0], "SOCKS noauth");
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[..2], &[5, 0], "SOCKS official CONNECT");
    s.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(got, expected, "real roundtrip through active official xray");
    drop(s);
    let reflected = server.await.unwrap();
    assert_eq!(reflected.len(), payload.len());
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = std::process::Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    guard.0 = None;
    (pid, payload.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_smoke_real_commit_and_shutdown() {
    let Some(_) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("smoke");
    let svc = port();
    let p = panel(svc).await;
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old = app.current_plane();
    let old_pid = old.pid.expect("old pid");
    let old_gen = old.generation.clone();
    assert_eq!(app.s5_status().unwrap().state, S5State::Idle);
    // Raw changed bytes first observed at t=0: only Stabilizing/Pending, no commit.
    let text2 = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text2).unwrap();
    observe_file(&app, &path, 0);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(app.current_plane().generation, old_gen, "debounce must not start a transaction");
    assert_eq!(app.current_plane().pid, Some(old_pid));
    // Same digest stable at exactly t=300ms -> S5 executor handles one transaction.
    observe_file(&app, &path, 300);
    let mut saw = vec![];
    let start = Instant::now();
    let plane = loop {
        if let Some(st) = app.s5_status() {
            if saw.last() != Some(&st.state) {
                saw.push(st.state);
            }
        }
        let pnow = app.current_plane();
        if pnow.generation != old_gen {
            break pnow;
        }
        assert!(start.elapsed() < Duration::from_secs(25), "commit timeout status={:?} states={:?}", app.s5_status(), saw);
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let st = wait_state(&app, &[S5State::Committed], 2000).await;
    eprintln!("S5_SMOKE states={:?} status={:?}", saw, st);
    assert_eq!(st.state, S5State::Committed);
    assert_eq!(plane.generation, st.generation.clone().unwrap());
    assert_ne!(plane.generation, old_gen);
    assert!(plane.pid.is_some());
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(plane.applied_digest, st.applied_config_digest.clone().unwrap());
    assert_eq!(app.reload.last_good_digest().await, plane.applied_digest);
    assert_eq!(plane.controllers.len(), 1);
    assert_eq!(plane.controller_views.len(), 1);
    let g0_state = app.traffic.generation_state(&old_gen);
    eprintln!("S5_SMOKE old_generation_state={:?}", g0_state);
    let report = app.request_shutdown().await;
    assert!(report.confirmed_exit, "shutdown confirms active official exit: {:?}", report);
    let final_st = app.s5_status().unwrap();
    assert!(!final_st.unconfirmed && !final_st.p0_2_unresolved, "clean shutdown: {:?}", final_st);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_real_traffic_old_final_delta_sealed_and_new_generation_zero_baseline() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("traffic");
    let svc = port();
    let p = panel(svc).await;
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old_plane = app.current_plane();
    let g0 = old_plane.generation.clone();
    let old_pid = old_plane.pid.unwrap();
    let (client_pid, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768);
    assert_ne!(client_pid, old_pid);
    let before = old_plane.traffic.snapshot();
    assert!(before.records.iter().all(|r| r.generation != g0), "production monitor period 60s has not sampled yet; only raw traffic exists in old kernel");
    let text2 = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text2).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_state(&app, &[S5State::Committed], 2000).await;
    assert_eq!(st.state, S5State::Committed);
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert!(old_pid != 0 && client_pid != old_pid);
    let receipt = match app.traffic.generation_state(&g0) {
        xrayr::service::traffic::GenerationState::Sealed(r) => r,
        other => panic!("old generation must be durably Sealed: {:?}", other),
    };
    assert_eq!(receipt.generation, g0);
    assert!(receipt.boundaries.iter().any(|b| b.observed.unwrap_or(0) >= 32768), "real old kernel boundary observed final bytes: {:?}", receipt.boundaries);
    // Commit linearization is already published when status reports Committed; the retired
    // continuation is driven immediately afterward by the same S5 task. Its durable terminal ACK
    // is observable as old record state Acked (never inferred merely from an InFlight/attempt frame).
    let wait_retired = Instant::now();
    let snap_after = loop {
        let snap = app.traffic.snapshot();
        let terminal_ack = snap
            .records
            .iter()
            .find(|r| r.generation == g0)
            .map(|r| matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1)
            .unwrap_or(false);
        if terminal_ack {
            break snap;
        }
        assert!(wait_retired.elapsed() < Duration::from_secs(5), "retired continuation did not reach real durable Acked terminal: {:?}", snap.records);
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    eprintln!("S5_TRAFFIC_DEBUG receipt_created={} receipt_boundaries={:?} records={:?} watermarks={:?}", receipt.created_record_ids.len(), receipt.boundaries, snap_after.records, snap_after.watermarks);
    // Raw frames up to this point: old final sample committed only Pending; old seal did not send
    // it; only after fresh G1 is Activated does new current-control retired dispatch attempt+ACK it.
    let ledger_before_g1 = String::from_utf8(app.traffic.test_read_ledger_bytes().unwrap()).expect("utf8 ledger");
    let frames1: Vec<Value> = ledger_before_g1.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let ev1: Vec<&str> = frames1.iter().map(|v| v["event"]["kind"].as_str().unwrap()).collect();
    let old_record = snap_after.records.iter().find(|r| r.generation == g0).expect("old obligation present");
    assert!(matches!(old_record.state, xrayr::service::traffic::RecordState::Acked), "old pending is ACKed only by retired dispatch after G1 activated: {:?}", old_record);
    assert_eq!(old_record.attempts, 1);
    assert!(old_record.batch_id.is_some(), "retired delivery used the original durable batch identity: {:?}", old_record);
    assert_eq!(events_kinds(&ledger_before_g1), vec!["commit", "seal", "generation_reserved", "generation_activated", "attempt_started", "acked"], "old delta commit -> old seal -> G1 reserve -> G1 activate -> retired attempt -> durable ACK: {ev1:?}");
    let old_commit_frame = &frames1[0]["event"];
    assert_eq!(old_commit_frame["generation"], g0.as_str());
    let old_rec_json = &old_commit_frame["records"][0];
    assert_eq!(old_rec_json["upload"], 32768);
    assert_eq!(old_rec_json["download"], 32768);
    assert_eq!(old_rec_json["generation"], g0.as_str());
    let old_id_json = old_rec_json["id"].as_str().unwrap().to_string();
    assert_eq!(frames1[1]["event"]["generation"], g0.as_str(), "real old generation sealed after pending committed");
    assert_eq!(frames1[2]["event"]["generation"], plane.generation.as_str(), "fresh G1 reserved");
    assert_eq!(frames1[3]["event"]["generation"], plane.generation.as_str());
    assert_eq!(frames1[4]["event"]["attempt_no"], 1, "retired original batch attempt_no is 1");
    assert_eq!(frames1[4]["event"]["record_ids"], json!([old_id_json.clone()]), "retired attempt carries only original old id");
    assert_eq!(frames1[5]["event"]["record_ids"], json!([old_id_json.clone()]), "durable ACK carries only original old id (never inferred from attempt)");
    let old_up: i64 = snap_after.records.iter().filter(|r| r.generation == g0).map(|r| r.upload).sum();
    let old_down: i64 = snap_after.records.iter().filter(|r| r.generation == g0).map(|r| r.download).sum();
    assert!(old_up >= 32768 && old_down >= 32768, "old final delta sealed as obligations old_up={old_up} old_down={old_down}");
    assert!(snap_after.records.iter().all(|r| r.generation == g0), "no G1 obligations yet and no offset from old");
    let g1 = plane.generation.clone();
    let (client_pid2, n2) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n2, 32768);
    assert_ne!(client_pid2, plane.pid.unwrap());
    let c = &plane.controllers[0];
    let target = xrayr::service::traffic::target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
    let report = plane
        .traffic
        .collect_and_report(&plane.xray_client, &c.api, &target, &c.panel_type, &c.current_tag(), &c.current_users(), false)
        .await;
    assert!(report.sample.ledger_error.is_none() && report.sample.skipped.is_none(), "G1 real collect skipped={:?} ledger_error={}", report.sample.skipped, report.sample.ledger_error.is_some());
    let snap2_new = plane.traffic.snapshot();
    let snap2_old = app.traffic.snapshot();
    let g1_up: i64 = snap2_new.records.iter().filter(|r| r.generation == g1).map(|r| r.upload).sum();
    let g1_down: i64 = snap2_new.records.iter().filter(|r| r.generation == g1).map(|r| r.download).sum();
    let old_up2: i64 = snap2_old.records.iter().filter(|r| r.generation == g0).map(|r| r.upload).sum();
    let old_down2: i64 = snap2_old.records.iter().filter(|r| r.generation == g0).map(|r| r.download).sum();
    assert!(g1_up >= 32768 && g1_down >= 32768, "new G1 traffic starts from zero and records real deltas g1_up={g1_up} g1_down={g1_down}");
    assert_eq!((old_up2, old_down2), (old_up, old_down), "G1 sampling never adds/offsets sealed G0 obligations");
    assert!(c.user_sync_snapshot().converged);
    let old_after = snap2_old.records.iter().find(|r| r.generation == g0).expect("old obligation remains in ledger view");
    assert!(matches!(old_after.state, xrayr::service::traffic::RecordState::Acked) && old_after.attempts == 1, "G1 sampling never attempts/alters old obligation again: {:?}", old_after);
    assert_eq!(old_after.batch_id, old_record.batch_id, "old original batch/attempts identity remains unchanged after G1 own sampling");
    let new_after = snap2_new.records.iter().find(|r| r.generation == g1).expect("new G1 obligation present");
    assert!(matches!(new_after.state, xrayr::service::traffic::RecordState::Acked) && new_after.attempts == 1);
    let ledger_final = String::from_utf8(app.traffic.test_read_ledger_bytes().unwrap()).expect("utf8 final ledger");
    assert!(ledger_final.starts_with(&ledger_before_g1), "G1 own commit/ack only append after retired old ACK; old sealed frames immutable");
    assert_eq!(
        events_kinds(&ledger_final),
        vec!["commit", "seal", "generation_reserved", "generation_activated", "attempt_started", "acked", "commit", "attempt_started", "acked"],
        "old final pending -> seal -> G1 activate -> retired dispatch old attempt/acked -> G1 own monitor commit/attempt/acked"
    );
    let frames_final: Vec<Value> = ledger_final.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let new_rec_json = &frames_final[6]["event"]["records"][0];
    let new_id_json = new_rec_json["id"].as_str().unwrap().to_string();
    assert_ne!(new_id_json, old_id_json, "independent original identities");
    assert_eq!(new_rec_json["generation"], g1.as_str());
    assert_eq!((new_rec_json["upload"].as_i64(), new_rec_json["download"].as_i64()), (Some(32768), Some(32768)));
    assert_eq!(frames_final[7]["event"]["attempt_no"], 1, "new generation own batch is attempt_no 1, not offset old attempt");
    assert_eq!(frames_final[7]["event"]["record_ids"], json!([new_id_json.clone()]));
    assert_eq!(frames_final[8]["event"]["record_ids"], json!([new_id_json.clone()]));
    let old_attempt_count = frames_final.iter().filter(|v| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id_json.as_str())).unwrap_or(false)).count();
    let old_ack_count = frames_final.iter().filter(|v| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id_json.as_str())).unwrap_or(false)).count();
    assert_eq!((old_attempt_count, old_ack_count), (1, 1), "old original identity attempted and ACKed exactly once, by retired dispatch after G1 activation");
    eprintln!("S5_TRAFFIC_OLD_RECORDS={:?}", snap2_old.records);
    eprintln!("S5_TRAFFIC_EVIDENCE g0={} g1={} old_up={} old_down={} g1_up={} g1_down={} sealed_boundaries={} old_pid={} new_pid={:?} old_id={} new_id={} ledger_frames={:?} old_retired_attempt_ack_once=true", g0, g1, old_up, old_down, g1_up, g1_down, receipt.boundaries.len(), old_pid, plane.pid, old_id_json, new_id_json, events_kinds(&ledger_final));
    let shutdown = app.request_shutdown().await;
    assert!(shutdown.confirmed_exit, "final active G1 confirmed exited: {:?}", shutdown);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_prestop_deterministic_seal_refusal_zero_attempts_old_serves_and_new_fingerprint_unlocks() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("det-seal");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_skip_old_final_sample(true);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    // Old real process is serving before the refused transaction.
    real_socks_transfer(&xray, &tmp.0, svc).await;
    let failed_text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &failed_text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let st = wait_until(&app, "deterministic seal Blocked", 8000, |s| s.state == S5State::Blocked || s.unconfirmed || s.manual_required).await;
    eprintln!("S5_DET_SEAL status={:?}", st);
    assert_eq!(st.state, S5State::Blocked, "NotSealedDefinite policy refusal remains visibly Blocked/old serving");
    assert_eq!(st.attempts, 0, "deterministic seal refusal consumes zero candidate attempts");
    assert_eq!(st.rollback_attempts, 0);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_eq!(st.last_seal_generation, None, "no durable seal fact was fabricated");
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    tokio::time::sleep(Duration::from_millis(350)).await;
    let still = app.s5_status().unwrap();
    assert_eq!(still.state, S5State::Blocked);
    assert_eq!(still.attempts, 0, "deterministic refusal must not hot-loop or consume attempts");
    assert!(!still.unconfirmed);
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    // The untouched old official process still forwards genuine traffic.
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "old real traffic unaffected by refused seal");
    // A different fingerprint is not blocked by the old deterministic rejection and no cooldown
    // was started by that rejection.
    hooks.set_skip_old_final_sample(false);
    let good_text = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &good_text).unwrap();
    observe_file(&app, &path, 1000);
    observe_file(&app, &path, 1300);
    let plane = wait_plane_generation(&app, &g0, 12000).await;
    let done = wait_until(&app, "new fingerprint Committed", 3000, |s| s.state == S5State::Committed).await;
    assert_eq!(done.state, S5State::Committed);
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(done.attempts, 0);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_prestop_transient_failures_max_three_including_first_exhausted_old_still_serves() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("exhaust-pre");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_fail_old_final_sample(true);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let mut attempts_seen = vec![];
    let start = Instant::now();
    loop {
        let st = app.s5_status().unwrap();
        if attempts_seen.last().copied() != Some(st.attempts) {
            attempts_seen.push(st.attempts);
        }
        if st.state == S5State::Exhausted {
            break;
        }
        assert!(!st.unconfirmed, "pre-stop failures never mark old unconfirmed: {:?}", st);
        assert_eq!(app.current_plane().pid, Some(old_pid), "old stays serving throughout backoff");
        assert_eq!(app.current_plane().generation, g0);
        assert!(start.elapsed() < Duration::from_secs(10), "exhaustion timeout {:?}", st);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let st = app.s5_status().unwrap();
    eprintln!("S5_PREST0P_EXHAUST status={:?} attempts_seen={:?}", st, attempts_seen);
    assert_eq!(st.attempts, 3, "max three total attempts including first across stages");
    assert!(st.manual_required, "Exhausted is visibly manual-required");
    assert_eq!(st.rollback_attempts, 0, "no rollback before old is sealed/stopped");
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    // Time alone does not reset Exhausted.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let later = app.s5_status().unwrap();
    assert_eq!(later.state, S5State::Exhausted);
    assert_eq!(later.attempts, 3);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    // Old process still carries real official traffic after exhausted pre-stop retries.
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768);
    // New fingerprint resets old counters and deterministic progress works.
    hooks.set_fail_old_final_sample(false);
    let text2 = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &text2).unwrap();
    observe_file(&app, &path, 1000);
    observe_file(&app, &path, 1300);
    let plane = wait_plane_generation(&app, &g0, 12000).await;
    assert_ne!(plane.generation, g0);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_prestop_indeterminate_seal_old_never_stopped_and_retry_bounded() {
    use xrayr::service::traffic::{TestEventTag, TestFailure};
    let Some(_) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("indeterminate-seal");
    let svc = port();
    let p = panel(svc).await;
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    assert!(app.traffic.test_inject_next_append_failure(TestEventTag::Seal, TestFailure::SyncFailure), "labelled S3 real append fault armed");
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let saw_not_sealed = wait_until(&app, "indeterminate -> BackingOff/Exhausted", 8000, |s| (s.state == S5State::BackingOff && s.attempts >= 1) || s.state == S5State::Exhausted || s.state == S5State::Committed).await;
    eprintln!("S5_INDETERMINATE_FIRST status={:?}", saw_not_sealed);
    assert_ne!(saw_not_sealed.state, S5State::Committed, "Indeterminate must never be treated as sealed/commit");
    assert!(matches!(saw_not_sealed.state, S5State::BackingOff | S5State::Exhausted));
    assert!(saw_not_sealed.attempts >= 1);
    assert_eq!(app.current_plane().generation, g0, "old plane never changed on indeterminate seal");
    assert_eq!(app.current_plane().pid, Some(old_pid), "old real PID remains alive and owns service");
    assert!(!saw_not_sealed.unconfirmed);
    // Retry budget does not reset across stages/attempts and ends visibly Exhausted; old keeps running.
    let fin = wait_until(&app, "indeterminate retries exhausted", 8000, |s| s.state == S5State::Exhausted).await;
    assert_eq!(fin.attempts, 3);
    assert!(fin.manual_required);
    assert!(!fin.sealed_fact);
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert!(app.request_shutdown().await.confirmed_exit, "old official still owned/stopped normally on shutdown");
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_candidate_early_exit_risk_closed_rollback_recovered_quarantines_same_version() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("early-rollback");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_corrupt_candidate_config(true);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    // Real official old G0 traffic before the failed replacement: S5 final read/sample persists
    // this genuine delta as old Pending before sealing; the failed candidate never sends it.
    let (_, n_old_traffic) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n_old_traffic, 32768, "real old G0 traffic before candidate early exit");
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_until(&app, "rollback recovered", 3000, |s| s.state == S5State::RecoveredLastGood || s.unconfirmed).await;
    eprintln!("S5_EARLY_ROLLBACK status={:?} recovered_pid={:?}", st, plane.pid);
    assert_eq!(st.state, S5State::RecoveredLastGood, "early-exit candidate is cleaned and last-good recovers: {:?}", st);
    assert_eq!(st.rollback_attempts, 1, "one independent rollback attempt excluding initial candidate");
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(st.generation, Some(plane.generation.clone()));
    assert_eq!(st.applied_file_digest, Some(app.reload_tracker_status().unwrap().applied_digest.clone()));
    let rollback_gen = plane.generation.clone();
    let rollback_pid = plane.pid;
    // Rollback recovery is itself a new authority-current generation. The old G0 final delta,
    // left Pending when G0 was sealed, must be driven after G2 is published/recovered: original
    // id, generation, amount and batch, a real durable terminal ACK (never inferred from InFlight
    // or merely from attempt_started), exactly once and before G2 has any own obligation.
    let wait_retired = Instant::now();
    let old_snapshot = loop {
        let snap = app.traffic.snapshot();
        let terminal_ack = snap
            .records
            .iter()
            .find(|r| r.generation == g0)
            .map(|r| matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1)
            .unwrap_or(false);
        if terminal_ack {
            break snap;
        }
        assert!(wait_retired.elapsed() < Duration::from_secs(5), "rollback recovered but old G0 retired obligation did not reach durable Acked: {:?}", snap.records);
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let old_record = old_snapshot.records.iter().find(|r| r.generation == g0).expect("old G0 obligation remains in raw view");
    assert_eq!((old_record.upload, old_record.download), (32768, 32768), "old original amounts preserved through rollback retired delivery");
    assert_eq!(old_record.attempts, 1, "old original batch attempted once by G2 authority-current retired dispatch");
    assert!(old_record.batch_id.is_some(), "old original durable batch identity preserved");
    let old_batch_id = old_record.batch_id.clone();
    let raw_before_g2_traffic = String::from_utf8(app.traffic.test_read_ledger_bytes().unwrap()).expect("utf8 raw ledger");
    let frames: Vec<Value> = raw_before_g2_traffic.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let events_before = events_kinds(&raw_before_g2_traffic);
    let mut old_commit: Option<(usize, String, i64, i64)> = None;
    let mut old_seals = vec![];
    let mut g2_reserved = vec![];
    let mut g2_activated = vec![];
    let mut attempts: Vec<(usize, Vec<String>, u64)> = vec![];
    let mut acks: Vec<(usize, Vec<String>)> = vec![];
    let mut g2_own_commits_before = 0usize;
    for (i, v) in frames.iter().enumerate() {
        let ev = &v["event"];
        match ev["kind"].as_str().unwrap_or("") {
            "commit" => {
                if ev["generation"] == g0.as_str() {
                    let rec = &ev["records"][0];
                    old_commit = Some((i, rec["id"].as_str().unwrap().to_string(), rec["upload"].as_i64().unwrap(), rec["download"].as_i64().unwrap()));
                }
                if ev["generation"] == rollback_gen.as_str() {
                    g2_own_commits_before += 1;
                }
            }
            "seal" if ev["generation"] == g0.as_str() => old_seals.push(i),
            "generation_reserved" if ev["generation"] == rollback_gen.as_str() => g2_reserved.push(i),
            "generation_activated" if ev["generation"] == rollback_gen.as_str() => g2_activated.push(i),
            "attempt_started" => attempts.push((i, ev["record_ids"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect(), ev["attempt_no"].as_u64().unwrap())),
            "acked" => acks.push((i, ev["record_ids"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect())),
            _ => {}
        }
    }
    eprintln!("S5_ROLLBACK_RETIRED events={:?} old_commit={:?} old_seals={:?} g2_reserved={:?} g2_activated={:?} attempts={:?} acks={:?}", events_before, old_commit, old_seals, g2_reserved, g2_activated, attempts, acks);
    let (old_commit_pos, old_id, old_up, old_down) = old_commit.expect("old final pending commit frame");
    assert_eq!((old_up, old_down), (32768, 32768));
    assert_eq!(old_seals.len(), 1, "old G0 sealed once with its pending obligation unsent");
    let old_seal_pos = old_seals[0];
    assert_eq!(g2_reserved.len(), 1, "one new independent G2 rollback generation reserved");
    assert_eq!(g2_activated.len(), 1, "G2 real official instance activated");
    let (g2_reserve_pos, g2_activated_pos) = (g2_reserved[0], g2_activated[0]);
    assert!(old_commit_pos < old_seal_pos && old_seal_pos < g2_reserve_pos && g2_reserve_pos < g2_activated_pos, "durable order old Pending commit -> old seal -> fresh G2 reserve -> G2 activate");
    assert_eq!(attempts.len(), 1, "only the old original batch was attempted during rollback recovery");
    assert_eq!(acks.len(), 1, "only the old original batch was durably ACKed during rollback recovery");
    let (old_attempt_pos, old_attempt_ids, old_attempt_no) = &attempts[0];
    let (old_ack_pos, old_ack_ids) = &acks[0];
    assert_eq!(*old_attempt_no, 1, "old original Pending batch attempt_no remains 1 under G2 retired dispatch");
    assert_eq!(*old_attempt_ids, vec![old_id.clone()], "retired attempt uses original old id only, never a G2 own id");
    assert_eq!(*old_ack_ids, vec![old_id.clone()], "durable ACK frame (not attempt_started) uses original old id only");
    assert!(g2_activated_pos < *old_attempt_pos && *old_attempt_pos < *old_ack_pos, "old G0 obligation attempted and ACKed only after G2 activated/recovered: g2_activated={g2_activated_pos} old_attempt={old_attempt_pos} old_ack={old_ack_pos}");
    assert_eq!(g2_own_commits_before, 0, "old retired ACK happened before any G2 own traffic obligation existed; amounts/ids cannot be G2's");
    assert_eq!(events_before.iter().filter(|k| k.as_str() == "attempt_started").count(), 1, "old batch attempted exactly once in raw ledger during rollback recovery");
    assert_eq!(events_before.iter().filter(|k| k.as_str() == "acked").count(), 1, "old batch ACKed exactly once in raw ledger during rollback recovery");
    // Recovered last-good is the real old (warning-level) working configuration and forwards traffic.
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "recovered rollback instance serves real official traffic");
    let c = &plane.controllers[0];
    let target = xrayr::service::traffic::target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
    let report = plane.traffic.collect_and_report(&plane.xray_client, &c.api, &target, &c.panel_type, &c.current_tag(), &c.current_users(), false).await;
    assert!(report.sample.ledger_error.is_none() && report.sample.skipped.is_none(), "G2 own real sampling succeeds");
    let g2_snap = plane.traffic.snapshot();
    let g2_record = g2_snap.records.iter().find(|r| r.generation == rollback_gen).expect("G2 own obligation present");
    assert_eq!((g2_record.upload, g2_record.download), (32768, 32768), "G2 own real traffic starts at zero and records exact own amount");
    assert!(matches!(g2_record.state, xrayr::service::traffic::RecordState::Acked) && g2_record.attempts == 1);
    assert_ne!(g2_record.id, old_id, "G2 own record id independent from old G0 original id");
    let raw_after = String::from_utf8(app.traffic.test_read_ledger_bytes().unwrap()).expect("utf8 raw ledger final");
    assert!(raw_after.starts_with(&raw_before_g2_traffic), "retired old ACK frames immutable after G2 own commit");
    let events_after = events_kinds(&raw_after);
    assert_eq!(events_after.iter().filter(|k| k.as_str() == "attempt_started").count(), 2, "old retired attempt once + G2 own attempt once");
    assert_eq!(events_after.iter().filter(|k| k.as_str() == "acked").count(), 2, "old retired ACK once + G2 own ACK once");
    let frames_after: Vec<Value> = raw_after.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let g2_commit_pos = frames_after.iter().position(|v| v["event"]["kind"] == "commit" && v["event"]["generation"] == rollback_gen.as_str()).expect("G2 own commit frame after retired old ACK");
    assert!(g2_commit_pos > *old_ack_pos, "G2 own commit appends only after old retired ACK: old_ack={old_ack_pos} g2_commit={g2_commit_pos}");
    let g2_attempt = frames_after.iter().enumerate().find(|(i, v)| *i > g2_commit_pos && v["event"]["kind"] == "attempt_started").expect("G2 own attempt");
    let g2_ack = frames_after.iter().enumerate().find(|(i, v)| *i > g2_attempt.0 && v["event"]["kind"] == "acked").expect("G2 own ACK");
    assert_eq!(g2_attempt.1["event"]["attempt_no"], 1, "G2 own batch attempt_no independent 1");
    assert_eq!(g2_attempt.1["event"]["record_ids"], json!([g2_record.id.clone()]));
    assert_eq!(g2_ack.1["event"]["record_ids"], json!([g2_record.id.clone()]));
    assert!(!g2_attempt.1["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == old_id.as_str()), "G2 own attempt never mixes old id");
    let old_after = app.traffic.snapshot().records.into_iter().find(|r| r.generation == g0).expect("old sealed obligation remains");
    assert!(matches!(old_after.state, xrayr::service::traffic::RecordState::Acked) && old_after.attempts == 1 && old_after.batch_id == old_batch_id, "G2 own sampling never retries/rebatches old G0 obligation");
    eprintln!("S5_EARLY_ROLLBACK_RETIRED_PROVEN g0={} g2={} old_id={} old_batch={:?} g2_id={} events_final={:?}", g0, rollback_gen, old_id, old_batch_id, g2_record.id, events_after);
    // Same failed bytes remain on disk: after rollback they are quarantined and must not auto-retake.
    let mut saw_quarantine = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(700) {
        let s = app.s5_status().unwrap();
        assert_eq!(s.state, S5State::RecoveredLastGood, "recovered-last-good remains distinctly observable");
        assert!(s.failed_version_quarantined, "failed version remains visibly quarantined after recovery");
        saw_quarantine = true;
        assert_eq!(app.current_plane().generation, rollback_gen, "failed version never auto-retakes recovered ports");
        assert_eq!(app.current_plane().pid, rollback_pid);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_quarantine, "failed version is visibly quarantined");
    assert!(!app.s5_status().unwrap().unconfirmed);
    // A genuinely new fingerprint is allowed and commits only itself.
    hooks.set_corrupt_candidate_config(false);
    let text2 = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &text2).unwrap();
    observe_file(&app, &path, 2000);
    observe_file(&app, &path, 2300);
    let new_plane = wait_plane_generation(&app, &rollback_gen, 12000).await;
    let done = wait_until(&app, "new fingerprint after recovery Committed", 3000, |s| s.state == S5State::Committed).await;
    assert_eq!(done.state, S5State::Committed);
    assert_ne!(new_plane.generation, rollback_gen);
    assert_ne!(new_plane.generation, g0);
    assert_ne!(new_plane.pid, rollback_pid);
    let (_, n2) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n2, 32768);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_rollback_first_two_fail_third_succeeds_each_actual_attempt_distinct_generation() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("rollback-third");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_corrupt_candidate_config(true);
    hooks.set_corrupt_rollback_attempts(2);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let mut gens = std::collections::BTreeSet::new();
    let mut seen = vec![];
    let start = Instant::now();
    loop {
        let s = app.s5_status().unwrap();
        if let Some(g) = &s.generation {
            gens.insert(g.clone());
        }
        let key = (s.state, s.rollback_attempts, s.generation.clone());
        if seen.last() != Some(&key) {
            seen.push(key.clone());
        }
        if s.state == S5State::RecoveredLastGood {
            break;
        }
        assert!(!s.unconfirmed && !s.p0_2_unresolved, "each failed rollback physically confirmed and P0-2 closed: {:?}", s);
        assert!(start.elapsed() < Duration::from_secs(20), "third rollback timeout seen={:?} last={:?}", seen, s);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let plane = app.current_plane();
    let st = app.s5_status().unwrap();
    gens.remove(&g0);
    eprintln!("S5_ROLLBACK_THIRD gens={:?} status={:?} seen={:?}", gens, st, seen);
    assert_eq!(st.state, S5State::RecoveredLastGood);
    assert_eq!(st.rollback_attempts, 3, "third independent rollback attempt succeeds");
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(Some(plane.generation.clone()), st.generation);
    assert!(gens.len() >= 4, "initial candidate + three rollback attempts each had a distinct fresh random generation: {:?}", gens);
    assert!(gens.contains(&plane.generation), "final active is the third rollback generation");
    assert_eq!(st.reason_code, "last_good_generation_recovered_new_instance");
    assert!(st.manual_required == false);
    assert!(st.failed_version_quarantined, "failed digest remains quarantined while recovered-last-good is active");
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "third rollback authenticates/forwards real official traffic");
    // Same failed version stays quarantined after recovered.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(app.current_plane().generation, plane.generation);
    assert_eq!(app.current_plane().pid, plane.pid);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_rollback_exhausted_three_manual_visible_then_audited_manual_retry_succeeds() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("rollback-exhaust");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_corrupt_candidate_config(true);
    hooks.set_corrupt_rollback_attempts(20);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let st = wait_until(&app, "rollback exhausted", 20000, |s| s.state == S5State::Exhausted || s.unconfirmed).await;
    eprintln!("S5_ROLLBACK_EXHAUST status={:?}", st);
    assert_eq!(st.state, S5State::Exhausted);
    assert_eq!(st.rollback_attempts, 3, "rollback transient/unknown failures bounded at three excluding initial candidate");
    assert!(st.manual_required);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert!(matches!(st.reason_code, "rollback_attempts_exhausted_manual_required" | "candidate_exited_before_api"), "safe code only: {}", st.reason_code);
    assert_eq!(app.current_plane().generation, g0, "no failed baseline committed");
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert!(xrayr::reload::s4::all_ports_released(&[svc, app.api_port]).unwrap(), "every failed official rollback confirmed exited/ports released before Exhausted");
    // No hot loop / no time-based reset.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let later = app.s5_status().unwrap();
    assert_eq!(later.state, S5State::Exhausted);
    assert_eq!(later.rollback_attempts, 3);
    assert!(xrayr::reload::s4::all_ports_released(&[svc, app.api_port]).unwrap());
    let before_manual_gens = later.generation.clone();
    // Explicit audited human retry resets isolation/attempts for this version; S3/S4 gates still run.
    hooks.set_corrupt_candidate_config(false);
    hooks.set_corrupt_rollback_attempts(0);
    app.manual_reload_retry("audited-operator", "manual retry after rollback exhaustion test").unwrap();
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let done = wait_until(&app, "manual retry Committed", 3000, |s| s.state == S5State::Committed).await;
    assert_eq!(done.state, S5State::Committed);
    assert!(!done.manual_required);
    assert_ne!(plane.generation, g0);
    assert_ne!(Some(plane.generation.clone()), before_manual_gens);
    assert_ne!(plane.pid, Some(old_pid));
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "manual retry still requires and passes real readiness before commit");
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_candidate_cleanup_unconfirmed_ports_sticky_no_rollback_and_explicit_warning() {
    let Some(_) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("sticky-ports");
    let svc = port();
    let p = panel(svc).await;
    let helper_port = port();
    let helper = std::process::Command::new("python")
        .args(["-c", &format!("import socket,time; s=socket.socket(); s.bind(('127.0.0.1',{helper_port})); s.listen(); time.sleep(30)")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("independent labelled TCP occupant helper");
    let helper_launcher_pid = helper.id();
    std::mem::forget(helper);
    let mut guard = OwnedPid(Some(helper_launcher_pid));
    let mut helper_ready = false;
    for _ in 0..200 {
        match xrayr::reload::s4::managed_port_views(&[helper_port]) {
            Ok(v) if !v[0].tcp_pids.is_empty() => {
                helper_ready = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert!(helper_ready, "labelled helper owns the extra expected port");
    let hooks = S5TestHooks::new();
    hooks.set_corrupt_candidate_config(true);
    hooks.set_extra_expected_port(helper_port);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let st = wait_until(&app, "sticky UnconfirmedDegraded", 12000, |s| s.unconfirmed || s.p0_2_unresolved || s.state == S5State::RecoveredLastGood).await;
    eprintln!("S5_STICKY_CLEANUP status={:?}", st);
    assert_eq!(st.state, S5State::UnconfirmedDegraded, "foreign occupant keeps cleanup unconfirmed");
    assert!(st.unconfirmed && st.manual_required, "explicit Unconfirmed/Degraded warning, never recovered");
    assert!(st.rollback_attempts == 0, "no rollback after unconfirmed cleanup");
    assert_eq!(st.active_generation.as_deref(), Some(g0.as_str()), "published active generation stays old; no failed baseline committed");
    assert_ne!(st.generation.as_deref(), Some(g0.as_str()), "status.generation reports the failed candidate generation separately from active_generation");
    assert_eq!(app.current_plane().generation, g0);
    // Helper still owns its port; product must not kill foreign PIDs and must keep sticky facts.
    assert!(!xrayr::reload::s4::managed_port_views(&[helper_port]).unwrap()[0].tcp_pids.is_empty());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let later = app.s5_status().unwrap();
    assert!(later.unconfirmed && later.state == S5State::UnconfirmedDegraded);
    assert_eq!(later.rollback_attempts, 0);
    assert_eq!(app.current_plane().generation, g0);
    // Removing the foreign occupant does not auto-clear the sticky transaction or auto-rollback.
    let _ = std::process::Command::new("taskkill").args(["/PID", &helper_launcher_pid.to_string(), "/T", "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    guard.0 = None;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let still = app.s5_status().unwrap();
    assert!(still.unconfirmed && still.rollback_attempts == 0);
    assert_eq!(app.current_plane().generation, g0);
    let shutdown = app.request_shutdown().await;
    assert!(shutdown.confirmed_exit, "owned old already dead is confirmed; foreign helper not signalled by product");
    assert!(app.s5_status().unwrap().unconfirmed, "shutdown retains unresolved unconfirmed fact as warning for nonzero exit");
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_candidate_p0_1_unresolved_fails_readiness_risk_closed_then_rollback() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("p01-unresolved");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_unmatched_inbound_tag(Some("s5_missing_inbound_tag_controlled"));
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let plane = wait_plane_generation(&app, &g0, 20000).await;
    let st = wait_until(&app, "p01 rollback recovered", 3000, |s| s.state == S5State::RecoveredLastGood || s.unconfirmed).await;
    eprintln!("S5_P01_UNRESOLVED status={:?}", st);
    assert_eq!(st.state, S5State::RecoveredLastGood);
    assert_eq!(st.rollback_attempts, 1);
    assert!(st.failed_version_quarantined);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_ne!(plane.generation, g0);
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_candidate_live_window_real_taskkill_fails_readiness_then_rollback() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("live-kill");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_kill_candidate_on_activation(true);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_until(&app, "live-window kill rollback", 3000, |s| s.state == S5State::RecoveredLastGood || s.unconfirmed).await;
    eprintln!("S5_LIVE_KILL status={:?}", st);
    assert_eq!(st.state, S5State::RecoveredLastGood);
    assert_eq!(st.rollback_attempts, 1);
    assert!(st.failed_version_quarantined);
    assert!(!st.unconfirmed);
    assert_ne!(plane.generation, g0);
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_candidate_no_api_until_t_ready_fails_never_activates_then_rollback() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("no-api");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_remove_candidate_api(true);
    let (app, path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_until(&app, "no-api rollback", 3000, |s| s.state == S5State::RecoveredLastGood || s.unconfirmed).await;
    eprintln!("S5_NO_API status={:?}", st);
    assert_eq!(st.state, S5State::RecoveredLastGood);
    assert_eq!(st.rollback_attempts, 1);
    assert!(!st.unconfirmed);
    assert_ne!(plane.generation, g0);
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_success_cooldown_delays_next_auto_start_and_never_consumes_new_input() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("cooldown");
    let svc = port();
    let p = panel(svc).await;
    let mut opt = S5TestOptions::fast_real();
    opt.timings.cooldown = Duration::from_millis(850);
    let (app, path) = start(&tmp, p.port, opt).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let text1 = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text1).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let g1_plane = wait_plane_generation(&app, &g0, 12000).await;
    let detected_commit = Instant::now();
    let st1 = wait_until(&app, "first Committed", 2000, |s| s.state == S5State::Committed).await;
    assert_eq!(st1.state, S5State::Committed);
    let g1 = g1_plane.generation.clone();
    let p1 = g1_plane.pid;
    // New legal content arrives immediately inside cooldown; it must be retained as pending.
    let text2 = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &text2).unwrap();
    observe_file(&app, &path, 2000);
    observe_file(&app, &path, 2300);
    let cooling = wait_until(&app, "Cooling with pending input retained", 500, |s| s.state == S5State::Cooling || (s.state == S5State::Committed && s.applied_file_digest.as_deref() == Some(sha_hex(text2.as_bytes()).as_str()))).await;
    if cooling.state == S5State::Cooling {
        assert_eq!(app.current_plane().generation, g1, "auto start delayed by successful-commit cooldown");
        assert_eq!(app.current_plane().pid, p1);
        assert!(cooling.next_retry_ms.is_some());
    }
    let g2_plane = wait_plane_generation(&app, &g1, 12000).await;
    let elapsed = detected_commit.elapsed();
    let st2 = wait_until(&app, "second Committed", 3000, |s| s.state == S5State::Committed).await;
    assert_eq!(st2.state, S5State::Committed);
    assert_ne!(g2_plane.generation, g1);
    assert_ne!(g2_plane.generation, g0);
    assert_ne!(g2_plane.pid, p1);
    assert!(elapsed >= Duration::from_millis(800), "second auto start waited for cooldown (~850ms), actual detected elapsed {:?}", elapsed);
    assert_eq!(st2.applied_file_digest.as_deref(), st2.candidate_digest.as_deref());
    assert_eq!(st2.applied_file_digest.as_deref(), Some(sha_hex(text2.as_bytes()).as_str()), "pending new input was not consumed/discarded; final applied is latest text");
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "second generation is real and ready");
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

fn sha_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn events_kinds(ledger: &str) -> Vec<String> {
    ledger
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("valid raw ledger frame");
            v["event"]["kind"].as_str().unwrap_or("").to_string()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_inflight_candidate_superseded_by_newer_stable_input_is_sealed_or_risked_and_latest_only_commits() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("inflight-replace");
    let svc = port();
    let p = panel(svc).await;
    let clock = Arc::new(xrayr::reload::s5::ManualClock::new());
    let opt = S5TestOptions::fast_real().with_manual_clock(clock.clone());
    let (app, path) = start(&tmp, p.port, opt).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    // A starts a real transaction and becomes Activated/waits in the 200ms live window on the manual clock.
    let text_a = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text_a).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let a_status = wait_until(&app, "A spawned/activated binding", 8000, |s| s.candidate_pid.is_some() && s.state == S5State::Binding && s.generation.as_deref() != Some(g0.as_str())).await;
    let a_pid = a_status.candidate_pid.unwrap();
    let a_gen = a_status.generation.clone().unwrap();
    assert_ne!(a_pid, old_pid);
    assert_ne!(instance_alive(a_pid), false, "candidate A real official process is alive before replacement");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(app.current_plane().generation, g0, "candidate A was never published before commit");
    // B arrives before A's commit linearization. It supersedes A; observer safely cancels the wait.
    let text_b = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &text_b).unwrap();
    observe_file(&app, &path, 1000);
    observe_file(&app, &path, 1300);
    clock.advance(Duration::from_millis(25));
    // Drive only the manual S4 clock; real I/O/processes remain official.
    let start = Instant::now();
    let final_plane = loop {
        clock.advance(Duration::from_millis(25));
        let s = app.s5_status().unwrap();
        let pnow = app.current_plane();
        if s.state == S5State::Committed && pnow.generation != g0 {
            break pnow;
        }
        assert!(!s.unconfirmed, "replacement cleanup must be confirmed: {:?}", s);
        assert!(start.elapsed() < Duration::from_secs(25), "replacement commit timeout status={:?}", s);
        tokio::time::sleep(Duration::from_millis(12)).await;
    };
    let final_st = app.s5_status().unwrap();
    eprintln!("S5_INFLIGHT_REPLACE a_pid={} a_gen={} final={:?}", a_pid, a_gen, final_st);
    assert_eq!(final_plane.generation, final_st.generation.unwrap());
    assert_ne!(final_plane.generation, g0);
    assert_ne!(final_plane.generation, a_gen, "superseded candidate A never committed");
    assert_ne!(final_plane.pid, Some(a_pid));
    assert_ne!(final_plane.pid, Some(old_pid));
    assert_eq!(final_st.applied_file_digest.as_deref(), Some(sha_hex(text_b.as_bytes()).as_str()), "only latest B is the applied version");
    assert_eq!(final_st.rollback_attempts, 0, "old already stopped: latest is tried directly after closing superseded candidate");
    // A was Activated and possibly had sampled traffic -> real final seal is attempted; here Gc was
    // never sampled so seal truthfully cannot invent policy and closed with risk Possible.
    let a_state = app.traffic.generation_state(&a_gen);
    eprintln!("S5_INFLIGHT_REPLACE_A_STATE={:?}", a_state);
    assert!(matches!(a_state, xrayr::service::traffic::GenerationState::TerminatedUnsealed { unknown_tail_possible: true, .. } | xrayr::service::traffic::GenerationState::Sealed(_)), "A closed by real sealed or explicit risk termination: {:?}", a_state);
    assert!(matches!(app.traffic.generation_state(&g0), xrayr::service::traffic::GenerationState::Sealed(_)));
    assert!(!instance_alive(a_pid), "superseded official A PID is really dead after confirmed cleanup");
    let (_, n) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n, 32768, "only final B official instance serves real traffic");
    let shutdown = app.request_shutdown().await;
    assert!(shutdown.confirmed_exit);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

fn instance_alive(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"]).output().ok();
    match out {
        Some(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            s.lines().any(|l| l.starts_with(&format!("\"xray.exe\",\"{pid}\"")))
        }
        None => false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_ctrlc_during_prestop_backoff_cancels_wait_no_spawn_and_stops_old_confirmed() {
    let Some(_) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("cancel-backoff");
    let svc = port();
    let p = panel(svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_fail_old_final_sample(true);
    let mut opt = S5TestOptions::fast_real();
    opt.timings.backoff_upper_1 = Duration::from_millis(4000);
    let (app, path) = start(&tmp, p.port, opt.with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let waiting = wait_until(&app, "pre-stop BackingOff", 5000, |s| s.state == S5State::BackingOff && s.attempts == 1).await;
    assert!(waiting.manual_required == false);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert!(waiting.next_retry_ms.is_some(), "visible backoff deadline");
    let t0 = Instant::now();
    let report = app.request_shutdown().await;
    let elapsed = t0.elapsed();
    assert!(report.confirmed_exit, "normal shutdown still stops the real old serving process confirmed: {:?}", report);
    assert!(elapsed < Duration::from_millis(1800), "Ctrl-C cancelled multi-second backoff promptly, elapsed {:?}", elapsed);
    let st = app.s5_status().unwrap();
    assert_eq!(st.state, S5State::Stopped, "engine stopped cleanly without spawning candidate/rollback: {:?}", st);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_eq!(st.rollback_attempts, 0);
    assert_eq!(st.active_generation.as_deref(), Some(g0.as_str()));
    assert!(xrayr::reload::s4::all_ports_released(&[svc, app.api_port]).unwrap());
    assert!(!instance_alive(old_pid));
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_ctrlc_while_candidate_activated_waiting_readiness_cleans_real_pid_no_rollback_no_orphan() {
    let Some(_) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("cancel-binding");
    let svc = port();
    let p = panel(svc).await;
    let clock = Arc::new(xrayr::reload::s5::ManualClock::new());
    let opt = S5TestOptions::fast_real().with_manual_clock(clock.clone());
    let (app, path) = start(&tmp, p.port, opt).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let text = yaml(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text).unwrap();
    observe_file(&app, &path, 0);
    observe_file(&app, &path, 300);
    let binding = wait_until(&app, "candidate activated waiting manual live window", 8000, |s| s.candidate_pid.is_some() && s.state == S5State::Binding && s.generation.as_deref() != Some(g0.as_str())).await;
    let cand_pid = binding.candidate_pid.unwrap();
    let cand_gen = binding.generation.clone().unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(instance_alive(cand_pid), "real official candidate alive at Ctrl-C");
    assert!(!instance_alive(old_pid), "old was already stopped/sealed before candidate start");
    assert_eq!(app.current_plane().generation, g0, "candidate not yet committed");
    let app2 = app.clone();
    let mut join = tokio::spawn(async move { app2.request_shutdown().await });
    let report = loop {
        clock.advance(Duration::from_millis(25));
        match tokio::time::timeout(Duration::from_millis(30), &mut join).await {
            Ok(r) => break r.expect("shutdown task joins"),
            Err(_) => continue,
        }
    };
    assert!(report.confirmed_exit, "shutdown report confirmed old dead/owned exit: {:?}", report);
    let st = app.s5_status().unwrap();
    eprintln!("S5_CTRLC_BINDING status={:?}", st);
    assert_eq!(st.state, S5State::Stopped, "clean normal shutdown state after closing candidate: {:?}", st);
    assert!(!st.unconfirmed && !st.p0_2_unresolved, "candidate safely closed from actual facts with warning-free confirmation: {:?}", st);
    assert_eq!(st.rollback_attempts, 0, "no rollback/new spawn after Ctrl-C");
    assert_eq!(app.current_plane().generation, g0, "cancelled candidate never published");
    assert!(!instance_alive(cand_pid), "real candidate PID cleaned, no orphan");
    assert!(!instance_alive(old_pid));
    assert!(xrayr::reload::s4::all_ports_released(&[svc, app.api_port]).unwrap(), "no owned listeners left after coordinated shutdown");
    let cand_state = app.traffic.generation_state(&cand_gen);
    eprintln!("S5_CTRLC_BINDING_CAND_STATE={:?}", cand_state);
    assert!(matches!(cand_state, xrayr::service::traffic::GenerationState::TerminatedUnsealed { unknown_tail_possible: true, .. } | xrayr::service::traffic::GenerationState::Sealed(_)), "cancelled Activated candidate was factually closed sealed or risk-terminated: {:?}", cand_state);
    drop(p);
}

struct MainTreeKill(Option<u32>);
impl Drop for MainTreeKill {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = std::process::Command::new("taskkill").args(["/T", "/F", "/PID", &pid.to_string()]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
        }
    }
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GenerateConsoleCtrlEvent(dwCtrlEvent: u32, dwProcessGroupId: u32) -> i32;
}

fn write_yaml_update_period(tmp: &std::path::Path, panel_port: u16, level: &str) -> String {
    yaml(tmp, panel_port, level).replace("UpdatePeriodic: 60", "UpdatePeriodic: 1")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_real_main_subprocess_file_change_commits_real_traffic_and_graceful_ctrl_break() {
    let Some(xray) = official() else { eprintln!("SKIP official absent"); return };
    let tmp = Temp::new("main-e2e");
    let svc = port();
    let p = panel(svc).await;
    let path = tmp.0.join("config.yml");
    // Old controller period 60s: the genuine old traffic is settled only by S5's final read/sample
    // immediately before seal, never by an earlier routine monitor dispatch. The new file sets
    // period 1s so the newly committed generation samples its own traffic from zero.
    let text = yaml(&tmp.0, p.port, "info");
    std::fs::write(&path, &text).unwrap();
    let log_path = tmp.0.join("xrayr-main.log");
    let err_path = tmp.0.join("xrayr-main.err.log");
    let out = std::fs::File::create(&log_path).unwrap();
    let err = std::fs::File::create(&err_path).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_xrayr"));
    cmd.arg("-c").arg(&path).arg("--xray").arg(&xray).env("RUST_LOG", "info").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::from(out)).stderr(std::process::Stdio::from(err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000200); // CREATE_NEW_PROCESS_GROUP for scriptable normal Ctrl-Break
    }
    let mut child = cmd.spawn().expect("spawn real xrayr main binary");
    let child_pid = child.id();
    let mut tree = MainTreeKill(Some(child_pid));
    let logs = || format!("{}\n{}", std::fs::read_to_string(&log_path).unwrap_or_default(), std::fs::read_to_string(&err_path).unwrap_or_default());
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        let l = logs();
        if l.contains("reload_owner_ready") && l.contains("s5_file_reload_enabled") && l.contains("XrayR started") {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("real main exited before becoming ready: {:?}\n{}", st, l);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let initial_logs = logs();
    assert!(initial_logs.contains("s5_file_reload_enabled"), "production main wired S5 loop:\n{}", initial_logs);
    let owners = xrayr::reload::s4::managed_port_views(&[svc]).unwrap();
    let old_pid = owners[0].tcp_pids.first().copied().expect("real official old instance owns service port");
    assert_ne!(old_pid, child_pid);
    // Genuine proxy traffic through old main-managed official instance.
    let (_, n_old) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n_old, 32768, "real client traffic through old main instance");
    // Edit the real file on disk. Only the existing main ticker reads/observes it; no test calls
    // into the child process or any internal engine API.
    let text2 = write_yaml_update_period(&tmp.0, p.port, "debug");
    std::fs::write(&path, &text2).unwrap();
    let start = Instant::now();
    let mut committed_logs = String::new();
    let mut new_gen = String::new();
    let mut old_gen = String::new();
    while start.elapsed() < Duration::from_secs(25) {
        let l = logs();
        if l.contains("s5_reload_committed") && l.contains("s5_retired_pending_driven_once") {
            committed_logs = l;
            for line in committed_logs.lines() {
                if line.contains("s5_old_generation_seal_fact") {
                    if let Some(v) = line.split("generation=").nth(1).and_then(|s| s.split_whitespace().next()) {
                        old_gen = v.trim_matches('"').to_string();
                    }
                }
                if line.contains("s5_reload_committed") {
                    if let Some(v) = line.split("generation=").nth(1).and_then(|s| s.split_whitespace().next()) {
                        new_gen = v.trim_matches('"').to_string();
                    }
                }
            }
            if !old_gen.is_empty() && !new_gen.is_empty() {
                break;
            }
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("real main exited during reload: {:?}\n{}", st, logs());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = committed_logs;
    assert!(!old_gen.is_empty() && !new_gen.is_empty() && old_gen != new_gen, "main logs old durable seal and new committed generation: old={} new={}\n{}", old_gen, new_gen, logs());
    assert!(logs().contains("old_generation_durably_sealed"));
    assert!(logs().contains("s5_candidate_activated"));
    assert!(logs().contains("s5_candidate_ready"));
    assert!(logs().contains("s5_retired_pending_driven_once"), "old pending driven once through current control");
    let new_owners = xrayr::reload::s4::managed_port_views(&[svc]).unwrap();
    let new_pid = new_owners[0].tcp_pids.first().copied().expect("new official owns same service port");
    assert_ne!(new_pid, old_pid, "main-managed old official was actually replaced");
    assert!(logs().contains(&format!("pid={}", new_pid)) || logs().contains(&format!("pid: {}", new_pid)) || new_pid != old_pid);
    // Genuine traffic through the newly committed active version on the same port.
    let (_, n_new) = real_socks_transfer(&xray, &tmp.0, svc).await;
    assert_eq!(n_new, 32768, "real client traffic through new active main generation");
    // UpdatePeriodic=1 lets the new active controller's production monitor sample G1 from zero.
    // The live ledger file is lifetime-exclusively owned by the real child, so the black box reads
    // the product's derived read-only live status view while running and the raw ledger after exit.
    let status_path = tmp.0.join("traffic-status.json");
    let mut live_status = String::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        live_status = std::fs::read_to_string(&status_path).unwrap_or_default();
        if live_status.contains(&format!("\"generation_current\": \"{new_gen}\"")) && live_status.contains("\"upload\": 32768") && live_status.contains("\"download\": 32768") && live_status.contains("\"generation\": \"") {
            if let Ok(v) = serde_json::from_str::<Value>(&live_status) {
                let has_new = v["records"].as_array().map(|a| a.iter().any(|r| r["generation"] == new_gen.as_str() && r["upload"] == 32768 && r["download"] == 32768)).unwrap_or(false);
                if has_new {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let live_v: Value = serde_json::from_str(&live_status).unwrap_or(Value::Null);
    assert_eq!(live_v["generation_current"], new_gen.as_str(), "live derived status shows new active authority generation: {}", live_status);
    assert!(live_v["records"].as_array().map(|a| a.iter().any(|r| r["generation"] == new_gen.as_str() && r["upload"] == 32768 && r["download"] == 32768)).unwrap_or(false), "new G1 monitor really sampled its own real 32768/32768 traffic from zero: {}", live_status);
    // Normal scriptable Ctrl-Break is the same sole executor shutdown intent as Ctrl-C.
    #[cfg(windows)]
    {
        let ok = unsafe { GenerateConsoleCtrlEvent(1, child_pid) };
        assert_ne!(ok, 0, "GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT) dispatched to main process group");
    }
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < Duration::from_secs(12), "real main graceful shutdown timeout; logs:\n{}", logs());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tree.0 = None;
    let final_logs = logs();
    eprintln!("S5_MAIN_E2E_EXIT code={:?} stopped={} executor_stopped={}", status.code(), final_logs.contains("xrayr_stopped"), final_logs.contains("s5_executor_stopped"));
    assert!(status.success(), "real main exited cleanly after coordinated Ctrl-Break, code={:?}\n{}", status.code(), final_logs);
    assert!(final_logs.contains("s5_executor_stopped") && final_logs.contains("xrayr_stopped"));
    assert!(!final_logs.contains("s5_shutdown_cleanup_unconfirmed"));
    assert!(xrayr::reload::s4::all_ports_released(&[svc]).unwrap(), "main-managed active official stopped with no orphan/listener after Ctrl-Break");
    assert!(!instance_alive(old_pid) && !instance_alive(new_pid), "old and new official PIDs both gone after coordinated normal shutdown");
    // Final durable ledger after the real child exited: parse every persisted raw frame and
    // strictly distinguish the actor/stage for the OLD recorded obligation versus the NEW one.
    let ledger = std::fs::read_to_string(tmp.0.join("traffic-ledger.jsonl")).expect("real ledger readable after child exits");
    let raw_lines: Vec<&str> = ledger.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut frames: Vec<Value> = Vec::new();
    let mut events: Vec<String> = Vec::new();
    for (i, line) in raw_lines.iter().enumerate() {
        let v: Value = serde_json::from_str(line).expect("valid durable ledger frame");
        assert_eq!(v["seq"].as_u64(), Some((i + 1) as u64), "durable sequence contiguous");
        assert!(matches!(v["v"].as_u64(), Some(1) | Some(2)), "known ledger frame version");
        events.push(v["event"]["kind"].as_str().unwrap_or("").to_string());
        frames.push(v);
    }
    // (frame position, original record id, upload, download)
    let mut old_records: Vec<(usize, String, i64, i64)> = Vec::new();
    let mut new_records: Vec<(usize, String, i64, i64)> = Vec::new();
    // (frame position, original record ids, attempt_no)
    let mut attempts: Vec<(usize, Vec<String>, u64)> = Vec::new();
    let mut acked_frames: Vec<(usize, Vec<String>)> = Vec::new();
    let mut old_seals: Vec<usize> = Vec::new();
    let mut new_reserved: Vec<usize> = Vec::new();
    let mut new_activated: Vec<usize> = Vec::new();
    for (i, v) in frames.iter().enumerate() {
        let ev = &v["event"];
        match ev["kind"].as_str().unwrap_or("") {
            "commit" => {
                if let Some(arr) = ev["records"].as_array() {
                    for r in arr {
                        let id = r["id"].as_str().unwrap_or("").to_string();
                        let up = r["upload"].as_i64().unwrap_or(0);
                        let down = r["download"].as_i64().unwrap_or(0);
                        if r["generation"] == old_gen.as_str() {
                            old_records.push((i, id.clone(), up, down));
                        }
                        if r["generation"] == new_gen.as_str() {
                            new_records.push((i, id, up, down));
                        }
                    }
                }
            }
            "attempt_started" => {
                let ids: Vec<String> = ev["record_ids"].as_array().expect("attempt ids").iter().map(|x| x.as_str().unwrap_or("").to_string()).collect();
                attempts.push((i, ids, ev["attempt_no"].as_u64().expect("attempt number")));
            }
            "acked" => {
                let ids: Vec<String> = ev["record_ids"].as_array().expect("acked ids").iter().map(|x| x.as_str().unwrap_or("").to_string()).collect();
                acked_frames.push((i, ids));
            }
            "seal" if ev["generation"] == old_gen.as_str() => old_seals.push(i),
            "generation_reserved" if ev["generation"] == new_gen.as_str() => new_reserved.push(i),
            "generation_activated" if ev["generation"] == new_gen.as_str() => new_activated.push(i),
            _ => {}
        }
    }
    eprintln!("S5_MAIN_E2E child_pid={} old_pid={} new_pid={} old_gen={} new_gen={} events={:?} old_records={:?} new_records={:?} attempts={:?} acked={:?} seal_pos={:?} reserved_pos={:?} activated_pos={:?}", child_pid, old_pid, new_pid, old_gen, new_gen, events, old_records, new_records, attempts, acked_frames, old_seals, new_reserved, new_activated);
    assert_eq!(old_records.len(), 1, "exactly one genuine old-generation final-delta obligation");
    assert_eq!(new_records.len(), 1, "exactly one new-generation own obligation from real G1 traffic");
    let (old_commit_pos, old_id, old_up, old_down) = old_records[0].clone();
    let (new_commit_pos, new_id, new_up, new_down) = new_records[0].clone();
    assert_eq!((old_up, old_down), (32768, 32768), "old final read/sample persisted the exact real delta as old Pending");
    assert_eq!((new_up, new_down), (32768, 32768), "new G1 monitor independently sampled exact real traffic from zero");
    assert_ne!(old_id, new_id, "old and new obligations have independent original identities");
    assert_eq!(old_seals.len(), 1, "one durable old generation seal frame");
    assert_eq!(new_reserved.len(), 1, "one fresh G1 reservation frame");
    assert_eq!(new_activated.len(), 1, "one G1 activation frame for the real new official PID");
    let old_seal_pos = old_seals[0];
    let new_reserved_pos = new_reserved[0];
    let new_activated_pos = new_activated[0];
    let old_attempts: Vec<_> = attempts.iter().filter(|(_, ids, _)| ids.contains(&old_id)).collect();
    let new_attempts: Vec<_> = attempts.iter().filter(|(_, ids, _)| ids.contains(&new_id)).collect();
    let old_acks: Vec<_> = acked_frames.iter().filter(|(_, ids)| ids.contains(&old_id)).collect();
    let new_acks: Vec<_> = acked_frames.iter().filter(|(_, ids)| ids.contains(&new_id)).collect();
    assert_eq!(old_attempts.len(), 1, "old obligation attempted exactly once");
    assert_eq!(new_attempts.len(), 1, "new obligation attempted exactly once in its own generation");
    assert_eq!(old_acks.len(), 1, "old obligation has exactly one durable ACK frame (never inferred from attempt_started)");
    assert_eq!(new_acks.len(), 1, "new obligation has exactly one own durable ACK frame");
    assert_eq!(new_acks.len(), 1);
    assert_eq!(attempts.len(), 2, "only old and new original batches were ever attempted");
    assert_eq!(acked_frames.len(), 2, "only old and new original batches were ever acked");
    let (old_attempt_pos, old_attempt_ids, old_attempt_no) = &old_attempts[0];
    let (new_attempt_pos, new_attempt_ids, new_attempt_no) = &new_attempts[0];
    assert_eq!(*old_attempt_no, 1, "old original pending batch is attempt_no 1");
    assert_eq!(*new_attempt_no, 1, "new batch is an independent attempt_no 1, not continuation/offset of old");
    assert_eq!(**old_attempt_ids, vec![old_id.clone()], "old attempt contains only original old identity, never new id");
    assert_eq!(**new_attempt_ids, vec![new_id.clone()], "new attempt contains only its own new identity, never old id");
    assert_eq!(*old_acks[0].1, vec![old_id.clone()]);
    assert_eq!(*new_acks[0].1, vec![new_id.clone()]);
    let old_ack_pos = old_acks[0].0;
    let new_ack_pos = new_acks[0].0;
    assert!(old_commit_pos < old_seal_pos, "old final delta commit is durable before old seal: commit={old_commit_pos} seal={old_seal_pos}");
    assert!(old_seal_pos < new_reserved_pos && new_reserved_pos < new_activated_pos, "durable order old seal -> fresh G1 reserved -> G1 activated: seal={old_seal_pos} reserve={new_reserved_pos} activate={new_activated_pos}");
    assert!(new_activated_pos < *old_attempt_pos && *old_attempt_pos < old_ack_pos, "old Pending is untouched before G1 activation, then first attempted/ACKed after G1 is Activated under new current-control retired dispatch: activated={new_activated_pos} old_attempt={} old_ack={old_ack_pos}", *old_attempt_pos);
    assert!(new_activated_pos < new_commit_pos && new_commit_pos < *new_attempt_pos && *new_attempt_pos < new_ack_pos, "new G1 commits its own obligation first, then attempts/ACKs it independently: activated={new_activated_pos} new_commit={new_commit_pos} new_attempt={} new_ack={new_ack_pos}", *new_attempt_pos);
    assert!(old_ack_pos < new_commit_pos, "real post-commit retired dispatch ACKed old identity before G1 monitor's own sampling commit: old_ack={old_ack_pos} new_commit={new_commit_pos}");
    let flogs = logs();
    let retired_line = flogs.lines().find(|l| l.contains("event=\"s5_retired_pending_driven_once\"")).expect("post-commit retired dispatch log");
    assert!(retired_line.contains("outcome=\"acked\""), "new G1 current-control retired dispatch really ACKed old pending: {retired_line}");
    assert!(retired_line.contains("skipped_code=\"none\"") && !retired_line.contains("no_pending"), "retired dispatch was not skipped/no_pending: {retired_line}");
    assert!(retired_line.contains(&format!("new_generation={new_gen}")), "retired dispatch actor is newly committed G1: {retired_line}");
    assert!(flogs.rfind("event=\"s5_reload_committed\"").unwrap() < flogs.rfind("event=\"s5_retired_pending_driven_once\"").unwrap(), "retired continuation is logged after new active plane linearization");
    assert!(!ledger.contains("test-only") && !ledger.contains("s5-password") && !flogs.contains("s5-password") && !ledger.contains("ApiKey"), "safe logs/ledger never carry credentials/raw config");    drop(p);
}

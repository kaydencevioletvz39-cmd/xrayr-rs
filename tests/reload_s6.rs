#![cfg(feature = "test-utils")]
//! S6 node-expectation reload author acceptance: real official old/new instances, real S3
//! authority/ledger, dynamic local panel, real SOCKS traffic. Test-only fault controls are
//! explicitly labelled; official process/RPC/ledger are never replaced by doubles.
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::config::PanelConfig;
use xrayr::reload::s5::S5TestOptions;
use xrayr::reload::{S5State, S5Status};
use xrayr::runtime::App;

fn official() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("XRAYR_TEST_XRAY") {
        if !p.is_empty() {
            return Some(p.into());
        }
    }
    let p = PathBuf::from(r"D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe");
    p.is_file().then_some(p)
}
fn port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = 42000u64 + (std::process::id() as u64 % 6000); // S6 tests use separate non-ephemeral range
    loop {
        let p = (base + NEXT.fetch_add(1, Ordering::SeqCst)).min(60000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("s6-test-tmp"));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join(format!("xrayr-s6-{}-{}-{}", std::process::id(), s, N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        if std::env::var_os("XRAYR_S6_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

const OLD_PASS: &str = "s6-old-pass";
const NEW_PASS: &str = "s6-new-pass";
const THIRD_PASS: &str = "s6-third-pass";
fn users_old() -> Vec<Value> {
    vec![json!({"id":1,"passwd":OLD_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0})]
}
fn users_new() -> Vec<Value> {
    vec![json!({"id":2,"passwd":NEW_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0})]
}
fn users_third() -> Vec<Value> {
    vec![json!({"id":3,"passwd":THIRD_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0})]
}
fn users_two() -> Vec<Value> {
    vec![
        json!({"id":1,"passwd":OLD_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0}),
        json!({"id":4,"passwd":"s6-added-pass","port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0}),
    ]
}

#[derive(Clone)]
struct PanelDesire {
    svc: u16,
    node_type: String,
    method: String,
    users: Vec<Value>,
    node_304: bool,
    users_304: bool,
    node_bad: bool,
    users_bad: bool,
    node_requests: usize,
    user_requests: usize,
}
type SharedDesire = Arc<Mutex<PanelDesire>>;
struct Panel {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn panel(svc: u16) -> (Panel, SharedDesire) {
    let state = Arc::new(Mutex::new(PanelDesire { svc, node_type: "Shadowsocks".into(), method: "aes-256-gcm".into(), users: users_old(), node_304: false, users_304: false, node_bad: false, users_bad: false, node_requests: 0, user_requests: 0 }));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_port = l.local_addr().unwrap().port();
    let st = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { break };
            let st = st.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut t = [0u8; 4096];
                let mut need = 0usize;
                loop {
                    let Ok(n) = s.read(&mut t).await else { return };
                    if n == 0 { return; }
                    buf.extend_from_slice(&t[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        if need == 0 {
                            for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") { need = v.trim().parse().unwrap_or(0); }
                                }
                            }
                        }
                        if buf.len() >= pos + 4 + need { break; }
                    }
                }
                let first = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
                let mut it = first.split_whitespace();
                let method = it.next().unwrap_or("");
                let path = it.next().unwrap_or("").split('?').next().unwrap_or("");
                if method == "GET" && path == "/mod_mu/nodes/41/info" {
                    let (not_modified, bad, data) = {
                        let mut g = st.lock().unwrap();
                        g.node_requests += 1;
                        (g.node_304, g.node_bad, json!({"node_group":1,"node_class":1,"node_speedlimit":0,"traffic_rate":1,"sort":1,"server":format!("127.0.0.1;{};0;tcp;none;",g.svc),"type":g.node_type,"version":"2023.2","custom_config":{"offset_port_node":g.svc.to_string(),"method":g.method,"network":"tcp","security":"none"}}))
                    };
                    if not_modified { let _ = s.write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await; let _ = s.shutdown().await; return; }
                    let data = if bad { Value::Null } else { data };
                    let body = json!({"ret":1,"data":data}).to_string();
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = s.write_all(resp.as_bytes()).await; let _ = s.shutdown().await; return;
                }
                if method == "GET" && path == "/mod_mu/users" {
                    let (not_modified, bad, data) = { let mut g = st.lock().unwrap(); g.user_requests += 1; (g.users_304, g.users_bad, Value::Array(g.users.clone())) };
                    if not_modified { let _ = s.write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await; let _ = s.shutdown().await; return; }
                    let data = if bad { Value::Null } else { data };
                    let body = json!({"ret":1,"data":data}).to_string();
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = s.write_all(resp.as_bytes()).await; let _ = s.shutdown().await; return;
                }
                let data = if method == "GET" && path.contains("detect_rules") { json!([]) } else { Value::Null };
                let body = json!({"ret":1,"data":data}).to_string();
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = s.write_all(resp.as_bytes()).await; let _ = s.shutdown().await;
            });
        }
    });
    (Panel { port: panel_port, task }, state)
}

fn yaml(tmp: &std::path::Path, panel_port: u16) -> String {
    format!(
        r#"Log:
  Level: info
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
      UpdatePeriodic: 1
"#,
        tmp.display().to_string().replace('\\', "/"),
        panel_port
    )
}
async fn start(tmp: &Temp, panel_port: u16, options: S5TestOptions) -> (Arc<App>, PathBuf) {
    let xray = official().expect("official xray required for S6 author acceptance");
    let path = tmp.0.join("config.yml");
    let text = yaml(&tmp.0, panel_port);
    std::fs::write(&path, &text).unwrap();
    let cfg = PanelConfig::load(&path).unwrap();
    let app = App::start_with_reload_for_test(cfg, xray, text.as_bytes(), &path, options).await.expect("App with real S6 reload executor");
    (app, path)
}
async fn wait_until<F: Fn(&S5Status) -> bool>(app: &App, label: &str, ms: u64, pred: F) -> S5Status {
    let start = Instant::now();
    let mut last = app.s5_status().unwrap_or_default();
    while start.elapsed() < Duration::from_millis(ms) {
        last = app.s5_status().unwrap_or_default();
        if pred(&last) { return last; }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("S6 wait timeout {label}: last {last:?}");
}
async fn wait_plane_generation(app: &App, old: &str, ms: u64) -> Arc<xrayr::runtime::ActivePlane> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(ms) {
        let p = app.current_plane();
        if p.generation != old { return p; }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("S6 no new plane; status {:?}", app.s5_status());
}
async fn wait_node_requests(state: &SharedDesire, at_least: usize, ms: u64) {
    let start = Instant::now();
    loop {
        if state.lock().unwrap().node_requests >= at_least { return; }
        assert!(start.elapsed() < Duration::from_millis(ms), "panel node observation did not reach {at_least}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}
async fn next_tick_after(state: &SharedDesire) -> usize {
    let current = state.lock().unwrap().node_requests;
    wait_node_requests(state, current + 1, 6000).await;
    // node_requests increments when get_node_info is served; let that same normal monitor cycle
    // finish its old-kernel user_monitor sampling before the test injects traffic. Otherwise the
    // aligned tick itself could legitimately sample a partial old delta under the old control.
    tokio::time::sleep(Duration::from_millis(250)).await;
    state.lock().unwrap().node_requests
}
fn ledger_frames(app: &App) -> Vec<Value> {
    String::from_utf8(app.traffic.test_read_ledger_bytes().unwrap()).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}
fn frames_to_string(frames: &[Value]) -> String { frames.iter().map(|v| v["event"]["kind"].as_str().unwrap_or("")).collect::<Vec<_>>().join(",") }

struct OwnedPid(Option<u32>);
impl Drop for OwnedPid {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::process::Command::new("taskkill").args(["/PID", &p.to_string(), "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
        }
    }
}
/// Real official SOCKS client round-trips 32 KiB through the active official Shadowsocks inbound.
async fn real_socks_transfer(xray: &std::path::Path, tmp: &std::path::Path, svc: u16, password: &str) -> usize {
    static N: AtomicU64 = AtomicU64::new(0);
    let socks = port();
    let client_cfg = tmp.join(format!("s6-client-{}.json", N.fetch_add(1, Ordering::SeqCst)));
    let cfg = json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"127.0.0.1","port":svc,"method":"aes-256-gcm","password":password}]}}]});
    std::fs::write(&client_cfg, serde_json::to_string(&cfg).unwrap()).unwrap();
    let child = tokio::process::Command::new(xray).arg("run").arg("-c").arg(&client_cfg).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().expect("official client spawn");
    let pid = child.id().expect("client pid");
    let mut guard = OwnedPid(Some(pid));
    std::mem::forget(child);
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let payload: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let server = tokio::spawn(async move { let (mut s, _) = echo.accept().await.unwrap(); let mut buf = vec![0u8; 32768]; s.read_exact(&mut buf).await.unwrap(); s.write_all(&buf).await.unwrap(); s.shutdown().await.unwrap(); buf });
    let mut s = None;
    for _ in 0..250 { if let Ok(v) = tokio::net::TcpStream::connect(("127.0.0.1", socks)).await { s = Some(v); break; } tokio::time::sleep(Duration::from_millis(20)).await; }
    let mut s = s.expect("official SOCKS client reachable");
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut h = [0u8; 2]; s.read_exact(&mut h).await.unwrap(); assert_eq!(h, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1]; req.extend_from_slice(&echo_port.to_be_bytes()); s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10]; s.read_exact(&mut rep).await.unwrap(); assert_eq!(&rep[..2], &[5, 0], "official SOCKS CONNECT through real inbound");
    s.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()]; s.read_exact(&mut got).await.unwrap(); assert_eq!(got, expected, "real official roundtrip");
    drop(s); let reflected = server.await.unwrap(); assert_eq!(reflected.len(), payload.len());
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = std::process::Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    guard.0 = None;
    payload.len()
}
fn old_record_acked(app: &App, g0: &str) -> bool {
    app.traffic.snapshot().records.iter().any(|r| r.generation == g0 && matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_real_node_monitor_commits_new_port_users_true_retired_and_new_generation_own_traffic() {
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("happy");
    let old_svc = port();
    let new_svc = port();
    let (p, state) = panel(old_svc).await;
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old_plane = app.current_plane();
    let g0 = old_plane.generation.clone();
    let old_pid = old_plane.pid.unwrap();
    // Align just after a normal monitor tick, then generate genuine old traffic before changing desire.
    next_tick_after(&state).await;
    assert_eq!(real_socks_transfer(&xray, &tmp.0, old_svc, OLD_PASS).await, 32768);
    {
        let mut g = state.lock().unwrap();
        g.svc = new_svc;
        g.users = users_new();
    }
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_until(&app, "S6 Committed", 4000, |s| s.state == S5State::Committed || s.unconfirmed).await;
    assert_eq!(st.state, S5State::Committed, "valid node desire committed: {:?}", st);
    assert_eq!(st.candidate_kind, "node");
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(plane.controllers.len(), 1);
    let c = &plane.controllers[0];
    assert_eq!(c.node().port, new_svc as u32);
    assert_eq!(c.node().node_type, "Shadowsocks");
    assert!(c.current_tag().contains(&new_svc.to_string()), "new effective tag uses new port");
    assert_eq!(c.current_users().len(), 1);
    assert_eq!(c.current_users()[0].uid, 2);
    assert_eq!(plane.controller_views[0].node.port, new_svc as u32);
    assert_eq!(plane.limiter.get_online_device(&c.current_tag()).unwrap().len(), 0);
    assert_eq!(st.generation.as_deref(), Some(plane.generation.as_str()));
    assert_eq!(st.active_generation.as_deref(), Some(plane.generation.as_str()));
    assert_eq!(st.applied_node_fingerprint, Some(xrayr::reload::s5::node_only_fingerprint_for_test(&c.node())));
    assert!(xrayr::reload::s4::all_ports_released(&[old_svc]).unwrap(), "old node port released");
    let owners = xrayr::reload::s4::managed_port_views(&[new_svc]).unwrap();
    assert_eq!(owners[0].tcp_pids, vec![plane.pid.unwrap()], "new port exclusively owned by new official PID");
    let wait = Instant::now();
    while !old_record_acked(&app, &g0) { assert!(wait.elapsed() < Duration::from_secs(5), "old G0 final pending was not retired/ACKed after G1 activated"); tokio::time::sleep(Duration::from_millis(10)).await; }
    let snap_before_new_traffic = ledger_frames(&app);
    // Raw proof old G0 final delta was Pending through seal, and only G1 current-control retired it.
    let old_rec_frame = snap_before_new_traffic.iter().find(|v| v["event"]["kind"] == "commit" && v["event"]["generation"] == g0.as_str()).expect("old final commit frame");
    let old_id = old_rec_frame["event"]["records"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(old_rec_frame["event"]["records"][0]["upload"], 32768);
    assert_eq!(old_rec_frame["event"]["records"][0]["download"], 32768);
    let seal_pos = snap_before_new_traffic.iter().position(|v| v["event"]["kind"] == "seal" && v["event"]["generation"] == g0.as_str()).unwrap();
    let activated_pos = snap_before_new_traffic.iter().position(|v| v["event"]["kind"] == "generation_activated" && v["event"]["generation"] == plane.generation.as_str()).unwrap();
    let old_attempt = snap_before_new_traffic.iter().enumerate().find(|(_, v)| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).expect("retired old attempt");
    let old_ack = snap_before_new_traffic.iter().enumerate().find(|(_, v)| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).expect("retired old durable ACK");
    assert!(old_attempt.0 > activated_pos && old_ack.0 > old_attempt.0, "old pending attempted+ACKed only after new G1 activated: activated={activated_pos} attempt={} ack={}", old_attempt.0, old_ack.0);
    assert_eq!(old_attempt.1["event"]["attempt_no"], 1);
    assert_eq!(old_attempt.1["event"]["record_ids"], json!([old_id.clone()]));
    assert_eq!(old_ack.1["event"]["record_ids"], json!([old_id.clone()]));
    assert!(seal_pos < activated_pos);
    // Real traffic through the new node port with the new user credential.
    assert_eq!(real_socks_transfer(&xray, &tmp.0, new_svc, NEW_PASS).await, 32768);
    let g1 = plane.generation.clone();
    let wait = Instant::now();
    loop {
        let snap = plane.traffic.snapshot();
        if snap.records.iter().any(|r| r.generation == g1 && matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1 && r.upload >= 32768 && r.download >= 32768) { break; }
        assert!(wait.elapsed() < Duration::from_secs(8), "new G1 monitor did not self-sample/ACK its own real traffic from zero: {:?} status={:?}", snap.records, app.s5_status());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let frames = ledger_frames(&app);
    assert_eq!(&frames[..6].iter().map(|v| v["event"]["kind"].as_str().unwrap()).collect::<Vec<_>>(), &["commit", "seal", "generation_reserved", "generation_activated", "attempt_started", "acked"]);
    let g1_commits: Vec<(usize, &Value)> = frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "commit" && v["event"]["generation"] == g1.as_str()).collect();
    assert!(!g1_commits.is_empty(), "G1 own commit frames exist");
    let g1_ids: Vec<String> = g1_commits.iter().flat_map(|(_, v)| v["event"]["records"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string())).collect();
    assert!(g1_ids.iter().all(|id| id != &old_id));
    for id in &g1_ids {
        let attempts: Vec<_> = frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == id.as_str())).unwrap_or(false)).collect();
        let acks: Vec<_> = frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == id.as_str())).unwrap_or(false)).collect();
        assert_eq!(attempts.len(), 1, "each G1 own record attempted once");
        assert_eq!(acks.len(), 1, "each G1 own record durably ACKed once");
        assert_eq!(attempts[0].1["event"]["attempt_no"], 1);
        assert!(attempts[0].0 > g1_commits[0].0 && acks[0].0 > attempts[0].0);
        assert_eq!(attempts[0].1["event"]["record_ids"], json!([id.clone()]));
        assert_eq!(acks[0].1["event"]["record_ids"], json!([id.clone()]));
    }
    let old_attempts_total = frames.iter().filter(|v| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).count();
    let old_acks_total = frames.iter().filter(|v| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).count();
    assert_eq!((old_attempts_total, old_acks_total), (1, 1), "old G0 original identity attempted/ACKed exactly once by retired current-control");
    let old_snap = app.traffic.snapshot();
    let old_after = old_snap.records.iter().find(|r| r.generation == g0).unwrap();
    assert!(matches!(old_after.state, xrayr::service::traffic::RecordState::Acked) && old_after.attempts == 1 && old_after.upload == 32768 && old_after.download == 32768);
    eprintln!("S6_EVIDENCE g0={} g1={} old_pid={} new_pid={:?} old_id={} g1_ids={:?} frames={:?}", g0, g1, old_pid, plane.pid, old_id, g1_ids, frames_to_string(&frames));
    assert!(app.request_shutdown().await.confirmed_exit);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_304_bad_envelopes_invalid_node_no_hot_loop_then_valid_unlocks_and_repeat_is_noop() {
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("invalid");
    let old_svc = port();
    let new_svc = port();
    let (p, state) = panel(old_svc).await;
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let old_tag = old.controllers[0].current_tag();
    let old_users = old.controllers[0].current_users();
    next_tick_after(&state).await;
    {
        let mut g = state.lock().unwrap();
        g.node_304 = true;
        g.users_304 = true;
    }
    let c = state.lock().unwrap().node_requests;
    wait_node_requests(&state, c + 2, 6000).await;
    let st = app.s5_status().unwrap();
    assert_eq!(st.state, S5State::Idle, "304 observations never create a node version");
    assert_eq!(st.candidate_digest, None);
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    {
        let mut g = state.lock().unwrap();
        g.node_304 = false;
        g.users_304 = false;
        g.node_bad = true;
        g.users_bad = true;
    }
    let c = state.lock().unwrap().node_requests;
    wait_node_requests(&state, c + 2, 6000).await;
    let st = app.s5_status().unwrap();
    assert_eq!(st.state, S5State::Idle, "bad envelope cannot fabricate node/users");
    assert_eq!(st.candidate_digest, None);
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert_eq!(old.controllers[0].current_tag(), old_tag);
    assert_eq!(old.controllers[0].current_users(), old_users);
    // Valid JSON/envelope but deterministic local-invalid node protocol: visible Blocked, zero
    // business attempts, never mutates effective state/old service and no hot retry on repeats.
    {
        let mut g = state.lock().unwrap();
        g.node_bad = false;
        g.users_bad = false;
        g.method = "".into();
        g.svc = new_svc;
    }
    let st = wait_until(&app, "invalid node permanently rejected", 8000, |s| s.state == S5State::Blocked || s.unconfirmed).await;
    assert_eq!(st.state, S5State::Blocked);
    assert_eq!(st.reason_code, "permanent_local_reject");
    assert_eq!(st.candidate_kind, "node");
    assert_eq!(st.attempts, 0, "deterministic invalid node consumes zero business attempts");
    assert!(!st.manual_required);
    let c = state.lock().unwrap().node_requests;
    wait_node_requests(&state, c + 2, 6000).await;
    let still = app.s5_status().unwrap();
    assert_eq!(still.state, S5State::Blocked);
    assert_eq!(still.attempts, 0);
    assert_eq!(still.candidate_digest, st.candidate_digest, "same invalid node desire is one stable version, no hot loop/new version");
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert_eq!(old.controllers[0].current_tag(), old_tag);
    assert_eq!(old.controllers[0].current_users(), old_users);
    assert_eq!(real_socks_transfer(&xray, &tmp.0, old_svc, OLD_PASS).await, 32768, "old real service/users untouched by invalid node desire");
    // New valid node+users fingerprint unlocks immediately (no cooldown/attempt from rejection).
    {
        let mut g = state.lock().unwrap();
        g.method = "aes-256-gcm".into();
        g.users = users_new();
    }
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let st = wait_until(&app, "valid node Committed", 4000, |s| s.state == S5State::Committed || s.unconfirmed).await;
    assert_eq!(st.state, S5State::Committed);
    assert_eq!(st.attempts, 0);
    assert_ne!(plane.generation, g0);
    assert_eq!(plane.controllers[0].node().port, new_svc as u32);
    let g1 = plane.generation.clone();
    let pid1 = plane.pid;
    // Repeated identical valid desire and same-node observations do not form a new version.
    let c = state.lock().unwrap().node_requests;
    wait_node_requests(&state, c + 2, 6000).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = app.current_plane();
    assert_eq!(after.generation, g1, "same already-effective desire is no new version");
    assert_eq!(after.pid, pid1);
    let st2 = app.s5_status().unwrap();
    assert_eq!(st2.state, S5State::Committed);
    assert_eq!(st2.attempts, 0);
    assert_eq!(st2.rollback_attempts, 0);
    assert!(app.request_shutdown().await.confirmed_exit);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_ordinary_user_add_on_same_node_is_normal_p0_1_no_reload() {
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("ordinary-users");
    let svc = port();
    let (p, state) = panel(svc).await;
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real()).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let pid = old.pid;
    next_tick_after(&state).await;
    state.lock().unwrap().users = users_two();
    let start = Instant::now();
    let mut attached = false;
    while start.elapsed() < Duration::from_secs(8) {
        if old.controllers[0].current_users().len() == 2 && old.controllers[0].user_sync_snapshot().applied == 2 {
            attached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(attached, "ordinary second user attached to same kernel via P0-1: {:?}", old.controllers[0].user_sync_snapshot());
    assert_eq!(app.current_plane().generation, g0, "ordinary user add/del does not reload node generation");
    assert_eq!(app.current_plane().pid, pid);
    let st = app.s5_status().unwrap();
    assert_eq!(st.state, S5State::Idle, "no node/file transaction/attempt was formed: {:?}", st);
    assert_eq!(st.attempts, 0);
    assert_eq!(real_socks_transfer(&xray, &tmp.0, svc, "s6-added-pass").await, 32768, "new ordinary user works through unchanged old official node");
    assert_eq!(app.current_plane().generation, g0);
    assert_eq!(app.current_plane().pid, pid);
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_p01_unresolved_new_node_fails_rolls_back_old_node_users_retired_pending_same_failed_desire_not_retaken_new_unlocks() {
    use xrayr::reload::s5::S5TestHooks;
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("p01-rollback-retired");
    let old_svc = port();
    let bad_svc = port();
    let third_svc = port();
    let (p, state) = panel(old_svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_unmatched_inbound_tag(Some("s6_missing_inbound_controlled"));
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    let old_tag = old.controllers[0].current_tag();
    next_tick_after(&state).await;
    assert_eq!(real_socks_transfer(&xray, &tmp.0, old_svc, OLD_PASS).await, 32768);
    {
        let mut g = state.lock().unwrap();
        g.svc = bad_svc;
        g.users = users_new();
    }
    // New candidate becomes Activated then fails real P0-1 convergence; old is stopped only after
    // durable seal, candidate risk closure then rollback recovers the immutable old node snapshot.
    let plane = wait_plane_generation(&app, &g0, 20000).await;
    let st = wait_until(&app, "S6 rollback recovered", 4000, |s| s.state == S5State::RecoveredLastGood || s.unconfirmed).await;
    assert_eq!(st.state, S5State::RecoveredLastGood, "{:?}", st);
    assert_eq!(st.rollback_attempts, 1);
    assert!(st.failed_version_quarantined);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.pid, Some(old_pid));
    assert_eq!(plane.controllers[0].node().port, old_svc as u32, "rollback restores old effective node");
    assert_eq!(plane.controllers[0].current_tag(), old_tag);
    assert_eq!(plane.controllers[0].current_users()[0].uid, 1, "rollback restores old effective users");
    let g2 = plane.generation.clone();
    let pid2 = plane.pid;
    let wait = Instant::now();
    while !old_record_acked(&app, &g0) { assert!(wait.elapsed() < Duration::from_secs(5), "old G0 pending not ACKed after rollback recovery"); tokio::time::sleep(Duration::from_millis(10)).await; }
    let frames = ledger_frames(&app);
    let old_commit = frames.iter().find(|v| v["event"]["kind"] == "commit" && v["event"]["generation"] == g0.as_str()).unwrap();
    let old_rec = &old_commit["event"]["records"][0];
    let old_id = old_rec["id"].as_str().unwrap().to_string();
    assert_eq!((old_rec["upload"].as_i64(), old_rec["download"].as_i64()), (Some(32768), Some(32768)));
    let g2_activated = frames.iter().position(|v| v["event"]["kind"] == "generation_activated" && v["event"]["generation"] == g2.as_str()).expect("G2 activated");
    let old_attempts: Vec<_> = frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).collect();
    let old_acks: Vec<_> = frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().map(|a| a.iter().any(|x| x == old_id.as_str())).unwrap_or(false)).collect();
    assert_eq!((old_attempts.len(), old_acks.len()), (1, 1), "old G0 original attempted and durably ACKed on rollback recovery exactly once");
    assert!(old_attempts[0].0 > g2_activated && old_acks[0].0 > old_attempts[0].0, "retired ACK only after recovered G2 activated: g2_activated={g2_activated} attempt={} ack={}", old_attempts[0].0, old_acks[0].0);
    assert_eq!(old_attempts[0].1["event"]["attempt_no"], 1);
    assert_eq!(old_attempts[0].1["event"]["record_ids"], json!([old_id.clone()]));
    assert_eq!(old_acks[0].1["event"]["record_ids"], json!([old_id.clone()]));
    let failed_gen = frames.iter().find_map(|v| if v["event"]["kind"] == "generation_activated" && v["event"]["generation"] != g2.as_str() && v["event"]["generation"] != g0.as_str() { v["event"]["generation"].as_str().map(str::to_string) } else { None }).expect("failed activated new-node generation");
    assert!(matches!(app.traffic.generation_state(&failed_gen), xrayr::service::traffic::GenerationState::TerminatedUnsealed { unknown_tail_possible: true, .. }), "failed new-node candidate risk-terminated truthfully");
    assert_eq!(real_socks_transfer(&xray, &tmp.0, old_svc, OLD_PASS).await, 32768, "recovered old node/users serve real traffic");
    // S6-F1: the panel keeps returning the SAME failed/isolated B for multiple real ticks. That
    // must isolate only B, never freeze current recovered G2 authority: its production monitor
    // must keep sampling/P0-1/reporting real G2 traffic from zero while B stays quarantined.
    let own_wait = Instant::now();
    loop {
        let snap = plane.traffic.snapshot();
        let own: Vec<_> = snap.records.iter().filter(|r| r.generation == g2).collect();
        if !own.is_empty()
            && own.iter().all(|r| matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1)
            && own.iter().map(|r| r.upload).sum::<i64>() >= 32768
            && own.iter().map(|r| r.download).sum::<i64>() >= 32768
        {
            break;
        }
        assert!(own_wait.elapsed() < Duration::from_secs(9), "S6-F1 recovered G2 authority stopped metering/reporting its own real traffic while panel repeated failed B: records={:?} status={:?}", own, app.s5_status());
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    // Same failed node desire remains on panel across repeated ticks: recovered G2 must not retake,
    // must keep same PID/generation, and no new B generation may be reserved/spawned/activated.
    let c = state.lock().unwrap().node_requests;
    wait_node_requests(&state, c + 2, 7000).await;
    assert_eq!(app.current_plane().generation, g2);
    assert_eq!(app.current_plane().pid, pid2);
    assert_eq!(app.s5_status().unwrap().state, S5State::RecoveredLastGood);
    let mid_frames = ledger_frames(&app);
    let g2_activate_pos = mid_frames.iter().position(|v| v["event"]["kind"] == "generation_activated" && v["event"]["generation"] == g2.as_str()).unwrap();
    let g2_reserved_count_after_recovery = mid_frames.iter().filter(|v| v["event"]["kind"] == "generation_reserved").count();
    let g2_activated_count_after_recovery = mid_frames.iter().filter(|v| v["event"]["kind"] == "generation_activated").count();
    assert_eq!(g2_reserved_count_after_recovery, 2, "only failed B and recovered G2 were reserved; repeated B caused no new B spawn/reservation");
    assert_eq!(g2_activated_count_after_recovery, 2, "no new B was activated; only failed B attempt and recovered G2");
    let g2_own_records: Vec<(String, i64, i64)> = mid_frames.iter().filter(|v| v["event"]["kind"] == "commit" && v["event"]["generation"] == g2.as_str()).flat_map(|v| v["event"]["records"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap().to_string(), r["upload"].as_i64().unwrap(), r["download"].as_i64().unwrap())).collect::<Vec<_>>()).collect();
    assert!(!g2_own_records.is_empty(), "recovered G2 own real commit(s) durable in raw ledger");
    assert!(g2_own_records.iter().map(|r| r.1).sum::<i64>() >= 32768 && g2_own_records.iter().map(|r| r.2).sum::<i64>() >= 32768, "G2 own real SOCKS traffic amount persisted/reportable: {:?}", g2_own_records);
    for (id, up, down) in &g2_own_records {
        assert!(*up > 0 && *down > 0);
        assert_ne!(id, &old_id, "G2 own identity distinct from old G0");
        let att: Vec<_> = mid_frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == id.as_str())).collect();
        let ack: Vec<_> = mid_frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == id.as_str())).collect();
        assert_eq!((att.len(), ack.len()), (1, 1), "G2 own record attempted and ACKed exactly once under its own current generation");
        assert_eq!(att[0].1["event"]["attempt_no"], 1);
        assert!(att[0].0 > g2_activate_pos && ack[0].0 > att[0].0);
    }
    // A new node/users fingerprint unlocks through real gates.
    hooks.set_unmatched_inbound_tag(None);
    {
        let mut g = state.lock().unwrap();
        g.svc = third_svc;
        g.users = users_third();
    }
    let plane3 = wait_plane_generation(&app, &g2, 15000).await;
    let st3 = wait_until(&app, "new node after rollback Committed", 4000, |s| s.state == S5State::Committed || s.unconfirmed).await;
    assert_eq!(st3.state, S5State::Committed);
    assert_eq!(plane3.controllers[0].node().port, third_svc as u32);
    assert_eq!(plane3.controllers[0].current_users()[0].uid, 3);
    assert_eq!(real_socks_transfer(&xray, &tmp.0, third_svc, THIRD_PASS).await, 32768);
    let g3 = plane3.generation.clone();
    let c_wait = Instant::now();
    loop {
        let snap = plane3.traffic.snapshot();
        let own: Vec<_> = snap.records.iter().filter(|r| r.generation == g3).collect();
        if !own.is_empty()
            && own.iter().all(|r| matches!(r.state, xrayr::service::traffic::RecordState::Acked) && r.attempts == 1)
            && own.iter().map(|r| r.upload).sum::<i64>() >= 32768
            && own.iter().map(|r| r.download).sum::<i64>() >= 32768
        {
            break;
        }
        assert!(c_wait.elapsed() < Duration::from_secs(9), "fresh C generation own metering did not converge: {:?}", own);
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let final_frames = ledger_frames(&app);
    let g3_records: Vec<(String, i64, i64)> = final_frames.iter().filter(|v| v["event"]["kind"] == "commit" && v["event"]["generation"] == g3.as_str()).flat_map(|v| v["event"]["records"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap().to_string(), r["upload"].as_i64().unwrap(), r["download"].as_i64().unwrap())).collect::<Vec<_>>()).collect();
    assert!(!g3_records.is_empty() && g3_records.iter().map(|r| r.1).sum::<i64>() >= 32768 && g3_records.iter().map(|r| r.2).sum::<i64>() >= 32768, "fresh C generation own committed amounts from real traffic: {:?}", g3_records);
    for (id, _, _) in &g3_records {
        assert!(g2_own_records.iter().all(|r| &r.0 != id) && id != &old_id, "C own identities independent");
        let att: Vec<_> = final_frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == id.as_str())).collect();
        let ack: Vec<_> = final_frames.iter().enumerate().filter(|(_, v)| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == id.as_str())).collect();
        assert_eq!((att.len(), ack.len()), (1, 1), "C own record attempted and ACKed exactly once");
        assert_eq!(att[0].1["event"]["attempt_no"], 1);
        assert!(ack[0].0 > att[0].0);
    }
    // Old G0 and G2 own obligations stay exactly once/unchanged after C commits and samples.
    let old_attempt_total_final = final_frames.iter().filter(|v| v["event"]["kind"] == "attempt_started" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == old_id.as_str())).count();
    let old_ack_total_final = final_frames.iter().filter(|v| v["event"]["kind"] == "acked" && v["event"]["record_ids"].as_array().unwrap().iter().any(|x| x == old_id.as_str())).count();
    assert_eq!((old_attempt_total_final, old_ack_total_final), (1, 1), "old G0 retired obligation never retried or lost after G2 metering and C switch");
    let g2_final = plane.traffic.snapshot();
    let g2_sum: (i64, i64) = g2_final.records.iter().filter(|r| r.generation == g2).fold((0, 0), |a, r| (a.0 + r.upload, a.1 + r.download));
    assert_eq!(g2_sum, (g2_own_records.iter().map(|r| r.1).sum::<i64>(), g2_own_records.iter().map(|r| r.2).sum::<i64>()), "G2 own obligations stay unchanged after C");
    assert!(matches!(app.traffic.snapshot().records.iter().find(|r| r.generation == g0).unwrap().state, xrayr::service::traffic::RecordState::Acked));
    eprintln!("S6_F1_ISOLATION g0={} g2={} c={} failedB={} old_id={} g2_records={:?} c_records={:?} frames={:?}", g0, g2, g3, failed_gen, old_id, g2_own_records, g3_records, frames_to_string(&final_frames));
    assert!(app.request_shutdown().await.confirmed_exit);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_node_candidate_and_rollback_exhaust_three_manual_visible_audited_retry_commits_new_node() {
    use xrayr::reload::s5::S5TestHooks;
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("exhaust");
    let old_svc = port();
    let new_svc = port();
    let (p, state) = panel(old_svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_corrupt_candidate_config(true);
    hooks.set_corrupt_rollback_attempts(20);
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    let old_pid = old.pid.unwrap();
    next_tick_after(&state).await;
    {
        let mut g = state.lock().unwrap();
        g.svc = new_svc;
        g.users = users_new();
    }
    let st = wait_until(&app, "node rollback exhausted", 25000, |s| s.state == S5State::Exhausted || s.unconfirmed).await;
    assert_eq!(st.state, S5State::Exhausted);
    assert_eq!(st.rollback_attempts, 3, "rollback retries bounded three excluding initial node candidate");
    assert!(st.manual_required);
    assert!(!st.unconfirmed && !st.p0_2_unresolved);
    assert_eq!(app.current_plane().generation, g0, "failed new node never published");
    assert_eq!(app.current_plane().pid, Some(old_pid));
    assert_eq!(app.current_plane().controllers[0].node().port, old_svc as u32);
    assert!(xrayr::reload::s4::all_ports_released(&[old_svc, new_svc, app.api_port]).unwrap(), "all failed node/rollback official instances confirmed exited/released");
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(app.s5_status().unwrap().state, S5State::Exhausted, "time alone does not reset exhausted");
    hooks.set_corrupt_candidate_config(false);
    hooks.set_corrupt_rollback_attempts(0);
    app.manual_reload_retry("s6-auditor", "audited retry of exhausted new-node expectation").unwrap();
    let plane = wait_plane_generation(&app, &g0, 15000).await;
    let done = wait_until(&app, "node manual retry Committed", 4000, |s| s.state == S5State::Committed || s.unconfirmed).await;
    assert_eq!(done.state, S5State::Committed);
    assert_eq!(done.candidate_kind, "node");
    assert!(!done.manual_required);
    assert_eq!(plane.controllers[0].node().port, new_svc as u32);
    assert_eq!(plane.controllers[0].current_users()[0].uid, 2);
    assert_eq!(real_socks_transfer(&xray, &tmp.0, new_svc, NEW_PASS).await, 32768, "manual retry still passes real official readiness/users");
    assert!(app.request_shutdown().await.confirmed_exit);
    assert!(!app.s5_status().unwrap().unconfirmed);
    drop(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_inflight_node_candidate_superseded_by_newer_valid_desire_only_latest_commits() {
    use xrayr::reload::s5::S5TestHooks;
    let Some(xray) = official() else { eprintln!("SKIP S6 official absent"); return };
    let tmp = Temp::new("replace");
    let old_svc = port();
    let b_svc = port();
    let c_svc = port();
    let (p, state) = panel(old_svc).await;
    let hooks = S5TestHooks::new();
    hooks.set_unmatched_inbound_tag(Some("s6_hold_b_readiness"));
    let (app, _path) = start(&tmp, p.port, S5TestOptions::fast_real().with_hooks(hooks.clone())).await;
    let old = app.current_plane();
    let g0 = old.generation.clone();
    next_tick_after(&state).await;
    {
        let mut g = state.lock().unwrap();
        g.svc = b_svc;
        g.users = users_new();
    }
    let b = wait_until(&app, "B node candidate activated waiting readiness", 9000, |s| s.candidate_kind == "node" && s.candidate_pid.is_some() && s.generation.as_deref() != Some(g0.as_str()) && s.generation.as_deref() != s.active_generation.as_deref()).await;
    let b_gen = b.generation.clone().unwrap();
    let b_pid = b.candidate_pid.unwrap();
    assert_eq!(app.current_plane().generation, g0, "B not published yet");
    // C arrives through the real old controller's observation-only maintenance branch. Clear the
    // P0-1 fault first so the latest valid C can converge after B is safely risk-closed.
    hooks.set_unmatched_inbound_tag(None);
    {
        let mut g = state.lock().unwrap();
        g.svc = c_svc;
        g.users = users_third();
    }
    let plane = wait_plane_generation(&app, &g0, 16000).await;
    let st = wait_until(&app, "only latest C Committed", 4000, |s| s.state == S5State::Committed || s.unconfirmed).await;
    assert_eq!(st.state, S5State::Committed, "{:?}", st);
    assert_ne!(plane.generation, g0);
    assert_ne!(plane.generation, b_gen, "superseded B never committed");
    assert_ne!(plane.pid, Some(b_pid));
    assert_eq!(plane.controllers[0].node().port, c_svc as u32, "only C effective node port");
    assert_eq!(plane.controllers[0].current_users()[0].uid, 3);
    assert!(plane.controllers[0].current_tag().contains(&c_svc.to_string()));
    assert!(matches!(app.traffic.generation_state(&b_gen), xrayr::service::traffic::GenerationState::TerminatedUnsealed { unknown_tail_possible: true, .. }), "superseded Activated B was really risk-terminated, not dropped");
    assert!(xrayr::reload::s4::managed_port_views(&[b_svc]).unwrap()[0].tcp_pids.is_empty(), "B never listens after cleanup");
    assert_eq!(real_socks_transfer(&xray, &tmp.0, c_svc, THIRD_PASS).await, 32768);
    assert!(!app.s5_status().unwrap().unconfirmed);
    eprintln!("S6_REPLACE g0={} superseded_b={} final_c={} b_pid={} final_pid={:?} frames={:?}", g0, b_gen, plane.generation, b_pid, plane.pid, frames_to_string(&ledger_frames(&app)));
    assert!(app.request_shutdown().await.confirmed_exit);
    drop(p);
}

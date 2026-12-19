//! S1 ownership/freeze acceptance with the fixed official Xray v1.8.20 binary.
//!
//! These tests are ordinary (not ignored) and run the real binary when it is available from
//! `XRAYR_TEST_XRAY` or the fixed local artifact path. Set `XRAYR_S1_TEST_ROOT` to a writable
//! scratch directory when the test runner cannot write the system temp directory.

use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio as StdStdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

use xrayr::config::PanelConfig;
use xrayr::reload::{ReloadLifecycle, ShutdownReport};
use xrayr::runtime::App;

const OLD_PASS: &str = "s1-old-pass";
const NEW_PASS: &str = "s1-new-pass";
const MARKER: &str = "XRAYR_S1_REAL_TARGET_OK";

fn official_xray() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("XRAYR_TEST_XRAY") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let default = PathBuf::from(r"D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe");
    default.is_file().then_some(default)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&root).expect("create S1 test root");
        let path = root.join(format!(
            "xrayr-reload-s1-{}-{}-{}",
            std::process::id(),
            label,
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create S1 case dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::env::var_os("XRAYR_S1_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn old_users() -> Vec<Value> {
    vec![json!({"id":1,"passwd":OLD_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0})]
}

fn new_users() -> Vec<Value> {
    vec![json!({"id":2,"passwd":NEW_PASS,"port":0,"method":"aes-256-gcm","node_speedlimit":0,"node_iplimit":0,"uuid":"","alive_ip":0})]
}

#[derive(Clone)]
struct PanelState {
    service_port: u16,
    users: Vec<Value>,
    node_calls: usize,
    user_calls: usize,
}

struct MockPanel {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockPanel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_head(stream: &mut TcpStream) -> Option<(String, usize, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let first = head.lines().next().unwrap_or("").to_string();
            let mut len = 0usize;
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            return Some((first, len, buf[pos + 4..].to_vec()));
        }
    }
}

async fn start_panel(state: Arc<Mutex<PanelState>>) -> MockPanel {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let state = state.clone();
            tokio::spawn(async move {
                let Some((first, content_len, mut body)) = read_http_head(&mut stream).await else { return };
                if body.len() < content_len {
                    let mut rest = vec![0u8; content_len - body.len()];
                    if stream.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    body.extend_from_slice(&rest);
                }
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                let (ret, data) = {
                    let mut st = state.lock().unwrap();
                    match (method, path) {
                        ("GET", "/mod_mu/nodes/41/info") => {
                            st.node_calls += 1;
                            let port = st.service_port;
                            (
                                1,
                                json!({"node_group":1,"node_class":1,"node_speedlimit":0,"traffic_rate":1,"sort":1,
                                    "server":format!("127.0.0.1;{port};0;tcp;none;"),"type":"shadowsocks","version":"2023.2",
                                    "custom_config":{"offset_port_node":port.to_string(),"method":"aes-256-gcm","network":"tcp","security":"none"}}),
                            )
                        }
                        ("GET", "/mod_mu/users") => {
                            st.user_calls += 1;
                            (1, Value::Array(st.users.clone()))
                        }
                        ("GET", p) if p.contains("detect_rules") => (1, json!([])),
                        (_, _) => (1, Value::Null),
                    }
                };
                let payload = json!({"ret":ret,"data":data}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    MockPanel { port, task }
}

fn write_panel_config(dir: &Path, panel_port: u16) -> PathBuf {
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
      ApiKey: "f3a9c7e21d6b8405a1e9c3f7d2b6084ea5c1f9d3e7b2048a6c5e1d9f3b7a2046"
      NodeID: 41
      NodeType: "Shadowsocks"
      Timeout: 3
    ControllerConfig:
      ListenIP: "127.0.0.1"
      SendIP: "127.0.0.1"
      UpdatePeriodic: 1
"#,
        dir = dir_s,
        panel_port = panel_port
    );
    let path = dir.join("config.yml");
    std::fs::write(&path, yaml).unwrap();
    path
}

fn client_config(port: u16, password: &str) -> Value {
    json!({
        "log":{"loglevel":"warning"},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],
        "outbounds":[{
            "protocol":"shadowsocks",
            "settings":{"servers":[{"address":"127.0.0.1","port":0,"method":"aes-256-gcm","password":password}]},
            "streamSettings":{"network":"tcp","security":"none"}
        }]
    })
}

/// Real official Xray SOCKS5 -> Shadowsocks client. The server port field is patched by caller.
struct RealClient {
    child: Child,
    socks_port: u16,
}

impl Drop for RealClient {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl RealClient {
    async fn start(dir: &Path, xray: &Path, service_port: u16, password: &str) -> Self {
        let work = dir.join("real-client");
        std::fs::create_dir_all(&work).unwrap();
        let socks_port = free_port();
        let mut cfg = client_config(socks_port, password);
        cfg["outbounds"][0]["settings"]["servers"][0]["port"] = json!(service_port);
        let cfg_path = work.join("config.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let child = Command::new(xray)
            .arg("run")
            .arg("-c")
            .arg(&cfg_path)
            .current_dir(&work)
            .stdin(StdStdio::null())
            .stdout(StdStdio::null())
            .stderr(StdStdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn official real client");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            if TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "official real client never opened its SOCKS listener");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        Self { child, socks_port }
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

struct HttpTarget {
    port: u16,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for HttpTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HttpTarget {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                    let body = format!("{MARKER}\n");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { port, hits, task }
    }
}

async fn socks_roundtrip_once(socks_port: u16, target_port: u16) -> Result<String, String> {
    let mut s = TcpStream::connect(("127.0.0.1", socks_port)).await.map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.map_err(|e| e.to_string())?;
    if greet != [5, 0] {
        return Err(format!("socks greeting rejected: {greet:?}"));
    }
    let p = target_port.to_be_bytes();
    s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]]).await.map_err(|e| e.to_string())?;
    let mut reply = [0u8; 4];
    s.read_exact(&mut reply).await.map_err(|e| e.to_string())?;
    if reply[0] != 5 || reply[1] != 0 {
        return Err(format!("socks CONNECT failed: {reply:?}"));
    }
    if reply[3] == 1 {
        let mut rest = [0u8; 6];
        s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
    } else if reply[3] == 4 {
        let mut rest = [0u8; 18];
        s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
    } else {
        return Err(format!("unexpected socks ATYP {}", reply[3]));
    }
    let req = format!("GET /s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    // Bounded read until the actual marker arrives. Do not wait for EOF: official Xray may reset
    // the local SOCKS leg immediately after relaying the loopback target's complete response.
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&out).contains(MARKER) {
                    return Ok(String::from_utf8_lossy(&out).to_string());
                }
            }
            Err(e) => {
                if String::from_utf8_lossy(&out).contains(MARKER) {
                    return Ok(String::from_utf8_lossy(&out).to_string());
                }
                return Err(format!("socks response read error: {e}"));
            }
        }
    }
    let text = String::from_utf8_lossy(&out).to_string();
    if text.contains(MARKER) {
        Ok(text)
    } else {
        Err(format!("target marker absent: {}", text.chars().take(120).collect::<String>()))
    }
}

async fn roundtrip(client: &RealClient, target: &HttpTarget, timeout: Duration) -> Result<String, String> {
    let fut = socks_roundtrip_once(client.socks_port, target.port);
    match tokio::time::timeout(timeout, fut).await {
        Ok(inner) => inner,
        Err(_) => Err("real proxy round trip timed out".into()),
    }
}

async fn wait_roundtrip(client: &RealClient, target: &HttpTarget, timeout: Duration) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let last = match roundtrip(client, target, Duration::from_millis(900)).await {
            Ok(resp) => return resp,
            Err(e) => e,
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "real forwarding never became usable: last={last}; target_hits={}",
            target.hits.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn listener_pids(port: u16) -> Vec<u32> {
    let out = StdCommand::new("netstat")
        .args(["-ano", "-p", "tcp"])
        .output()
        .expect("run netstat");
    let text = String::from_utf8_lossy(&out.stdout);
    let suffix = format!(":{port}");
    let mut pids = Vec::new();
    for line in text.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 5 && p[0].eq_ignore_ascii_case("TCP") && p[1].ends_with(&suffix) && p[3].eq_ignore_ascii_case("LISTENING") {
            if let Ok(pid) = p[4].parse::<u32>() {
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        }
    }
    pids
}

fn read_generation(dir: &Path) -> String {
    let text = std::fs::read_to_string(dir.join("traffic-status.json")).expect("derived traffic status");
    let v: Value = serde_json::from_str(&text).expect("valid traffic status json");
    v["generation_current"].as_str().expect("current managed generation").to_string()
}

// S6-approved same-source contract update: valid panel node/user expectations are no longer
// Deferred forever. They are submitted by the real controller monitor to the sole executor and
// atomically applied only after durable old seal/stop/new official activation/P0-1 readiness.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_desire_from_real_monitor_commits_new_node_users_and_normal_shutdown_stops_new_instance_once() {
    let Some(xray) = official_xray() else {
        eprintln!("SKIP reload_s1 real node/shutdown: fixed official Xray not present");
        return;
    };
    let dir = TempDir::new("node-switch");
    let svc = free_port();
    let mut svc2 = free_port();
    while svc2 == svc { svc2 = free_port(); }
    let state = Arc::new(Mutex::new(PanelState { service_port: svc, users: old_users(), node_calls: 0, user_calls: 0 }));
    let panel = start_panel(state.clone()).await;
    let cfg_path = write_panel_config(&dir.path, panel.port);
    let initial_text = std::fs::read_to_string(&cfg_path).unwrap();
    let cfg = PanelConfig::load(&cfg_path).unwrap();
    let app = App::start_with_reload(cfg, xray.clone(), initial_text.as_bytes(), &cfg_path).await.expect("real App starts with official Xray and S6 executor");
    let old_plane = app.current_plane();
    let old_pid = old_plane.pid.expect("running official xray pid");
    let old_gen = old_plane.generation.clone();
    let old_node = old_plane.controllers[0].node();
    let old_tag = old_plane.controllers[0].current_tag();
    let old_desired = old_plane.controllers[0].current_users();
    assert_eq!(old_node.port, u32::from(svc));
    assert_eq!(old_desired.len(), 1);
    assert_eq!(old_desired[0].uid, 1);
    let mut owned_guard = OwnedPidGuard { pid: Some(old_pid) };
    let target = HttpTarget::start().await;
    let old_client = RealClient::start(&dir.path, &xray, svc, OLD_PASS).await;
    wait_roundtrip(&old_client, &target, Duration::from_secs(12)).await;
    assert_eq!(listener_pids(svc), vec![old_pid]);

    // Real panel later returns a different valid node port and new effective users. Before the
    // next monitor observation the effective plane/process/generation are still old.
    {
        let mut st = state.lock().unwrap();
        st.service_port = svc2;
        st.users = new_users();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(18);
    let mut committed = None;
    while tokio::time::Instant::now() < deadline {
        let plane = app.current_plane();
        if plane.generation != old_gen && app.s5_status().map(|s| s.state == xrayr::reload::S5State::Committed).unwrap_or(false) {
            committed = Some(plane);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let plane = committed.expect("real controller node_monitor desire never committed a new node generation");
    let new_pid = plane.pid.expect("new official pid");
    assert_ne!(new_pid, old_pid);
    assert_ne!(plane.generation, old_gen);
    assert_eq!(plane.controllers[0].node().port, u32::from(svc2), "new effective node port");
    assert_ne!(plane.controllers[0].current_tag(), old_tag, "new effective tag from new node port");
    assert!(plane.controllers[0].current_tag().contains(&svc2.to_string()));
    assert_eq!(plane.controllers[0].current_users().len(), 1);
    assert_eq!(plane.controllers[0].current_users()[0].uid, 2, "new effective users installed/confirmed");
    assert_eq!(plane.controller_views[0].node.port, u32::from(svc2));
    assert_eq!(plane.controller_views[0].users[0].uid, 2);
    assert_eq!(app.s5_status().unwrap().candidate_kind, "node");
    assert!(app.s5_status().unwrap().applied_node_fingerprint.is_some(), "new effective node identity is observable");
    assert!(listener_pids(svc).is_empty(), "old node port released after sealed old stopped");
    assert_eq!(listener_pids(svc2), vec![new_pid], "new port exclusively owned by new official PID");
    assert!(matches!(app.traffic.generation_state(&old_gen), xrayr::service::traffic::GenerationState::Sealed(_)), "old generation durably sealed, not merely killed");
    let new_client = RealClient::start(&dir.path, &xray, svc2, NEW_PASS).await;
    let hits = target.hits.load(Ordering::SeqCst);
    wait_roundtrip(&new_client, &target, Duration::from_secs(8)).await;
    assert!(target.hits.load(Ordering::SeqCst) > hits, "real proxy traffic via new node port and new user credential");
    // Repeated identical panel desire is the effective node: no new version/generation/PID.
    let node_calls = state.lock().unwrap().node_calls;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert!(state.lock().unwrap().node_calls > node_calls, "normal node poller keeps running");
    let plane_after = app.current_plane();
    assert_eq!(plane_after.generation, plane.generation, "same effective node/users creates no new version");
    assert_eq!(plane_after.pid, Some(new_pid));
    assert_eq!(app.s5_status().unwrap().attempts, 0);

    // Normal shutdown goes through sole executor/new current owned instance. Duplicate cannot signal again.
    let stopped: ShutdownReport = app.request_shutdown().await;
    assert!(stopped.confirmed_exit, "real exit must be confirmed: {stopped:?}");
    assert_eq!(stopped.pid, Some(new_pid));
    assert_eq!(stopped.stop_attempts, 1);
    assert!(!stopped.already_requested);
    assert!(stopped.signal_sent, "running new child receives exactly this one stop signal: {stopped:?}");
    assert!(stopped.exit_code.is_some());
    owned_guard.pid = None;
    let duplicate = app.request_shutdown().await;
    assert!(duplicate.confirmed_exit);
    assert!(duplicate.already_requested);
    assert_eq!(duplicate.stop_attempts, 1, "duplicate intent must not stop/signal twice");
    assert_eq!(duplicate.pid, Some(new_pid));
    assert_eq!(duplicate.exit_code, stopped.exit_code);
    let status3 = app.reload.status().await;
    assert_eq!(status3.lifecycle, ReloadLifecycle::Stopped);
    assert_eq!(status3.stop_attempts, 1);
    assert_eq!(status3.pid, None);
    assert!(listener_pids(svc).is_empty() && listener_pids(svc2).is_empty(), "old and new listeners gone after confirmed normal stop");
    assert!(roundtrip(&new_client, &target, Duration::from_millis(700)).await.is_err(), "new real proxy no longer works after confirmed stop");
    old_client.stop().await;
    new_client.stop().await;
    drop(app);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(listener_pids(svc).is_empty() && listener_pids(svc2).is_empty(), "drop after confirmed stop does not restart or leave listeners");
}
async fn read_logs(dir: &Path) -> String {
    let mut text = String::new();
    for name in ["xrayr.stdout.log", "xrayr.stderr.log"] {
        if let Ok(s) = std::fs::read_to_string(dir.join(name)) {
            text.push_str(&s);
        }
    }
    text
}

async fn wait_log_events(dir: &Path, needle: &str, at_least: usize, timeout: Duration) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let logs = read_logs(dir).await;
        if logs.matches(needle).count() >= at_least {
            return logs;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected at least {at_least} occurrences of {needle}; logs:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

struct TreeKill {
    pid: Option<u32>,
}

/// Test-only orphan guard for one official server process owned by an in-process `App`.
struct OwnedPidGuard {
    pid: Option<u32>,
}

impl Drop for OwnedPidGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let _ = StdCommand::new("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .stdout(StdStdio::null())
                .stderr(StdStdio::null())
                .status();
        }
    }
}

impl Drop for TreeKill {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let _ = StdCommand::new("taskkill")
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdout(StdStdio::null())
                .stderr(StdStdio::null())
                .status();
        }
    }
}

// S5-enabled adaptation (user-approved same-source contract update): the old S1/S2 main-loop test
// asserted that stable legal edits were only Pending and never changed the running official PID.
// With the approved S5 complete file-reload loop enabled in production main, those same legal
// edits must commit real new generations. All ownership, touch, bad-input, ObserveError, traffic
// and clean-shutdown safety assertions are retained or strengthened below; no test is ignored.
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GenerateConsoleCtrlEvent(dwCtrlEvent: u32, dwProcessGroupId: u32) -> i32;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn main_loop_applies_only_stable_legal_latest_and_keeps_bad_touch_and_missing_without_killing_old_service() {
    let Some(xray) = official_xray() else {
        eprintln!("SKIP reload_s1 real main-loop: fixed official Xray not present");
        return;
    };
    let dir = TempDir::new("main-loop");
    let svc = free_port();
    let state = Arc::new(Mutex::new(PanelState { service_port: svc, users: old_users(), node_calls: 0, user_calls: 0 }));
    let panel = start_panel(state.clone()).await;
    let cfg_path = write_panel_config(&dir.path, panel.port);
    let baseline_text = std::fs::read_to_string(&cfg_path).unwrap();
    let out = std::fs::File::create(dir.path.join("xrayr.stdout.log")).unwrap();
    let err = std::fs::File::create(dir.path.join("xrayr.stderr.log")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xrayr"));
    cmd.arg("-c").arg(&cfg_path).arg("--xray").arg(&xray).env("RUST_LOG", "info").stdin(StdStdio::null()).stdout(StdStdio::from(out)).stderr(StdStdio::from(err)).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x00000200); // CREATE_NEW_PROCESS_GROUP for scriptable normal Ctrl-Break
    let mut child = cmd.spawn().expect("spawn real xrayr binary");
    let child_pid = child.id().expect("xrayr pid");
    let mut tree = TreeKill { pid: Some(child_pid) };
    let target = HttpTarget::start().await;
    let client = RealClient::start(&dir.path, &xray, svc, OLD_PASS).await;
    wait_roundtrip(&client, &target, Duration::from_secs(15)).await;
    let old_pid = listener_pids(svc).first().copied().expect("official xray owns public port");
    let first_logs = wait_log_events(&dir.path, "event=\"s5_file_reload_enabled\"", 1, Duration::from_secs(15)).await;
    assert!(first_logs.contains("reload_owner_ready"), "ownership startup log missing:\n{first_logs}");
    assert!(first_logs.contains("reload_tracker_baseline"), "loaded-byte baseline log missing:\n{first_logs}");
    assert!(first_logs.contains("event=\"s5_file_reload_enabled\""), "S5 production main loop is wired once complete:\n{first_logs}");
    assert_eq!(first_logs.matches("event=\"reload_deferred\"").count(), 0, "file touches must not use S1 fake Deferred");
    let count_events = |logs: &str, event: &str| logs.matches(&format!("event=\"{event}\"")).count();
    let state_events_before_touch = count_events(&first_logs, "s5_reload_state");
    let mut generation = read_generation(&dir.path);
    let mut current_pid;

    // Baseline touch (same loaded digest): zero candidate/report/business action, no restart.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let same = std::fs::read(&cfg_path).unwrap();
    std::fs::write(&cfg_path, &same).unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_deferred"), 0, "touch must not fake Deferred");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 0);
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 0);
    assert_eq!(count_events(&logs, "reload_observe_error"), 0);
    assert_eq!(count_events(&logs, "s5_reload_state"), state_events_before_touch, "touch starts zero S5 business attempts/states");
    assert_eq!(count_events(&logs, "s5_reload_committed"), 0);
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after baseline touch");

    // 1) First stable legal edit: S2 Pending is consumed by the sole S5 executor; real old is
    //    durably sealed/stopped only then, and a new official instance/control plane commits.
    let mut valid = baseline_text.clone();
    valid.push_str("\n# S5 valid edit: stable legal content must become active\n");
    std::fs::write(&cfg_path, &valid).unwrap();
    let logs = wait_log_events(&dir.path, "event=\"s5_reload_committed\"", 1, Duration::from_secs(25)).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 1, "stable legal content evaluated once:\n{logs}");
    assert!(logs.contains("event=\"s5_old_generation_seal_fact\"") && logs.contains("old_generation_durably_sealed"));
    assert!(logs.contains("event=\"s5_candidate_activated\"") && logs.contains("event=\"s5_candidate_ready\""));
    assert!(logs.contains("state=\"Committed\"") && logs.contains("new_active_plane_atomically_committed"));
    assert!(logs.contains("event=\"s5_retired_pending_driven_once\""));
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 0);
    assert_eq!(count_events(&logs, "reload_deferred"), 0);
    assert!(child.try_wait().unwrap().is_none(), "committed S5 reload must not exit main");
    let new_pids = listener_pids(svc);
    assert_eq!(new_pids.len(), 1, "exactly one official listener after atomic switch");
    let new_pid = new_pids[0];
    assert_ne!(new_pid, old_pid, "legal stable edit really replaced old official PID");
    let previous_generation = generation.clone();
    generation = read_generation(&dir.path);
    assert_ne!(generation, previous_generation, "new active traffic authority generation");
    current_pid = new_pid;
    let now_hits = target.hits.load(Ordering::SeqCst);
    wait_roundtrip(&client, &target, Duration::from_secs(8)).await;
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 2) Same byte length, changed legal content, restore the old mtime exactly: SHA-256 still
    //    detects, and the final new digest commits as another fresh generation (no mtime shortcut).
    let old_mtime = std::fs::metadata(&cfg_path).unwrap().modified().unwrap();
    let fixed = valid.replace("Level: info", "Level: INFO");
    assert_eq!(fixed.len(), valid.len());
    assert_ne!(fixed.as_bytes(), valid.as_bytes());
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &fixed).unwrap();
    std::fs::OpenOptions::new().write(true).open(&cfg_path).unwrap().set_modified(old_mtime).unwrap();
    assert_eq!(std::fs::metadata(&cfg_path).unwrap().modified().unwrap(), old_mtime, "mtime restored to old value");
    let logs = wait_log_events(&dir.path, "event=\"s5_reload_committed\"", 2, Duration::from_secs(25)).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2, "same-length restored-mtime content is a new committed digest");
    assert_eq!(listener_pids(svc).len(), 1);
    let second_pid = listener_pids(svc)[0];
    assert_ne!(second_pid, current_pid, "same-length repaired content replaced previous official");
    let previous_generation = generation.clone();
    generation = read_generation(&dir.path);
    assert_ne!(generation, previous_generation);
    current_pid = second_pid;
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarded after same-mtime valid edit commits");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 3) Bad YAML: one Rejected report, zero S5 attempt/commit, old active PID/traffic/gen/ledger untouched.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, "Log: [unterminated\nNodes:\n  - not: valid yaml\n").unwrap();
    let _ = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 1, Duration::from_secs(8)).await;
    let calls_before = state.lock().unwrap().node_calls;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 1, "stable bad YAML reported Rejected exactly once");
    assert!(logs.contains("reason=\"yaml_or_schema_invalid\""));
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2, "bad bytes never reach S5 pending business");
    assert_eq!(count_events(&logs, "s5_reload_committed"), 2, "bad YAML never starts a new commit/hot loop");
    assert_eq!(count_events(&logs, "s5_candidate_spawned"), 2, "no candidate spawned for deterministic local rejection");
    assert!(child.try_wait().unwrap().is_none(), "Rejected must not exit");
    assert_eq!(listener_pids(svc), vec![current_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    assert!(state.lock().unwrap().node_calls > calls_before, "normal monitor poller continues while Rejected");
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives Rejected YAML");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 4) Unknown protocol: distinct Rejected digest once, still zero side-effect/hot loop on active service.
    let bad_proto = baseline_text.replace("\"Shadowsocks\"", "\"DefinitelyNoSuchProtocol\"");
    assert_ne!(bad_proto, baseline_text);
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &bad_proto).unwrap();
    let _ = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 2, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);
    assert!(logs.contains("reason=\"unsupported_node_protocol_or_config\""));
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2);
    assert_eq!(count_events(&logs, "s5_reload_committed"), 2);
    assert_eq!(count_events(&logs, "s5_candidate_spawned"), 2);
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![current_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives unknown protocol Rejected");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 5) Missing config: ObserveError retried each tick without crash/fake Rejected/spawn; current
    //    active official instance keeps real traffic. The final legal content written after the
    //    missing interval is observed freshly and becomes the next committed generation.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::remove_file(&cfg_path).unwrap();
    let _ = wait_log_events(&dir.path, "event=\"reload_observe_error\"", 1, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_observe_error"), 1, "contiguous same-kind read error not spammed; retried each tick");
    assert!(logs.contains("state=\"ObserveError\"") && logs.contains("kind=\"not_found\""));
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2, "read error is never Rejected");
    assert_eq!(count_events(&logs, "s5_reload_committed"), 2);
    assert!(child.try_wait().unwrap().is_none(), "missing config during observe must not exit service");
    assert_eq!(listener_pids(svc), vec![current_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives ObserveError");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);
    let final_text = baseline_text.replace("Level: info", "Level: warning");
    std::fs::write(&cfg_path, final_text).unwrap();
    let logs = wait_log_events(&dir.path, "event=\"s5_reload_committed\"", 3, Duration::from_secs(25)).await;
    assert_eq!(count_events(&logs, "reload_observer_recovered"), 1, "one recovery observation");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 3, "final legal content after IO recovery evaluated once and committed");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2, "recovery of legal bytes is never mislabeled Rejected");
    assert_eq!(count_events(&logs, "reload_deferred"), 0, "file events are never mislabeled S1 Deferred");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc).len(), 1);
    let final_pid = listener_pids(svc)[0];
    assert_ne!(final_pid, current_pid, "final legal content after ObserveError won and was applied");
    let previous_generation = generation.clone();
    generation = read_generation(&dir.path);
    assert_ne!(generation, previous_generation);
    current_pid = final_pid;
    let now_hits = target.hits.load(Ordering::SeqCst);
    wait_roundtrip(&client, &target, Duration::from_secs(8)).await;
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);
    // 6) A previously evaluated bad digest returns after the new active content: it is reported
    //    Rejected once again for the transition, spawns nothing and leaves the active generation,
    //    PID, real traffic and ledger untouched (no hot loop on repeated polling).
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, b"Log: [unterminated\n").unwrap();
    let _ = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 3, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 3, "transition back to known bad digest reports once, no spam");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 3);
    assert_eq!(count_events(&logs, "s5_reload_committed"), 3, "known bad digest never starts another commit");
    assert_eq!(count_events(&logs, "s5_candidate_spawned"), 3, "only legal commits spawned candidates; latest active untouched");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![current_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives returning bad digest");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 7) A previously evaluated legal digest returns after a reported rejected state: S2 reports a
    //    fresh Pending transition and S5 commits it as a new generation only after its own gates.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &fixed).unwrap();
    let logs = wait_log_events(&dir.path, "event=\"s5_reload_committed\"", 4, Duration::from_secs(25)).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 4, "return to evaluated legal digest reports Pending again");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 3);
    assert!(logs.rfind("event=\"reload_candidate_pending\"").unwrap() > logs.rfind("event=\"reload_candidate_rejected\"").unwrap(), "latest candidate log matches returned Pending state");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc).len(), 1);
    let returned_pid = listener_pids(svc)[0];
    assert_ne!(returned_pid, current_pid, "returned legal digest applies fresh, never stale old PID");
    let previous_generation = generation.clone();
    generation = read_generation(&dir.path);
    assert_ne!(generation, previous_generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    wait_roundtrip(&client, &target, Duration::from_secs(8)).await;
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);

    // 8) Coordinated normal Ctrl-Break: sole executor cancels idle waits, stops only the actual
    //    current official PID, confirms exit once, exits main successfully with no listener orphan.
    #[cfg(windows)]
    {
        let ok = unsafe { GenerateConsoleCtrlEvent(1, child_pid) };
        assert_ne!(ok, 0, "GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT) dispatched to main process group");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() { break st; }
        assert!(tokio::time::Instant::now() < deadline, "real main graceful shutdown timeout; logs:\n{}", read_logs(&dir.path).await);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tree.pid = None;
    let logs = read_logs(&dir.path).await;
    assert!(status.success(), "real main exited cleanly after Ctrl-Break: {:?}\n{}", status.code(), logs);
    assert!(logs.contains("event=\"s5_executor_stopped\"") && logs.contains("event=\"xrayr_stopped\""));
    assert!(!logs.contains("s5_shutdown_cleanup_unconfirmed"));
    assert_eq!(listener_pids(svc), Vec::<u32>::new(), "current active official stopped with no orphan after normal shutdown");
    assert_eq!(read_generation(&dir.path), generation, "last committed active generation remains the durable authority");
    let _ = roundtrip(&client, &target, Duration::from_millis(700)).await.expect_err("real proxy no longer works after confirmed normal stop");
    client.stop().await;
    let ledger = std::fs::read_to_string(dir.path.join("traffic-ledger.jsonl")).expect("real ledger readable after main exits");
    assert!(ledger.contains("\"kind\":\"seal\"") && ledger.contains(generation.as_str()), "old/new durable seal + generations persisted");
    assert!(ledger.contains("\"kind\":\"generation_reserved\"") && ledger.contains("\"kind\":\"generation_activated\""), "real new generations activated through S3");
    assert!(!ledger.contains(OLD_PASS) && !ledger.contains(NEW_PASS) && !logs.contains(OLD_PASS), "ledger/logs never expose credentials");
}

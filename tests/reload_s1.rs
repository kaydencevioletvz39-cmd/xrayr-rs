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
      ApiKey: "123"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_desire_is_deferred_without_mutating_effective_state_and_shutdown_stops_once() {
    let Some(xray) = official_xray() else {
        eprintln!("SKIP reload_s1 real node/shutdown: fixed official Xray not present");
        return;
    };
    let dir = TempDir::new("node-shutdown");
    let svc = free_port();
    let mut svc2 = free_port();
    while svc2 == svc {
        svc2 = free_port();
    }
    let state = Arc::new(Mutex::new(PanelState { service_port: svc, users: old_users(), node_calls: 0, user_calls: 0 }));
    let panel = start_panel(state.clone()).await;
    let _ = panel.port;
    let cfg_path = write_panel_config(&dir.path, panel.port);
    let cfg = PanelConfig::load(&cfg_path).unwrap();
    let app = App::start(cfg, xray.clone()).await.expect("real App starts with official Xray");
    assert_eq!(app.controllers.len(), 1);
    let old_node = app.controllers[0].node();
    let old_tag = app.controllers[0].current_tag();
    let old_desired = app.controllers[0].current_users();
    assert_eq!(old_node.port, u32::from(svc));
    assert_eq!(old_desired.len(), 1);
    assert_eq!(old_desired[0].uid, 1);
    let status0 = app.reload.status().await;
    assert_eq!(status0.lifecycle, ReloadLifecycle::Serving);
    assert_eq!(status0.stop_attempts, 0);
    assert_eq!(status0.file_deferred_reports, 0);
    assert_eq!(status0.node_deferred_reports, 0);
    let old_pid = status0.pid.expect("running official xray pid");
    assert_eq!(std::process::id() == old_pid, false);
    let mut owned_guard = OwnedPidGuard { pid: Some(old_pid) };
    let generation = app.traffic.generation().to_string();
    let target = HttpTarget::start().await;
    let client = RealClient::start(&dir.path, &xray, svc, OLD_PASS).await;
    wait_roundtrip(&client, &target, Duration::from_secs(12)).await;
    assert!(listener_pids(svc).contains(&old_pid));
    let hits_before = target.hits.load(Ordering::SeqCst);

    // Panel now desires a different port and a different user set.
    {
        let mut st = state.lock().unwrap();
        st.service_port = svc2;
        st.users = new_users();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(7);
    let mut observed = false;
    while tokio::time::Instant::now() < deadline {
        if app.reload.status().await.node_deferred_reports >= 1 {
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(observed, "node-change intent never became observable as Deferred");
    let status1 = app.reload.status().await;
    assert_eq!(status1.node_deferred_reports, 1);
    assert_eq!(status1.file_deferred_reports, 0);
    assert_eq!(status1.lifecycle, ReloadLifecycle::Serving);
    assert_eq!(status1.pid, Some(old_pid));
    assert_eq!(status1.stop_attempts, 0);
    assert_eq!(app.controllers[0].node(), old_node, "effective node must remain old");
    assert_eq!(app.controllers[0].current_tag(), old_tag, "effective tag must remain old");
    assert_eq!(app.controllers[0].current_users(), old_desired, "desired users must not be overwritten by deferred node cycle");
    assert_eq!(app.traffic.generation(), generation, "traffic generation must not rotate");
    assert!(app.traffic.snapshot().sealed_generations.is_empty());
    assert_eq!(listener_pids(svc), vec![old_pid], "same old PID still exclusively owns original port");
    assert!(listener_pids(svc2).is_empty(), "desired new port must not be bound");
    let hit_mark = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("old real forwarding survives node defer");
    let hits_after = target.hits.load(Ordering::SeqCst);
    assert!(hits_after > hit_mark && hits_after > hits_before, "hits before={hits_before} mark={hit_mark} after={hits_after}");

    // Repeated panel polls of the same deferred desire must not spam reports or mutate anything.
    let calls_before = state.lock().unwrap().node_calls;
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let calls_after = state.lock().unwrap().node_calls;
    assert!(calls_after > calls_before, "normal node poller keeps running");
    let status2 = app.reload.status().await;
    assert_eq!(status2.node_deferred_reports, 1, "same deferred desire is reported once");
    assert_eq!(status2.pid, Some(old_pid));
    assert_eq!(app.controllers[0].node(), old_node);
    assert_eq!(app.controllers[0].current_users(), old_desired);
    assert_eq!(app.traffic.generation(), generation);
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert!(listener_pids(svc2).is_empty());
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("old forwarding still works after repeated polls");

    // Normal shutdown goes through the sole executor. A duplicate request cannot signal again.
    let stopped: ShutdownReport = app.request_shutdown().await;
    assert!(stopped.confirmed_exit, "real exit must be confirmed: {stopped:?}");
    assert_eq!(stopped.pid, Some(old_pid));
    assert_eq!(stopped.stop_attempts, 1);
    assert!(!stopped.already_requested);
    assert!(stopped.signal_sent, "running child receives exactly this one stop signal: {stopped:?}");
    assert!(stopped.exit_code.is_some(), "real exit status recorded: {stopped:?}");
    owned_guard.pid = None;
    let duplicate = app.request_shutdown().await;
    assert!(duplicate.confirmed_exit);
    assert!(duplicate.already_requested);
    assert_eq!(duplicate.stop_attempts, 1, "duplicate intent must not stop/signal twice");
    assert_eq!(duplicate.pid, Some(old_pid));
    assert_eq!(duplicate.exit_code, stopped.exit_code);
    let status3 = app.reload.status().await;
    assert_eq!(status3.lifecycle, ReloadLifecycle::Stopped);
    assert_eq!(status3.stop_attempts, 1);
    assert_eq!(status3.pid, None);
    assert!(listener_pids(svc).is_empty(), "old listener gone after confirmed stop");
    assert!(roundtrip(&client, &target, Duration::from_millis(700)).await.is_err(), "real proxy no longer works after confirmed stop");
    client.stop().await;
    drop(app);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(listener_pids(svc).is_empty(), "drop after confirmed stop does not restart or leave listeners");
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

/// Archived S1 black-box test, updated only where S2 deliberately replaces file Deferred:
/// real official Xray service stays untouched while main-loop file observations now yield
/// SHA-256-based Pending/Rejected/ObserveError; touch produces zero reports and mtime restoration
/// cannot hide a real same-length content change. S1 sole-service/ownership guarantees remain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn main_loop_defers_valid_invalid_and_touch_without_restart_or_exit() {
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_xrayr"))
        .arg("-c")
        .arg(&cfg_path)
        .arg("--xray")
        .arg(&xray)
        .stdin(StdStdio::null())
        .stdout(StdStdio::from(out))
        .stderr(StdStdio::from(err))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn real xrayr binary");
    let mut tree = TreeKill { pid: Some(child.id().expect("xrayr pid")) };
    let target = HttpTarget::start().await;
    let client = RealClient::start(&dir.path, &xray, svc, OLD_PASS).await;
    wait_roundtrip(&client, &target, Duration::from_secs(15)).await;
    let old_pid = listener_pids(svc).first().copied().expect("official xray owns public port");
    let generation = read_generation(&dir.path);
    let first_logs = read_logs(&dir.path).await;
    assert!(first_logs.contains("reload_owner_ready"), "ownership startup log missing:\n{first_logs}");
    assert!(first_logs.contains("automatic_reload_unavailable"), "S2 startup warning missing:\n{first_logs}");
    assert!(first_logs.contains("stage=\"S2_content_tracking\""), "startup must describe S2 observation:\n{first_logs}");
    assert!(first_logs.contains("reload_tracker_baseline"), "loaded-byte baseline log missing");
    assert_eq!(first_logs.matches("event=\"reload_deferred\"").count(), 0, "file touches must not use S1 fake Deferred");
    let ledger = dir.path.join("traffic-ledger.jsonl");
    let mut ledger_prefix = std::fs::read(&ledger).unwrap_or_default();
    let mut hits = target.hits.load(Ordering::SeqCst);
    let count_events = |logs: &str, event: &str| logs.matches(&format!("event=\"{event}\"")).count();

    // Baseline touch (same loaded digest): zero candidate/report/business action, no S1 Deferred.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let same = std::fs::read(&cfg_path).unwrap();
    std::fs::write(&cfg_path, &same).unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_deferred"), 0, "touch must not fake Deferred");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 0);
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 0);
    assert_eq!(count_events(&logs, "reload_observe_error"), 0);
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after baseline touch");

    // 1) Valid changed YAML -> one Pending report only; no application/restart/state effect.
    let mut valid = baseline_text.clone();
    valid.push_str("\n# S2 valid edit that must stay Pending only\n");
    std::fs::write(&cfg_path, &valid).unwrap();
    let _logs1 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 1, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 1, "valid stable new version reports Pending once:\n{logs}");
    assert!(logs.contains("state=\"Pending\"") && logs.contains("awaiting_future_reload_application"));
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 0);
    assert_eq!(count_events(&logs, "reload_deferred"), 0);
    assert!(child.try_wait().unwrap().is_none(), "Pending must not exit or apply");
    assert_eq!(listener_pids(svc), vec![old_pid], "Pending must not replace old PID");
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after Pending");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits && now_hits > hits);
    hits = target.hits.load(Ordering::SeqCst);
    let ledger_now = std::fs::read(&ledger).unwrap_or_default();
    assert!(ledger_now.starts_with(&ledger_prefix));
    ledger_prefix = ledger_now;

    // 2) Same byte length, changed valid content, restore the old mtime exactly: SHA-256 detects.
    let old_mtime = std::fs::metadata(&cfg_path).unwrap().modified().unwrap();
    let fixed = valid.replace("Level: info", "Level: INFO");
    assert_eq!(fixed.len(), valid.len());
    assert_ne!(fixed.as_bytes(), valid.as_bytes());
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &fixed).unwrap();
    std::fs::OpenOptions::new().write(true).open(&cfg_path).unwrap().set_modified(old_mtime).unwrap();
    assert_eq!(std::fs::metadata(&cfg_path).unwrap().modified().unwrap(), old_mtime, "mtime restored to old value");
    let _logs2 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 2, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2, "same-length repair with restored mtime is a new Pending digest");
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after same-mtime valid edit");

    // 3) Bad YAML -> one Rejected report; no exit/hot loop, same PID/traffic/generation/ledger prefix.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, "Log: [unterminated\nNodes:\n  - not: valid yaml\n").unwrap();
    let _logs3 = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 1, Duration::from_secs(8)).await;
    let calls_before = state.lock().unwrap().node_calls;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 1, "stable bad YAML is reported Rejected exactly once");
    assert!(logs.contains("reason=\"yaml_or_schema_invalid\""));
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2);
    assert!(child.try_wait().unwrap().is_none(), "Rejected must not exit");
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    assert!(state.lock().unwrap().node_calls > calls_before, "normal monitor poller continues while Rejected");
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives Rejected YAML");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits && now_hits >= hits);
    let ledger_now = std::fs::read(&ledger).unwrap_or_default();
    assert!(ledger_now.starts_with(&ledger_prefix), "Rejected never resets/truncates P0-2 ledger");
    ledger_prefix = ledger_now;

    // 4) Unknown protocol -> distinct Rejected digest once, still no side effect/loop.
    let bad_proto = baseline_text.replace("\"Shadowsocks\"", "\"DefinitelyNoSuchProtocol\"");
    assert_ne!(bad_proto, baseline_text);
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &bad_proto).unwrap();
    let _logs4 = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 2, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);
    assert!(logs.contains("reason=\"unsupported_node_protocol_or_config\""));
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 2);
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives unknown protocol Rejected");

    // 5) Rejected -> original loaded bytes clears our candidate; a fresh legal digest becomes Pending.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &baseline_text).unwrap();
    let _logs5 = wait_log_events(&dir.path, "event=\"reload_candidate_cleared\"", 1, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert!(logs.contains("previous_state=\"Rejected\""));
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2, "clear does not add a rejection");
    tokio::time::sleep(Duration::from_millis(350)).await;
    let debug_text = baseline_text.replace("Level: info", "Level: debug");
    std::fs::write(&cfg_path, debug_text).unwrap();
    let _logs6 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 3, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 3, "new legal digest after Rejected is evaluated freshly");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after legal-bad-legal");

    // 6) Missing file is visible ObserveError (retry every tick, no crash/fake Rejected); final legal
    //    content written during the missing period wins after recovery.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::remove_file(&cfg_path).unwrap();
    let _logs7 = wait_log_events(&dir.path, "event=\"reload_observe_error\"", 1, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_observe_error"), 1, "contiguous same-kind read error not spammed; retried each tick");
    assert!(logs.contains("state=\"ObserveError\"") && logs.contains("kind=\"not_found\""));
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2, "read error is never Rejected");
    assert!(child.try_wait().unwrap().is_none(), "missing config during observe must not exit service");
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding survives ObserveError");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);
    let ledger_now = std::fs::read(&ledger).unwrap_or_default();
    assert!(ledger_now.starts_with(&ledger_prefix));
    let final_text = baseline_text.replace("Level: info", "Level: warning");
    std::fs::write(&cfg_path, final_text).unwrap();
    let _logs8 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 4, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_observer_recovered"), 1, "one recovery observation");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 4, "final legal content after IO recovery evaluated once");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);
    assert_eq!(count_events(&logs, "reload_deferred"), 0, "file events are never mislabeled S1 Deferred");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid], "all S2 observations left the original official PID untouched");
    assert_eq!(read_generation(&dir.path), generation);
    let now_hits = target.hits.load(Ordering::SeqCst);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after ObserveError recovery");
    assert!(target.hits.load(Ordering::SeqCst) > now_hits);
    let ledger_final = std::fs::read(&ledger).unwrap_or_default();
    assert!(ledger_final.starts_with(&ledger_prefix), "ledger prefix preserved through every S2 state");
    assert!(ledger_final.len() >= ledger_prefix.len());

    // 7) Previously evaluated digest returns after another reported state: status and latest
    //    operator-visible report must agree (no stale Rejected/Pending log), while persistent same
    //    digest still stays single-report.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &fixed).unwrap();
    let _logs9 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 5, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 5, "return to evaluated Pending digest emits matching Pending transition");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);
    assert!(logs.rfind("event=\"reload_candidate_pending\"").unwrap() > logs.rfind("event=\"reload_candidate_rejected\"").unwrap(), "latest candidate log matches returned Pending state");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(count_events(&read_logs(&dir.path).await, "reload_candidate_pending"), 5, "persistent returned digest reports once");
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);

    // Return to loaded bytes clears; then the same old Pending digest is a new visible transition.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &baseline_text).unwrap();
    let _logs10 = wait_log_events(&dir.path, "event=\"reload_candidate_cleared\"", 2, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_cleared"), 2);
    assert!(logs.contains("event=\"reload_candidate_cleared\""));
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, &fixed).unwrap();
    let _logs11 = wait_log_events(&dir.path, "event=\"reload_candidate_pending\"", 6, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 6, "A to Pending B to Applied A to B again logs Pending again");
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 2);

    // Then a previously evaluated stable bad digest: Rejected transition is logged again so it
    // matches status, but continuing to poll it does not spam more than that transition.
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, b"Log: [unterminated\n").unwrap();
    let _logs12 = wait_log_events(&dir.path, "event=\"reload_candidate_rejected\"", 3, Duration::from_secs(8)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 3, "transition to known bad digest emits matching Rejected");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 6);
    assert!(logs.rfind("event=\"reload_candidate_rejected\"").unwrap() > logs.rfind("event=\"reload_candidate_pending\"").unwrap());
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(count_events(&read_logs(&dir.path).await, "reload_candidate_rejected"), 3, "persistent same bad digest after transition still reports once");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);

    // 8) ObserveError while the same bad digest is the last report; recovering that exact digest
    //    emits only the recovery observation (no duplicate Rejected spam), status targets same B.
    let bad_final = b"Log: [unterminated\n";
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::remove_file(&cfg_path).unwrap();
    let _logs13 = wait_log_events(&dir.path, "event=\"reload_observe_error\"", 2, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    std::fs::write(&cfg_path, bad_final).unwrap();
    let _logs14 = wait_log_events(&dir.path, "event=\"reload_observer_recovered\"", 2, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let logs = read_logs(&dir.path).await;
    assert_eq!(count_events(&logs, "reload_observe_error"), 2);
    assert_eq!(count_events(&logs, "reload_observer_recovered"), 2);
    assert_eq!(count_events(&logs, "reload_candidate_rejected"), 3, "same bad digest recovery adds no Rejected report");
    assert_eq!(count_events(&logs, "reload_candidate_pending"), 6);
    assert!(logs.rfind("event=\"reload_observer_recovered\"").unwrap() > logs.rfind("event=\"reload_candidate_rejected\"").unwrap(), "last candidate report remains the same bad digest; recovery is separate");
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(listener_pids(svc), vec![old_pid]);
    assert_eq!(read_generation(&dir.path), generation);
    let _ = roundtrip(&client, &target, Duration::from_secs(2)).await.expect("real forwarding after same-digest ObserveError recovery");
    client.stop().await;
    tree.pid = None;
    let _ = StdCommand::new("taskkill")
        .args(["/T", "/F", "/PID", &child.id().unwrap().to_string()])
        .stdout(StdStdio::null())
        .stderr(StdStdio::null())
        .status();
    let _ = child.wait().await;
}

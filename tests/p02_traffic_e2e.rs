//! P0-2 task-22: independent real-kernel end-to-end tests for the production traffic pipeline.
//!
//! No production code is modified by this file. These tests launch:
//!   * the fixed official XTLS/Xray-core v1.8.20 server (real process, real StatsService),
//!   * a second official v1.8.20 process as a real VLESS client via SOCKS5,
//!   * a local loopback HTTP echo target,
//!   * the repository's real `XrayClient` (gRPC Handler + read_stat) and real `TrafficManager`
//!     (real temporary ledger/status files), and
//!   * the real production `SSpanel` API client against a local, controlled HTTP endpoint.
//!
//! Everything is loopback-only. The tests are `#[ignore]` so ordinary offline runs stay green; when
//! explicitly selected they require `XRAY_TEST_BIN` to point at the official v1.8.20 executable.
//! On Windows the executable SHA-256 must equal the pinned release asset hash. A missing/invalid
//! binary is a hard failure, never a skip.
//!
//! Run (Windows, from the repository root):
//! ```text
//! set XRAY_TEST_BIN=D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe
//! cargo test --offline --locked --test p02_traffic_e2e -- --ignored --nocapture --test-threads=1
//! ```
//! Optional: `XRAYR_TRAFFIC_E2E_WORK=<dir>` chooses the scratch/work root and `XRAY_E2E_KEEP=1`
//! keeps raw ledgers, configs and Xray process logs after a passing test.

use prost::Message as ProstMessage;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

use xrayr::api::{build_api, Api, UserInfo};
use xrayr::config::ApiConfig;
use xrayr::service::traffic::{
    target_key, IntervalDelta, RecordState, SampledUser, TrafficManager, TrafficStatus, TRAFFIC_LEDGER_FILE,
};
use xrayr::xray::grpc::StatRead;
use xrayr::xray::proto::{TypedMessage, User as XrayUser, VlessAccount, TYPE_VLESS_ACCOUNT};
use xrayr::xray::user::{bind_kernel_aliases, build_user_tag};
use xrayr::xray::XrayClient;

const PINNED_VERSION: &str = "Xray 1.8.20";
const PINNED_COMMIT: &str = "8deb953";
#[cfg(windows)]
const PINNED_EXE_SHA256: &str = "c790b659ce270c8fc008e23889da8bf7776699d564cd041079faee751532ba71";
const INBOUND_TAG: &str = "vless-in";
const USER_UID: i64 = 101;
const USER_EMAIL: &str = "alice@example.test";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PANEL_KEY: &str = "e2e-test-key";
const PANEL_NODE_ID: i64 = 41;
/// Synthetic high-entropy key for the P1-15 kernel-alias gate (never a production credential).
const P02_TEST_KEY: &str = "p02-test-only-7d1b5e9a3c6f2048a1d7e5b9c3f6028a4e7d1b5c9f3a6e2048d1b7c5e9a3f6024";
const IO_TIMEOUT: Duration = Duration::from_secs(20);

fn required_xray_bin() -> PathBuf {
    match std::env::var_os("XRAY_TEST_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => panic!("XRAY_TEST_BIN must point to the fixed official Xray-core v1.8.20 executable"),
    }
}

/// Verify the real binary identity before any scenario starts. Returns the path to the pinned exe.
fn verified_xray_bin(work: &Path) -> PathBuf {
    let bin = required_xray_bin();
    let version = StdCommand::new(&bin).arg("version").output().expect("run official xray version");
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert!(version.status.success(), "xray version failed: {:?} {}", version.status, String::from_utf8_lossy(&version.stderr));
    assert!(stdout.contains(PINNED_VERSION), "unexpected xray version: {}", stdout);
    assert!(stdout.contains(PINNED_COMMIT), "unexpected xray commit: {}", stdout);
    let bytes = std::fs::read(&bin).expect("read xray binary for hash");
    let sha = hex::encode(Sha256::digest(&bytes));
    #[cfg(windows)]
    assert_eq!(sha, PINNED_EXE_SHA256, "XRAY_TEST_BIN is not the pinned official v1.8.20 Windows executable");
    eprintln!("[p02-e2e] official binary path={} bytes={} sha256={}", bin.display(), bytes.len(), sha);
    eprintln!("[p02-e2e] version: {}", stdout.trim().replace('\n', " | "));
    let _ = work;
    bin
}

struct WorkDir {
    path: PathBuf,
    keep: bool,
}

impl WorkDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::var_os("XRAYR_TRAFFIC_E2E_WORK")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = root.join(format!("xrayr-p02-e2e-{}-{}-{}-{}", label, std::process::id(), nanos, seq));
        std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("create work dir {}: {}", path.display(), e));
        let keep = std::env::var_os("XRAY_E2E_KEEP").is_some();
        eprintln!("[p02-e2e] work_dir={} keep={}", path.display(), keep);
        Self { path, keep }
    }
    fn state_dir(&self) -> PathBuf {
        let p = self.path.join("state");
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.keep {
            eprintln!("[p02-e2e] KEEP work dir {}", self.path.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Default)]
struct PortReservation {
    listeners: Vec<StdTcpListener>,
}

impl PortReservation {
    fn new() -> Self {
        Self::default()
    }
    fn single(&mut self) -> u16 {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        self.listeners.push(listener);
        port
    }
    fn release(self) {
        drop(self.listeners);
    }
}

struct XrayPorts {
    api: u16,
    vless: u16,
    socks: u16,
}

fn reserve_xray_ports() -> XrayPorts {
    let mut r = PortReservation::new();
    let api = r.single();
    let vless = r.single();
    let socks = r.single();
    r.release();
    XrayPorts { api, vless, socks }
}

struct XrayProcess {
    child: Child,
    pid: Option<u32>,
    label: String,
    log_path: PathBuf,
}

impl XrayProcess {
    fn spawn(bin: &Path, work: &Path, label: &str, config: &Path) -> Self {
        let log_path = work.join(format!("{}.log", label));
        let out = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&log_path).unwrap();
        let err = out.try_clone().unwrap();
        let child = TokioCommand::new(bin)
            .arg("run")
            .arg("-c")
            .arg(config)
            .current_dir(work)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(out))
            .stderr(std::process::Stdio::from(err))
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn official xray {} failed: {}", label, e));
        let pid = child.id();
        eprintln!("[p02-e2e] spawned real xray {} pid={:?} log={}", label, pid, log_path.display());
        Self { child, pid, label: label.to_string(), log_path }
    }

    async fn stop(&mut self) {
        if let Ok(Some(status)) = self.child.try_wait() {
            eprintln!("[p02-e2e] real xray {} pid={:?} had already exited status={}", self.label, self.pid, status);
            return;
        }
        let kill_result = self.child.kill().await;
        let status = self.child.wait().await;
        eprintln!(
            "[p02-e2e] stopped real xray {} pid={:?} kill_ok={} exit_status={:?}",
            self.label,
            self.pid,
            kill_result.is_ok(),
            status.map(|s| s.code())
        );
    }

    fn log_tail(&self) -> String {
        let text = std::fs::read_to_string(&self.log_path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(12)..].join("\n")
    }
}

struct RealKernel {
    server: XrayProcess,
    client: XrayProcess,
    xray: XrayClient,
    socks_port: u16,
    user_tag: String,
}

async fn wait_tcp(port: u16, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(("127.0.0.1", port))).await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
}

async fn start_kernel(bin: &Path, work: &Path, label: &str, user: &UserInfo) -> RealKernel {
    let ports = reserve_xray_ports();
    // P1-15: only a controller-bound keyed alias may become a kernel label. Use a synthetic
    // high-entropy test key; raw panel email/uuid remain in the account fields below.
    let mut bound_user = user.clone();
    bind_kernel_aliases(
        "SSpanel",
        PANEL_NODE_ID,
        P02_TEST_KEY,
        std::slice::from_mut(&mut bound_user),
    )
    .expect("bind P02 synthetic kernel alias");
    let user_tag = build_user_tag(INBOUND_TAG, &bound_user).expect("bound P02 kernel identity");
    assert!(!user_tag.contains(&user.email) && !user_tag.contains(UUID));
    let server_cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "policy": {
            "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
            "system": {
                "statsInboundUplink": true, "statsInboundDownlink": true,
                "statsOutboundUplink": true, "statsOutboundDownlink": true
            }
        },
        "inbounds": [
            {
                "tag": INBOUND_TAG, "listen": "127.0.0.1", "port": ports.vless, "protocol": "vless",
                "settings": {"clients": [], "decryption": "none"}
            },
            {
                "tag": "api", "listen": "127.0.0.1", "port": ports.api, "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"}
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    });
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": ports.socks, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": ports.vless,
                "users": [{"id": UUID, "encryption": "none"}]
            }]}
        }]
    });
    let server_cfg_path = work.join(format!("{}-server.json", label));
    let client_cfg_path = work.join(format!("{}-client.json", label));
    std::fs::write(&server_cfg_path, serde_json::to_vec_pretty(&server_cfg).unwrap()).unwrap();
    std::fs::write(&client_cfg_path, serde_json::to_vec_pretty(&client_cfg).unwrap()).unwrap();
    let server = XrayProcess::spawn(bin, work, &format!("{}-server", label), &server_cfg_path);
    let xray = XrayClient::new(ports.api, Duration::from_secs(3)).expect("XrayClient::new");
    let mut ready = false;
    for _ in 0..100 {
        if xray.is_ready().await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "real xray server API {} did not become ready; log tail:\n{}", ports.api, server.log_tail());
    let account = VlessAccount {
        id: UUID.to_string(),
        flow: String::new(),
        encryption: String::new(),
    };
    xray.add_user(
        INBOUND_TAG,
        XrayUser {
            level: 0,
            email: user_tag.clone(),
            account: Some(TypedMessage {
                r#type: TYPE_VLESS_ACCOUNT.to_string(),
                value: account.encode_to_vec(),
            }),
        },
    )
    .await
    .unwrap_or_else(|e| panic!("real HandlerService AddUser failed: {}", e));
    eprintln!("[p02-e2e] real HandlerService.AddUser({}) via repo XrayClient succeeded (api_port={})", label, ports.api);
    let client = XrayProcess::spawn(bin, work, &format!("{}-client", label), &client_cfg_path);
    assert!(wait_tcp(ports.socks, Duration::from_secs(8)).await, "real xray client socks port {} not ready", ports.socks);
    eprintln!("[p02-e2e] real kernel {} ready api={} vless={} socks={}", label, ports.api, ports.vless, ports.socks);
    RealKernel {
        server,
        client,
        xray,
        socks_port: ports.socks,
        user_tag,
    }
}

impl RealKernel {
    async fn stop(mut self) {
        self.client.stop().await;
        self.server.stop().await;
    }
}

struct EchoTarget {
    port: u16,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

async fn start_http_target() -> EchoTarget {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind local echo target");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let requests = requests_task.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16384 {
                        let n = stream.read(&mut tmp).await.ok()?;
                        if n == 0 {
                            return None;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let first = head.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let n_bytes = path
                        .split("n=")
                        .nth(1)
                        .and_then(|v| v.split('&').next())
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(1024)
                        .min(1024 * 1024);
                    requests.fetch_add(1, Ordering::SeqCst);
                    let body = vec![b'x'; n_bytes];
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        n_bytes
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                    Some(())
                })
                .await;
            });
        }
    });
    eprintln!("[p02-e2e] local echo HTTP target ready port={}", port);
    EchoTarget { port, requests, task }
}

impl EchoTarget {
    fn stop(self) {
        eprintln!("[p02-e2e] echo target served {} HTTP request(s)", self.requests.load(Ordering::SeqCst));
        self.task.abort();
    }
}

async fn read_exact_async(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    stream.read_exact(buf).await.map(|_| ()).map_err(|e| format!("read_exact: {}", e))
}

/// Real local traffic: raw HTTP through the real second Xray process's SOCKS5 inbound -> VLESS ->
/// real server -> freedom -> local echo target. Returns client-observed payload bytes only as a
/// sanity/log value; assertions always use the real kernel's own read_stat counters.
async fn traffic_round(kernel: &RealKernel, target_port: u16, body_bytes: usize, index: usize) -> Result<(usize, usize), String> {
    let work = async {
        let mut stream = TcpStream::connect(("127.0.0.1", kernel.socks_port))
            .await
            .map_err(|e| format!("connect socks: {}", e))?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.map_err(|e| format!("socks greeting: {}", e))?;
        let mut greet = [0u8; 2];
        read_exact_async(&mut stream, &mut greet).await?;
        if greet != [0x05, 0x00] {
            return Err(format!("unexpected socks greeting {:?}", greet));
        }
        let mut connect = vec![0x05, 0x01, 0x00, 0x01];
        connect.extend_from_slice(&[127, 0, 0, 1]);
        connect.extend_from_slice(&(target_port as u16).to_be_bytes());
        stream.write_all(&connect).await.map_err(|e| format!("socks connect: {}", e))?;
        let mut reply = [0u8; 4];
        read_exact_async(&mut stream, &mut reply).await?;
        if reply[1] != 0 {
            return Err(format!("socks connect rejected rep={}", reply[1]));
        }
        match reply[3] {
            1 => {
                let mut skip = [0u8; 6];
                read_exact_async(&mut stream, &mut skip).await?;
            }
            3 => {
                let mut len = [0u8; 1];
                read_exact_async(&mut stream, &mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                read_exact_async(&mut stream, &mut skip).await?;
            }
            4 => {
                let mut skip = [0u8; 18];
                read_exact_async(&mut stream, &mut skip).await?;
            }
            other => return Err(format!("unexpected socks atyp {}", other)),
        }
        let request = format!(
            "GET /fixed?n={}&i={} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: p02-task22-e2e\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            body_bytes, index
        );
        stream.write_all(request.as_bytes()).await.map_err(|e| format!("send http: {}", e))?;
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.map_err(|e| format!("read http response: {}", e))?;
        if received.len() < body_bytes {
            return Err(format!("short echo response {} < {}", received.len(), body_bytes));
        }
        Ok((request.len(), received.len()))
    };
    tokio::time::timeout(IO_TIMEOUT, work).await.map_err(|_| "traffic round timed out".to_string())?
}

fn counter_names(user_tag: &str) -> (String, String) {
    (format!("user>>>{}>>>traffic>>>uplink", user_tag), format!("user>>>{}>>>traffic>>>downlink", user_tag))
}

fn observed(reading: &StatRead, direction: &str) -> i64 {
    match reading {
        StatRead::Value(v) => {
            assert!(*v >= 0, "{} negative counter: {}", direction, v);
            *v
        }
        StatRead::Missing => 0,
        other => panic!("unexpected real read_stat classification for {}: {:?}", direction, other),
    }
}

/// Read both cumulative counters through the real repository XrayClient without resetting.
async fn read_pair(client: &XrayClient, user_tag: &str) -> (StatRead, StatRead) {
    let (up_name, down_name) = counter_names(user_tag);
    let up = client.read_stat(&up_name).await;
    let down = client.read_stat(&down_name).await;
    (up, down)
}

fn log_read(tag: &str, label: &str, up: &StatRead, down: &StatRead) {
    let fmt = |r: &StatRead| match r {
        StatRead::Value(v) => format!("Value({})", v),
        StatRead::Missing => "Missing".to_string(),
        StatRead::TransportAmbiguous(_) => "TransportAmbiguous".to_string(),
        StatRead::OtherError(_) => "OtherError".to_string(),
    };
    eprintln!("[p02-e2e][{}] real read_stat({}) cumulative uplink={} downlink={}", tag, label, fmt(up), fmt(down));
}

// ---------------------------------------------------------------------------
// Controlled local HTTP panel endpoint using the real production SSpanel client.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum PanelMode {
    Ack,
    Hold,
    DelayThenAck(Duration),
    CloseAfterReceive,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    body: String,
}

impl RecordedRequest {
    fn json_body(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("panel body not JSON: {} ({})", e, self.body))
    }
    fn path_only(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
    fn reported(&self) -> Vec<(i64, i64, i64)> {
        let body = self.json_body();
        body["data"]
            .as_array()
            .unwrap_or_else(|| panic!("report body missing data array: {}", self.body))
            .iter()
            .map(|item| {
                (
                    item["user_id"].as_i64().expect("user_id"),
                    item["u"].as_i64().expect("u"),
                    item["d"].as_i64().expect("d"),
                )
            })
            .collect()
    }
}

struct PanelState {
    port: u16,
    mode: Mutex<PanelMode>,
    requests: Mutex<Vec<RecordedRequest>>,
    tx: mpsc::UnboundedSender<RecordedRequest>,
    release: Arc<Semaphore>,
    connections: AtomicUsize,
}

struct PanelServer {
    state: Arc<PanelState>,
    rx: mpsc::UnboundedReceiver<RecordedRequest>,
    task: JoinHandle<()>,
    /// Keep one held permit per Hold-mode response until explicitly released.
    released_permits: usize,
}

impl PanelServer {
    async fn start(mode: PanelMode) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind controlled panel");
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(PanelState {
            port,
            mode: Mutex::new(mode),
            requests: Mutex::new(Vec::new()),
            tx,
            release: Arc::new(Semaphore::new(0)),
            connections: AtomicUsize::new(0),
        });
        let state_task = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                state_task.connections.fetch_add(1, Ordering::SeqCst);
                let state = state_task.clone();
                tokio::spawn(async move { handle_panel_connection(stream, state).await });
            }
        });
        eprintln!("[p02-e2e] controlled local SSpanel endpoint ready port={}", port);
        Self { state, rx, task, released_permits: 0 }
    }

    fn port(&self) -> u16 {
        self.state.port
    }
    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.requests.lock().unwrap().clone()
    }
    fn connection_count(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }
    fn set_mode(&self, mode: PanelMode) {
        *self.state.mode.lock().unwrap() = mode;
    }
    async fn next_request(&mut self, timeout: Duration) -> RecordedRequest {
        tokio::time::timeout(timeout, self.rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for controlled panel request after {:?}", timeout))
            .expect("panel request channel closed")
    }
    fn release_one(&mut self) {
        self.state.release.add_permits(1);
        self.released_permits += 1;
    }
    fn stop(self) {
        self.task.abort();
    }
}

impl Drop for PanelServer {
    fn drop(&mut self) {
        // Unblock any still-held handler task if a test ends early.
        let needed = self.connection_count().saturating_sub(self.released_permits);
        if needed > 0 {
            self.state.release.add_permits(needed);
        }
        self.task.abort();
    }
}

async fn handle_panel_connection(mut stream: TcpStream, state: Arc<PanelState>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => return None,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        return Some(pos);
                    }
                }
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten();
    let Some(header_end) = header_end else { return };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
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
    let recorded = RecordedRequest { method, target, body };
    eprintln!(
        "[p02-e2e][panel] received {} path={} body={}",
        recorded.method,
        recorded.path_only(),
        recorded.body
    );
    state.requests.lock().unwrap().push(recorded.clone());
    let _ = state.tx.send(recorded);
    let mode = state.mode.lock().unwrap().clone();
    match mode {
        PanelMode::CloseAfterReceive => {
            // Ack lost by abrupt disconnect: request was fully read/processed by the endpoint.
            drop(stream);
            return;
        }
        PanelMode::Hold => {
            // Wait for explicit release before sending an unambiguous protocol ACK.
            if let Ok(permit) = state.release.acquire().await {
                permit.forget();
            }
        }
        PanelMode::DelayThenAck(delay) => {
            tokio::time::sleep(delay).await;
        }
        PanelMode::Ack => {}
    }
    let resp_body = r#"{"ret":1,"data":null}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn sspanel_api(panel: &PanelServer, timeout_secs: u64) -> Arc<dyn Api> {
    let cfg = ApiConfig {
        api_host: format!("http://127.0.0.1:{}", panel.port()),
        node_id: PANEL_NODE_ID,
        key: PANEL_KEY.to_string(),
        node_type: "V2ray".to_string(),
        timeout: timeout_secs,
        ..Default::default()
    };
    build_api("SSpanel", cfg).expect("build real production SSpanel client")
}

fn panel_target(panel: &PanelServer, panel_type: &str) -> String {
    target_key(panel_type, &format!("http://127.0.0.1:{}", panel.port()), PANEL_NODE_ID)
}

fn test_user() -> UserInfo {
    let mut user = UserInfo {
        uid: USER_UID,
        email: USER_EMAIL.to_string(),
        uuid: UUID.to_string(),
        ..Default::default()
    };
    // P1-15: traffic helpers must sample with the same controller-bound pseudonym label the real
    // official kernel received, never a raw email. Interior email/uuid stay intact for reporting/auth.
    bind_kernel_aliases("SSpanel", PANEL_NODE_ID, P02_TEST_KEY, std::slice::from_mut(&mut user)).expect("bind P02 test user");
    user
}

fn manager(work: &WorkDir, generation: &str) -> TrafficManager {
    TrafficManager::open_with_generation(&work.state_dir(), generation.to_string())
}

fn ledger_path(work: &WorkDir) -> PathBuf {
    work.state_dir().join(TRAFFIC_LEDGER_FILE)
}

fn ledger_text(work: &WorkDir) -> String {
    std::fs::read_to_string(ledger_path(work)).expect("read raw temporary ledger after manager drop")
}

fn ledger_event_kinds(work: &WorkDir) -> Vec<String> {
    ledger_text(work)
        .lines()
        .map(|line| {
            let frame: Value = serde_json::from_str(line).expect("ledger line valid JSON");
            frame["event"]["kind"].as_str().expect("event kind").to_string()
        })
        .collect()
}

fn count_kind(work: &WorkDir, kind: &str) -> usize {
    ledger_event_kinds(work).iter().filter(|k| k.as_str() == kind).count()
}

fn assert_ledger_private(work: &WorkDir) {
    let raw = ledger_text(work);
    assert!(!raw.contains(USER_EMAIL), "ledger leaked raw e-mail");
    assert!(!raw.contains(INBOUND_TAG), "ledger leaked raw counter name/tag");
    assert!(!raw.contains("user>>>"), "ledger leaked raw counter name");
    assert!(!raw.contains("reset"), "ledger unexpectedly contains reset marker");
    assert!(!raw.contains(UUID), "ledger leaked credential UUID");
    eprintln!("[p02-e2e] raw ledger bytes={} events={:?}", raw.len(), ledger_event_kinds(work));
}

fn status_from_file(mgr: &TrafficManager) -> TrafficStatus {
    let raw = std::fs::read_to_string(mgr.status_path()).expect("read derived live status");
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("derived status is not one valid JSON document: {} ({})", e, raw))
}

fn assert_target_counts(st: &TrafficStatus, target: &str, pending: u64, in_flight: u64, ambiguous: u64, acked: u64) {
    let t = st.targets.iter().find(|t| t.target == target).unwrap_or_else(|| panic!("target missing from status: {}", target));
    assert_eq!(
        (t.counts.pending, t.counts.in_flight, t.counts.ambiguous, t.counts.acked),
        (pending, in_flight, ambiguous, acked),
        "target counts mismatch: {:?}",
        t
    );
}

// ---------------------------------------------------------------------------
// Scenario 1: durable pending -> in_flight before ACK -> durable acked; one HTTP request with real
// kernel increments; counters never reset; full collect_and_report second round reports only diff;
// reopen same live kernel does not resend old acknowledged obligations.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn real_xray_ack_lifecycle_pending_inflight_acked_no_reset_and_no_resend_after_reopen() {
    let work = WorkDir::new("ack");
    let bin = verified_xray_bin(&work.path);
    let target = start_http_target().await;
    let user = test_user();
    let users = vec![user.clone()];
    let kernel = start_kernel(&bin, &work.path, "ack", &user).await;
    let user_tag = kernel.user_tag.clone();
    eprintln!("[p02-e2e][ack] real xray pids server={:?} client={:?} user_uid={}", kernel.server.pid, kernel.client.pid, user.uid);
    let mut panel = PanelServer::start(PanelMode::Hold).await;
    let api = sspanel_api(&panel, 5);
    let target_hash = panel_target(&panel, "SSpanel");
    let mgr = Arc::new(manager(&work, "gen-ack"));

    let (up0, down0) = read_pair(&kernel.xray, &user_tag).await;
    log_read("ack", "before traffic", &up0, &down0);
    assert_eq!(observed(&up0, "uplink"), 0);
    assert_eq!(observed(&down0, "downlink"), 0);
    let (sent1, recv1) = traffic_round(&kernel, target.port, 1024, 1).await.expect("real traffic round 1");
    eprintln!("[p02-e2e][ack] round1 client-observed payload request_bytes={} response_bytes={}", sent1, recv1);
    let (up1s, down1s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("ack", "after round1 traffic", &up1s, &down1s);
    let up1 = observed(&up1s, "uplink");
    let down1 = observed(&down1s, "downlink");
    assert!(up1 > 0 && down1 >= 1024, "expected real kernel increments, got up={} down={}", up1, down1);

    // Sampling phase of the production pipeline: pending is durable before any network intent.
    let sampled = mgr.sample(
        &target_hash,
        &[SampledUser {
            uid: user.uid,
            user_tag: user_tag.clone(),
            up: up1s.clone(),
            down: down1s.clone(),
        }],
        false,
    );
    assert!(sampled.ledger_error.is_none(), "{:?}", sampled.ledger_error);
    assert_eq!(sampled.committed_seq, Some(1));
    assert_eq!(sampled.created.len(), 1);
    let first_id = sampled.created[0].id.clone();
    assert_eq!((sampled.created[0].upload, sampled.created[0].download), (up1, down1), "first obligation must equal real cumulative read_stat values");
    assert_eq!(sampled.created[0].generation, "gen-ack");
    assert_eq!(sampled.created[0].state, RecordState::Pending);
    assert_eq!(sampled.created[0].attempts, 0);
    assert_eq!(sampled.interval_deltas, vec![IntervalDelta { uid: user.uid, upload: up1, download: down1 }]);
    let st_pending = mgr.status();
    assert_target_counts(&st_pending, &target_hash, 1, 0, 0, 0);
    assert_eq!(st_pending.records[0].state, "pending");
    assert!(st_pending.auto_send_halted == false && st_pending.paused_targets.is_empty());
    assert_eq!(status_from_file(&mgr), st_pending);
    assert_eq!(panel.requests().len(), 0, "no panel request may be sent before dispatch");
    eprintln!("[p02-e2e][ack] pending durable: record={} gen={} upload={} download={} panel_requests=0", first_id, st_pending.generation_current.as_deref().unwrap_or(""), up1, down1);

    // Dispatch in the background; controlled endpoint holds the response after receiving the request.
    let mgr_dispatch = mgr.clone();
    let api_dispatch = api.clone();
    let target_dispatch = target_hash.clone();
    let users_dispatch = users.clone();
    let handle = tokio::spawn(async move {
        mgr_dispatch.dispatch_pending(&api_dispatch, &target_dispatch, "SSpanel", &users_dispatch, false).await
    });
    let req1 = panel.next_request(Duration::from_secs(10)).await;
    assert!(!handle.is_finished(), "report finished before explicit ACK release");
    let st_flight = mgr.status();
    assert_eq!(st_flight.records.len(), 1);
    assert_eq!(st_flight.records[0].state, "in_flight", "record must be durably in_flight while panel holds ACK");
    assert_eq!(st_flight.records[0].attempts, 1);
    assert_target_counts(&st_flight, &target_hash, 0, 1, 0, 0);
    assert_eq!(status_from_file(&mgr), st_flight, "derived status must expose in_flight during network await");
    assert_eq!(mgr.snapshot().records[0].state, RecordState::InFlight);
    assert_eq!(req1.method, "POST");
    assert_eq!(req1.path_only(), "/mod_mu/users/traffic");
    assert!(req1.target.contains("node_id=41") && req1.target.contains(&format!("key={}", PANEL_KEY)), "{}", req1.target);
    assert_eq!(req1.reported(), vec![(user.uid, up1, down1)], "panel must receive actual kernel increments");
    assert_eq!(panel.requests().len(), 1);
    eprintln!("[p02-e2e][ack] in_flight observed while panel holds ACK: record={} attempts=1 request_amounts={:?} connections={}", first_id, req1.reported(), panel.connection_count());
    let (up_mid, down_mid) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up_mid, "uplink"), observed(&down_mid, "downlink")), (up1, down1), "non-destructive read/drain: counters unchanged while in flight");

    panel.release_one();
    let dispatched = tokio::time::timeout(Duration::from_secs(10), handle).await.expect("dispatch join timeout").expect("dispatch task panicked");
    assert_eq!(dispatched.attempted_ids, vec![first_id.clone()]);
    assert_eq!(dispatched.acked_ids, vec![first_id.clone()]);
    assert!(dispatched.ambiguous_ids.is_empty() && dispatched.error.is_none() && dispatched.skipped.is_none());
    assert_eq!(panel.requests().len(), 1, "exactly one report request after explicit ACK");
    let st_acked = mgr.status();
    assert_eq!(st_acked.records[0].state, "acked");
    assert_eq!(st_acked.records[0].attempts, 1);
    assert_target_counts(&st_acked, &target_hash, 0, 0, 0, 1);
    assert!(st_acked.paused_targets.is_empty() && !st_acked.auto_send_halted && st_acked.last_error_kind.is_none());
    assert_eq!(status_from_file(&mgr), st_acked);
    let (up_after_ack, down_after_ack) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up_after_ack, "uplink"), observed(&down_after_ack, "downlink")), (up1, down1), "report/ACK/reset must never clear real kernel counters");
    eprintln!("[p02-e2e][ack] acked durable: record={} panel_requests={} real counters still up={} down={}", first_id, panel.requests().len(), up1, down1);

    // Second real traffic round via the single full production cycle helper collect_and_report.
    panel.set_mode(PanelMode::Ack);
    let (sent2, recv2) = traffic_round(&kernel, target.port, 2048, 2).await.expect("real traffic round 2");
    eprintln!("[p02-e2e][ack] round2 client-observed payload request_bytes={} response_bytes={}", sent2, recv2);
    let (up2s, down2s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("ack", "after round2 traffic", &up2s, &down2s);
    let up2 = observed(&up2s, "uplink");
    let down2 = observed(&down2s, "downlink");
    assert!(up2 > up1 && down2 > down1, "real counters must grow: ({},{}) -> ({},{})", up1, down1, up2, down2);
    let cycle2 = tokio::time::timeout(
        Duration::from_secs(15),
        mgr.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("collect_and_report round2 timeout");
    assert!(cycle2.sample.ledger_error.is_none(), "{:?}", cycle2.sample.ledger_error);
    assert_eq!(cycle2.sample.created.len(), 1);
    let second = &cycle2.sample.created[0];
    assert_eq!((second.upload, second.download), (up2 - up1, down2 - down1), "second cycle obligation must be exactly the real cumulative delta");
    assert_eq!(second.generation, "gen-ack");
    assert_eq!(second.state, RecordState::Pending);
    assert_eq!(cycle2.sample.interval_deltas, vec![IntervalDelta { uid: user.uid, upload: up2 - up1, download: down2 - down1 }]);
    assert_eq!(cycle2.dispatch.attempted_ids, vec![second.id.clone()]);
    assert_eq!(cycle2.dispatch.acked_ids, vec![second.id.clone()]);
    assert!(cycle2.dispatch.error.is_none() && cycle2.dispatch.ambiguous_ids.is_empty());
    assert_eq!(panel.requests().len(), 2);
    let req2 = panel.requests()[1].clone();
    assert_eq!(req2.reported(), vec![(user.uid, up2 - up1, down2 - down1)], "second report must carry only the new real delta");
    let st_after2 = mgr.status();
    assert_target_counts(&st_after2, &target_hash, 0, 0, 0, 2);
    assert!(st_after2.records.iter().all(|r| r.state == "acked" && r.attempts == 1));
    assert_eq!(status_from_file(&mgr), st_after2);
    eprintln!("[p02-e2e][ack] full CycleReport round2 report_sample_delta_upload={} report_sample_delta_download={} request_amounts={:?}", up2 - up1, down2 - down1, req2.reported());

    drop(mgr);
    assert_eq!(ledger_event_kinds(&work), vec!["commit", "attempt_started", "acked", "commit", "attempt_started", "acked"]);
    assert_ledger_private(&work);
    let raw = ledger_text(&work);
    assert!(raw.contains("\"v\":1") && raw.contains("\"checksum\""), "ledger must retain version/checksum frames");
    // Raw ledger records: both obligations acked, terminal events share the same ids as commits.
    let frames: Vec<Value> = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(frames.len(), 6);
    assert_eq!(frames[0]["event"]["records"][0]["upload"], up1);
    assert_eq!(frames[0]["event"]["records"][0]["download"], down1);
    assert_eq!(frames[3]["event"]["records"][0]["upload"], up2 - up1);
    assert_eq!(frames[3]["event"]["records"][0]["download"], down2 - down1);
    assert_eq!(frames[1]["event"]["record_ids"][0], frames[0]["event"]["records"][0]["id"]);
    assert_eq!(frames[2]["event"]["record_ids"][0], frames[0]["event"]["records"][0]["id"]);
    assert_eq!(frames[4]["event"]["record_ids"][0], frames[3]["event"]["records"][0]["id"]);
    assert_eq!(frames[5]["event"]["record_ids"][0], frames[3]["event"]["records"][0]["id"]);

    // Reopen against the same still-running real kernel with the same generation: acknowledged work
    // is durable state, not pending, so nothing is resent and no new obligation is fabricated.
    let reopened = manager(&work, "gen-ack");
    assert_eq!(reopened.snapshot().records.len(), 2);
    assert!(reopened.snapshot().records.iter().all(|r| r.state == RecordState::Acked));
    let requests_before = panel.requests().len();
    let cycle3 = tokio::time::timeout(
        Duration::from_secs(15),
        reopened.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("collect_and_report reopen timeout");
    assert!(cycle3.sample.created.is_empty(), "acked state must not create a duplicate obligation");
    assert_eq!(cycle3.sample.committed_seq, None);
    assert_eq!(cycle3.dispatch.skipped.as_deref(), Some("no_pending"));
    assert!(cycle3.dispatch.acked_ids.is_empty() && cycle3.dispatch.ambiguous_ids.is_empty());
    assert_eq!(panel.requests().len(), requests_before, "reopen must not resend old acknowledged reports");
    let st_reopened = reopened.status();
    assert_target_counts(&st_reopened, &target_hash, 0, 0, 0, 2);
    assert_eq!(status_from_file(&reopened), st_reopened);
    let (up_final, down_final) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up_final, "uplink"), observed(&down_final, "downlink")), (up2, down2));
    eprintln!("[p02-e2e][ack] reopen same generation: created=0 skipped=no_pending panel_requests_still={} real counters up={} down={}", panel.requests().len(), up2, down2);
    drop(reopened);
    assert_ledger_private(&work);
    assert_eq!(count_kind(&work, "commit"), 2);
    assert_eq!(count_kind(&work, "attempt_started"), 2);
    assert_eq!(count_kind(&work, "acked"), 2);
    assert_eq!(count_kind(&work, "ambiguous"), 0);

    panel.stop();
    kernel.stop().await;
    target.stop();
    eprintln!("[p02-e2e][ack] PASS");
}

// ---------------------------------------------------------------------------
// Scenario 2: real controlled endpoint reads a valid report then delays beyond the production
// HTTP timeout. Production SSpanel client times out once (no hidden transport retry), the report is
// persisted ambiguous + target paused, later real traffic stays local pending and is never sent,
// and reopening the ledger does not auto-resend.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn real_xray_timeout_ack_unknown_is_single_attempt_durable_ambiguous_and_stays_paused() {
    let work = WorkDir::new("timeout");
    let bin = verified_xray_bin(&work.path);
    let target = start_http_target().await;
    let user = test_user();
    let users = vec![user.clone()];
    let kernel = start_kernel(&bin, &work.path, "timeout", &user).await;
    let user_tag = kernel.user_tag.clone();
    eprintln!("[p02-e2e][timeout] real xray pids server={:?} client={:?}", kernel.server.pid, kernel.client.pid);
    let mut panel = PanelServer::start(PanelMode::DelayThenAck(Duration::from_millis(2600))).await;
    // Production reqwest timeout = 1s; the endpoint has already fully read/recorded the request.
    let api = sspanel_api(&panel, 1);
    let target_hash = panel_target(&panel, "SSpanel");
    let mgr = manager(&work, "gen-ambiguous");

    let (sent1, recv1) = traffic_round(&kernel, target.port, 1024, 1).await.expect("real traffic round 1");
    eprintln!("[p02-e2e][timeout] round1 client-observed payload request_bytes={} response_bytes={}", sent1, recv1);
    let (up1s, down1s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("timeout", "after round1 traffic", &up1s, &down1s);
    let up1 = observed(&up1s, "uplink");
    let down1 = observed(&down1s, "downlink");
    assert!(up1 > 0 && down1 >= 1024);
    let started = std::time::Instant::now();
    let cycle = tokio::time::timeout(
        Duration::from_secs(10),
        mgr.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("timed-out report should still return to caller");
    let elapsed = started.elapsed();
    eprintln!("[p02-e2e][timeout] collect_and_report returned after {:.2}s with dispatch_error={} attempted={} acked={} ambiguous={}", elapsed.as_secs_f64(), cycle.dispatch.error.is_some(), cycle.dispatch.attempted_ids.len(), cycle.dispatch.acked_ids.len(), cycle.dispatch.ambiguous_ids.len());
    assert!(elapsed < Duration::from_secs(4), "expected a real ~1s client timeout, took {:?}", elapsed);
    assert!(cycle.sample.ledger_error.is_none(), "{:?}", cycle.sample.ledger_error);
    assert_eq!(cycle.sample.created.len(), 1);
    let rec_id = cycle.sample.created[0].id.clone();
    assert_eq!((cycle.sample.created[0].upload, cycle.sample.created[0].download), (up1, down1));
    assert_eq!(cycle.dispatch.attempted_ids, vec![rec_id.clone()], "durable attempt intent must exist before network");
    assert!(cycle.dispatch.acked_ids.is_empty(), "a delayed/unknown response must never be marked acked");
    assert_eq!(cycle.dispatch.ambiguous_ids, vec![rec_id.clone()]);
    assert!(cycle.dispatch.error.is_some(), "timeout must surface as error");
    assert!(cycle.dispatch.skipped.is_none());
    let req1 = panel.next_request(Duration::from_secs(2)).await;
    assert_eq!(req1.method, "POST");
    assert_eq!(req1.path_only(), "/mod_mu/users/traffic");
    assert_eq!(req1.reported(), vec![(user.uid, up1, down1)], "endpoint actually read the real increments before delaying");
    assert_eq!(panel.requests().len(), 1);
    // Catch any hidden transport retry: an old Http::send retry would arrive ~150ms after timeout.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(panel.requests().len(), 1, "report POST must be attempted exactly once, no transport retry after timeout");
    assert_eq!(panel.connection_count(), 1, "only one TCP connection to the panel");
    let st_amb = mgr.status();
    assert_eq!(st_amb.records.len(), 1);
    assert_eq!(st_amb.records[0].state, "ambiguous");
    assert_eq!(st_amb.records[0].attempts, 1);
    assert_target_counts(&st_amb, &target_hash, 0, 0, 1, 0);
    assert_eq!(st_amb.paused_targets, vec![target_hash.clone()]);
    assert!(!st_amb.auto_send_halted, "network ambiguity pauses target, not global terminal-write halt");
    assert_eq!(st_amb.last_error_kind.as_deref(), Some("report_outcome_ambiguous"));
    assert_eq!(status_from_file(&mgr), st_amb);
    eprintln!("[p02-e2e][timeout] durable ambiguous: record={} target_paused=true panel_requests={} last_error_kind={:?}", rec_id, panel.requests().len(), st_amb.last_error_kind);

    // Same target, new real traffic: local obligation is still recorded, but the quarantined target
    // is not sent to again.
    let (sent2, recv2) = traffic_round(&kernel, target.port, 2048, 2).await.expect("real traffic round 2");
    eprintln!("[p02-e2e][timeout] round2 client-observed payload request_bytes={} response_bytes={}", sent2, recv2);
    let (up2s, down2s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("timeout", "after round2 traffic", &up2s, &down2s);
    let up2 = observed(&up2s, "uplink");
    let down2 = observed(&down2s, "downlink");
    assert!(up2 > up1 && down2 > down1);
    let cycle2 = tokio::time::timeout(
        Duration::from_secs(10),
        mgr.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("paused target cycle must not block on network");
    assert_eq!(cycle2.sample.created.len(), 1);
    let pending2 = cycle2.sample.created[0].id.clone();
    assert_eq!((cycle2.sample.created[0].upload, cycle2.sample.created[0].download), (up2 - up1, down2 - down1));
    assert_eq!(cycle2.sample.created[0].state, RecordState::Pending);
    assert_eq!(cycle2.dispatch.skipped.as_deref(), Some("target_paused"));
    assert!(cycle2.dispatch.attempted_ids.is_empty() && cycle2.dispatch.acked_ids.is_empty() && cycle2.dispatch.ambiguous_ids.is_empty());
    assert_eq!(panel.requests().len(), 1, "no further automatic report for paused target");
    let st_after2 = mgr.status();
    assert_target_counts(&st_after2, &target_hash, 1, 0, 1, 0);
    assert_eq!(st_after2.paused_targets, vec![target_hash.clone()]);
    assert!(st_after2.records.iter().any(|r| r.id == rec_id && r.state == "ambiguous"));
    assert!(st_after2.records.iter().any(|r| r.id == pending2 && r.state == "pending"));
    let (up_still, down_still) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up_still, "uplink"), observed(&down_still, "downlink")), (up2, down2));
    drop(mgr);

    assert_eq!(ledger_event_kinds(&work), vec!["commit", "attempt_started", "ambiguous", "commit"]);
    assert_ledger_private(&work);
    let frames: Vec<Value> = ledger_text(&work).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(frames[1]["event"]["kind"], "attempt_started");
    assert_eq!(frames[2]["event"]["kind"], "ambiguous");
    assert_eq!(frames[1]["event"]["record_ids"][0], rec_id);
    assert_eq!(frames[2]["event"]["record_ids"][0], rec_id);
    assert_eq!(frames[3]["event"]["records"][0]["id"], pending2);
    eprintln!("[p02-e2e][timeout] raw ledger frames=commit,attempt_started,ambiguous,commit; acked_count=0");

    // Reopen same generation/real kernel: ambiguous stays ambiguous, target stays paused, new real
    // traffic still becomes local pending only, and the endpoint never sees another request.
    let reopened = manager(&work, "gen-ambiguous");
    let snap = reopened.snapshot();
    assert_eq!(snap.paused_targets, vec![target_hash.clone()]);
    assert!(snap.records.iter().any(|r| r.id == rec_id && r.state == RecordState::Ambiguous && r.attempts == 1));
    assert!(snap.records.iter().any(|r| r.id == pending2 && r.state == RecordState::Pending));
    let (sent3, recv3) = traffic_round(&kernel, target.port, 512, 3).await.expect("real traffic round 3");
    eprintln!("[p02-e2e][timeout] round3 client-observed payload request_bytes={} response_bytes={}", sent3, recv3);
    let (up3s, down3s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("timeout", "after round3 traffic", &up3s, &down3s);
    let up3 = observed(&up3s, "uplink");
    let down3 = observed(&down3s, "downlink");
    assert!(up3 > up2 && down3 > down2);
    let cycle3 = tokio::time::timeout(
        Duration::from_secs(10),
        reopened.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("reopened paused cycle timeout");
    assert_eq!(cycle3.sample.created.len(), 1);
    assert_eq!((cycle3.sample.created[0].upload, cycle3.sample.created[0].download), (up3 - up2, down3 - down2));
    assert_eq!(cycle3.sample.created[0].state, RecordState::Pending);
    assert_eq!(cycle3.dispatch.skipped.as_deref(), Some("target_paused"));
    assert!(cycle3.dispatch.attempted_ids.is_empty());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(panel.requests().len(), 1, "reopened manager automatically resent ambiguous/pending records");
    assert_eq!(panel.connection_count(), 1);
    let st_reopen = reopened.status();
    assert_target_counts(&st_reopen, &target_hash, 2, 0, 1, 0);
    assert_eq!(st_reopen.paused_targets, vec![target_hash.clone()]);
    assert_eq!(st_reopen.last_error_kind, None, "healthy sample clears only the transient last-error code; quarantine persists");
    drop(reopened);
    assert_eq!(count_kind(&work, "attempt_started"), 1);
    assert_eq!(count_kind(&work, "ambiguous"), 1);
    assert_eq!(count_kind(&work, "acked"), 0);
    assert_eq!(count_kind(&work, "commit"), 3);
    eprintln!("[p02-e2e][timeout] reopen same generation: ambiguous=1 pending=2 acked=0 panel_requests={} PASS", panel.requests().len());
    panel.stop();
    kernel.stop().await;
    target.stop();
}

// ---------------------------------------------------------------------------
// Scenario 2b: endpoint reads the complete report then drops the connection without an ACK. Same
// one-attempt / durable ambiguous / paused semantics as timeout (immediate transport failure).
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn real_xray_disconnect_after_receiving_report_is_single_attempt_ambiguous_not_retried() {
    let work = WorkDir::new("disconnect");
    let bin = verified_xray_bin(&work.path);
    let target = start_http_target().await;
    let user = test_user();
    let users = vec![user.clone()];
    let kernel = start_kernel(&bin, &work.path, "disconnect", &user).await;
    let user_tag = kernel.user_tag.clone();
    let mut panel = PanelServer::start(PanelMode::CloseAfterReceive).await;
    let api = sspanel_api(&panel, 1);
    let target_hash = panel_target(&panel, "SSpanel");
    let mgr = manager(&work, "gen-disconnect");
    let (sent, recv) = traffic_round(&kernel, target.port, 1024, 1).await.expect("real traffic");
    eprintln!("[p02-e2e][disconnect] client-observed payload request_bytes={} response_bytes={}", sent, recv);
    let (up_s, down_s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("disconnect", "after traffic", &up_s, &down_s);
    let up = observed(&up_s, "uplink");
    let down = observed(&down_s, "downlink");
    let cycle = tokio::time::timeout(
        Duration::from_secs(10),
        mgr.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("disconnect report should return promptly");
    assert!(cycle.sample.ledger_error.is_none());
    let id = cycle.sample.created[0].id.clone();
    assert_eq!((cycle.sample.created[0].upload, cycle.sample.created[0].download), (up, down));
    assert_eq!(cycle.dispatch.attempted_ids, vec![id.clone()]);
    assert_eq!(cycle.dispatch.ambiguous_ids, vec![id.clone()]);
    assert!(cycle.dispatch.acked_ids.is_empty() && cycle.dispatch.error.is_some());
    let req = panel.next_request(Duration::from_secs(2)).await;
    assert_eq!(req.reported(), vec![(user.uid, up, down)]);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(panel.requests().len(), 1, "closed-after-receive report must not be retried by transport");
    assert_eq!(panel.connection_count(), 1);
    let st = mgr.status();
    assert_target_counts(&st, &target_hash, 0, 0, 1, 0);
    assert_eq!(st.paused_targets, vec![target_hash.clone()]);
    assert_eq!(st.last_error_kind.as_deref(), Some("report_outcome_ambiguous"));
    let (up2, down2) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up2, "uplink"), observed(&down2, "downlink")), (up, down));
    drop(mgr);
    assert_eq!(ledger_event_kinds(&work), vec!["commit", "attempt_started", "ambiguous"]);
    assert_eq!(count_kind(&work, "acked"), 0);
    assert_ledger_private(&work);
    eprintln!("[p02-e2e][disconnect] durable ambiguous=1 acked=0 panel_requests=1 PASS");
    panel.stop();
    kernel.stop().await;
    target.stop();
}

// ---------------------------------------------------------------------------
// Scenario 3: new managed generation + genuinely new real Xray server process (new PID, zero
// in-memory stats). Old generation pending obligation stays untouched; new generation's first read
// is the full new cumulative (zero baseline), not offset by old pending/watermarks, and only new
// target obligations are reported.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn real_xray_new_generation_new_process_starts_from_zero_and_preserves_old_pending() {
    let work = WorkDir::new("newgen");
    let bin = verified_xray_bin(&work.path);
    let target = start_http_target().await;
    let user = test_user();
    let users = vec![user.clone()];
    let panel = PanelServer::start(PanelMode::Ack).await;
    let api = sspanel_api(&panel, 5);
    let old_target_hash = panel_target(&panel, "V2board");
    let new_target_hash = panel_target(&panel, "SSpanel");
    assert_ne!(old_target_hash, new_target_hash);

    // Old generation on real kernel process A. V2board is local-only in this slice: its obligation
    // is durably pending and never sent; the real counters still prove the kernel-side accounting.
    let kernel_old = start_kernel(&bin, &work.path, "old", &user).await;
    let old_pid = kernel_old.server.pid;
    let user_tag = kernel_old.user_tag.clone();
    let mgr_old = manager(&work, "gen-old");
    let (sent_old, recv_old) = traffic_round(&kernel_old, target.port, 512, 1).await.expect("old generation traffic");
    eprintln!("[p02-e2e][newgen] old kernel server_pid={:?} traffic payload request_bytes={} response_bytes={}", old_pid, sent_old, recv_old);
    let (up_old_s, down_old_s) = read_pair(&kernel_old.xray, &user_tag).await;
    log_read("newgen", "old generation real cumulative", &up_old_s, &down_old_s);
    let up_old = observed(&up_old_s, "uplink");
    let down_old = observed(&down_old_s, "downlink");
    assert!(up_old > 0 && down_old >= 512);
    let cycle_old = tokio::time::timeout(
        Duration::from_secs(15),
        mgr_old.collect_and_report(&kernel_old.xray, &api, &old_target_hash, "V2board", INBOUND_TAG, &users, false),
    )
    .await
    .expect("old generation cycle timeout");
    assert!(cycle_old.sample.ledger_error.is_none());
    assert_eq!(cycle_old.sample.created.len(), 1);
    let old_rec = cycle_old.sample.created[0].clone();
    assert_eq!(old_rec.generation, "gen-old");
    assert_eq!((old_rec.upload, old_rec.download), (up_old, down_old));
    assert_eq!(old_rec.state, RecordState::Pending);
    assert_eq!(cycle_old.dispatch.skipped.as_deref(), Some("local_only"));
    assert!(cycle_old.dispatch.attempted_ids.is_empty());
    assert_eq!(panel.requests().len(), 0, "local-only old target must not be sent");
    drop(mgr_old);
    assert_eq!(ledger_event_kinds(&work), vec!["commit"]);
    let raw_old = ledger_text(&work);
    assert!(raw_old.contains("\"generation\":\"gen-old\""));
    // Stop the old real kernel entirely; its in-memory StatsService counters vanish with the process.
    kernel_old.stop().await;

    // New real kernel process B (new PID), same ledger directory, new managed generation.
    let kernel_new = start_kernel(&bin, &work.path, "new", &user).await;
    let new_pid = kernel_new.server.pid;
    assert_ne!(old_pid, new_pid, "new generation must use a genuinely new real Xray process");
    let user_tag_new = kernel_new.user_tag.clone();
    assert_eq!(user_tag_new, user_tag);
    eprintln!("[p02-e2e][newgen] new kernel server_pid={:?} (old pid={:?})", new_pid, old_pid);
    let (before_up, before_down) = read_pair(&kernel_new.xray, &user_tag_new).await;
    log_read("newgen", "new process before any traffic", &before_up, &before_down);
    assert_eq!(observed(&before_up, "uplink"), 0, "new real process must have zero/absent counters");
    assert_eq!(observed(&before_down, "downlink"), 0);
    assert!(!matches!(before_up, StatRead::Value(v) if v > 0), "old cumulative must not leak into new process");
    let mgr_new = manager(&work, "gen-new");
    // No traffic on new kernel yet: new generation creates nothing and old pending is untouched.
    let zero_cycle = tokio::time::timeout(
        Duration::from_secs(15),
        mgr_new.collect_and_report(&kernel_new.xray, &api, &new_target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("new gen zero cycle timeout");
    assert!(zero_cycle.sample.created.is_empty());
    assert_eq!(zero_cycle.sample.committed_seq, None);
    assert_eq!(zero_cycle.dispatch.skipped.as_deref(), Some("no_pending"));
    assert_eq!(panel.requests().len(), 0, "old pending obligation must not be sent under the new target/generation");
    let snap_zero = mgr_new.snapshot();
    // S3 facade contract: a generation-bound manager sees only its own generation. Before new
    // traffic, gen-new has no records/watermarks; old gen-old facts remain durable and are checked
    // positively through gen-old's own facade after mgr_new is dropped below.
    assert!(snap_zero.records.is_empty(), "gen-new facade must not show old gen-old pending");
    assert!(snap_zero.watermarks.is_empty());
    assert!(snap_zero.frozen.is_empty());
    assert!(snap_zero.paused_targets.is_empty());

    // First new-generation real traffic: obligation is the full new cumulative from zero baseline.
    let (sent_new, recv_new) = traffic_round(&kernel_new, target.port, 4096, 2).await.expect("new generation traffic");
    eprintln!("[p02-e2e][newgen] new kernel traffic payload request_bytes={} response_bytes={}", sent_new, recv_new);
    let (up_new_s, down_new_s) = read_pair(&kernel_new.xray, &user_tag_new).await;
    log_read("newgen", "new generation real cumulative", &up_new_s, &down_new_s);
    let up_new = observed(&up_new_s, "uplink");
    let down_new = observed(&down_new_s, "downlink");
    assert!(up_new > 0 && down_new >= 4096);
    let cycle_new = tokio::time::timeout(
        Duration::from_secs(15),
        mgr_new.collect_and_report(&kernel_new.xray, &api, &new_target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("new generation cycle timeout");
    assert!(cycle_new.sample.ledger_error.is_none(), "{:?}", cycle_new.sample.ledger_error);
    assert_eq!(cycle_new.sample.created.len(), 1);
    let new_rec = cycle_new.sample.created[0].clone();
    assert_eq!(new_rec.generation, "gen-new");
    assert_eq!(
        (new_rec.upload, new_rec.download),
        (up_new, down_new),
        "first obligation of a new generation must be the full new cumulative, not delta against old generation"
    );
    // `sample.created` is the durable-pending snapshot taken before dispatch; the terminal snapshot
    // below asserts the same record id is acked after the one controlled panel request.
    assert_eq!(new_rec.state, RecordState::Pending);
    assert_eq!(cycle_new.sample.interval_deltas, vec![IntervalDelta { uid: user.uid, upload: up_new, download: down_new }]);
    assert_eq!(cycle_new.dispatch.acked_ids, vec![new_rec.id.clone()]);
    assert_eq!(panel.requests().len(), 1);
    let reported = panel.requests()[0].clone();
    assert_eq!(
        reported.reported(),
        vec![(user.uid, up_new, down_new)],
        "panel must receive only the new generation's full amount, never old pending or a blend"
    );
    let snap = mgr_new.snapshot();
    assert_eq!(snap.records.len(), 1, "gen-new facade exposes only the new generation record");
    let new_after = snap.records.iter().find(|r| r.id == new_rec.id).unwrap();
    assert_eq!(new_after.generation, "gen-new");
    assert_eq!(new_after.state, RecordState::Acked);
    assert_eq!(new_after.attempts, 1);
    assert_eq!((new_after.upload, new_after.download), (up_new, down_new));
    assert_eq!(snap.paused_targets, Vec::<String>::new());
    // Gen-new's own watermark namespace is full real cumulative; old namespace is not mixed in.
    assert_eq!(snap.watermarks.len(), 2);
    assert!(snap.watermarks.iter().filter(|w| w.generation == "gen-new").all(|w| w.target == new_target_hash));
    let new_marks: Vec<i64> = snap.watermarks.iter().filter(|w| w.generation == "gen-new").map(|w| w.value).collect();
    let mut new_sorted = new_marks.clone();
    new_sorted.sort_unstable();
    assert_eq!(new_sorted, vec![up_new.min(down_new), up_new.max(down_new)]);
    let st = mgr_new.status();
    assert_eq!(st.generation_current.as_deref(), Some("gen-new"));
    assert!(st.targets.iter().all(|t| t.target == new_target_hash), "gen-new status view must not include old target");
    assert!(st.records.iter().all(|r| r.generation == "gen-new"));
    assert!(st.watermarks.iter().all(|w| w.generation == "gen-new"));
    assert_target_counts(&st, &new_target_hash, 0, 0, 0, 1);
    assert_eq!(status_from_file(&mgr_new), st);
    eprintln!("[p02-e2e][newgen] old_pending preserved old_up={} old_down={} gen-old | new_full_acked up={} down={} gen-new | panel_requests={}", up_old, down_old, up_new, down_new, panel.requests().len());
    drop(mgr_new);
    // Positive old-generation evidence after releasing the exclusive lock: opening the old
    // generation's own manager re-reads the same real ledger and shows its original pending record
    // and watermarks untouched by gen-new's seal/ACK activity.
    {
        let old_facade = manager(&work, "gen-old");
        assert!(old_facade.ledger_error().is_none(), "{:?}", old_facade.ledger_error());
        let old_snap = old_facade.snapshot();
        assert_eq!(old_snap.records.len(), 1, "old gen-old pending must remain durable");
        let old_after = &old_snap.records[0];
        assert_eq!(old_after.id, old_rec.id);
        assert_eq!(old_after.generation, "gen-old");
        assert_eq!((old_after.upload, old_after.download), (up_old, down_old), "old pending original amount must remain untouched");
        assert_eq!(old_after.state, RecordState::Pending);
        assert_eq!(old_after.attempts, 0);
        assert!(old_after.batch_id.is_none());
        assert_eq!(old_snap.watermarks.len(), 2);
        assert!(old_snap.watermarks.iter().all(|w| w.generation == "gen-old" && w.target == old_target_hash));
        let mut old_sorted: Vec<i64> = old_snap.watermarks.iter().map(|w| w.value).collect();
        old_sorted.sort_unstable();
        assert_eq!(old_sorted, vec![up_old.min(down_old), up_old.max(down_old)], "old watermarks remain original cumulative");
        let old_status = old_facade.status();
        assert_eq!(old_status.generation_current.as_deref(), Some("gen-old"));
        assert_eq!(old_status.totals.pending, 1);
        assert_eq!(old_status.totals.acked, 0);
        assert_target_counts(&old_status, &old_target_hash, 1, 0, 0, 0);
        assert_eq!(status_from_file(&old_facade), old_status, "stopped old facade can still publish its own deterministic view");
        eprintln!("[p02-e2e][newgen] old facade reopened: pending id={} gen={} upload={} download={} attempts=0 old_watermarks={:?}", old_after.id, old_after.generation, old_after.upload, old_after.download, old_sorted);
    }
    assert_ledger_private(&work);
    assert_eq!(ledger_event_kinds(&work), vec!["commit", "commit", "attempt_started", "acked"]);
    let raw = ledger_text(&work);
    assert!(raw.contains("\"generation\":\"gen-old\"") && raw.contains("\"generation\":\"gen-new\""));
    let frames: Vec<Value> = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(frames[0]["event"]["records"][0]["generation"], "gen-old");
    assert_eq!(frames[0]["event"]["records"][0]["upload"], up_old);
    assert_eq!(frames[1]["event"]["records"][0]["generation"], "gen-new");
    assert_eq!(frames[1]["event"]["records"][0]["upload"], up_new);
    assert_eq!(frames[1]["event"]["records"][0]["download"], down_new);
    // Old record was never referenced by attempt/terminal events; only the new record was.
    for idx in [2usize, 3usize] {
        let ids = frames[idx]["event"]["record_ids"].as_array().unwrap();
        assert_eq!(ids, &vec![Value::String(new_rec.id.clone())]);
    }
    let (up_final, down_final) = read_pair(&kernel_new.xray, &user_tag_new).await;
    assert_eq!((observed(&up_final, "uplink"), observed(&down_final, "downlink")), (up_new, down_new));
    panel.stop();
    kernel_new.stop().await;
    target.stop();
    eprintln!("[p02-e2e][newgen] PASS");
}

// ---------------------------------------------------------------------------
// Scenario 4: disable_upload_traffic=true is stop-report-only. Real traffic advances durable
// watermarks (matching real read_stat) without records/obligations or panel requests. Reopen
// enabled on the same real counters backfills nothing; only later real increments become obligations.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn real_xray_disabled_upload_advances_watermarks_only_then_enabled_reports_only_new_increment() {
    let work = WorkDir::new("disabled");
    let bin = verified_xray_bin(&work.path);
    let target = start_http_target().await;
    let user = test_user();
    let users = vec![user.clone()];
    let kernel = start_kernel(&bin, &work.path, "disabled", &user).await;
    let user_tag = kernel.user_tag.clone();
    eprintln!("[p02-e2e][disabled] real xray pids server={:?} client={:?}", kernel.server.pid, kernel.client.pid);
    let panel = PanelServer::start(PanelMode::Ack).await;
    let api = sspanel_api(&panel, 5);
    let target_hash = panel_target(&panel, "SSpanel");
    let mgr = manager(&work, "gen-disabled");
    let (up0, down0) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up0, "uplink"), observed(&down0, "downlink")), (0, 0));
    let (sent1, recv1) = traffic_round(&kernel, target.port, 1024, 1).await.expect("disabled-period traffic");
    eprintln!("[p02-e2e][disabled] disabled-period client-observed payload request_bytes={} response_bytes={}", sent1, recv1);
    let (up1s, down1s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("disabled", "disabled-period real cumulative", &up1s, &down1s);
    let up1 = observed(&up1s, "uplink");
    let down1 = observed(&down1s, "downlink");
    assert!(up1 > 0 && down1 >= 1024);
    let disabled_cycle = tokio::time::timeout(
        Duration::from_secs(15),
        mgr.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, true),
    )
    .await
    .expect("disabled cycle timeout");
    assert!(disabled_cycle.sample.ledger_error.is_none(), "{:?}", disabled_cycle.sample.ledger_error);
    assert!(disabled_cycle.sample.created.is_empty(), "disabled upload must not create obligations/records");
    assert_eq!(disabled_cycle.sample.committed_seq, Some(1), "watermark-only frame must be durably committed");
    assert_eq!(disabled_cycle.sample.interval_deltas, vec![IntervalDelta { uid: user.uid, upload: up1, download: down1 }]);
    assert_eq!(disabled_cycle.dispatch.skipped.as_deref(), Some("upload_disabled"));
    assert!(disabled_cycle.dispatch.attempted_ids.is_empty() && disabled_cycle.dispatch.error.is_none());
    assert_eq!(panel.requests().len(), 0, "disabled upload must send zero panel reports");
    let st_disabled = mgr.status();
    assert!(st_disabled.records.is_empty() && st_disabled.totals == Default::default());
    assert!(st_disabled.reporting_disabled_known && st_disabled.reporting_disabled);
    assert!(!st_disabled.auto_send_halted && st_disabled.paused_targets.is_empty());
    assert_eq!(status_from_file(&mgr), st_disabled);
    let snap_disabled = mgr.snapshot();
    assert!(snap_disabled.records.is_empty());
    let mut marks_disabled: Vec<i64> = snap_disabled.watermarks.iter().map(|w| w.value).collect();
    marks_disabled.sort_unstable();
    assert_eq!(marks_disabled, vec![up1.min(down1), up1.max(down1)], "durable watermarks must equal real read_stat cumulative");
    assert!(snap_disabled.watermarks.iter().all(|w| w.generation == "gen-disabled"));
    eprintln!("[p02-e2e][disabled] disabled cycle: records=0 obligations=0 panel_requests=0 watermarks={:?} real_up={} real_down={}", marks_disabled, up1, down1);
    drop(mgr);
    assert_eq!(ledger_event_kinds(&work), vec!["commit"]);
    let raw_disabled = ledger_text(&work);
    assert!(!raw_disabled.contains("\"suppressed\"") && !raw_disabled.contains("reset"));
    let first_frame: Value = serde_json::from_str(raw_disabled.lines().next().unwrap()).unwrap();
    assert_eq!(first_frame["event"]["records"].as_array().unwrap().len(), 0, "disabled commit frame must have empty records");
    assert_eq!(first_frame["event"]["watermarks"].as_array().unwrap().len(), 2);

    // Reopen enabled (same generation, same real kernel counters): nothing is backfilled.
    let reopened = manager(&work, "gen-disabled");
    let no_backfill = tokio::time::timeout(
        Duration::from_secs(15),
        reopened.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("enabled no-backfill cycle timeout");
    assert!(no_backfill.sample.ledger_error.is_none());
    assert!(no_backfill.sample.created.is_empty(), "re-enable must not backfill disabled-period cumulative");
    assert_eq!(no_backfill.sample.committed_seq, None);
    assert_eq!(no_backfill.dispatch.skipped.as_deref(), Some("no_pending"));
    assert_eq!(panel.requests().len(), 0);
    assert_eq!(reopened.snapshot().records.len(), 0);
    let st_enabled = reopened.status();
    assert!(st_enabled.reporting_disabled_known && !st_enabled.reporting_disabled);

    // Only increments observed after re-enabling become obligations.
    let (sent2, recv2) = traffic_round(&kernel, target.port, 2048, 2).await.expect("post-enable traffic");
    eprintln!("[p02-e2e][disabled] post-enable client-observed payload request_bytes={} response_bytes={}", sent2, recv2);
    let (up2s, down2s) = read_pair(&kernel.xray, &user_tag).await;
    log_read("disabled", "post-enable real cumulative", &up2s, &down2s);
    let up2 = observed(&up2s, "uplink");
    let down2 = observed(&down2s, "downlink");
    assert!(up2 > up1 && down2 > down1);
    let enabled_cycle = tokio::time::timeout(
        Duration::from_secs(15),
        reopened.collect_and_report(&kernel.xray, &api, &target_hash, "SSpanel", INBOUND_TAG, &users, false),
    )
    .await
    .expect("enabled report cycle timeout");
    assert!(enabled_cycle.sample.ledger_error.is_none(), "{:?}", enabled_cycle.sample.ledger_error);
    assert_eq!(enabled_cycle.sample.created.len(), 1);
    let rec = enabled_cycle.sample.created[0].clone();
    assert_eq!(
        (rec.upload, rec.download),
        (up2 - up1, down2 - down1),
        "post-enable obligation must be only the new real increment, not the disabled-period cumulative"
    );
    assert_eq!(rec.generation, "gen-disabled");
    assert_eq!(enabled_cycle.sample.interval_deltas, vec![IntervalDelta { uid: user.uid, upload: up2 - up1, download: down2 - down1 }]);
    assert_eq!(enabled_cycle.dispatch.acked_ids, vec![rec.id.clone()]);
    assert_eq!(panel.requests().len(), 1);
    let req = panel.requests()[0].clone();
    assert_eq!(req.reported(), vec![(user.uid, up2 - up1, down2 - down1)]);
    let st_after = reopened.status();
    assert_target_counts(&st_after, &target_hash, 0, 0, 0, 1);
    assert!(st_after.reporting_disabled_known && !st_after.reporting_disabled);
    let snap_after = reopened.snapshot();
    assert_eq!(snap_after.records.len(), 1);
    assert_eq!(snap_after.records[0].state, RecordState::Acked);
    let mut marks_after: Vec<i64> = snap_after.watermarks.iter().map(|w| w.value).collect();
    marks_after.sort_unstable();
    assert_eq!(marks_after, vec![up2.min(down2), up2.max(down2)]);
    let (up_final, down_final) = read_pair(&kernel.xray, &user_tag).await;
    assert_eq!((observed(&up_final, "uplink"), observed(&down_final, "downlink")), (up2, down2));
    eprintln!("[p02-e2e][disabled] enabled cycle: reported_delta_up={} reported_delta_down={} disabled_period_up={} disabled_period_down={} panel_requests=1", up2 - up1, down2 - down1, up1, down1);
    drop(reopened);
    assert_ledger_private(&work);
    assert_eq!(ledger_event_kinds(&work), vec!["commit", "commit", "attempt_started", "acked"]);
    let raw = ledger_text(&work);
    let frames: Vec<Value> = raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(frames[0]["event"]["records"].as_array().unwrap().len(), 0, "frame 1 = disabled watermark-only");
    assert_eq!(frames[0]["event"]["watermarks"].as_array().unwrap().len(), 2);
    assert_eq!(frames[1]["event"]["records"][0]["upload"], up2 - up1);
    assert_eq!(frames[1]["event"]["records"][0]["download"], down2 - down1);
    assert_eq!(frames[2]["event"]["kind"], "attempt_started");
    assert_eq!(frames[3]["event"]["kind"], "acked");
    panel.stop();
    kernel.stop().await;
    target.stop();
    eprintln!("[p02-e2e][disabled] PASS");
}

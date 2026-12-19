#![cfg(feature = "test-utils")]
//! Real end-to-end coverage for Shadowsocks-Plugin forwarding through official Xray-core.
//!
//! These tests launch the generated `config.json` with a real official Xray-core binary, add a
//! real user over the HandlerService gRPC API, start a second real Xray-core process as a
//! Shadowsocks client, and push TCP payloads through SOCKS5 -> Shadowsocks -> dokodemo-door
//! (`port+1`) -> redirect outbound -> internal Shadowsocks inbound -> echo target.
//!
//! The binary is intentionally not bundled or downloaded by the test runner. Point
//! `XRAY_TEST_BIN` at the official v1.8.20 asset (`Xray-windows-64.zip` on Windows):
//!
//! ```text
//! XRAY_TEST_BIN=<tmp>\v1.8.20\extracted\xray.exe cargo test --features test-utils --test ss_plugin_e2e -- --ignored --nocapture --test-threads=1
//! ```
//!
//! These tests are ignored in ordinary runs because they need an external binary. When explicitly
//! selected with `--ignored`, a missing `XRAY_TEST_BIN` is a hard failure (never a passing skip).
//! If the test executable itself cannot create directories under the system temp dir (observed
//! with the sandboxed cargo target layout in this workspace), also point `CARGO_TARGET_DIR` at a
//! directory under the system temp dir; the tests themselves always use `std::env::temp_dir()`.
//!
//! Optional diagnostics: `XRAY_E2E_DUMP=1` prints the generated config, `XRAY_E2E_KEEP=1` keeps
//! the scratch work directories, `XRAY_E2E_LOGLEVEL=debug` raises both Xray processes' log level.

use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use xrayr::api::{NodeInfo, UserInfo};
use xrayr::config::{ControllerConfig, PanelConfig};
use xrayr::xray::config_gen::{build_config, dokodemo_tag, NodeSpec};
use xrayr::xray::user::{bind_kernel_aliases, build_users};
use xrayr::xray::XrayInstance;

const CIPHER: &str = "aes-256-gcm";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

fn required_xray_bin() -> PathBuf {
    match std::env::var_os("XRAY_TEST_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => panic!("XRAY_TEST_BIN must point to the fixed official Xray-core v1.8.20 binary"),
    }
}

/// Unique scratch directory under the system temp dir (never inside the repository).
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "xrayr-ssplugin-e2e-{}-{}-{}-{}",
            std::process::id(),
            label,
            nanos,
            seq
        ));
        if let Err(e) = std::fs::create_dir_all(&path) {
            panic!("create temp work dir {} failed: {e}", path.display());
        }
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::env::var_os("XRAY_E2E_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            eprintln!("XRAY_E2E_KEEP: kept work dir {}", self.path.display());
        }
    }
}

/// Holds ephemeral listeners for every port a test needs until all of them have been picked, so
/// node ports, `port+1` outer ports, the API port and SOCKS ports can never collide with each
/// other (a plain bind-then-drop helper hands out the same port again immediately).
#[derive(Default)]
struct PortReservation {
    listeners: Vec<StdTcpListener>,
}

impl PortReservation {
    fn new() -> Self {
        Self::default()
    }

    /// Reserve a pair of consecutive ports `(base, base + 1)` that are both free.
    fn pair(&mut self) -> (u16, u16) {
        loop {
            let first = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            let base = first.local_addr().unwrap().port();
            if base == u16::MAX {
                continue;
            }
            if let Ok(second) = StdTcpListener::bind(("127.0.0.1", base + 1)) {
                self.listeners.push(first);
                self.listeners.push(second);
                return (base, base + 1);
            }
        }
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

fn panel(work_dir: &Path, route_config: Option<&str>, outbound_config: Option<&str>) -> PanelConfig {
    let level = std::env::var("XRAY_E2E_LOGLEVEL").unwrap_or_else(|_| "warning".into());
    let mut yaml = format!("Log:\n  Level: {level}\n");
    if let Some(route) = route_config {
        yaml.push_str(&format!(
            "RouteConfigPath: {}\n",
            serde_json::to_string(route).unwrap()
        ));
    }
    if let Some(outbounds) = outbound_config {
        yaml.push_str(&format!(
            "OutboundConfigPath: {}\n",
            serde_json::to_string(outbounds).unwrap()
        ));
    }
    PanelConfig::from_yaml_str(&yaml, &work_dir.join("config.yml")).expect("parse test panel")
}

fn ss_plugin_node(port: u16) -> NodeInfo {
    NodeInfo {
        node_type: "Shadowsocks-Plugin".into(),
        port: u32::from(port),
        transport_protocol: "tcp".into(),
        cypher_method: CIPHER.into(),
        ..Default::default()
    }
}

fn ss_plugin_spec(port: u16) -> (NodeSpec, NodeInfo, String) {
    let node = ss_plugin_node(port);
    let controller = ControllerConfig::default();
    // Same naming convention as service::controller::node_tag.
    let tag = format!("Shadowsocks-Plugin_{}_{}", controller.listen_ip, port);
    (
        NodeSpec {
            tag: tag.clone(),
            node: node.clone(),
            controller,
            cert_files: None,
        },
        node,
        tag,
    )
}

async fn start_server(bin: &Path, work_dir: &Path, panel: &PanelConfig, specs: &[NodeSpec], api_port: u16) -> XrayInstance {
    let access_log = work_dir.join("access.log").to_string_lossy().into_owned();
    let cfg = build_config(panel, specs, api_port, &access_log).expect("build_config");
    if std::env::var_os("XRAY_E2E_DUMP").is_some() {
        eprintln!(
            "XRAY_E2E_DUMP generated config ({}):\n{}",
            work_dir.display(),
            serde_json::to_string_pretty(&cfg).unwrap()
        );
    }
    let mut instance = XrayInstance::new(bin.to_path_buf(), work_dir.to_path_buf(), api_port, access_log.clone())
        .expect("XrayInstance::new");
    instance
        .start(&cfg)
        .await
        .unwrap_or_else(|e| panic!("real xray failed to start with generated config: {e}"));
    instance
}

async fn add_ss_user(server: &XrayInstance, node: &NodeInfo, tag: &str, uid: i64, email: &str, password: &str) {
    let mut users = vec![UserInfo {
        uid,
        email: email.into(),
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        passwd: password.into(),
        method: CIPHER.into(),
        ..Default::default()
    }];
    // P1-15: test-only bound kernel alias; raw email/password remain in the interior account fields.
    bind_kernel_aliases(
        "SSpanel",
        41,
        "e2e-ss-plugin-9f2c7a1d5b8e3046c1a7f9d2e5b80314a6c9e2f7d1b5a803e6c9f2a7d1b5e803",
        &mut users,
    )
    .expect("bind SS plugin test alias");
    let built = build_users("SSpanel", node, &users, tag).expect("build_users");
    assert_eq!(built.len(), 1, "expected one Shadowsocks user for {tag}");
    let client = server.client();
    for user in built {
        let user_email = user.email.clone();
        client
            .add_user(tag, user)
            .await
            .unwrap_or_else(|e| panic!("real AddUser({user_email}) to {tag} failed: {e}"));
    }
}

/// Local TCP echo target. Records every payload it actually receives so the test can prove the
/// traffic reached the target rather than merely observing a successful SOCKS handshake.
struct EchoTarget {
    port: u16,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    task: JoinHandle<()>,
}

impl Drop for EchoTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_echo_target() -> EchoTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo target");
    let port = listener.local_addr().unwrap().port();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let sink = sink.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut all = Vec::new();
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            all.extend_from_slice(&buf[..n]);
                            // Record as soon as bytes are read: the client asserts on this before
                            // closing its streaming connection, so recording at EOF would race.
                            sink.lock().unwrap().push(all.clone());
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    EchoTarget { port, received, task }
}

fn shadowsocks_client_config(socks_port: u16, outer_port: u16, password: &str) -> Value {
    let level = std::env::var("XRAY_E2E_LOGLEVEL").unwrap_or_else(|_| "warning".into());
    json!({
        "log": { "loglevel": level },
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false }
        }],
        "outbounds": [{
            "tag": "ss-out",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": outer_port,
                    "method": CIPHER,
                    "password": password
                }]
            }
        }]
    })
}

/// Real official Xray-core client process: SOCKS5 in -> Shadowsocks out directly to `outer_port`.
struct XrayClientProcess {
    child: Child,
}

impl XrayClientProcess {
    async fn start(bin: &Path, work_dir: &Path, name: &str, config: &Value) -> Result<Self, String> {
        let path = work_dir.join(name);
        std::fs::write(&path, serde_json::to_string_pretty(config).unwrap()).map_err(|e| e.to_string())?;
        let child = Command::new(bin)
            .arg("run")
            .arg("-c")
            .arg(&path)
            .env("XRAY_LOCATION_ASSET", work_dir)
            .env("XRAY_LOCATION_CONFIG", work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn client xray failed: {e}"))?;
        Ok(Self { child })
    }

    async fn wait_tcp_ready(&mut self, port: u16, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(format!("client xray exited early: {status}"));
            }
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("client xray SOCKS port {port} did not become ready"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

/// Minimal SOCKS5 (no-auth, CONNECT) client that then sends `payload` and reads the echo.
async fn socks5_echo_roundtrip(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let exchange = async {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .map_err(|e| format!("connect socks: {e}"))?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.map_err(|e| format!("socks greeting: {e}"))?;
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| format!("socks greeting reply: {e}"))?;
        if greeting != [0x05, 0x00] {
            return Err(format!("unexpected SOCKS5 greeting reply: {greeting:?}"));
        }
        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&request).await.map_err(|e| format!("socks CONNECT: {e}"))?;
        let mut reply = [0u8; 4];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|e| format!("socks CONNECT reply: {e}"))?;
        if reply[0] != 0x05 || reply[1] != 0x00 {
            return Err(format!("SOCKS5 CONNECT rejected: {reply:?}"));
        }
        let addr_len = match reply[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.map_err(|e| format!("socks bound length: {e}"))?;
                usize::from(len[0])
            }
            other => return Err(format!("SOCKS5 CONNECT bad ATYP {other}")),
        };
        let mut skip = vec![0u8; addr_len + 2];
        stream.read_exact(&mut skip).await.map_err(|e| format!("socks bound address: {e}"))?;

        stream.write_all(payload).await.map_err(|e| format!("write payload: {e}"))?;
        let mut echoed = vec![0u8; payload.len()];
        stream
            .read_exact(&mut echoed)
            .await
            .map_err(|e| format!("read echo: {e}"))?;
        Ok::<Vec<u8>, String>(echoed)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| format!("timed out after {timeout:?} waiting for end-to-end echo"))?
}

fn assert_target_received(target: &EchoTarget, payload: &[u8]) {
    let seen = target.received.lock().unwrap().clone();
    assert!(
        seen.iter().any(|chunk| chunk.as_slice() == payload),
        "echo target never received the exact payload; received={seen:?}"
    );
}

// ---------------------------------------------------------------------------
// 1. Single SS-Plugin node, no user route.json: outer port+1 -> redirect -> inner SS -> target.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn ss_plugin_single_node_forwards_via_redirect_outbound() {
    let bin = required_xray_bin();
    let dir = TempDir::new("single");
    let mut ports = PortReservation::new();
    let (base, outer) = ports.pair();
    let api_port = ports.single();
    let socks_port = ports.single();
    ports.release();
    let (spec, node, tag) = ss_plugin_spec(base);
    let panel_cfg = panel(&dir.path, None, None);
    let mut server = start_server(&bin, &dir.path, &panel_cfg, &[spec], api_port).await;
    assert_eq!(outer, base + 1);
    assert_eq!(dokodemo_tag(&tag), format!("dokodemo-door_{tag}+1"));
    add_ss_user(&server, &node, &tag, 1001, "single@example.com", "single-node-password").await;

    let target = spawn_echo_target().await;
    let client_cfg = shadowsocks_client_config(socks_port, outer, "single-node-password");
    let mut client = XrayClientProcess::start(&bin, &dir.path, "client-single.json", &client_cfg)
        .await
        .expect("start real xray client");
    client.wait_tcp_ready(socks_port, IO_TIMEOUT).await.expect("client SOCKS readiness");

    let payload = b"XRAYR-SSPLUGIN-SINGLE-NODE-PING-20261218";
    let echoed = socks5_echo_roundtrip(socks_port, target.port, payload, IO_TIMEOUT)
        .await
        .unwrap_or_else(|e| panic!("single-node SS-Plugin end-to-end failed: {e}"));
    assert_eq!(echoed.as_slice(), payload, "echoed bytes differ");
    assert_target_received(&target, payload);

    client.stop().await;
    server.stop().await;
}

// ---------------------------------------------------------------------------
// 2. User route.json with a catch-all rule: the generated dtag -> dtag rule must run first so
//    the catch-all cannot steal the outer dokodemo traffic away from the redirect outbound.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn ss_plugin_forced_route_precedes_user_catch_all() {
    let bin = required_xray_bin();
    let dir = TempDir::new("catchall");
    let mut ports = PortReservation::new();
    let (base, outer) = ports.pair();
    let api_port = ports.single();
    let socks_port = ports.single();
    ports.release();
    let (spec, node, tag) = ss_plugin_spec(base);

    // A user catch-all that sends every TCP/UDP flow to a plain freedom outbound. If it captured
    // the outer dokodemo inbound, the dial would target v1.mux.cool instead of the local SS port.
    let outbound_path = dir.path.join("custom_outbound.json");
    std::fs::write(
        &outbound_path,
        serde_json::to_string_pretty(&json!([
            { "tag": "user-direct", "protocol": "freedom", "settings": { "domainStrategy": "AsIs" } }
        ]))
        .unwrap(),
    )
    .expect("write custom outbound json");
    let route_path = dir.path.join("route.json");
    std::fs::write(
        &route_path,
        serde_json::to_string_pretty(&json!({
            "domainStrategy": "AsIs",
            "rules": [
                { "type": "field", "network": "tcp,udp", "outboundTag": "user-direct" }
            ]
        }))
        .unwrap(),
    )
    .expect("write route json");

    let panel_cfg = panel(
        &dir.path,
        Some(route_path.to_str().unwrap()),
        Some(outbound_path.to_str().unwrap()),
    );
    let mut server = start_server(&bin, &dir.path, &panel_cfg, &[spec], api_port).await;
    add_ss_user(&server, &node, &tag, 2001, "catchall@example.com", "catch-all-password").await;

    let target = spawn_echo_target().await;
    let client_cfg = shadowsocks_client_config(socks_port, outer, "catch-all-password");
    let mut client = XrayClientProcess::start(&bin, &dir.path, "client-catchall.json", &client_cfg)
        .await
        .expect("start real xray client");
    client.wait_tcp_ready(socks_port, IO_TIMEOUT).await.expect("client SOCKS readiness");

    let payload = b"XRAYR-SSPLUGIN-USER-CATCHALL-MUST-NOT-HIJACK";
    let echoed = socks5_echo_roundtrip(socks_port, target.port, payload, IO_TIMEOUT)
        .await
        .unwrap_or_else(|e| panic!("catch-all order SS-Plugin end-to-end failed: {e}"));
    assert_eq!(echoed.as_slice(), payload, "echoed bytes differ");
    assert_target_received(&target, payload);

    client.stop().await;
    server.stop().await;
}

// ---------------------------------------------------------------------------
// 3. Two SS-Plugin nodes in one config: each outer dokodemo inbound must reach its own internal
//    SS inbound, and users are only registered on their own node's inbound tag.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official Xray-core v1.8.20 via XRAY_TEST_BIN; run with --ignored"]
async fn ss_plugin_multi_node_each_outer_port_reaches_its_own_inner_inbound() {
    let bin = required_xray_bin();
    let dir = TempDir::new("multinode");
    let mut ports = PortReservation::new();
    let (base_a, outer_a) = ports.pair();
    let (base_b, outer_b) = ports.pair();
    let api_port = ports.single();
    let socks_a = ports.single();
    let socks_b = ports.single();
    let socks_cross = ports.single();
    ports.release();
    let (spec_a, node_a, tag_a) = ss_plugin_spec(base_a);
    let (spec_b, node_b, tag_b) = ss_plugin_spec(base_b);
    let panel_cfg = panel(&dir.path, None, None);
    let mut server = start_server(&bin, &dir.path, &panel_cfg, &[spec_a, spec_b], api_port).await;
    add_ss_user(&server, &node_a, &tag_a, 3001, "node-a@example.com", "only-node-a-password").await;
    add_ss_user(&server, &node_b, &tag_b, 3002, "node-b@example.com", "only-node-b-password").await;

    let target = spawn_echo_target().await;

    // Node A: its own outer port with its own registered user.
    let cfg_a = shadowsocks_client_config(socks_a, outer_a, "only-node-a-password");
    let mut client_a = XrayClientProcess::start(&bin, &dir.path, "client-node-a.json", &cfg_a)
        .await
        .expect("start client A");
    client_a.wait_tcp_ready(socks_a, IO_TIMEOUT).await.expect("client A SOCKS readiness");
    let payload_a = b"XRAYR-SSPLUGIN-MULTINODE-NODE-A-PAYLOAD";
    let echoed_a = socks5_echo_roundtrip(socks_a, target.port, payload_a, IO_TIMEOUT)
        .await
        .unwrap_or_else(|e| panic!("node A end-to-end failed: {e}"));
    assert_eq!(echoed_a.as_slice(), payload_a);
    assert_target_received(&target, payload_a);

    // Node B: its own outer port and its own user. This only works if dtag_B redirects to the
    // internal inbound of node B (where that user was added), not to node A's SS port.
    let cfg_b = shadowsocks_client_config(socks_b, outer_b, "only-node-b-password");
    let mut client_b = XrayClientProcess::start(&bin, &dir.path, "client-node-b.json", &cfg_b)
        .await
        .expect("start client B");
    client_b.wait_tcp_ready(socks_b, IO_TIMEOUT).await.expect("client B SOCKS readiness");
    let payload_b = b"XRAYR-SSPLUGIN-MULTINODE-NODE-B-PAYLOAD";
    let echoed_b = socks5_echo_roundtrip(socks_b, target.port, payload_b, IO_TIMEOUT)
        .await
        .unwrap_or_else(|e| panic!("node B end-to-end failed: {e}"));
    assert_eq!(echoed_b.as_slice(), payload_b);
    assert_target_received(&target, payload_b);

    // Cross-check: node A's user is not registered on node B's internal SS inbound, so using
    // node A's credentials against node B's outer port must not deliver the payload.
    let cfg_cross = shadowsocks_client_config(socks_cross, outer_b, "only-node-a-password");
    let mut client_cross = XrayClientProcess::start(&bin, &dir.path, "client-cross.json", &cfg_cross)
        .await
        .expect("start cross client");
    client_cross.wait_tcp_ready(socks_cross, IO_TIMEOUT).await.expect("cross client SOCKS readiness");
    let payload_cross = b"XRAYR-SSPLUGIN-MULTINODE-WRONG-USER-MUST-FAIL";
    let cross_result = socks5_echo_roundtrip(socks_cross, target.port, payload_cross, Duration::from_secs(4)).await;
    assert!(
        cross_result.as_deref() != Ok(payload_cross.as_slice()),
        "node A credentials unexpectedly worked through node B outer port: {cross_result:?}"
    );
    let seen = target.received.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|chunk| chunk.as_slice() == payload_cross.as_slice()),
        "wrong-user payload reached the echo target"
    );

    client_cross.stop().await;
    client_a.stop().await;
    client_b.stop().await;
    server.stop().await;
}

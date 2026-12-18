#![cfg(feature = "test-utils")]
//! P0-2 slice 2: real CLI subprocess tests for the read-only `xrayr traffic-status` export.
//! Loopback/local files only; no real panel or public network is used.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use xrayr::api::{Api, ApiError, ApiResult, ClientInfo, DetectResult, NodeInfo, NodeStatus, OnlineUser, UserInfo, UserTraffic};
use xrayr::service::traffic::*;
use xrayr::xray::grpc::StatRead;

const GEN_LIVE: &str = "gen-cli-live-fixture";
const HOST_A: &str = "https://SENTINEL_USER:SENTINEL_PASS@panel-a.example.test:8443/base?token=SENTINEL_QUERY#frag";
const HOST_B: &str = "http://10.0.0.5:8080?token=SENTINEL_B_TOKEN";
const HOST_C: &str = "https://panel-c.example.test:9443";
const HOST_D: &str = "https://panel-d.example.test";
const API_KEY_SENTINEL: &str = "SENTINEL_APIKEY_DO_NOT_LEAK";
const EMAIL_ONE: &str = "SENTINEL_EMAIL_ONE@example.test";
const EMAIL_TWO: &str = "SENTINEL_EMAIL_TWO@example.test";
const EMAIL_THREE: &str = "SENTINEL_EMAIL_THREE@example.test";
const EMAIL_FOUR: &str = "SENTINEL_EMAIL_FOUR@example.test";
const BAD_API_ERROR: &str = "RAW_SECRET_REQWEST_ERROR https://alice:RAW_SECRET_PASS@internal.example?token=RAW_SECRET_TOKEN";

fn sentinels() -> Vec<&'static str> {
    vec![
        "SENTINEL_USER",
        "SENTINEL_PASS",
        "SENTINEL_QUERY",
        "SENTINEL_APIKEY",
        "SENTINEL_EMAIL",
        "SENTINEL_COUNTER_TAG",
        "SENTINEL_B_TOKEN",
        "panel-a.example.test",
        "10.0.0.5",
        "RAW_SECRET",
        "internal.example",
        "alice:",
        "user>>>",
        "could not be persisted",
    ]
}

fn assert_no_secrets(label: &str, text: &str) {
    for needle in sentinels() {
        assert!(!text.contains(needle), "{label} leaked forbidden {:?}:\n{}", needle, text);
    }
    assert!(!text.contains(EMAIL_ONE) && !text.contains(EMAIL_TWO) && !text.contains(EMAIL_THREE) && !text.contains(EMAIL_FOUR));
    assert!(!text.contains('@'), "{label} leaked an e-mail-like raw identity:\n{}", text);
}

#[derive(Clone, Debug)]
enum FakeMode {
    Ok,
    Err(String),
}

struct FakeApi {
    calls: AtomicUsize,
    mode: Mutex<FakeMode>,
}

impl FakeApi {
    fn ok() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            mode: Mutex::new(FakeMode::Ok),
        })
    }
    fn failing(message: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            mode: Mutex::new(FakeMode::Err(message.to_string())),
        })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Api for FakeApi {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> {
        Err(ApiError::other("fake api"))
    }
    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
        Err(ApiError::other("fake api"))
    }
    async fn report_node_status(&self, _status: &NodeStatus) -> ApiResult<()> {
        Ok(())
    }
    async fn report_node_online_users(&self, _online: &[OnlineUser]) -> ApiResult<()> {
        Ok(())
    }
    async fn report_user_traffic(&self, _traffic: &[UserTraffic]) -> ApiResult<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode.lock().unwrap().clone() {
            FakeMode::Ok => Ok(()),
            FakeMode::Err(message) => Err(ApiError::other(message)),
        }
    }
    fn describe(&self) -> ClientInfo {
        ClientInfo::default()
    }
    async fn get_node_rule(&self) -> ApiResult<Vec<xrayr::api::DetectRule>> {
        Ok(Vec::new())
    }
    async fn report_illegal(&self, _results: &[DetectResult]) -> ApiResult<()> {
        Ok(())
    }
    fn debug(&self) {}
}

fn ui(uid: i64, email: &str) -> UserInfo {
    UserInfo {
        uid,
        email: email.to_string(),
        ..Default::default()
    }
}

fn sample_user(uid: i64, user_tag: &str, up: i64, down: i64) -> SampledUser {
    SampledUser {
        uid,
        user_tag: user_tag.to_string(),
        up: StatRead::Value(up),
        down: StatRead::Value(down),
    }
}

fn label(panel_type: &str, node_id: i64, node_type: &str, tag: &str) -> TrafficTargetLabel {
    TrafficTargetLabel {
        panel_type: panel_type.to_string(),
        node_id,
        node_type: node_type.to_string(),
        config_tag: Some(tag.to_string()),
    }
}

fn targets() -> [String; 4] {
    [
        target_key("SSpanel", HOST_A, 41),
        target_key("PMpanel", HOST_B, 42),
        target_key("Proxypanel", HOST_C, 43),
        target_key("V2board", HOST_D, 44),
    ]
}

fn config_yaml() -> String {
    format!(
        "Log:\n  Level: warning\nNodes:\n  - PanelType: \"SSpanel\"\n    ApiConfig:\n      ApiHost: '{host}'\n      ApiKey: '{key}'\n      NodeID: 41\n      NodeType: V2ray\n      Timeout: 3\n    ControllerConfig:\n      ListenIP: 127.0.0.1\n      SendIP: 127.0.0.1\n      UpdatePeriodic: 5\n",
        host = HOST_A,
        key = API_KEY_SENTINEL
    )
}

fn test_dir(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let leaf = format!("xrayr-traffic-status-cli-{}-{}-{}", name, std::process::id(), id);
    let preferred = std::env::var_os("XRAYR_TRAFFIC_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let mut candidates = vec![preferred.join(&leaf)];
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("traffic-status-cli-tmp").join(&leaf));
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(target_dir).join("traffic-status-cli-tmp").join(&leaf));
    }
    let mut errors = Vec::new();
    for dir in candidates {
        let _ = std::fs::remove_dir_all(&dir);
        match std::fs::create_dir_all(&dir) {
            Ok(()) => return dir,
            Err(e) => errors.push(format!("{}: {}", dir.display(), e)),
        }
    }
    panic!("could not create CLI test dir: {}", errors.join("; "));
}

/// Live-state fixture process: owns the real TrafficManager/lock and fills every exported state:
/// acked, pending, ambiguous+quarantine, in-memory halted after ACK-terminal write failure, frozen
/// anomaly, durable watermarks, safe label mapping and a raw panel error containing sentinels.
/// It never touches the network; FakeApi is in-process. Parent drives it over stdin/stdout markers.
#[test]
#[ignore = "helper process spawned by traffic_status_cli tests"]
fn p02_status_live_holder_helper() {
    let Some(dir) = std::env::var_os("XRAYR_STATUS_HELPER_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let [ta, tb, tc, td] = targets();
    let mgr = Arc::new(TrafficManager::open_with_generation(&dir, GEN_LIVE.to_string()));
    assert!(mgr.ledger_error().is_none(), "{:?}", mgr.ledger_error());
    mgr.register_target_label(&ta, label("SSpanel", 41, "V2ray", "safe-inbound-A"));
    mgr.register_target_label(&tb, label("PMpanel", 42, "Trojan", "safe-inbound-B"));
    mgr.register_target_label(&tc, label("Proxypanel", 43, "V2ray", "safe-inbound-C"));
    mgr.register_target_label(&td, label("V2board", 44, "V2ray", "safe-inbound-D"));
    let fake_ok = FakeApi::ok();
    let api_ok: Arc<dyn Api> = fake_ok.clone();
    let bad = FakeApi::failing(BAD_API_ERROR);
    let api_bad: Arc<dyn Api> = bad.clone();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // D: non-whitelisted/local-only => durable pending, never sent.
    let tag_d = "SENTINEL_COUNTER_TAG_D|SENTINEL_EMAIL_FOUR@example.test|4";
    assert_eq!(mgr.sample(&td, &[sample_user(4, tag_d, 9, 10)], false).created.len(), 1);
    let d = rt.block_on(mgr.dispatch_pending(&api_ok, &td, "V2board", &[ui(4, EMAIL_FOUR)], false));
    assert_eq!(d.skipped.as_deref(), Some("local_only"));

    // A: one acknowledged record, then an anomaly sample leaving a pending obligation + frozen up.
    let tag_a1 = "SENTINEL_COUNTER_TAG_A1|SENTINEL_EMAIL_ONE@example.test|1";
    assert_eq!(mgr.sample(&ta, &[sample_user(1, tag_a1, 100, 200)], false).created.len(), 1);
    let a = rt.block_on(mgr.dispatch_pending(&api_ok, &ta, "SSpanel", &[ui(1, EMAIL_ONE)], false));
    assert_eq!(a.acked_ids.len(), 1);
    let tag_a2 = "SENTINEL_COUNTER_TAG_A2|SENTINEL_EMAIL_TWO@example.test|2";
    assert_eq!(mgr.sample(&ta, &[sample_user(2, tag_a2, -5, 10)], false).created.len(), 1);

    // B: panel error after possible send => persisted ambiguous + target quarantine.
    let tag_b1 = "SENTINEL_COUNTER_TAG_B1|SENTINEL_EMAIL_THREE@example.test|1";
    assert_eq!(mgr.sample(&tb, &[sample_user(1, tag_b1, 300, 400)], false).created.len(), 1);
    let b = rt.block_on(mgr.dispatch_pending(&api_bad, &tb, "PMpanel", &[ui(1, EMAIL_THREE)], false));
    assert_eq!(b.ambiguous_ids.len(), 1);

    // C: panel ACK received but the durable acked frame cannot be written => in-memory ambiguous,
    // quarantined target and global auto-send halt.
    let tag_c1 = "SENTINEL_COUNTER_TAG_C1|SENTINEL_EMAIL_FOUR@example.test|9";
    assert_eq!(mgr.sample(&tc, &[sample_user(9, tag_c1, 7, 8)], false).created.len(), 1);
    assert!(mgr.test_inject_next_append_failure(TestEventTag::Acked, TestFailure::SyncFailure));
    let c = rt.block_on(mgr.dispatch_pending(&api_ok, &tc, "Proxypanel", &[ui(9, EMAIL_FOUR)], false));
    assert_eq!(c.ambiguous_ids.len(), 1);
    assert_eq!(fake_ok.calls(), 2);
    assert_eq!(bad.calls(), 1);
    let snap = mgr.snapshot();
    assert_eq!(snap.records.len(), 5);
    assert_eq!(snap.watermarks.len(), 9);
    assert_eq!(snap.frozen.len(), 1);
    println!(
        "STATUS_HOLDER_READY api_ok={} api_bad={} records={} watermarks={} frozen={} paused={}",
        fake_ok.calls(),
        bad.calls(),
        snap.records.len(),
        snap.watermarks.len(),
        snap.frozen.len(),
        snap.paused_targets.len()
    );
    std::io::stdout().lock().flush().unwrap();

    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        match line.trim() {
            "state" => {
                let snap = mgr.snapshot();
                println!(
                    "STATUS_HOLDER_STATE api_ok={} api_bad={} records={} watermarks={} frozen={} paused={}",
                    fake_ok.calls(),
                    bad.calls(),
                    snap.records.len(),
                    snap.watermarks.len(),
                    snap.frozen.len(),
                    snap.paused_targets.len()
                );
                std::io::stdout().lock().flush().unwrap();
            }
            "exit" => {
                // Normal stop: just drop the owner. No special non-atomic final status write.
                drop(mgr);
                println!("STATUS_HOLDER_EXITED");
                std::io::stdout().lock().flush().unwrap();
                return;
            }
            _ => {}
        }
    }
    drop(mgr);
}

fn spawn_holder(dir: &Path) -> (Child, BufReader<ChildStdout>) {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--exact", "p02_status_live_holder_helper", "--ignored", "--nocapture"])
        .env("XRAYR_STATUS_HELPER_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn status holder helper");
    let stdout = BufReader::new(child.stdout.take().unwrap());
    (child, stdout)
}

fn read_marker(reader: &mut BufReader<ChildStdout>, marker: &str) -> String {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read helper stdout");
        if n == 0 {
            panic!("helper stdout closed before marker {}", marker);
        }
        let trimmed = line.trim();
        if trimmed.starts_with(marker) {
            return trimmed.to_string();
        }
    }
}

fn send_cmd(child: &mut Child, cmd: &str) {
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(format!("{}\n", cmd).as_bytes()).unwrap();
    stdin.flush().unwrap();
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xrayr"))
        .args(args)
        .output()
        .expect("run xrayr CLI")
}

fn parse_status(out: &std::process::Output) -> TrafficStatus {
    assert!(out.status.success(), "CLI failed: status={:?}\nstderr={}", out.status, String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty(), "success stdout must not be mixed with stderr: {:?}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.ends_with(b"\n"), "stdout must end with newline");
    let text = std::str::from_utf8(&out.stdout).unwrap();
    assert!(text.starts_with("{\n  \"schema\": \"xrayr-traffic-status-v1\""), "not deterministic pretty JSON:\n{}", text);
    serde_json::from_str::<TrafficStatus>(text).expect("stdout is exactly the typed schema")
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
    names.sort();
    names
}

#[test]
fn traffic_status_live_default_readonly_offline_busy_and_stopped_offline_export() {
    let dir = test_dir("live-and-stopped");
    let config = dir.join("config.yml");
    std::fs::write(&config, config_yaml()).unwrap();
    let ledger = dir.join(TRAFFIC_LEDGER_FILE);
    let status_file = dir.join(TRAFFIC_STATUS_FILE);
    let [ta, tb, tc, td] = targets();

    let (mut helper, mut stdout) = spawn_holder(&dir);
    let ready = read_marker(&mut stdout, "STATUS_HOLDER_READY ");
    assert!(ready.contains("api_ok=2 api_bad=1 records=5 watermarks=9 frozen=1 paused=2"), "{}", ready);
    let status_raw = std::fs::read(&status_file).unwrap();
    let status_text = String::from_utf8(status_raw.clone()).unwrap();
    assert_no_secrets("live derived status file", &status_text);
    let ledger_meta_before = std::fs::metadata(&ledger).unwrap();
    let ledger_len_before = ledger_meta_before.len();
    let ledger_mtime_before = ledger_meta_before.modified().unwrap();

    // Default while a live manager holds the lock: validates live snapshot, repeated stdout identical.
    let out1 = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let out2 = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let live = parse_status(&out1);
    assert_eq!(out1.stdout, out2.stdout, "repeated live export must be byte-identical");
    assert_eq!(out1.stdout, status_raw, "live export should be the deterministic derived snapshot");
    assert_no_secrets("live CLI stdout", std::str::from_utf8(&out1.stdout).unwrap());
    assert_eq!(live.schema, TRAFFIC_STATUS_SCHEMA);
    assert_eq!(live.source, "live_manager_snapshot");
    assert_eq!(live.generation_current.as_deref(), Some(GEN_LIVE));
    assert_eq!(live.totals.pending, 2);
    assert_eq!(live.totals.in_flight, 0);
    assert_eq!(live.totals.ambiguous, 2);
    assert_eq!(live.totals.acked, 1);
    assert_eq!(live.records.len(), 5);
    assert_eq!(live.watermarks.len(), 9);
    assert_eq!(live.frozen.len(), 1);
    assert_eq!(live.frozen[0].target, ta);
    assert_eq!(live.frozen[0].reason_code, "counter_negative");
    assert_eq!(live.paused_targets.len(), 2);
    assert!(live.paused_targets.contains(&tb) && live.paused_targets.contains(&tc));
    assert!(live.auto_send_halted && live.halt_reason_kind.as_deref() == Some("terminal_state_persist_failed"));
    assert_eq!(live.last_error_kind.as_deref(), Some("terminal_state_persist_failed"));
    assert!(live.live_only_fields_available && live.ledger_present && live.ledger_healthy);
    assert!(live.ledger_error_kind.is_none());
    assert!(live.reporting_disabled_known && !live.reporting_disabled);
    let target = |id: &str| live.targets.iter().find(|t| t.target == id).unwrap_or_else(|| panic!("target {} missing", id));
    let a = target(&ta);
    assert!(a.labels_known && a.auto_send_allowed && a.panel_type.as_deref() == Some("SSpanel") && a.node_id == Some(41));
    assert_eq!(a.node_type.as_deref(), Some("V2ray"));
    assert_eq!(a.config_tag.as_deref(), Some("safe-inbound-A"));
    assert_eq!((a.counts.acked, a.counts.pending, a.counts.ambiguous, a.counts.in_flight), (1, 1, 0, 0));
    let b = target(&tb);
    assert!(b.labels_known && b.auto_send_allowed && b.paused && b.quarantined && b.panel_type.as_deref() == Some("PMpanel"));
    assert_eq!(b.counts.ambiguous, 1);
    let c = target(&tc);
    assert!(c.auto_send_allowed && c.paused && c.quarantined && c.panel_type.as_deref() == Some("Proxypanel"));
    assert_eq!(c.counts.ambiguous, 1);
    let d = target(&td);
    assert!(d.labels_known && !d.auto_send_allowed && !d.paused && d.panel_type.as_deref() == Some("V2board"));
    assert_eq!(d.counts.pending, 1);
    // C's terminal acked frame was rolled back; live status still shows its effective ambiguous state.
    let c_record = live.records.iter().find(|r| r.target == tc).unwrap();
    assert_eq!((c_record.state.as_str(), c_record.attempts), ("ambiguous", 1));
    // Exported record/watermark identifiers never contain raw counter names.
    assert!(live.records.iter().all(|r| !r.id.contains("SENTINEL") && !r.target.contains("SENTINEL")));
    assert!(live.watermarks.iter().all(|w| w.counter_hash.len() == 64 && !w.counter_hash.contains("SENTINEL")));

    // Read-only default export did not change derived status, ledger metadata or helper state/API calls.
    assert_eq!(std::fs::read(&status_file).unwrap(), status_raw);
    let ledger_meta_after = std::fs::metadata(&ledger).unwrap();
    assert_eq!(ledger_meta_after.len(), ledger_len_before);
    assert_eq!(ledger_meta_after.modified().unwrap(), ledger_mtime_before);
    assert_eq!(dir_names(&dir), vec!["config.yml", "traffic-ledger.jsonl", "traffic-status.json"]);
    send_cmd(&mut helper, "state");
    let state_before = read_marker(&mut stdout, "STATUS_HOLDER_STATE ");
    assert!(state_before.contains("api_ok=2 api_bad=1 records=5 watermarks=9 frozen=1 paused=2"), "{}", state_before);

    // --offline while running: must fail at the lock, stdout empty, no file modified.
    let busy = cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]);
    assert!(!busy.status.success(), "--offline must fail while writer holds lock");
    assert!(busy.stdout.is_empty(), "errors must not write JSON to stdout: {:?}", String::from_utf8_lossy(&busy.stdout));
    let busy_err = String::from_utf8_lossy(&busy.stderr);
    assert!(busy_err.contains("occupied by an active writer") && busy_err.contains("offline read-only"), "{}", busy_err);
    assert_no_secrets("busy error stderr", &busy_err);
    assert_eq!(std::fs::read(&status_file).unwrap(), status_raw);
    let ledger_meta_after_busy = std::fs::metadata(&ledger).unwrap();
    assert_eq!(ledger_meta_after_busy.len(), ledger_len_before);
    assert_eq!(ledger_meta_after_busy.modified().unwrap(), ledger_mtime_before);
    assert_eq!(dir_names(&dir), vec!["config.yml", "traffic-ledger.jsonl", "traffic-status.json"]);

    // Missing live snapshot while the ledger is occupied: default must report busy/unavailable non-zero
    // and never bypass the lock or lose the writer's snapshot.
    let backup = dir.join("status-backup.json");
    std::fs::rename(&status_file, &backup).unwrap();
    let missing = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    assert!(!missing.status.success(), "missing live snapshot must not silently fall back");
    assert!(missing.stdout.is_empty());
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(missing_err.contains("occupied by an active writer") && missing_err.contains("live status snapshot is unavailable"), "{}", missing_err);
    assert!(!status_file.exists(), "read-only CLI must not synthesize a status snapshot");
    assert_eq!(std::fs::metadata(&ledger).unwrap().modified().unwrap(), ledger_mtime_before);
    std::fs::rename(&backup, &status_file).unwrap();
    assert_eq!(std::fs::read(&status_file).unwrap(), status_raw);
    send_cmd(&mut helper, "state");
    let state_after = read_marker(&mut stdout, "STATUS_HOLDER_STATE ");
    assert_eq!(state_after, state_before, "CLI exports changed helper state or invoked API");

    // Normal helper stop (just drops the manager; no final status write). Ledger and stale derived
    // status remain byte-identical to their last live values.
    send_cmd(&mut helper, "exit");
    assert_eq!(read_marker(&mut stdout, "STATUS_HOLDER_EXITED"), "STATUS_HOLDER_EXITED");
    assert!(helper.wait().unwrap().success());
    let ledger_after_exit = std::fs::read(&ledger).unwrap();
    let ledger_text = String::from_utf8(ledger_after_exit.clone()).unwrap();
    assert_no_secrets("durable ledger", &ledger_text);
    assert_eq!(ledger_text.matches("\"kind\":\"commit\"").count(), 5, "{}", ledger_text);
    // A, B and C each persisted their durable attempt_started intent; C's later ACK frame rolled back.
    assert_eq!(ledger_text.matches("\"kind\":\"attempt_started\"").count(), 3);
    assert_eq!(ledger_text.matches("\"kind\":\"acked\"").count(), 1);
    assert_eq!(ledger_text.matches("\"kind\":\"ambiguous\"").count(), 1);
    assert!(ledger_text.contains("\"generation\":\"gen-cli-live-fixture\""), "generation must remain hex-ish fixture id");
    assert_eq!(std::fs::read(&status_file).unwrap(), status_raw, "drop must not rewrite derived status");

    // Stopped default: stale derived status exists, but CLI must use the real durable ledger offline.
    let ledger_meta_stopped = std::fs::metadata(&ledger).unwrap();
    let stopped_out1 = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let stopped_out2 = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let stopped_offline = cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]);
    let stopped = parse_status(&stopped_out1);
    assert_eq!(stopped_out1.stdout, stopped_out2.stdout, "repeated offline export must be byte-identical");
    assert_eq!(stopped_out1.stdout, stopped_offline.stdout, "stopped default and --offline must agree");
    assert_no_secrets("offline CLI stdout", std::str::from_utf8(&stopped_out1.stdout).unwrap());
    assert_eq!(stopped.source, "offline_read_only");
    assert!(stopped.generation_current.is_none(), "offline cannot claim current live generation");
    assert!(stopped.live_only_fields_available == false);
    assert!(stopped.ledger_present && stopped.ledger_healthy && stopped.ledger_error_kind.is_none());
    assert!(!stopped.auto_send_halted && stopped.halt_reason_kind.is_none() && stopped.last_error_kind.is_none());
    assert!(!stopped.reporting_disabled && !stopped.reporting_disabled_known);
    assert_eq!(stopped.uncommitted_tail_bytes, 0);
    assert_eq!((stopped.totals.pending, stopped.totals.in_flight, stopped.totals.ambiguous, stopped.totals.acked), (2, 0, 2, 1));
    assert_eq!(stopped.records.len(), 5);
    assert_eq!(stopped.watermarks.len(), 9);
    assert_eq!(stopped.frozen.len(), 1);
    assert_eq!(stopped.frozen[0].reason_code, "counter_negative");
    assert_eq!(stopped.paused_targets.len(), 2);
    assert!(stopped.paused_targets.contains(&tb) && stopped.paused_targets.contains(&tc));
    // Persisted attempt_started with no terminal is mapped to effective ambiguous for the view only.
    let c_offline = stopped.records.iter().find(|r| r.target == tc).unwrap();
    assert_eq!((c_offline.state.as_str(), c_offline.attempts), ("ambiguous", 1));
    assert_eq!(ledger_text.matches("\"kind\":\"attempt_started\"").count(), 3, "offline view must not append an ambiguous frame for in-flight");
    // Offline config labels: configured SSpanel target A is known; other ledger targets stay opaque.
    let target = |id: &str| stopped.targets.iter().find(|t| t.target == id).unwrap_or_else(|| panic!("target {} missing", id));
    let a = target(&ta);
    assert!(a.labels_known && a.auto_send_allowed && a.panel_type.as_deref() == Some("SSpanel") && a.node_id == Some(41));
    assert_eq!(a.node_type.as_deref(), Some("V2ray"));
    assert!(a.config_tag.is_none(), "offline config has no runtime inbound tag");
    for id in [&tb, &tc, &td] {
        let t = target(id);
        assert!(!t.labels_known && !t.auto_send_allowed && t.panel_type.is_none() && t.node_id.is_none());
    }
    assert!(target(&tb).paused && target(&tc).paused && target(&tc).quarantined && !target(&ta).paused && !target(&td).paused);

    // Offline export left raw durable ledger and derived status byte-identical; no temp files.
    assert_eq!(std::fs::read(&ledger).unwrap(), ledger_after_exit, "offline export modified the real ledger");
    let ledger_meta_after_export = std::fs::metadata(&ledger).unwrap();
    assert_eq!(ledger_meta_after_export.len(), ledger_meta_stopped.len());
    assert_eq!(ledger_meta_after_export.modified().unwrap(), ledger_meta_stopped.modified().unwrap());
    assert_eq!(std::fs::read(&status_file).unwrap(), status_raw, "offline export modified the stale live status file");
    assert_eq!(dir_names(&dir), vec!["config.yml", "traffic-ledger.jsonl", "traffic-status.json"]);
    drop(helper);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_torn_tail_is_reported_ignored_in_memory_and_writer_still_recovers() {
    let dir = test_dir("torn-offline");
    let config = dir.join("config.yml");
    std::fs::write(&config, config_yaml()).unwrap();
    let ledger = dir.join(TRAFFIC_LEDGER_FILE);
    let generation = "gen-torn-status".to_string();
    let user_tag = "tag|torn@example.test|1";
    {
        let mgr = TrafficManager::open_with_generation(&dir, generation.clone());
        let first = mgr.sample(&targets()[0], &[sample_user(1, user_tag, 100, 200)], false);
        assert_eq!(first.committed_seq, Some(1));
        assert!(first.ledger_error.is_none());
    } // drop releases lock; derived status file exists but stopped CLI must ignore it
    let valid = std::fs::read(&ledger).unwrap();
    let torn = b"{\"v\":1,\"seq\":2,\"partial\":";
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&ledger).unwrap();
        f.write_all(torn).unwrap();
        f.flush().unwrap();
    }
    let bytes_with_torn = std::fs::read(&ledger).unwrap();
    assert_eq!(bytes_with_torn, [valid.as_slice(), torn.as_slice()].concat());
    let meta_before = std::fs::metadata(&ledger).unwrap();

    let out = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let out_offline = cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]);
    let status = parse_status(&out);
    assert_eq!(out.stdout, out_offline.stdout);
    assert_eq!(status.source, "offline_read_only");
    assert!(status.ledger_present && status.ledger_healthy && status.ledger_error_kind.is_none());
    assert_eq!(status.uncommitted_tail_bytes, torn.len() as u64, "offline must report torn tail size");
    assert_eq!(status.records.len(), 1);
    assert_eq!(status.records[0].state, "pending");
    assert_eq!(status.paused_targets, Vec::<String>::new());
    // Read-only export did not truncate, sync-write or touch the ledger; no status temp files.
    assert_eq!(std::fs::read(&ledger).unwrap(), bytes_with_torn, "offline export truncated/modified torn ledger");
    let meta_after = std::fs::metadata(&ledger).unwrap();
    assert_eq!(meta_after.len(), meta_before.len());
    assert_eq!(meta_after.modified().unwrap(), meta_before.modified().unwrap());
    assert!(!dir.join("traffic-status.json.tmp").exists());

    // The real writer open still shares the same validation/recovery semantics: it truncates only the
    // uncommitted tail, restores seq-1 state, and continues with seq 2.
    let mgr = TrafficManager::open_with_generation(&dir, generation);
    assert!(mgr.ledger_error().is_none(), "{:?}", mgr.ledger_error());
    assert_eq!(mgr.snapshot().records.len(), 1);
    let next = mgr.sample(&targets()[0], &[sample_user(1, user_tag, 150, 260)], false);
    assert!(next.ledger_error.is_none());
    assert_eq!(next.committed_seq, Some(2));
    assert_eq!(next.created.len(), 1);
    assert_eq!((next.created[0].upload, next.created[0].download), (50, 60));
    drop(mgr);
    let raw = std::fs::read_to_string(&ledger).unwrap();
    assert!(raw.ends_with('\n'));
    assert!(!raw.contains("partial"));
    assert_eq!(raw.matches("\"seq\":1").count(), 1);
    assert_eq!(raw.matches("\"seq\":2").count(), 1);
    let after = parse_status(&cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]));
    assert_eq!(after.uncommitted_tail_bytes, 0);
    assert_eq!(after.records.len(), 2);
    assert_eq!(after.paused_targets, Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_corrupt_ledger_fails_closed_without_modification_or_status_creation() {
    let dir = test_dir("corrupt-offline");
    let config = dir.join("config.yml");
    std::fs::write(&config, config_yaml()).unwrap();
    let ledger = dir.join(TRAFFIC_LEDGER_FILE);
    let corrupt = b"{\"v\":1,\"seq\":1,\"checksum\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"event\":{\"kind\":\"commit\",\"generation\":\"x\",\"records\":[],\"watermarks\":[],\"frozen\":[]}}\n".to_vec();
    std::fs::write(&ledger, &corrupt).unwrap();
    let meta_before = std::fs::metadata(&ledger).unwrap();
    for args in [vec!["traffic-status", "-c", config.to_str().unwrap()], vec!["traffic-status", "-c", config.to_str().unwrap(), "--offline"]] {
        let out = cli(&args);
        assert!(!out.status.success(), "corrupt ledger must fail closed: {:?}", args);
        assert!(out.stdout.is_empty(), "corrupt error must not emit JSON stdout");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("traffic ledger failed validation") && err.contains("ledger_checksum_mismatch"), "{}", err);
        assert!(!err.contains("checksum mismatch at seq"), "raw internal validation text should stay internal: {}", err);
    }
    assert_eq!(std::fs::read(&ledger).unwrap(), corrupt, "offline corrupt handling modified ledger");
    let meta_after = std::fs::metadata(&ledger).unwrap();
    assert_eq!(meta_after.len(), meta_before.len());
    assert_eq!(meta_after.modified().unwrap(), meta_before.modified().unwrap());
    assert_eq!(dir_names(&dir), vec!["config.yml", "traffic-ledger.jsonl"], "read-only corrupt handling must not create status/temp files");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_missing_ledger_returns_empty_readonly_status_and_creates_no_files() {
    let dir = test_dir("missing-ledger");
    let config = dir.join("config.yml");
    std::fs::write(&config, config_yaml()).unwrap();
    let before = dir_names(&dir);
    assert_eq!(before, vec!["config.yml"]);
    let out1 = cli(&["traffic-status", "-c", config.to_str().unwrap()]);
    let out2 = cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]);
    let status = parse_status(&out1);
    assert_eq!(out1.stdout, out2.stdout);
    assert_no_secrets("missing-ledger stdout", std::str::from_utf8(&out1.stdout).unwrap());
    assert_eq!(status.source, "offline_read_only");
    assert!(!status.ledger_present, "no ledger file exists and none may be created");
    assert!(status.ledger_healthy && status.generation_current.is_none() && !status.live_only_fields_available);
    assert!(status.records.is_empty() && status.watermarks.is_empty() && status.frozen.is_empty() && status.paused_targets.is_empty());
    assert_eq!(status.totals, StatusCounts::default());
    assert_eq!(status.uncommitted_tail_bytes, 0);
    assert!(!status.auto_send_halted && status.halt_reason_kind.is_none() && status.last_error_kind.is_none());
    assert!(!status.reporting_disabled && !status.reporting_disabled_known);
    let [ta, ..] = targets();
    assert_eq!(status.targets.len(), 1, "only configured label target is known; no ledger targets exist");
    let a = &status.targets[0];
    assert_eq!(a.target, ta);
    assert!(a.labels_known && a.auto_send_allowed && a.panel_type.as_deref() == Some("SSpanel") && a.node_id == Some(41));
    assert_eq!(a.node_type.as_deref(), Some("V2ray"));
    assert_eq!(a.counts, StatusCounts::default());
    assert_eq!(dir_names(&dir), before, "read-only CLI must not create ledger, status or temp files");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_bad_config_still_exports_hashed_ledger_state_without_labels_or_leaks() {
    let dir = test_dir("bad-config");
    let config = dir.join("config.yml");
    // Deliberately invalid YAML carrying sentinels. The read-only export must still work from the
    // durable ledger, with only opaque target ids and no labels/secrets/raw parse error.
    let bad_yaml = format!(
        "Nodes:\n  - PanelType: SSpanel\n    ApiConfig:\n      ApiHost: {}\n      ApiKey: {}\n      broken: [unterminated\n",
        HOST_A, API_KEY_SENTINEL
    );
    std::fs::write(&config, bad_yaml).unwrap();
    let ta = targets()[0].clone();
    {
        let mgr = TrafficManager::open_with_generation(&dir, "gen-bad-config".to_string());
        let out = mgr.sample(&ta, &[sample_user(1, "SENTINEL_COUNTER_TAG|SENTINEL_EMAIL_ONE@example.test|1", 11, 22)], false);
        assert_eq!(out.created.len(), 1);
    }
    let ledger_before = std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap();
    let out = cli(&["traffic-status", "-c", config.to_str().unwrap(), "--offline"]);
    let status = parse_status(&out);
    assert_no_secrets("bad-config offline stdout", std::str::from_utf8(&out.stdout).unwrap());
    assert_eq!(status.source, "offline_read_only");
    assert!(status.ledger_healthy && status.records.len() == 1 && status.records[0].state == "pending");
    assert_eq!(status.targets.len(), 1);
    let t = &status.targets[0];
    assert_eq!(t.target, ta);
    assert!(!t.labels_known && !t.auto_send_allowed && t.panel_type.is_none() && t.node_id.is_none());
    assert_eq!(t.counts.pending, 1);
    assert_eq!(std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap(), ledger_before, "bad-config export modified ledger");
    let _ = std::fs::remove_dir_all(&dir);
}

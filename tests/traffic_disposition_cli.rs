#![cfg(feature = "test-utils")]
//! P0-2 task-23: offline human disposition CLI + restart/resend integration tests.
//! No production code is modified by this file; all endpoints are loopback test fixtures.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xrayr::api::{build_api, Api, ApiError, ApiResult, ClientInfo, DetectResult, NodeInfo, NodeStatus, OnlineUser, UserInfo, UserTraffic};
use xrayr::config::ApiConfig;
use xrayr::service::traffic::*;
use xrayr::xray::grpc::StatRead;

const GEN: &str = "gen-disposition";
const TAG: &str = "vless-in|alice@example.test|101";
const UID: i64 = 101;
const EMAIL: &str = "alice@example.test";

struct WorkDir(PathBuf);
impl WorkDir {
    fn new(label: &str) -> Self {
        static C: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_TRAFFIC_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let p = root.join(format!("xrayr-disp-{}-{}-{}", label, std::process::id(), C.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("config.yml"), "Log:\n  Level: warning\nNodes: []\n").unwrap();
        Self(p)
    }
    fn config(&self) -> PathBuf { self.0.join("config.yml") }
    fn ledger(&self) -> PathBuf { self.0.join(TRAFFIC_LEDGER_FILE) }
    fn state_dir(&self) -> PathBuf { self.0.clone() }
}
impl Drop for WorkDir { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

struct FakeApi { fail: AtomicBool, calls: AtomicUsize, batches: Mutex<Vec<Vec<UserTraffic>>> }
impl FakeApi {
    fn ok() -> Arc<Self> { Arc::new(Self { fail: AtomicBool::new(false), calls: AtomicUsize::new(0), batches: Mutex::new(Vec::new()) }) }
    fn fail() -> Arc<Self> { let f = Self::ok(); f.fail.store(true, Ordering::SeqCst); f }
    fn calls(&self) -> usize { self.calls.load(Ordering::SeqCst) }
}
#[async_trait::async_trait]
impl Api for FakeApi {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> { Err(ApiError::other("fake")) }
    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> { Err(ApiError::other("fake")) }
    async fn report_node_status(&self, _: &NodeStatus) -> ApiResult<()> { Ok(()) }
    async fn report_node_online_users(&self, _: &[OnlineUser]) -> ApiResult<()> { Ok(()) }
    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.batches.lock().unwrap().push(traffic.to_vec());
        if self.fail.load(Ordering::SeqCst) { Err(ApiError::other("simulated ambiguous outcome")) } else { Ok(()) }
    }
    fn describe(&self) -> ClientInfo { ClientInfo::default() }
    async fn get_node_rule(&self) -> ApiResult<Vec<xrayr::api::DetectRule>> { Ok(Vec::new()) }
    async fn report_illegal(&self, _: &[DetectResult]) -> ApiResult<()> { Ok(()) }
    fn debug(&self) {}
}

fn ui(uid: i64, email: &str) -> UserInfo { UserInfo { uid, email: email.to_string(), ..Default::default() } }
fn su(uid: i64, tag: &str, up: i64, down: i64) -> SampledUser {
    SampledUser { uid, user_tag: tag.to_string(), up: StatRead::Value(up), down: StatRead::Value(down) }
}
fn mgr(w: &WorkDir, gen: &str) -> TrafficManager { TrafficManager::open_with_generation(&w.state_dir(), gen.to_string()) }
fn raw(w: &WorkDir) -> String { std::fs::read_to_string(w.ledger()).unwrap() }
fn frames(w: &WorkDir) -> Vec<serde_json::Value> { raw(w).lines().map(|l| serde_json::from_str(l).unwrap()).collect() }
fn kinds(w: &WorkDir) -> Vec<String> { frames(w).iter().map(|f| f["event"]["kind"].as_str().unwrap().to_string()).collect() }
fn target_for(host: &str) -> String { target_key("SSpanel", host, 41) }

fn cli(w: &WorkDir, extra: &[&str]) -> Output {
    let config = w.config();
    let mut args = vec!["traffic-disposition", "-c", config.to_str().unwrap()];
    args.extend_from_slice(extra);
    Command::new(env!("CARGO_BIN_EXE_xrayr")).args(&args).output().expect("run disposition CLI")
}
fn ok_receipt(out: &Output) -> DispositionReceipt {
    assert!(out.status.success(), "CLI failed: {:?}\nstdout={}\nstderr={}", out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty(), "stderr on success: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.ends_with(b"\n"));
    let text = std::str::from_utf8(&out.stdout).unwrap();
    assert!(text.starts_with("{\n  \"schema\": \"xrayr-traffic-disposition-v1\""), "{}", text);
    serde_json::from_str(text).expect("receipt schema")
}
fn rejected(out: &Output) -> String {
    assert!(!out.status.success(), "expected CLI failure, stdout={}", String::from_utf8_lossy(&out.stdout));
    assert!(out.stdout.is_empty(), "error must not write stdout receipt: {}", String::from_utf8_lossy(&out.stdout));
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// Create one durable ambiguous batch on target with the given sampled users, then drop manager.
async fn make_ambiguous(w: &WorkDir, gen: &str, target: &str, users: &[(i64, String, i64, i64)]) -> (String, Vec<String>) {
    let m = mgr(w, gen);
    let sampled: Vec<SampledUser> = users.iter().map(|(uid, tag, u, d)| su(*uid, tag, *u, *d)).collect();
    let s = m.sample(target, &sampled, false);
    assert!(s.ledger_error.is_none());
    assert_eq!(s.created.len(), users.len());
    let ids: Vec<String> = s.created.iter().map(|r| r.id.clone()).collect();
    let api: Arc<dyn Api> = FakeApi::fail();
    let user_list: Vec<UserInfo> = users.iter().map(|(uid, _, _, _)| ui(*uid, EMAIL)).collect();
    let out = m.dispatch_pending(&api, target, "SSpanel", &user_list, false).await;
    assert_eq!(out.ambiguous_ids.len(), users.len());
    let snap = m.snapshot();
    let batch = snap.records.iter().find(|r| r.id == ids[0]).unwrap().batch_id.clone().expect("ambiguous batch id");
    for r in snap.records.iter().filter(|r| ids.contains(&r.id)) {
        assert_eq!(r.state, RecordState::Ambiguous);
        assert_eq!(r.batch_id.as_deref(), Some(batch.as_str()));
    }
    drop(m);
    (batch, ids)
}

fn base_args<'a>(action: &'a str, basis: Option<&'a str>, target: &'a str, gen: &'a str, batch: &'a str, op: &'a str, reason: &'a str, evidence: Option<&'a str>) -> Vec<&'a str> {
    let mut a = vec!["--action", action, "--target", target, "--generation", gen, "--batch-id", batch, "--operation-id", op, "--operator", "ops-user-1", "--reason", reason];
    if let Some(b) = basis { a.extend(["--basis", b]); }
    if let Some(e) = evidence { a.extend(["--evidence", e]); }
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_actions_are_audited_idempotent_v2_and_old_v1_prefix_is_preserved() {
    let w = WorkDir::new("three-actions");
    let target = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (batch, ids) = make_ambiguous(&w, GEN, target, &[(UID, TAG.to_string(), 123, 456)]).await;
    let before = std::fs::read(w.ledger()).unwrap();
    let before_text = String::from_utf8(before.clone()).unwrap();
    assert!(before_text.lines().all(|l| l.contains("\"v\":1")));
    assert_eq!((kinds(&w), ids.len()), (vec!["commit".to_string(), "attempt_started".to_string(), "ambiguous".to_string()], 1));
    let m0 = mgr(&w, GEN);
    assert_eq!(m0.status().records[0].batch_id.as_deref(), Some(batch.as_str()));
    assert_eq!(m0.status().paused_targets, vec![target.to_string()]);
    drop(m0);

    // verify-credited requires non-empty evidence.
    let no_ev = cli(&w, &base_args("verify-credited", None, target, GEN, &batch, "op-verify-1", "ticket 123 confirms credit", None));
    let e = rejected(&no_ev);
    assert!(e.contains("evidence_required") && e.contains("invalid_parameter") || e.contains("evidence_required"), "{}", e);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), before, "rejected command changed ledger bytes");

    let long_evidence = format!("credit-note:{}:TAIL_MUST_NOT_BE_PERSISTED", "x".repeat(300));
    let ok = cli(&w, &base_args("verify-credited", None, target, GEN, &batch, "op-verify-1", "ticket 123 confirms credit", Some(&long_evidence)));
    let r = ok_receipt(&ok);
    assert_eq!(r.schema, TRAFFIC_DISPOSITION_SCHEMA);
    assert!(!r.already_applied);
    assert_eq!(r.new_state, "credited_verified");
    assert_eq!(r.record_ids, vec!["r000000000001-000"]);
    assert_eq!((r.prior_state.as_str(), r.prior_attempts, r.resulting_attempts), ("ambiguous", 1, 1));
    assert!(!r.target_still_paused);
    let out_text = String::from_utf8(ok.stdout.clone()).unwrap();
    assert!(!out_text.contains("TAIL_MUST_NOT_BE_PERSISTED"), "long evidence tail leaked to stdout");
    let after = std::fs::read(w.ledger()).unwrap();
    assert!(after.starts_with(&before), "old v1 ledger bytes must be preserved as an append-only prefix");
    let added = String::from_utf8(after[before.len()..].to_vec()).unwrap();
    assert_eq!(added.matches('\n').count(), 1);
    let frame: serde_json::Value = serde_json::from_str(added.trim_end()).unwrap();
    assert_eq!(frame["v"], 2);
    assert_eq!(frame["seq"], 4);
    assert_eq!(frame["event"]["kind"], "disposition");
    assert_eq!(frame["event"]["action"], "verify-credited");
    assert_eq!(frame["event"]["operator"], "ops-user-1");
    assert_eq!(frame["event"]["record_ids"], serde_json::json!(["r000000000001-000"]));
    assert!(frame["event"]["evidence_summary"].as_str().unwrap().chars().count() <= 256);
    assert_eq!(frame["event"]["evidence_sha256"].as_str().unwrap().len(), 64);
    assert!(!added.contains("TAIL_MUST_NOT_BE_PERSISTED"), "only bounded evidence summary + digest may be stored");
    // Identical replay: success already_applied=true, no append, receipt equal original aside flag.
    let replay = ok_receipt(&cli(&w, &base_args("verify-credited", None, target, GEN, &batch, "op-verify-1", "ticket 123 confirms credit", Some(&long_evidence))));
    assert!(replay.already_applied);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), after, "idempotent replay appended bytes");
    let mut expected_replay = r.clone(); expected_replay.already_applied = true;
    assert_eq!(replay, expected_replay);
    // Same operation id, different payload -> rejected unchanged.
    let conflict = rejected(&cli(&w, &base_args("verify-credited", None, target, GEN, &batch, "op-verify-1", "different reason", Some(&long_evidence))));
    assert!(conflict.contains("operation_id_conflict"), "{}", conflict);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), after);
    // New operation id against terminal record -> rejected unchanged.
    let again = rejected(&cli(&w, &base_args("write-off-loss", None, target, GEN, &batch, "op-other-2", "retry terminal", None)));
    assert!(again.contains("batch_not_ambiguous") && again.contains("credited_verified"), "{}", again);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), after);

    // Offline status shows additive terminal state, batch id, audit, cleared pause.
    let status: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!(status.totals.credited_verified, 1);
    assert_eq!(status.totals.ambiguous, 0);
    assert!(status.paused_targets.is_empty());
    let rec = status.records.iter().find(|r| r.id == ids[0]).unwrap();
    assert_eq!((rec.state.as_str(), rec.attempts, rec.batch_id.as_deref()), ("credited_verified", 1, Some(batch.as_str())));
    assert_eq!(status.dispositions.len(), 1);
    assert_eq!(status.dispositions[0].action, "verify-credited");
    assert_eq!(status.dispositions[0].evidence_sha256.as_deref().unwrap().len(), 64);
    assert!(status.targets.iter().all(|t| !t.paused && !t.quarantined));

    // approve-resend basis validation, no evidence for confirmed-not-credited rejected, accept-risk succeeds.
    let (bt, _) = make_ambiguous(&w, "gen-resend", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &[(UID, TAG.to_string(), 11, 22)]).await;
    let t2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let b0 = std::fs::read(w.ledger()).unwrap();
    let badbasis = rejected(&cli(&w, &base_args("approve-resend", Some("because"), t2, "gen-resend", &bt, "op-r-bad", "approve", None)));
    assert!(badbasis.contains("invalid_basis"));
    let noev = rejected(&cli(&w, &base_args("approve-resend", Some("confirmed-not-credited"), t2, "gen-resend", &bt, "op-r-2", "panel confirm not credited", None)));
    assert!(noev.contains("evidence_required"), "{}", noev);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), b0);
    let rr = ok_receipt(&cli(&w, &base_args("approve-resend", Some("accept-duplicate-risk"), t2, "gen-resend", &bt, "op-r-3", "operator accepts duplicate risk", None)));
    assert_eq!((rr.new_state.as_str(), rr.already_applied, rr.target_still_paused), ("resend_approved", false, false));
    // terminal conflict on approved state with another op
    let rr2 = rejected(&cli(&w, &base_args("write-off-loss", None, t2, "gen-resend", &bt, "op-r-4", "terminal", None)));
    assert!(rr2.contains("batch_not_ambiguous") && rr2.contains("resend_approved"), "{}", rr2);

    // write-off-loss success on a third batch; does not fabricate acked/credited.
    let t3 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let (bw, _) = make_ambiguous(&w, "gen-loss", t3, &[(UID, TAG.to_string(), 7, 8)]).await;
    let wr = ok_receipt(&cli(&w, &base_args("write-off-loss", None, t3, "gen-loss", &bw, "op-loss-1", "carrier confirmed lost", None)));
    assert_eq!(wr.new_state, "loss_written_off");
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!((st.totals.acked, st.totals.resend_approved, st.totals.credited_verified, st.totals.loss_written_off), (0, 1, 1, 1));
    assert_eq!(st.dispositions.len(), 3);
    assert_eq!(kinds(&w), vec!["commit", "attempt_started", "ambiguous", "disposition", "commit", "attempt_started", "ambiguous", "disposition", "commit", "attempt_started", "ambiguous", "disposition"]);
    // v2 only on disposition frames, legacy event frames stay v1.
    let fs = frames(&w);
    for f in &fs { if f["event"]["kind"] == "disposition" { assert_eq!(f["v"], 2); } else { assert_eq!(f["v"], 1); } }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_states_inflight_recovery_multirecord_and_other_targets_are_independent() {
    let w = WorkDir::new("rejects");
    let target_a = "1111111111111111111111111111111111111111111111111111111111111111";
    // Pending records have no send batch at all -> batch_not_found, no bytes changed.
    {
        let m = mgr(&w, "gen-pending");
        assert_eq!(m.sample(target_a, &[su(UID, TAG, 10, 20)], false).created.len(), 1);
        assert!(m.snapshot().records[0].batch_id.is_none());
        drop(m);
        let before = std::fs::read(w.ledger()).unwrap();
        let e = rejected(&cli(&w, &base_args("verify-credited", None, target_a, "gen-pending", "deadbeef", "op-p", "nope", Some("ev"))));
        assert!(e.contains("batch_not_found"), "{}", e);
        assert_eq!(std::fs::read(w.ledger()).unwrap(), before);
    }
    // Acked batch rejected.
    let w2 = WorkDir::new("acked-reject");
    let tb = "3333333333333333333333333333333333333333333333333333333333333333";
    let m = mgr(&w2, GEN);
    assert_eq!(m.sample(tb, &[su(UID, TAG, 5, 6)], false).created.len(), 1);
    let api: Arc<dyn Api> = FakeApi::ok();
    let out = m.dispatch_pending(&api, tb, "SSpanel", &[ui(UID, EMAIL)], false).await;
    assert_eq!(out.acked_ids.len(), 1);
    let acked_batch = m.snapshot().records[0].batch_id.clone().unwrap();
    drop(m);
    let before = std::fs::read(w2.ledger()).unwrap();
    let e = rejected(&cli(&w2, &base_args("write-off-loss", None, tb, GEN, &acked_batch, "op-acked", "nope", None)));
    assert!(e.contains("batch_not_ambiguous") && e.contains("acked"), "{}", e);
    assert_eq!(std::fs::read(w2.ledger()).unwrap(), before);

    // Raw in-flight only (ACK received but terminal write failed): in-memory view ambiguous, raw still
    // only attempt_started. Disposition must refuse with recovery_required and change nothing.
    let w3 = WorkDir::new("raw-inflight-recovery");
    let tf = "4444444444444444444444444444444444444444444444444444444444444444";
    let m = mgr(&w3, "gen-recover");
    assert_eq!(m.sample(tf, &[su(UID, TAG, 9, 12)], false).created.len(), 1);
    assert!(m.test_inject_next_append_failure(TestEventTag::Acked, TestFailure::SyncFailure));
    let api: Arc<dyn Api> = FakeApi::ok();
    let d = m.dispatch_pending(&api, tf, "SSpanel", &[ui(UID, EMAIL)], false).await;
    assert_eq!(d.ambiguous_ids.len(), 1);
    let raw_batch = m.snapshot().records[0].batch_id.clone().unwrap();
    drop(m);
    assert_eq!(kinds(&w3), vec!["commit", "attempt_started"], "raw disk must not contain injected in-memory ambiguous/acked");
    let raw_before = std::fs::read(w3.ledger()).unwrap();
    let e = rejected(&cli(&w3, &base_args("verify-credited", None, tf, "gen-recover", &raw_batch, "op-recover", "trying before recovery", Some("ev"))));
    assert!(e.contains("recovery_required"), "{}", e);
    assert_eq!(std::fs::read(w3.ledger()).unwrap(), raw_before, "rejected raw-inflight disposition modified ledger");
    // Normal healthy manager recovery persists exactly one explicit ambiguous frame; no send.
    let healthy = mgr(&w3, "gen-recover");
    assert!(healthy.ledger_error().is_none(), "{:?}", healthy.ledger_error());
    assert_eq!(healthy.snapshot().records[0].state, RecordState::Ambiguous);
    assert_eq!(healthy.snapshot().paused_targets, vec![tf.to_string()]);
    let recovered_id = healthy.snapshot().records[0].id.clone();
    drop(healthy);
    assert_eq!(kinds(&w3), vec!["commit", "attempt_started", "ambiguous"]);
    let f = frames(&w3);
    assert_eq!(f[2]["event"]["reason"], "recovered_in_flight_after_restart");
    assert_eq!(f[2]["event"]["record_ids"], serde_json::json!([recovered_id]));
    let ok = ok_receipt(&cli(&w3, &base_args("verify-credited", None, tf, "gen-recover", &raw_batch, "op-recover", "recovered then verified", Some("bank statement"))));
    assert_eq!(ok.new_state, "credited_verified");

    // Multi-record whole batch only: no record-list/range CLI flags exist; wrong batch/target rejected.
    let w4 = WorkDir::new("multi-batch");
    let tm = "5555555555555555555555555555555555555555555555555555555555555555";
    let u2tag = "vless-in|bob@example.test|202";
    let (bm, ids) = make_ambiguous(&w4, "gen-multi", tm, &[(101, TAG.to_string(), 10, 20), (202, u2tag.to_string(), 30, 40)]).await;
    assert_eq!(ids.len(), 2);
    assert_eq!(bm, derive_batch_id(tm, "gen-multi", &ids));
    let before = std::fs::read(w4.ledger()).unwrap();
    for extra in [vec!["--record-ids", &ids[0]], vec!["--record", &ids[0]], vec!["--from-seq", "1", "--to-seq", "2"]] {
        let mut a = base_args("verify-credited", None, tm, "gen-multi", &bm, "op-bad-cli", "split attempt", Some("ev"));
        let extra_clone: Vec<&str> = extra.clone();
        a.extend(extra_clone);
        let out = cli(&w4, &a);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    assert_eq!(std::fs::read(w4.ledger()).unwrap(), before);
    let wrong_target = rejected(&cli(&w4, &base_args("verify-credited", None, "6666666666666666666666666666666666666666666666666666666666666666", "gen-multi", &bm, "op-w", "wrong", Some("ev"))));
    assert!(wrong_target.contains("batch_identity_mismatch"), "{}", wrong_target);
    let ok = ok_receipt(&cli(&w4, &base_args("verify-credited", None, tm, "gen-multi", &bm, "op-multi-ok", "both records credited", Some("statement"))));
    assert_eq!(ok.record_ids, ids);
    let fs = frames(&w4);
    let disp = fs.last().unwrap();
    assert_eq!(disp["event"]["record_ids"], serde_json::json!(ids));
    assert_eq!(fs.len(), 4);
    assert_eq!(raw(&w4).matches("disposition").count(), 1);

    // Two ambiguous targets: resolving A releases only A; B remains paused until its own disposition.
    let w5 = WorkDir::new("two-targets");
    let ta = "7777777777777777777777777777777777777777777777777777777777777777";
    let tz = "8888888888888888888888888888888888888888888888888888888888888888";
    let (ba, _) = make_ambiguous(&w5, GEN, ta, &[(UID, TAG.to_string(), 1, 2)]).await;
    // Manager with existing paused target A can still create ambiguous B only by with a second
    // manager generation/target; create B in a separate dir then combine is not needed for this
    // other-target check: use terminal verify for A and confirm B (fresh ambiguous) untouched.
    let w6 = WorkDir::new("two-targets-b");
    let (bb, ids_b) = make_ambiguous(&w6, GEN, tz, &[(UID, TAG.to_string(), 3, 4)]).await;
    let r = ok_receipt(&cli(&w5, &base_args("write-off-loss", None, ta, GEN, &ba, "op-a", "loss a", None)));
    assert_eq!(r.new_state, "loss_written_off");
    let st_b: TrafficStatus = serde_json::from_str(&traffic_status_json(&w6.config(), false).unwrap()).unwrap();
    assert_eq!(st_b.paused_targets, vec![tz.to_string()], "resolving another target/ledger must not unpause B");
    assert_eq!(st_b.records[0].state, "ambiguous");
    let rb = ok_receipt(&cli(&w6, &base_args("verify-credited", None, tz, GEN, &bb, "op-b", "verified b", Some("statement b"))));
    assert_eq!(rb.record_ids, ids_b);
    let st_b2: TrafficStatus = serde_json::from_str(&traffic_status_json(&w6.config(), false).unwrap()).unwrap();
    assert!(st_b2.paused_targets.is_empty() && st_b2.records[0].state == "credited_verified");
}

// ---------------------------------------------------------------------------
// Real production SSpanel client against a loopback controlled endpoint for approved resends.
// ---------------------------------------------------------------------------
#[derive(Clone, Copy)]
enum HttpMode { Ack, CloseAfterRead }
struct MockPanel { port: u16, requests: Arc<Mutex<Vec<(String, String)>>>, task: tokio::task::JoinHandle<()> }
impl MockPanel {
    async fn start(mode: HttpMode) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new(mode));
        let requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (m, r, c) = (mode.clone(), requests.clone(), connections.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                c.fetch_add(1, Ordering::SeqCst);
                let (m, r) = (m.clone(), r.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new(); let mut tmp = [0u8; 4096];
                    let Some(h) = (async {
                        loop {
                            let n = s.read(&mut tmp).await.ok()?;
                            if n == 0 { return None; }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { return Some(p); }
                        }
                    }).await else { return };
                    let head = String::from_utf8_lossy(&buf[..h]).to_string();
                    let mut lines = head.lines();
                    let reqline = lines.next().unwrap_or("").to_string();
                    let mut clen = 0usize;
                    for l in lines { if let Some((k,v)) = l.split_once(':') { if k.eq_ignore_ascii_case("content-length") { clen = v.trim().parse().unwrap_or(0); } } }
                    let start = h + 4;
                    while buf.len() < start + clen { let Ok(n) = s.read(&mut tmp).await else { break }; if n == 0 { break; } buf.extend_from_slice(&tmp[..n]); }
                    let body = String::from_utf8_lossy(&buf[start..buf.len().min(start + clen)]).to_string();
                    r.lock().unwrap().push((reqline, body));
                    let mode_now = *m.lock().unwrap();
                    if matches!(mode_now, HttpMode::CloseAfterRead) { drop(s); return; }
                    let resp = "{\"ret\":1,\"data\":null}";
                    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", resp.len(), resp);
                    let _ = s.write_all(wire.as_bytes()).await; let _ = s.shutdown().await;
                });
            }
        });
        let _ = (&mode, &connections);
        Self { port, requests, task }
    }
    fn requests(&self) -> Vec<(String, String)> { self.requests.lock().unwrap().clone() }
    fn stop(self) { self.task.abort(); }
}
impl Drop for MockPanel { fn drop(&mut self) { self.task.abort(); } }

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_resend_is_sent_once_by_normal_manager_with_original_identity_new_attempt_and_reambiguates_without_auto_retry() {
    let w = WorkDir::new("resend");
    let panel = MockPanel::start(HttpMode::Ack).await;
    let host = format!("http://127.0.0.1:{}", panel.port);
    let target = target_for(&host);
    let (batch, ids) = make_ambiguous(&w, GEN, &target, &[(UID, TAG.to_string(), 111, 222)]).await;
    let api_cfg = ApiConfig { api_host: host.clone(), node_id: 41, key: "e2e-key-SENTINEL_APIKEY_NEVER_LEAK".into(), node_type: "V2ray".into(), timeout: 1, ..Default::default() };
    let api = build_api("SSpanel", api_cfg.clone()).unwrap();
    // CLI approval basis accept-duplicate-risk (no evidence required).
    let r = ok_receipt(&cli(&w, &base_args("approve-resend", Some("accept-duplicate-risk"), &target, GEN, &batch, "op-approve-1", "operator approves one resend", Some("ticket-77"))));
    assert_eq!((r.new_state.as_str(), r.already_applied, r.target_still_paused), ("resend_approved", false, false));
    // Normal/healthy manager reopened on the same ledger; no memory halt. Dispatch only approved batch.
    let m = mgr(&w, GEN);
    assert!(m.ledger_error().is_none() && m.status().paused_targets.is_empty());
    let st = m.status();
    assert_eq!((st.totals.resend_approved, st.totals.pending, st.totals.ambiguous), (1, 0, 0));
    let users = vec![ui(UID, EMAIL)];
    let out = tokio::time::timeout(Duration::from_secs(8), m.dispatch_pending(&api, &target, "SSpanel", &users, false)).await.unwrap();
    assert_eq!(out.attempted_ids, ids);
    assert_eq!(out.acked_ids, ids);
    assert!(out.error.is_none() && out.ambiguous_ids.is_empty());
    let reqs = panel.requests();
    assert_eq!(reqs.len(), 1, "approved resend must hit real production SSpanel client endpoint exactly once");
    assert!(reqs[0].0.starts_with("POST /mod_mu/users/traffic?") && reqs[0].0.contains("node_id=41") && reqs[0].0.contains("key="));
    let body: serde_json::Value = serde_json::from_str(&reqs[0].1).unwrap();
    assert_eq!(body, serde_json::json!({"data":[{"user_id":101,"u":111,"d":222}]}), "original amount and uid must be resent unchanged");
    let snap = m.snapshot();
    assert_eq!(snap.records.len(), 1);
    assert_eq!((snap.records[0].state, snap.records[0].attempts), (RecordState::Acked, 2));
    assert_eq!(snap.records[0].batch_id.as_deref(), Some(batch.as_str()));
    assert!(snap.paused_targets.is_empty());
    drop(m);
    let fs = frames(&w);
    let ks: Vec<&str> = fs.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(ks, vec!["commit", "attempt_started", "ambiguous", "disposition", "attempt_started", "acked"]);
    assert_eq!((fs[1]["v"].as_i64(), fs[1]["event"]["attempt_no"].as_i64()), (Some(1), Some(1)));
    assert_eq!((fs[3]["v"].as_i64(), fs[3]["event"]["kind"].as_str()), (Some(2), Some("disposition")));
    assert_eq!(fs[3]["event"]["new_state"], "resend_approved");
    assert_eq!((fs[4]["v"].as_i64(), fs[4]["event"]["attempt_no"].as_i64()), (Some(1), Some(2)));
    assert_eq!(fs[4]["event"]["record_ids"], serde_json::json!(ids));
    assert_eq!((fs[5]["event"]["record_ids"].as_array().unwrap().len(), fs[5]["event"]["record_ids"][0].as_str()), (1, Some(ids[0].as_str())));
    let st_final: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!((st_final.totals.acked, st_final.records[0].attempts), (1, 2));
    assert_eq!(st_final.dispositions.len(), 1);

    // Second batch: approved resend hits endpoint which reads request then disconnects. Only one new
    // request, ambiguous attempts=2 again, paused, no automatic third attempt. A fresh op-id may
    // approve again (attempts stays 2 until dispatch increments to 3).
    let w2 = WorkDir::new("resend-again-ambiguous");
    let panel2 = MockPanel::start(HttpMode::CloseAfterRead).await;
    let host2 = format!("http://127.0.0.1:{}", panel2.port);
    let target2 = target_for(&host2);
    let (batch2, ids2) = make_ambiguous(&w2, GEN, &target2, &[(UID, TAG.to_string(), 7, 9)]).await;
    let api2 = build_api("SSpanel", ApiConfig { api_host: host2.clone(), node_id: 41, key: "k".into(), node_type: "V2ray".into(), timeout: 1, ..Default::default() }).unwrap();
    let r1 = ok_receipt(&cli(&w2, &base_args("approve-resend", Some("confirmed-not-credited"), &target2, GEN, &batch2, "op-a1", "confirmed not credited", Some("panel ledger shows no credit"))));
    assert_eq!(r1.new_state, "resend_approved");
    let m2 = mgr(&w2, GEN);
    let out2 = tokio::time::timeout(Duration::from_secs(8), m2.dispatch_pending(&api2, &target2, "SSpanel", &[ui(UID, EMAIL)], false)).await.unwrap();
    assert_eq!(out2.attempted_ids, ids2);
    assert_eq!(out2.ambiguous_ids, ids2);
    assert!(out2.acked_ids.is_empty() && out2.error.is_some());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(panel2.requests().len(), 1, "production SSpanel report path must be single-attempt on disconnect");
    assert_eq!(panel2.requests()[0].1, r#"{"data":[{"d":9,"u":7,"user_id":101}]}"#);
    let snap2 = m2.snapshot();
    assert_eq!((snap2.records[0].state, snap2.records[0].attempts), (RecordState::Ambiguous, 2));
    assert_eq!(snap2.paused_targets, vec![target2.clone()]);
    // No automatic attempt 3 on next cycle: paused skips without network.
    let skipped = m2.dispatch_pending(&api2, &target2, "SSpanel", &[ui(UID, EMAIL)], false).await;
    assert_eq!(skipped.skipped.as_deref(), Some("target_paused"));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(panel2.requests().len(), 1);
    drop(m2);
    let fs2 = frames(&w2);
    let ks2: Vec<&str> = fs2.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(ks2, vec!["commit", "attempt_started", "ambiguous", "disposition", "attempt_started", "ambiguous"]);
    assert_eq!(fs2[4]["event"]["attempt_no"], 2);
    assert_eq!(fs2[5]["event"]["record_ids"], serde_json::json!(ids2));
    // New explicit op-id is accepted on the re-ambiguous batch; old op-id replay remains idempotent.
    let replay = ok_receipt(&cli(&w2, &base_args("approve-resend", Some("confirmed-not-credited"), &target2, GEN, &batch2, "op-a1", "confirmed not credited", Some("panel ledger shows no credit"))));
    assert!(replay.already_applied);
    let r3 = ok_receipt(&cli(&w2, &base_args("approve-resend", Some("accept-duplicate-risk"), &target2, GEN, &batch2, "op-a2", "second explicit approval", Some("ticket-88"))));
    assert!(!r3.already_applied);
    assert_eq!((r3.new_state.as_str(), r3.prior_state.as_str(), r3.prior_attempts, r3.resulting_attempts), ("resend_approved", "ambiguous", 2, 2));
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w2.config(), false).unwrap()).unwrap();
    assert_eq!(st.dispositions.len(), 2);
    assert_eq!((st.records[0].state.as_str(), st.records[0].attempts), ("resend_approved", 2));
    assert!(st.paused_targets.is_empty());
    drop(api); drop(api2); panel.stop(); panel2.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_v2_append_rolls_back_bytes_and_live_manager_lock_refuses_modification() {
    let w = WorkDir::new("atomic-failure");
    let target = "9999999999999999999999999999999999999999999999999999999999999999";
    let (batch, _) = make_ambiguous(&w, GEN, target, &[(UID, TAG.to_string(), 31, 41)]).await;
    let before = std::fs::read(w.ledger()).unwrap();
    for fault in ["sync_failure", "partial_write"] {
        let args = base_args("verify-credited", None, target, GEN, &batch, "op-fault", "will fail", Some("evidence"));
        let out = Command::new(env!("CARGO_BIN_EXE_xrayr"))
            .args(["traffic-disposition", "-c", w.config().to_str().unwrap()])
            .args(&args)
            .env("XRAYR_TRAFFIC_TEST_FAIL_DISPOSITION", fault)
            .output().unwrap();
        let err = rejected(&out);
        assert!(err.contains("ledger_commit_failed"), "{}", err);
        assert_eq!(std::fs::read(w.ledger()).unwrap(), before, "fault {} changed ledger bytes", fault);
        let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
        assert_eq!((st.records[0].state.as_str(), st.records[0].attempts, st.dispositions.len()), ("ambiguous", 1, 0));
        assert_eq!(st.paused_targets, vec![target.to_string()]);
    }
    // The same op-id was never durably recorded by failed attempts, so it now commits normally once.
    let ok = ok_receipt(&cli(&w, &base_args("verify-credited", None, target, GEN, &batch, "op-fault", "now succeeds", Some("evidence"))));
    assert!(!ok.already_applied);
    assert_eq!(ok.new_state, "credited_verified");
    let after = std::fs::read(w.ledger()).unwrap();
    assert!(after.starts_with(&before));
    assert_eq!(after[before.len()..].iter().filter(|b| **b == b'\n').count(), 1);

    // A live manager holding the real exclusive ledger lock makes disposition fail occupied promptly,
    // without touching bytes/state or network.
    let w2 = WorkDir::new("occupied");
    let (b2, _) = make_ambiguous(&w2, GEN, target, &[(UID, TAG.to_string(), 3, 5)]).await;
    let before2 = std::fs::read(w2.ledger()).unwrap();
    let live = mgr(&w2, GEN);
    let snap_before = live.snapshot();
    let start = std::time::Instant::now();
    let out = cli(&w2, &base_args("write-off-loss", None, target, GEN, &b2, "op-while-live", "must be refused", None));
    assert!(start.elapsed() < Duration::from_secs(3), "CLI must not wait/spin for lock");
    let err = rejected(&out);
    assert!(err.contains("ledger_occupied") && err.contains("active writer"), "{}", err);
    assert_eq!(live.snapshot(), snap_before);
    assert_eq!(live.status().dispositions.len(), 0);
    assert_eq!(live.snapshot().records[0].state, RecordState::Ambiguous);
    drop(live);
    assert_eq!(std::fs::read(w2.ledger()).unwrap(), before2, "occupied CLI changed raw bytes");

    // Unknown version / corrupt ledger fail closed byte-identical.
    let w3 = WorkDir::new("unknown-v3");
    std::fs::write(w3.ledger(), String::from_utf8(before.clone()).unwrap().replacen("\"v\":1", "\"v\":3", 1)).unwrap();
    let corrupt = std::fs::read(w3.ledger()).unwrap();
    let err = rejected(&cli(&w3, &base_args("verify-credited", None, target, GEN, &batch, "op-v3", "x", Some("ev"))));
    assert!(err.contains("ledger_unsupported_version"), "{}", err);
    assert_eq!(std::fs::read(w3.ledger()).unwrap(), corrupt);
    let w4 = WorkDir::new("corrupt");
    let mut bad = before.clone(); let idx = bad.iter().position(|b| *b == b'"').unwrap_or(0); bad[idx] = b'!';
    std::fs::write(w4.ledger(), &bad).unwrap();
    let err = rejected(&cli(&w4, &base_args("verify-credited", None, target, GEN, &batch, "op-corrupt", "x", Some("ev"))));
    assert!(err.contains("traffic ledger failed validation") || err.contains("ledger_"), "{}", err);
    assert_eq!(std::fs::read(w4.ledger()).unwrap(), bad);
    // No ledger: never creates one.
    let w5 = WorkDir::new("missing");
    let err = rejected(&cli(&w5, &base_args("write-off-loss", None, target, GEN, &batch, "op-missing", "x", None)));
    assert!(err.contains("ledger_not_found"), "{}", err);
    assert!(!w5.ledger().exists(), "disposition CLI must never create a missing ledger");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_ledger_targets_stay_independent_and_approved_batch_is_prioritized_over_new_pending() {
    let w = WorkDir::new("independent-targets");
    let ta = "7777777777777777777777777777777777777777777777777777777777777777";
    let tb = "8888888888888888888888888888888888888888888888888888888888888888";
    let (ba, _) = make_ambiguous(&w, GEN, ta, &[(UID, TAG.to_string(), 1, 2)]).await;
    // Target B is independent even though A is already ambiguous+paused in the same ledger.
    let (bb, ids_b) = make_ambiguous(&w, GEN, tb, &[(UID, TAG.to_string(), 3, 4)]).await;
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!(st.paused_targets, vec![ta.to_string(), tb.to_string()]);
    let ra = ok_receipt(&cli(&w, &base_args("verify-credited", None, ta, GEN, &ba, "op-ta", "verified a", Some("statement a"))));
    assert!(ra.target_still_paused == false);
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!(st.paused_targets, vec![tb.to_string()], "only resolved target A may be released");
    assert!(st.targets.iter().find(|t| t.target == ta).unwrap().paused == false);
    assert!(st.targets.iter().find(|t| t.target == tb).unwrap().paused);
    assert_eq!(st.records.iter().find(|r| r.id == ids_b[0]).unwrap().state, "ambiguous");
    let rb = ok_receipt(&cli(&w, &base_args("write-off-loss", None, tb, GEN, &bb, "op-tb", "loss b", None)));
    assert!(rb.target_still_paused == false);
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert!(st.paused_targets.is_empty());

    // Approved original batch is sent before a newly sampled ordinary pending record on the same
    // target. The pending record is not merged into the resend and later forms its own fresh batch.
    let wp = WorkDir::new("priority");
    let target = "abababababababababababababababababababababababababababababababab";
    let (batch, orig_ids) = make_ambiguous(&wp, GEN, target, &[(UID, TAG.to_string(), 111, 222)]).await;
    let _ = ok_receipt(&cli(&wp, &base_args("approve-resend", Some("accept-duplicate-risk"), target, GEN, &batch, "op-prio-approve", "approve original", None)));
    let m = mgr(&wp, GEN);
    // Same generation/counters must advance beyond prior observed watermarks (111/222); only the
    // increment (39/78) becomes new pending work while the approved original batch is pending send.
    let s = m.sample(target, &[su(UID, TAG, 150, 300)], false);
    assert_eq!(s.created.len(), 1);
    let new_id = s.created[0].id.clone();
    assert_eq!(s.created[0].state, RecordState::Pending);
    assert!(s.created[0].batch_id.is_none());
    let st = m.status();
    assert_eq!((st.totals.resend_approved, st.totals.pending, st.totals.ambiguous), (1, 1, 0));
    assert!(st.paused_targets.is_empty());
    let fake = FakeApi::ok();
    let api: Arc<dyn Api> = fake.clone();
    let users = vec![ui(UID, EMAIL)];
    let first = m.dispatch_pending(&api, target, "SSpanel", &users, false).await;
    assert_eq!(first.attempted_ids, orig_ids);
    assert_eq!(first.acked_ids, orig_ids);
    assert_eq!(fake.calls(), 1);
    let sent1 = fake.batches.lock().unwrap()[0].clone();
    assert_eq!(sent1.len(), 1);
    assert_eq!((sent1[0].uid, sent1[0].upload, sent1[0].download), (UID, 111, 222));
    let snap = m.snapshot();
    let orig = snap.records.iter().find(|r| r.id == orig_ids[0]).unwrap();
    let newer = snap.records.iter().find(|r| r.id == new_id).unwrap();
    assert_eq!((orig.state, orig.attempts, orig.batch_id.as_deref()), (RecordState::Acked, 2, Some(batch.as_str())));
    assert_eq!((newer.state, newer.attempts, newer.batch_id.as_deref()), (RecordState::Pending, 0, None));
    let second = m.dispatch_pending(&api, target, "SSpanel", &users, false).await;
    assert_eq!(second.attempted_ids, vec![new_id.clone()]);
    assert_eq!(second.acked_ids, vec![new_id.clone()]);
    assert_eq!(fake.calls(), 2);
    let sent2 = fake.batches.lock().unwrap()[1].clone();
    assert_eq!((sent2[0].uid, sent2[0].upload, sent2[0].download), (UID, 39, 78));
    let snap = m.snapshot();
    let newer = snap.records.iter().find(|r| r.id == new_id).unwrap();
    assert_eq!((newer.state, newer.attempts), (RecordState::Acked, 1));
    assert!(newer.batch_id.is_some() && newer.batch_id.as_deref() != Some(batch.as_str()));
    drop(m);
    let fs = frames(&wp);
    let ks: Vec<&str> = fs.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(ks, vec!["commit", "attempt_started", "ambiguous", "disposition", "commit", "attempt_started", "acked", "attempt_started", "acked"]);
    assert_eq!(fs[5]["event"]["attempt_no"], 2, "approved resend uses original batch attempt 2 first");
    assert_eq!(fs[5]["event"]["record_ids"], serde_json::json!(orig_ids));
    assert_eq!(fs[7]["event"]["attempt_no"], 1, "ordinary pending backlog later starts its own attempt 1 batch");
    assert_eq!(fs[7]["event"]["record_ids"], serde_json::json!([new_id]));
}

/// Spawn the real cargo xrayr binary with a test-build-only kill point, wait until the child writes
/// the marker at that exact point, verify it is still blocked, then hard-terminate it (Windows
/// TerminateProcess). The child never emits a receipt.
fn spawn_killed_cli(w: &WorkDir, extra: &[&str], point: &str) -> std::process::ExitStatus {
    let config = w.config();
    let marker = w.0.join(format!("kill-{}.marker", point));
    let _ = std::fs::remove_file(&marker);
    let mut child = Command::new(env!("CARGO_BIN_EXE_xrayr"))
        .args(["traffic-disposition", "-c", config.to_str().unwrap()])
        .args(extra)
        .env("XRAYR_TRAFFIC_TEST_KILL_POINT", point)
        .env("XRAYR_TRAFFIC_TEST_KILL_MARKER", &marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn real disposition CLI child");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(&marker) {
            if text.trim() == point {
                break;
            }
        }
        if let Some(status) = child.try_wait().expect("poll disposition child") {
            panic!("disposition child exited before reaching kill point {}: {:?}", point, status);
        }
        assert!(Instant::now() < deadline, "timed out waiting for real CLI child kill marker {}", point);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(child.try_wait().unwrap().is_none(), "child must still be blocked at {} when parent kills it", point);
    child.kill().expect("TerminateProcess real disposition CLI child");
    let status = child.wait().expect("reap killed disposition CLI child");
    assert!(!status.success(), "killed child must not report success");
    eprintln!("[disposition-kill] killed real child at {} status={:?}", point, status);
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_after_commit_approval_is_fully_durable_idempotent_and_successor_sends_once() {
    let w = WorkDir::new("kill-after-commit");
    let panel = MockPanel::start(HttpMode::Ack).await;
    let host = format!("http://127.0.0.1:{}", panel.port);
    let target = target_for(&host);
    let (batch, ids) = make_ambiguous(&w, GEN, &target, &[(UID, TAG.to_string(), 313, 414)]).await;
    let before = std::fs::read(w.ledger()).unwrap();
    let args = base_args("approve-resend", Some("confirmed-not-credited"), &target, GEN, &batch, "op-kill-after-commit", "approved before parent killed CLI", Some("panel confirms no credit ticket-901"));
    spawn_killed_cli(&w, &args, "after_commit");
    // The child was killed after append+sync committed but before any receipt was printed. The v2
    // disposition frame is nevertheless complete and durable in the ledger.
    let after_kill = std::fs::read(w.ledger()).unwrap();
    assert!(after_kill.starts_with(&before));
    let added = String::from_utf8(after_kill[before.len()..].to_vec()).unwrap();
    assert_eq!(added.matches('\n').count(), 1);
    let frame: serde_json::Value = serde_json::from_str(added.trim_end()).unwrap();
    assert_eq!((frame["v"].as_i64(), frame["seq"].as_i64(), frame["event"]["kind"].as_str()), (Some(2), Some(4), Some("disposition")));
    assert_eq!(frame["event"]["operation_id"], "op-kill-after-commit");
    assert_eq!(frame["event"]["new_state"], "resend_approved");
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!((st.ledger_healthy, st.records[0].state.as_str(), st.records[0].attempts, st.dispositions.len()), (true, "resend_approved", 1, 1));
    assert!(st.paused_targets.is_empty());
    // Same operation-id after restart returns already_applied=true from durable audit, appends nothing.
    let replay = ok_receipt(&cli(&w, &args));
    assert!(replay.already_applied);
    assert_eq!((replay.new_state.as_str(), replay.record_ids.clone()), ("resend_approved", ids.clone()));
    assert_eq!(std::fs::read(w.ledger()).unwrap(), after_kill, "post-crash idempotent retry must not append bytes");
    // A new normal manager reopens the committed ledger and sends the approved original batch once.
    let m = mgr(&w, GEN);
    assert!(m.ledger_error().is_none());
    assert_eq!(m.snapshot().records[0].state, RecordState::ResendApproved);
    let api = build_api("SSpanel", ApiConfig { api_host: host, node_id: 41, key: "kill-test-key".into(), node_type: "V2ray".into(), timeout: 2, ..Default::default() }).unwrap();
    let out = tokio::time::timeout(Duration::from_secs(8), m.dispatch_pending(&api, &target, "SSpanel", &[ui(UID, EMAIL)], false)).await.unwrap();
    assert_eq!((out.attempted_ids.clone(), out.acked_ids.clone()), (ids.clone(), ids.clone()));
    assert!(out.error.is_none() && out.ambiguous_ids.is_empty());
    let reqs = panel.requests();
    assert_eq!(reqs.len(), 1, "approved batch after crash recovery must be sent exactly once");
    assert_eq!(reqs[0].1, r#"{"data":[{"d":414,"u":313,"user_id":101}]}"#);
    let snap = m.snapshot();
    assert_eq!((snap.records[0].state, snap.records[0].attempts, snap.records[0].batch_id.as_deref()), (RecordState::Acked, 2, Some(batch.as_str())));
    assert_eq!(m.status().dispositions.len(), 1);
    drop(m);
    let fs = frames(&w);
    let ks: Vec<&str> = fs.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(ks, vec!["commit", "attempt_started", "ambiguous", "disposition", "attempt_started", "acked"]);
    assert_eq!(fs[4]["event"]["attempt_no"], 2);
    panel.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_before_commit_changes_no_bytes_and_same_op_still_commits_once_without_send() {
    let w = WorkDir::new("kill-before-commit");
    let panel = MockPanel::start(HttpMode::Ack).await;
    let host = format!("http://127.0.0.1:{}", panel.port);
    let target = target_for(&host);
    let (batch, ids) = make_ambiguous(&w, GEN, &target, &[(UID, TAG.to_string(), 21, 22)]).await;
    let before = std::fs::read(w.ledger()).unwrap();
    let args = base_args("approve-resend", Some("accept-duplicate-risk"), &target, GEN, &batch, "op-kill-before-commit", "operator accepted risk", None);
    spawn_killed_cli(&w, &args, "before_commit");
    assert_eq!(std::fs::read(w.ledger()).unwrap(), before, "killed before append must leave original ledger byte-identical");
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!((st.ledger_healthy, st.records[0].state.as_str(), st.records[0].attempts, st.dispositions.len()), (true, "ambiguous", 1, 0));
    assert_eq!(st.paused_targets, vec![target.clone()]);
    assert_eq!(panel.requests().len(), 0, "no report may be sent by offline CLI or before manager");
    // The operation-id was never committed, so the same explicit operation now succeeds for the first time.
    let r = ok_receipt(&cli(&w, &args));
    assert!(!r.already_applied);
    assert_eq!((r.new_state.as_str(), r.record_ids.clone()), ("resend_approved", ids));
    let after = std::fs::read(w.ledger()).unwrap();
    assert!(after.starts_with(&before));
    assert_eq!(after[before.len()..].iter().filter(|b| **b == b'\n').count(), 1);
    assert_eq!(panel.requests().len(), 0, "offline disposition itself has no network side effect");
    let m = mgr(&w, GEN);
    assert_eq!(m.snapshot().records[0].state, RecordState::ResendApproved);
    drop(m);
    panel.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_mid_frame_before_sync_leaves_torn_tail_ignored_then_normal_recovery_preserves_ambiguous() {
    let w = WorkDir::new("kill-torn-frame");
    let target = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let (batch, ids) = make_ambiguous(&w, GEN, target, &[(UID, TAG.to_string(), 51, 52)]).await;
    let before = std::fs::read(w.ledger()).unwrap();
    let args = base_args("verify-credited", None, target, GEN, &batch, "op-kill-torn", "verified with evidence", Some("bank statement"));
    spawn_killed_cli(&w, &args, "after_partial_write_before_sync");
    let torn = std::fs::read(w.ledger()).unwrap();
    assert!(torn.starts_with(&before), "original committed prefix must be intact");
    let tail = &torn[before.len()..];
    assert!(!tail.is_empty() && !tail.contains(&b'\n'), "killed mid-frame leaves one uncommitted partial frame without newline");
    // Offline read/view ignores the torn tail in memory, reports no terminal state/audit and stays paused.
    let st: TrafficStatus = serde_json::from_str(&traffic_status_json(&w.config(), false).unwrap()).unwrap();
    assert_eq!(st.uncommitted_tail_bytes, tail.len() as u64);
    assert_eq!((st.records[0].state.as_str(), st.dispositions.len()), ("ambiguous", 0));
    assert_eq!(st.paused_targets, vec![target.to_string()]);
    // Offline disposition itself refuses a torn ledger without modifying/truncating it.
    let e = rejected(&cli(&w, &args));
    assert!(e.contains("ledger_torn_tail"), "{}", e);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), torn);
    // Normal healthy manager recovery discards only the uncommitted torn tail; original still ambiguous/paused,
    // no audit, no send, attempts still 1.
    let m = mgr(&w, GEN);
    assert!(m.ledger_error().is_none(), "{:?}", m.ledger_error());
    let snap = m.snapshot();
    assert_eq!((snap.records[0].state, snap.records[0].attempts), (RecordState::Ambiguous, 1));
    assert_eq!(snap.records[0].id, ids[0]);
    assert_eq!(snap.paused_targets, vec![target.to_string()]);
    assert!(m.status().dispositions.is_empty());
    drop(m);
    assert_eq!(std::fs::read(w.ledger()).unwrap(), before, "normal recovery removed only uncommitted tail");
    // Same operation-id was not committed by the killed child and now commits normally as first success.
    let r = ok_receipt(&cli(&w, &args));
    assert!(!r.already_applied);
    assert_eq!(r.new_state, "credited_verified");
    let after = std::fs::read(w.ledger()).unwrap();
    assert!(after.starts_with(&before));
    let fs = frames(&w);
    assert_eq!(fs.len(), 4);
    assert_eq!((fs[3]["v"].as_i64(), fs[3]["event"]["kind"].as_str()), (Some(2), Some("disposition")));
}

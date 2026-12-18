#![cfg(feature = "test-utils")]
//! S3 public authority boundary tests: real temporary ledgers, deterministic reader/fault hooks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::process::{Child, Command, Stdio};
use xrayr::api::*;
use xrayr::service::traffic::*;
use xrayr::xray::grpc::StatRead;

const TAG: &str = "vless-in|alice@example.test|101";
const UID: i64 = 101;
const EMAIL: &str = "alice@example.test";
const EXEC: &str = "reload-exec-1";
fn target(ch: char) -> String { ch.to_string().repeat(64) }
struct Work(PathBuf);
impl Work {
    fn new(label: &str) -> Self {
        static C: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_TRAFFIC_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let p = root.join(format!("s3-{}-{}-{}", label, std::process::id(), C.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for Work {
    fn drop(&mut self) {
        if std::env::var_os("XRAYR_S3_KEEP").is_some() {
            eprintln!("[s3] kept real ledger workdir {}", self.0.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
fn mraw(m: &TrafficManager) -> Vec<u8> { m.test_read_ledger_bytes().unwrap() }
fn disk_status(m: &TrafficManager) -> TrafficStatus { serde_json::from_str(&std::fs::read_to_string(m.status_path()).unwrap()).unwrap() }
fn up(v: i64) -> StatRead { StatRead::Value(v) }
fn su(u: StatRead, d: StatRead) -> Vec<SampledUser> { vec![SampledUser { uid: UID, user_tag: TAG.into(), up: u, down: d }] }
fn evidence_opt(pred: &str, pid: Option<u32>) -> ReserveEvidence { ReserveEvidence { executor_id: EXEC.into(), predecessor_generation: pred.into(), predecessor_pid: pid, predecessor_cleanup_confirmed: true } }
fn evidence(pred: &str, pid: u32) -> ReserveEvidence { evidence_opt(pred, Some(pid)) }
fn cleanup(gen: &str, pid: Option<u32>) -> CleanupConfirmedEvidence { CleanupConfirmedEvidence { executor_id: EXEC.into(), generation: gen.into(), candidate_pid: pid, cleanup_confirmed: true } }
fn ready(pid: u32) -> CandidateReadyEvidence { CandidateReadyEvidence { candidate_pid: pid, api_ready_asserted: true, api_port: Some(18443), readiness_evidence_sha256: Some("a".repeat(64)) } }
struct Reader { vals: Mutex<HashMap<String, StatRead>>, reads: AtomicUsize }
impl Reader {
    fn new(tag: &str, u: i64, d: i64) -> Self {
        let mut m = HashMap::new();
        m.insert(format!("user>>>{}>>>traffic>>>uplink", tag), up(u));
        m.insert(format!("user>>>{}>>>traffic>>>downlink", tag), up(d));
        Self { vals: Mutex::new(m), reads: AtomicUsize::new(0) }
    }
}
#[async_trait::async_trait]
impl SealStatReader for Reader {
    async fn read_stat(&self, name: &str) -> StatRead { self.reads.fetch_add(1, Ordering::SeqCst); self.vals.lock().unwrap().get(name).cloned().unwrap_or(StatRead::Missing) }
}
fn seal_plan(t: &str) -> SealPlan { SealPlan { targets: vec![SealTargetPlan { target: t.into(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] }] } }
async fn sealed_g0(w: &Work, gen: &str, t: &str) -> TrafficManager {
    let m = TrafficManager::open_with_generation(w.path(), gen.into());
    assert!(m.sample(t, &su(up(100), up(200)), false).ledger_error.is_none());
    let r = Reader::new(TAG, 150, 260);
    let got = match m.seal_generation(&r, gen, &seal_plan(t)).await { SealOutcome::Sealed(r) => r, other => panic!("seal failed {:?}", other) };
    assert!(!got.already_sealed && got.created_record_ids.len() == 1);
    m
}
struct FakeApi { fail: AtomicBool, calls: AtomicUsize, batches: Mutex<Vec<Vec<UserTraffic>>> }
impl FakeApi {
    fn ok() -> Arc<Self> { Arc::new(Self { fail: AtomicBool::new(false), calls: AtomicUsize::new(0), batches: Mutex::new(vec![]) }) }
    fn fail() -> Arc<Self> { let a = Self::ok(); a.fail.store(true, Ordering::SeqCst); a }
    fn calls(&self) -> usize { self.calls.load(Ordering::SeqCst) }
}
#[async_trait::async_trait]
impl Api for FakeApi {
    async fn get_node_info(&self) -> ApiResult<NodeInfo> { Err(ApiError::other("fake")) }
    async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> { Err(ApiError::other("fake")) }
    async fn report_node_status(&self, _: &NodeStatus) -> ApiResult<()> { Ok(()) }
    async fn report_node_online_users(&self, _: &[OnlineUser]) -> ApiResult<()> { Ok(()) }
    async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
        self.calls.fetch_add(1, Ordering::SeqCst); self.batches.lock().unwrap().push(traffic.to_vec());
        if self.fail.load(Ordering::SeqCst) { Err(ApiError::other("ambiguous")) } else { Ok(()) }
    }
    fn describe(&self) -> ClientInfo { ClientInfo::default() }
    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> { Ok(vec![]) }
    async fn report_illegal(&self, _: &[DetectResult]) -> ApiResult<()> { Ok(()) }
    fn debug(&self) {}
}
fn ui() -> Vec<UserInfo> { vec![UserInfo { uid: UID, email: EMAIL.into(), ..Default::default() }] }
fn rejected_reserve(o: ReserveOutcome) -> ReserveReject { match o { ReserveOutcome::Rejected { reason } => reason, _ => panic!("expected reserve reject") } }
fn rejected_activate(o: ActivateOutcome) -> ActivateReject { match o { ActivateOutcome::Rejected { reason } => reason, _ => panic!("expected activate reject") } }

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_v04_predecessor_pid_option_exact_none_roundtrip_restart_and_rejections() {
    let t = target('a');
    // (1) Never-spawned reserved G1: terminate with durable None, then None may reserve G2.
    let w = Work::new("v04-none");
    let g0 = sealed_g0(&w, "legacy-g0", &t).await;
    let raw0 = mraw(&g0);
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence_opt("legacy-g0", None)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence_opt("legacy-g0", Some(0))).await), ReserveReject::InvalidEvidence);
    assert_eq!(mraw(&g0), raw0, "all malformed/mismatched legacy predecessor evidence zero bytes");
    let tok1 = match g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("legacy Some(nonzero) reserve") };
    let g1 = tok1.generation().to_string();
    let term = match g0.terminate_unsealed(&cleanup(&g1, None), TerminateReason::SpawnFailed).await { TerminateOutcome::TerminatedUnsealed { receipt } => receipt, other => panic!("None cleanup terminate: {:?}", other) };
    assert_eq!((term.generation.as_str(), term.candidate_pid, term.risk, term.unknown_tail_possible, term.executor_id.as_str()), (g1.as_str(), None, UnknownTailRisk::Possible, true, EXEC));
    let raw_term = mraw(&g0);
    // Durable None accepts only None; any Some (including nonzero/0) and wrong executor reject zero.
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence(&g1, 2002)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence_opt(&g1, Some(0))).await), ReserveReject::InvalidEvidence);
    let wrong = ReserveEvidence { executor_id: "wrong-exec".into(), ..evidence_opt(&g1, None) };
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&wrong).await), ReserveReject::PredecessorMismatch);
    let mut no_cleanup = evidence_opt(&g1, None); no_cleanup.predecessor_cleanup_confirmed = false;
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&no_cleanup).await), ReserveReject::CleanupUnconfirmed);
    assert_eq!(mraw(&g0), raw_term);
    let tok2 = match g0.reserve_generation_attempt(&evidence_opt(&g1, None)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("None predecessor must reserve G2") };
    let g2id = tok2.generation().to_string(); assert_ne!(g2id, g1);
    let g2 = match TrafficManager::activate_reserved_generation(&tok2, &ready(3003)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate G2") };
    assert_eq!(g2.generation(), g2id);
    let fs: Vec<serde_json::Value> = String::from_utf8(mraw(&g2)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let reserved: Vec<&serde_json::Value> = fs.iter().filter(|f| f["event"]["kind"] == "generation_reserved").collect();
    let terminated: Vec<&serde_json::Value> = fs.iter().filter(|f| f["event"]["kind"] == "generation_terminated_unsealed").collect();
    assert_eq!(reserved.len(), 2); assert_eq!(terminated.len(), 1);
    assert_eq!(reserved[0]["event"]["predecessor_pid"], serde_json::json!(1001));
    assert_eq!(reserved[1]["event"]["predecessor_pid"], serde_json::Value::Null);
    assert_eq!(reserved[1]["event"]["predecessor_generation"], g1);
    assert_eq!(terminated[0]["event"]["candidate_pid"], serde_json::Value::Null);
    assert_eq!(terminated[0]["event"]["reason_code"], "spawn_failed");
    assert!(matches!(g2.generation_state(&g1), GenerationState::TerminatedUnsealed { risk: UnknownTailRisk::Possible, .. }));
    assert!(matches!(g2.generation_state("legacy-g0"), GenerationState::Sealed(_)));

    // (2) Restart on durable None terminated G1: recovered closed G1 facade reserves G2 with None.
    let wr = Work::new("v04-restart-none");
    let g0r = sealed_g0(&wr, "legacy-g0", &t).await;
    let tokr = match g0r.reserve_generation_attempt(&evidence("legacy-g0", 1101)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve G1") };
    let g1r = tokr.generation().to_string();
    assert!(matches!(g0r.terminate_unsealed(&cleanup(&g1r, None), TerminateReason::SpawnFailed).await, TerminateOutcome::TerminatedUnsealed { .. }));
    let raw_before_restart = mraw(&g0r);
    drop(g0r); drop(tokr);
    let rec = TrafficManager::recover_authority(wr.path());
    assert_eq!(rec.generation(), g1r);
    assert_eq!(rec.authority_health(), AuthorityHealth::Healthy);
    assert!(matches!(rec.generation_state(&g1r), GenerationState::TerminatedUnsealed { ref reason_code, risk: UnknownTailRisk::Possible, unknown_tail_possible: true } if reason_code == "spawn_failed"));
    assert_eq!(mraw(&rec), raw_before_restart);
    assert_eq!(rejected_reserve(rec.reserve_generation_attempt(&evidence(&g1r, 5005)).await), ReserveReject::PredecessorMismatch);
    let tok2r = match rec.reserve_generation_attempt(&evidence_opt(&g1r, None)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("restart None reserve G2") };
    let g2r = tok2r.generation().to_string(); assert_ne!(g2r, g1r);
    let facade2 = match TrafficManager::activate_reserved_generation(&tok2r, &ready(4004)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate G2 after restart") };
    assert_eq!(facade2.generation(), g2r);
    assert!(matches!(facade2.generation_state("legacy-g0"), GenerationState::Sealed(_)));
    assert!(matches!(facade2.generation_state(&g1r), GenerationState::TerminatedUnsealed { .. }));
    assert_eq!(facade2.authority_health(), AuthorityHealth::Healthy);

    // (3a) Terminated Some(p): None/wrong/0 reject zero bytes; exact Some(p) succeeds.
    let ws = Work::new("v04-some-terminated");
    let g0s = sealed_g0(&ws, "legacy-g0", &t).await;
    let tok = match g0s.reserve_generation_attempt(&evidence("legacy-g0", 1201)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let gid = tok.generation().to_string();
    let gf = match TrafficManager::activate_reserved_generation(&tok, &ready(2202)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    assert!(matches!(gf.terminate_unsealed(&cleanup(&gid, Some(2202)), TerminateReason::EarlyExit).await, TerminateOutcome::TerminatedUnsealed { .. }));
    let raw = mraw(&gf);
    assert_eq!(rejected_reserve(gf.reserve_generation_attempt(&evidence_opt(&gid, None)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(gf.reserve_generation_attempt(&evidence(&gid, 2299)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(gf.reserve_generation_attempt(&evidence_opt(&gid, Some(0))).await), ReserveReject::InvalidEvidence);
    assert_eq!(mraw(&gf), raw);
    assert!(matches!(gf.reserve_generation_attempt(&evidence(&gid, 2202)).await, ReserveOutcome::Reserved(_)));

    // (3b) Sealed activated Some(p): None/wrong/0 reject zero bytes; exact Some(p) succeeds.
    let wa = Work::new("v04-some-sealed");
    let g0a = sealed_g0(&wa, "legacy-g0", &t).await;
    let tok = match g0a.reserve_generation_attempt(&evidence("legacy-g0", 1301)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let gida = tok.generation().to_string();
    let ga = match TrafficManager::activate_reserved_generation(&tok, &ready(3303)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    assert!(ga.sample(&t, &su(up(9), up(10)), false).ledger_error.is_none());
    let seal = Reader::new(TAG, 12, 15);
    assert!(matches!(ga.seal_generation(&seal, &gida, &seal_plan(&t)).await, SealOutcome::Sealed(_)));
    let raw = mraw(&ga);
    assert_eq!(rejected_reserve(ga.reserve_generation_attempt(&evidence_opt(&gida, None)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(ga.reserve_generation_attempt(&evidence(&gida, 3999)).await), ReserveReject::PredecessorMismatch);
    assert_eq!(rejected_reserve(ga.reserve_generation_attempt(&evidence_opt(&gida, Some(0))).await), ReserveReject::InvalidEvidence);
    assert_eq!(mraw(&ga), raw);
    assert!(matches!(ga.reserve_generation_attempt(&evidence(&gida, 3303)).await, ReserveOutcome::Reserved(_)));

    // Test-only deterministic CSPRNG collision hook: seen legacy generation is skipped.
    let wc = Work::new("v04-mint-collision");
    let gc = sealed_g0(&wc, "legacy-g0", &t).await;
    assert!(gc.test_push_generation_mints(&["legacy-g0", "forced-fresh-generation-000001"]));
    let tc = match gc.reserve_generation_attempt(&evidence("legacy-g0", 1401)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve collision") };
    assert_eq!(tc.generation(), "forced-fresh-generation-000001");
}

#[test]
#[ignore = "helper process spawned by S3 lock-continuity assertions"]
fn s3_lock_contender_helper() {
    let Some(dir) = std::env::var_os("XRAYR_S3_LOCK_DIR") else { return };
    let m = TrafficManager::open_with_generation(Path::new(&dir), "external-os-contender".into());
    assert!(m.ledger_error().is_some(), "external child must observe parent lifetime lock");
    let s = m.sample(&target('a'), &su(up(1), up(2)), false);
    assert!(s.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"), "{:?}", s.ledger_error);
    assert!(m.test_read_ledger_bytes().is_err(), "contender must not own readable ledger handle");
}
fn assert_os_contender_refused(dir: &Path, phase: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "s3_lock_contender_helper", "--nocapture"])
        .env("XRAYR_S3_LOCK_DIR", dir)
        .output().expect("spawn real OS lock contender child");
    assert!(out.status.success(), "external lock contender at {} failed: stdout={} stderr={}", phase, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn spawn_s3_helper(mode: &str, dir: &Path, gen: &str, pid: u32, point: &str, marker: &Path) -> Child {
    let _ = std::fs::remove_file(marker);
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "s3_kill_helper", "--nocapture", "--test-threads=1"])
        .env("XRAYR_S3_CHILD_MODE", mode)
        .env("XRAYR_S3_CHILD_DIR", dir)
        .env("XRAYR_S3_CHILD_GEN", gen)
        .env("XRAYR_S3_CHILD_PID", pid.to_string())
        .env("XRAYR_TRAFFIC_TEST_KILL_POINT", point)
        .env("XRAYR_TRAFFIC_TEST_KILL_MARKER", marker)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().expect("spawn real S3 helper child")
}
fn kill_at_marker(mut child: Child, marker: &Path, point: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if std::fs::read_to_string(marker).map(|s| s.trim() == point).unwrap_or(false) { break; }
        if let Ok(Some(st)) = child.try_wait() { panic!("helper exited before kill point {}: {:?}", point, st); }
        assert!(std::time::Instant::now() < deadline, "timeout waiting helper marker {}", point);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(child.try_wait().unwrap().is_none(), "helper must still be blocked at {}", point);
    child.kill().expect("TerminateProcess helper");
    let status = child.wait().expect("wait killed helper");
    assert!(!status.success());
    eprintln!("[s3-kill] real child killed at {} status={:?}", point, status);
}

#[test]
#[ignore = "helper process spawned by S3 SIGKILL matrix"]
fn s3_kill_helper() {
    let (Ok(mode), Ok(dir)) = (std::env::var("XRAYR_S3_CHILD_MODE"), std::env::var("XRAYR_S3_CHILD_DIR")) else { return };
    let generation = std::env::var("XRAYR_S3_CHILD_GEN").unwrap_or_default();
    let pid: u32 = std::env::var("XRAYR_S3_CHILD_PID").ok().and_then(|p| p.parse().ok()).unwrap_or(0);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    match mode.as_str() {
        "reserve" => {
            let m = TrafficManager::open_with_generation(Path::new(&dir), generation.clone());
            let out = rt.block_on(m.reserve_generation_attempt(&evidence(&generation, pid)));
            panic!("reserve helper was not killed at hook: {:?}", out);
        }
        "activate" => {
            let m = TrafficManager::open_with_generation(Path::new(&dir), generation.clone());
            let tok = match rt.block_on(m.reserve_generation_attempt(&evidence(&generation, pid.saturating_sub(1)))) {
                ReserveOutcome::Reserved(t) => t, other => panic!("activate helper reserve failed: {:?}", other),
            };
            let out = rt.block_on(TrafficManager::activate_reserved_generation(&tok, &ready(pid)));
            panic!("activate helper was not killed at hook: {:?}", out);
        }
        "terminate" => {
            let m = TrafficManager::recover_authority(Path::new(&dir));
            assert_eq!(m.generation(), generation);
            let out = rt.block_on(m.terminate_unsealed(&cleanup(&generation, Some(pid)), TerminateReason::EarlyExit));
            panic!("terminate helper was not killed at hook: {:?}", out);
        }
        other => panic!("unknown S3 helper mode {}", other),
    }
}

#[test]
#[ignore = "real sleeper candidate process for S3 SIGKILL matrix"]
fn s3_sleeper_helper() {
    if std::env::var_os("XRAYR_S3_SLEEPER").is_some() { std::thread::sleep(std::time::Duration::from_secs(120)); }
}
fn spawn_real_candidate() -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "s3_sleeper_helper", "--nocapture", "--test-threads=1"])
        .env("XRAYR_S3_SLEEPER", "1").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().expect("spawn real sleeper candidate process")
}
fn kill_real_candidate(mut c: Child) -> u32 {
    let pid = c.id();
    assert!(c.try_wait().unwrap().is_none(), "real candidate {} must be alive before cleanup", pid);
    c.kill().expect("kill real candidate");
    let _ = c.wait().expect("wait real candidate");
    eprintln!("[s3-kill] real candidate pid={} killed and reaped (cleanup confirmed)", pid);
    pid
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_real_child_sigkill_matrix_reserve_activate_terminate_before_after_torn() {
    let t = target('a');
    // A. reserve before commit: helper killed while blocked before append; disk stays old sealed, no token.
    let wa = Work::new("kill-reserve-before");
    let g0 = sealed_g0(&wa, "legacy-g0", &t).await; let baseline = mraw(&g0); drop(g0);
    let marker = wa.path().join("kill.marker");
    let child = spawn_s3_helper("reserve", wa.path(), "legacy-g0", 1001, "s3_reserve_before_commit", &marker);
    kill_at_marker(child, &marker, "s3_reserve_before_commit");
    assert_eq!(std::fs::read(wa.path().join(TRAFFIC_LEDGER_FILE)).unwrap(), baseline);
    let reopened = TrafficManager::open_with_generation(wa.path(), "legacy-g0".into());
    assert_eq!(reopened.authority_health(), AuthorityHealth::Healthy);
    assert!(matches!(reopened.generation_state("legacy-g0"), GenerationState::Sealed(_)));
    assert_eq!(String::from_utf8(mraw(&reopened)).unwrap().matches("generation_reserved").count(), 0);
    drop(reopened);

    // B. reserve after durable commit but before token returned: disk reserved, no facade/token; recover inert risk, cleanup None closes.
    let wb = Work::new("kill-reserve-after");
    let g0b = sealed_g0(&wb, "legacy-g0", &t).await; let baseline_b = mraw(&g0b); let marker_b = wb.path().join("kill.marker"); drop(g0b);
    let child = spawn_s3_helper("reserve", wb.path(), "legacy-g0", 1001, "s3_reserve_after_commit", &marker_b);
    kill_at_marker(child, &marker_b, "s3_reserve_after_commit");
    let raw_b = std::fs::read(wb.path().join(TRAFFIC_LEDGER_FILE)).unwrap();
    assert!(raw_b.starts_with(&baseline_b) && raw_b.len() > baseline_b.len());
    let frames: Vec<serde_json::Value> = String::from_utf8(raw_b.clone()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let reserved = frames.last().unwrap(); assert_eq!(reserved["event"]["kind"], "generation_reserved");
    let g1 = reserved["event"]["generation"].as_str().unwrap().to_string();
    let rec = TrafficManager::recover_authority(wb.path());
    assert_eq!(rec.generation(), g1);
    assert_eq!(rec.authority_health(), AuthorityHealth::RecoveryReview);
    assert_eq!(rec.generation_state(&g1), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ReservedUnconfirmed });
    assert!(mraw(&rec) == raw_b);
    assert!(matches!(rec.terminate_unsealed(&cleanup(&g1, None), TerminateReason::SpawnFailed).await, TerminateOutcome::TerminatedUnsealed { receipt } if receipt.candidate_pid.is_none() && receipt.unknown_tail_possible));
    assert_eq!(rec.authority_health(), AuthorityHealth::Healthy);
    drop(rec);

    // C. real candidate spawned but never activated; helper killed after reservation; candidate then hard-killed/reaped -> cleanup Some(actual) matches reserved rules.
    let wc = Work::new("kill-spawn-unactivated");
    let g0c = sealed_g0(&wc, "legacy-g0", &t).await; let marker_c = wc.path().join("kill.marker"); drop(g0c);
    let child = spawn_s3_helper("reserve", wc.path(), "legacy-g0", 1001, "s3_reserve_after_commit", &marker_c);
    kill_at_marker(child, &marker_c, "s3_reserve_after_commit");
    let raw_c = std::fs::read(wc.path().join(TRAFFIC_LEDGER_FILE)).unwrap();
    let frames_c: Vec<serde_json::Value> = String::from_utf8(raw_c).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let g1c = frames_c.last().unwrap()["event"]["generation"].as_str().unwrap().to_string();
    let candidate = spawn_real_candidate();
    std::thread::sleep(std::time::Duration::from_millis(80));
    let actual_pid = kill_real_candidate(candidate);
    let rec_c = TrafficManager::recover_authority(wc.path());
    assert_eq!(rec_c.generation(), g1c);
    assert_eq!(rec_c.generation_state(&g1c), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ReservedUnconfirmed });
    assert!(matches!(rec_c.terminate_unsealed(&cleanup(&g1c, Some(actual_pid)), TerminateReason::EarlyExit).await, TerminateOutcome::TerminatedUnsealed { receipt } if receipt.candidate_pid == Some(actual_pid) && receipt.risk == UnknownTailRisk::Possible));
    drop(rec_c);

    // D. activation blocked before commit: helper reserved G1 then killed before activated append; real candidate cleanup Some(actual) closes reserved.
    let wd = Work::new("kill-activate-before");
    let g0d = sealed_g0(&wd, "legacy-g0", &t).await; let marker_d = wd.path().join("kill.marker"); drop(g0d);
    let candidate_d = spawn_real_candidate(); let pid_d = candidate_d.id();
    let child = spawn_s3_helper("activate", wd.path(), "legacy-g0", pid_d, "s3_activate_before_commit", &marker_d);
    kill_at_marker(child, &marker_d, "s3_activate_before_commit");
    let raw_d = std::fs::read(wd.path().join(TRAFFIC_LEDGER_FILE)).unwrap(); let text_d = String::from_utf8(raw_d.clone()).unwrap();
    assert_eq!(text_d.matches("generation_reserved").count(), 1);
    assert_eq!(text_d.matches("generation_activated").count(), 0);
    let actual_d = kill_real_candidate(candidate_d);
    let g1d = text_d.lines().last().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).unwrap()["event"]["generation"].as_str().unwrap().to_string();
    let rec_d = TrafficManager::recover_authority(wd.path());
    assert_eq!(rec_d.generation(), g1d);
    assert!(matches!(rec_d.generation_state(&g1d), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ReservedUnconfirmed }));
    assert!(matches!(rec_d.terminate_unsealed(&cleanup(&g1d, Some(actual_d)), TerminateReason::EarlyExit).await, TerminateOutcome::TerminatedUnsealed { .. }));
    drop(rec_d);

    // E. activation durable then killed before receipt: disk bound-active, restart RecoveryReview ActivatedUnsealed (never Healthy+BoundActive), cleanup Some(persisted) closes then reserve/activate G2.
    let we = Work::new("kill-activate-after");
    let g0e = sealed_g0(&we, "legacy-g0", &t).await; let marker_e = we.path().join("kill.marker"); drop(g0e);
    let candidate_e = spawn_real_candidate(); let pid_e = candidate_e.id();
    let child = spawn_s3_helper("activate", we.path(), "legacy-g0", pid_e, "s3_activate_after_commit", &marker_e);
    kill_at_marker(child, &marker_e, "s3_activate_after_commit");
    let raw_e = mraw_bytes(we.path()); let text_e = String::from_utf8(raw_e.clone()).unwrap();
    assert_eq!(text_e.matches("generation_activated").count(), 1);
    let actual_e = kill_real_candidate(candidate_e);
    let g1e = text_e.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).find(|f| f["event"]["kind"] == "generation_activated").unwrap()["event"]["generation"].as_str().unwrap().to_string();
    let rec_e = TrafficManager::recover_authority(we.path());
    assert_eq!(rec_e.generation(), g1e);
    assert_eq!(rec_e.authority_health(), AuthorityHealth::RecoveryReview);
    assert_eq!(rec_e.generation_state(&g1e), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ActivatedUnsealed });
    assert_eq!(rec_e.sample(&t, &su(up(1), up(2)), false).skipped.as_deref(), Some("recovery_review"));
    assert!(mraw(&rec_e) == raw_e, "recovery inert does not append/read");
    assert!(matches!(rec_e.terminate_unsealed(&cleanup(&g1e, Some(actual_e)), TerminateReason::EarlyExit).await, TerminateOutcome::TerminatedUnsealed { .. }));
    assert_eq!(rec_e.authority_health(), AuthorityHealth::Healthy);
    let tok_e = match rec_e.reserve_generation_attempt(&evidence(&g1e, actual_e)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve G2 after cleanup") };
    let g2e = tok_e.generation().to_string(); assert_ne!(g2e, g1e);
    let g2f = match TrafficManager::activate_reserved_generation(&tok_e, &ready(6006)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate G2") };
    assert_eq!((g2f.generation(), g2f.authority_health()), (g2e.as_str(), AuthorityHealth::Healthy));
    drop((rec_e, g2f));

    // F. terminate before commit killed: disk remains activated-unsealed; recover review still not terminated; later confirmed terminate closes.
    let wf = Work::new("kill-terminate-before");
    let g0f = sealed_g0(&wf, "legacy-g0", &t).await;
    let tokf = match g0f.reserve_generation_attempt(&evidence("legacy-g0", 1501)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let g1f = tokf.generation().to_string();
    let facf = match TrafficManager::activate_reserved_generation(&tokf, &ready(4505)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    let baseline_f = mraw(&facf); drop((facf, tokf, g0f));
    let marker_f = wf.path().join("kill.marker");
    let child = spawn_s3_helper("terminate", wf.path(), &g1f, 4505, "s3_terminate_before_commit", &marker_f);
    kill_at_marker(child, &marker_f, "s3_terminate_before_commit");
    assert_eq!(std::fs::read(wf.path().join(TRAFFIC_LEDGER_FILE)).unwrap(), baseline_f);
    let rec_f = TrafficManager::recover_authority(wf.path());
    assert_eq!(rec_f.authority_health(), AuthorityHealth::RecoveryReview);
    assert!(matches!(rec_f.generation_state(&g1f), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ActivatedUnsealed }));
    assert!(matches!(rec_f.terminate_unsealed(&cleanup(&g1f, Some(4505)), TerminateReason::RecoveryCleanup).await, TerminateOutcome::TerminatedUnsealed { .. }));
    drop(rec_f);

    // G. terminate durable then killed before receipt: disk terminated fact survives; restart Healthy closed Terminated risk Possible, not recovery/unsealed.
    let wg = Work::new("kill-terminate-after");
    let g0g = sealed_g0(&wg, "legacy-g0", &t).await;
    let tokg = match g0g.reserve_generation_attempt(&evidence("legacy-g0", 1601)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let g1g = tokg.generation().to_string();
    let facg = match TrafficManager::activate_reserved_generation(&tokg, &ready(4606)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    let baseline_g = mraw(&facg); drop((facg, tokg, g0g));
    let marker_g = wg.path().join("kill.marker");
    let child = spawn_s3_helper("terminate", wg.path(), &g1g, 4606, "s3_terminate_after_commit", &marker_g);
    kill_at_marker(child, &marker_g, "s3_terminate_after_commit");
    let raw_g = std::fs::read(wg.path().join(TRAFFIC_LEDGER_FILE)).unwrap();
    assert!(raw_g.starts_with(&baseline_g) && raw_g.len() > baseline_g.len());
    let rec_g = TrafficManager::recover_authority(wg.path());
    assert_eq!(rec_g.generation(), g1g);
    assert_eq!(rec_g.authority_health(), AuthorityHealth::Healthy);
    assert!(matches!(rec_g.generation_state(&g1g), GenerationState::TerminatedUnsealed { ref reason_code, risk: UnknownTailRisk::Possible, unknown_tail_possible: true } if reason_code == "early_exit"));
    assert_eq!(mraw(&rec_g), raw_g);
    let tok_g2 = match rec_g.reserve_generation_attempt(&evidence(&g1g, 4606)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve G2 after durable terminated") };
    assert_ne!(tok_g2.generation(), g1g);
    drop(rec_g);

    // H. terminate torn tail before sync: helper killed mid-frame; normal recovery discards only torn tail and retains activated-unsealed truth (not terminated).
    let wh = Work::new("kill-terminate-torn");
    let g0h = sealed_g0(&wh, "legacy-g0", &t).await;
    let tokh = match g0h.reserve_generation_attempt(&evidence("legacy-g0", 1701)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let g1h = tokh.generation().to_string();
    let fach = match TrafficManager::activate_reserved_generation(&tokh, &ready(4707)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    let baseline_h = mraw(&fach); drop((fach, tokh, g0h));
    let marker_h = wh.path().join("kill.marker");
    let child = spawn_s3_helper("terminate", wh.path(), &g1h, 4707, "after_partial_write_before_sync", &marker_h);
    kill_at_marker(child, &marker_h, "after_partial_write_before_sync");
    let torn = std::fs::read(wh.path().join(TRAFFIC_LEDGER_FILE)).unwrap();
    assert!(torn.starts_with(&baseline_h));
    let tail = &torn[baseline_h.len()..];
    assert!(!tail.is_empty() && !tail.contains(&b'\n'), "torn terminated frame has no newline");
    let rec_h = TrafficManager::recover_authority(wh.path());
    assert_eq!(rec_h.generation(), g1h);
    assert_eq!(rec_h.authority_health(), AuthorityHealth::RecoveryReview);
    assert!(matches!(rec_h.generation_state(&g1h), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ActivatedUnsealed }));
    assert_eq!(mraw(&rec_h), baseline_h, "normal recovery discarded only uncommitted torn tail");
    assert!(matches!(rec_h.terminate_unsealed(&cleanup(&g1h, Some(4707)), TerminateReason::RecoveryCleanup).await, TerminateOutcome::TerminatedUnsealed { .. }));
    drop(rec_h);
}
fn mraw_bytes(dir: &Path) -> Vec<u8> {
    // Only called after the child holding the lock has been killed and reaped.
    std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_quarantine_is_generation_target_scoped_and_per_gen_halt_does_not_block_retired_other_gen() {
    let w = Work::new("scope");
    let ta = target('a');
    let td = target('d');
    let tc = target('c');
    let g0 = TrafficManager::open_with_generation(w.path(), "legacy-g0".into());
    assert!(g0.sample(&ta, &su(up(100), up(200)), false).created.len() == 1);
    let fail: Arc<dyn Api> = FakeApi::fail();
    let first = g0.dispatch_pending(&fail, &ta, "SSpanel", &ui(), false).await;
    assert_eq!(first.ambiguous_ids.len(), 1);
    assert_eq!(g0.snapshot().paused_targets, vec![ta.clone()]);
    assert!(g0.is_paused(&ta) && !g0.is_paused(&td));
    // Another target on same generation is not paused and can be sampled/sealed.
    assert!(g0.sample(&td, &su(up(10), up(20)), false).created.len() == 1);
    let reader = Reader::new(TAG, 150, 260);
    let plan = SealPlan { targets: vec![
        SealTargetPlan { target: ta.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] },
        SealTargetPlan { target: td.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] },
    ] };
    assert!(matches!(g0.seal_generation(&reader, "legacy-g0", &plan).await, SealOutcome::Sealed(_)));
    let tok = match g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let g1id = tok.generation().to_string();
    let g1 = match TrafficManager::activate_reserved_generation(&tok, &ready(2002)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate") };
    assert_eq!(g1.generation(), g1id);
    // G0 quarantine at (legacy-g0, ta) does not pause G1 same target.
    assert!(!g1.is_paused(&ta) && g1.status().paused_targets.is_empty());
    assert!(g0.is_paused(&ta));
    let ok = FakeApi::ok(); let dyn_ok: Arc<dyn Api> = ok.clone();
    assert!(g1.sample(&ta, &su(up(500), up(600)), false).created.len() == 1);
    let a = g1.dispatch_pending(&dyn_ok, &ta, "SSpanel", &ui(), false).await;
    assert_eq!(a.acked_ids.len(), 1, "G1 same target dispatch succeeds despite G0 pause");
    assert_eq!(ok.calls(), 1);
    // Paused retired G0 target A is not drained automatically, even from G1 production receiver.
    let paused_drain = g1.dispatch_retired_pending(&dyn_ok, &ta, "SSpanel", &ui(), false).await;
    assert_eq!(paused_drain.skipped.as_deref(), Some("no_pending"));
    assert_eq!(ok.calls(), 1);
    // G1 terminal-state-write failure sets authority-global auto-halt for G1 (all G1 targets).
    let tg = target('e');
    assert!(g1.sample(&tc, &su(up(30), up(40)), false).created.len() == 1);
    assert!(g1.sample(&tg, &su(up(7), up(8)), false).created.len() == 1);
    assert!(g1.test_inject_next_append_failure(TestEventTag::Acked, TestFailure::SyncFailure));
    let terminal = g1.dispatch_pending(&dyn_ok, &tc, "SSpanel", &ui(), false).await;
    assert_eq!(terminal.ambiguous_ids.len(), 1);
    assert_eq!(g1.snapshot().auto_send_halted.as_ref().map(|_| true), Some(true));
    // Same G1 different target is blocked by G1 halt.
    let blocked = g1.dispatch_pending(&dyn_ok, &tg, "SSpanel", &ui(), false).await;
    assert_eq!(blocked.skipped.as_deref(), Some("auto_send_halted"));
    let before_calls = ok.calls();
    // But G1 halt does not block retired G0 target D delivery through G1/current receiver.
    let retired = g1.dispatch_retired_pending(&dyn_ok, &td, "SSpanel", &ui(), false).await;
    assert_eq!(retired.acked_ids.len(), 2, "both G0 baseline and final-seal pending for D delivered: {:?}", retired);
    assert!(retired.error.is_none());
    assert_eq!(ok.calls(), before_calls + 1);
    let amounts = ok.batches.lock().unwrap().last().unwrap().clone();
    assert_eq!(amounts.len(), 1);
    assert_eq!((amounts[0].uid, amounts[0].upload, amounts[0].download), (UID, 150, 260));
    let st0 = g0.status();
    assert_eq!(st0.paused_targets, vec![ta.clone()]);
    assert_eq!(st0.totals.acked, 2, "G0 facade view only its own two retired deliveries");
    assert_eq!(st0.totals.ambiguous, 1, "G0 facade view only its own ambiguous A");
    let st1 = g1.status();
    assert!(st1.paused_targets.contains(&tc));
    assert_eq!(st1.totals.acked, 1, "G1 facade view only its own ACK");
    assert_eq!(st1.totals.pending, 1, "G1 facade view only its own halted-E pending");
    assert_eq!(st1.totals.ambiguous, 1, "G1 facade view only its own terminal-failure C");
    assert!(st1.auto_send_halted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_two_phase_same_core_recovery_reserve_repeat_delete_and_retired_delivery() {
    let w = Work::new("normal");
    let t = target('a');
    let g0 = sealed_g0(&w, "legacy-g0", &t).await;
    assert_os_contender_refused(w.path(), "G0 sealed gap");
    let raw0 = mraw(&g0);
    let api = FakeApi::ok();
    let dyn_api: Arc<dyn Api> = api.clone();
    // Legacy closed is Healthy Sealed; old pending remains deliverable before/after next generation.
    assert_eq!(g0.authority_health(), AuthorityHealth::Healthy);
    assert_eq!(g0.generation_state("legacy-g0"), GenerationState::Sealed(g0.snapshot().sealed_generations[0].clone()));
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&ReserveEvidence { predecessor_cleanup_confirmed: false, ..evidence("legacy-g0", 1001) }).await), ReserveReject::CleanupUnconfirmed);
    assert_eq!(mraw(&g0), raw0);
    let tok = match g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve failed") };
    assert_os_contender_refused(w.path(), "G1 reserved before spawn/activate");
    let g1id = tok.generation().to_string();
    assert_eq!(tok.executor_id(), EXEC);
    assert_ne!(g1id, "legacy-g0"); assert_eq!(g1id.len(), 32);
    assert_eq!(g0.authority_health(), AuthorityHealth::Healthy);
    assert_eq!(g0.generation_state(&g1id), GenerationState::ReservedUnconfirmed { executor_id: EXEC.into(), predecessor_generation: "legacy-g0".into() });
    assert_eq!(g0.generation_state("random-unknown"), GenerationState::NeverActivated);
    // Before activation: old G0 control may not sample new; G0 retired Pending can be drained via current-control.
    assert_eq!(g0.sample(&t, &su(up(999), up(999)), false).skipped.as_deref(), Some("stale_generation_handle"));
    let drained = g0.dispatch_retired_pending(&dyn_api, &t, "SSpanel", &ui(), false).await;
    assert_eq!(drained.acked_ids.len(), 2, "G0 baseline+final pending drained while G1 reserved: {:?}", drained);
    assert_eq!(api.calls(), 1);
    let amt = &api.batches.lock().unwrap()[0][0];
    assert_eq!((amt.uid, amt.upload, amt.download), (UID, 150, 260));
    // Activate only with matching token; malformed evidence rejects before bytes.
    let before_act = mraw(&g0);
    assert_eq!(rejected_activate(TrafficManager::activate_reserved_generation(&tok, &CandidateReadyEvidence { candidate_pid: 0, ..ready(2002) }).await), ActivateReject::InvalidEvidence);
    assert_eq!(mraw(&g0), before_act); assert_eq!(g0.authority_health(), AuthorityHealth::Healthy);
    let g1 = match TrafficManager::activate_reserved_generation(&tok, &ready(2002)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate failed") };
    assert_os_contender_refused(w.path(), "G1 activated");
    assert_eq!(g1.generation(), g1id);
    assert_eq!((g1.authority_health(), g1.generation_state(&g1id)), (AuthorityHealth::Healthy, GenerationState::BoundActive));
    assert_eq!(g1.status().collection_state, "active");
    assert_eq!(disk_status(&g1).generation_current.as_deref(), Some(g1id.as_str()));
    // Controller switched to G1: old G0 control is stale, but old facade still views Sealed.
    assert_eq!(rejected_activate(TrafficManager::activate_reserved_generation(&tok, &ready(2002)).await), ActivateReject::AlreadyActivated);
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence(&g1id, 2002)).await), ReserveReject::StaleGenerationHandle);
    assert_eq!(g0.snapshot().collection_state, "sealed");
    assert!(matches!(g1.terminate_unsealed(&cleanup(&g1id, Some(2002)), TerminateReason::EarlyExit).await, TerminateOutcome::TerminatedUnsealed { receipt } if receipt.generation == g1id && receipt.risk == UnknownTailRisk::Possible && receipt.unknown_tail_possible));
    assert_os_contender_refused(w.path(), "G1 terminated closed");
    // G1 terminated: exact replay AlreadyApplied; different reason conflict; next random G2 allowed from G1 controller.
    let before = mraw(&g1);
    assert!(matches!(g1.terminate_unsealed(&cleanup(&g1id, Some(2002)), TerminateReason::EarlyExit).await, TerminateOutcome::AlreadyApplied { .. }));
    assert_eq!(mraw(&g1), before);
    assert!(matches!(g1.terminate_unsealed(&cleanup(&g1id, Some(2002)), TerminateReason::OperatorAbort).await, TerminateOutcome::Rejected { reason: TerminateReject::TerminationConflict }));
    assert_eq!(mraw(&g1), before);
    assert_eq!((g1.authority_health(), g1.generation_state(&g1id).clone()), (AuthorityHealth::Healthy, GenerationState::TerminatedUnsealed { reason_code: "early_exit".into(), risk: UnknownTailRisk::Possible, unknown_tail_possible: true }));
    let tok2 = match g1.reserve_generation_attempt(&evidence(&g1id, 2002)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve G2") };
    let g2id = tok2.generation().to_string(); assert_ne!(g2id, g1id); assert_ne!(g2id, "legacy-g0");
    let g2 = match TrafficManager::activate_reserved_generation(&tok2, &ready(3003)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate G2") };
    assert_eq!(g2.generation(), g2id);
    // Fresh G2 counters start at zero independent of old data; old records/seals/audit retained.
    assert!(g2.sample(&t, &su(up(11), up(22)), false).created.len() == 1);
    assert_eq!(g2.snapshot().records.iter().filter(|r| r.generation == g2id).map(|r| (r.upload, r.download)).collect::<Vec<_>>(), vec![(11, 22)]);
    assert!(g2.status().sealed_generations.is_empty(), "G2 facade view only its own generation, not older G0 seal");
    assert_eq!(g0.status().sealed_generations.len(), 1);
    assert_eq!(g0.status().sealed_generations[0].generation, "legacy-g0");
    let raw_before = mraw(&g2);
    // Raw wire: v2 reserved + activated each exactly once, new terminate v2; old seal v2; no normal-close extras.
    let fs: Vec<serde_json::Value> = String::from_utf8(mraw(&g2)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let kinds: Vec<&str> = fs.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds.iter().filter(|k| **k == "generation_reserved").count(), 2);
    assert_eq!(kinds.iter().filter(|k| **k == "generation_activated").count(), 2);
    assert_eq!(kinds.iter().filter(|k| **k == "generation_terminated_unsealed").count(), 1);
    for f in fs.iter().filter(|f| f["event"]["kind"].as_str().unwrap().starts_with("generation_") || f["event"]["kind"] == "seal") { assert_eq!(f["v"], 2); }
    drop((g0, g1, g2, tok, tok2));
    // Recovery after crash with latest activated-unsealed G2: inert G2, RecoveryReview, never Healthy BoundActive.
    let rec = TrafficManager::recover_authority(w.path());
    assert_eq!(rec.generation(), g2id);
    assert_eq!(rec.authority_health(), AuthorityHealth::RecoveryReview);
    assert_eq!(rec.generation_state(&g2id), GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ActivatedUnsealed });
    assert_eq!(rec.snapshot().collection_state, "recovery_review");
    assert_eq!(rec.sample(&t, &su(up(77), up(88)), false).skipped.as_deref(), Some("recovery_review"));
    assert!(matches!(rec.seal_generation(&Reader::new(TAG, 1, 1), &g2id, &seal_plan(&t)).await, SealOutcome::NotSealedDefinite { reason } if reason == "recovery_review_required"));
    assert_eq!(mraw(&rec), raw_before, "inert recovery cannot write/sample");
    assert!(matches!(rec.terminate_unsealed(&cleanup(&g2id, Some(3003)), TerminateReason::RecoveryCleanup).await, TerminateOutcome::TerminatedUnsealed { .. }));
    assert_eq!(rec.authority_health(), AuthorityHealth::Healthy);
    let tok3 = match rec.reserve_generation_attempt(&evidence(&g2id, 3003)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve after recovered cleanup") };
    assert_eq!(rec.generation_state(tok3.generation()), GenerationState::ReservedUnconfirmed { executor_id: EXEC.into(), predecessor_generation: g2id.clone() });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_fault_activation_abandon_and_termination_degraded_truth() {
    let w = Work::new("faults");
    let t = target('b');
    let g0 = sealed_g0(&w, "legacy-g0", &t).await;
    // Reserve append failure rollback-success: no token, no spawn authorization, ReserveBindingDegraded.
    let before = mraw(&g0);
    assert!(g0.test_inject_next_append_failure(TestEventTag::GenerationReserved, TestFailure::SyncFailure));
    match g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await {
        ReserveOutcome::IndeterminatePersistence { report, .. } => assert!(report.rollback_succeeded && report.attempted_generation.len() == 32),
        _ => panic!("expected indeterminate reserve"),
    }
    assert_eq!(mraw(&g0), before);
    assert_eq!(g0.authority_health(), AuthorityHealth::ReserveBindingDegraded);
    assert_eq!(g0.generation_state("unknown"), GenerationState::AuthorityDegraded);
    assert_eq!(g0.sample(&t, &su(up(999), up(999)), false).skipped.as_deref(), Some("reserve_binding_degraded"));
    // No reservation object exists: G0 remains the closed current controller and can still deliver its old Pending.
    let ok_api = FakeApi::ok(); let ok_dyn: Arc<dyn Api> = ok_api.clone();
    let old = g0.dispatch_pending(&ok_dyn, &t, "SSpanel", &ui(), false).await;
    assert_eq!(old.acked_ids.len(), 2);
    assert_eq!(rejected_reserve(g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await), ReserveReject::BindingDegraded);

    // Activation append failure rollback-success: disk reserved + token valid + ActivationBindingDegraded.
    let w2 = Work::new("act-fault");
    let g0 = sealed_g0(&w2, "legacy-g0", &t).await;
    let tok = match g0.reserve_generation_attempt(&evidence("legacy-g0", 1001)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve") };
    let gid = tok.generation().to_string();
    let reserved_raw = mraw(&g0);
    assert!(g0.test_inject_next_append_failure(TestEventTag::GenerationActivated, TestFailure::SyncFailure));
    match TrafficManager::activate_reserved_generation(&tok, &ready(2002)).await {
        ActivateOutcome::IndeterminatePersistence { report, .. } => assert!(report.rollback_succeeded && report.candidate_pid == 2002),
        _ => panic!("activate expected indeterminate"),
    }
    assert_eq!(mraw(&g0), reserved_raw);
    assert_eq!(g0.authority_health(), AuthorityHealth::ActivationBindingDegraded);
    assert_eq!(g0.generation_state(&gid), GenerationState::ReservedUnconfirmed { executor_id: EXEC.into(), predecessor_generation: "legacy-g0".into() });
    assert_eq!(disk_status(&g0).collection_state, "activation_binding_degraded");
    // Old G0 control may abandon reserved G1 with confirmed cleanup, even with known actual PID.
    let closed = match g0.terminate_unsealed(&cleanup(&gid, Some(2002)), TerminateReason::OperatorAbort).await { TerminateOutcome::TerminatedUnsealed { receipt } => receipt, other => panic!("abandon failed: {:?}", other) };
    assert!(closed.risk == UnknownTailRisk::Possible && closed.unknown_tail_possible && closed.candidate_pid == Some(2002));
    assert_eq!(g0.authority_health(), AuthorityHealth::Healthy);
    // Same G0 current-control reserves and activates G2 (closed G1 terminated still reservable).
    let tok2 = match g0.reserve_generation_attempt(&evidence(&gid, 2002)).await { ReserveOutcome::Reserved(t) => t, _ => panic!("reserve G2 after abandon") };
    let g2id = tok2.generation().to_string(); assert_ne!(g2id, gid);
    let g2 = match TrafficManager::activate_reserved_generation(&tok2, &ready(3003)).await { ActivateOutcome::Activated(g) => g, _ => panic!("activate G2") };
    // Termination append failure: TerminationDegraded, raw unchanged, only exact same reason/pid retry allowed.
    let before_term = mraw(&g2);
    assert!(g2.test_inject_next_append_failure(TestEventTag::GenerationTerminatedUnsealed, TestFailure::PartialWrite));
    assert!(matches!(g2.terminate_unsealed(&cleanup(&g2id, Some(3003)), TerminateReason::ApiUnreadable).await, TerminateOutcome::IndeterminatePersistence { .. }));
    assert_eq!(mraw(&g2), before_term);
    assert_eq!(g2.authority_health(), AuthorityHealth::TerminationDegraded);
    assert_eq!(disk_status(&g2).collection_state, "termination_degraded");
    assert_eq!(g2.sample(&t, &su(up(1), up(2)), false).skipped.as_deref(), Some("termination_degraded"));
    assert!(matches!(g2.terminate_unsealed(&cleanup(&g2id, Some(3003)), TerminateReason::OperatorAbort).await, TerminateOutcome::Rejected { reason: TerminateReject::TerminationConflict }));
    assert_eq!(mraw(&g2), before_term);
    assert!(matches!(g2.terminate_unsealed(&cleanup(&g2id, Some(3003)), TerminateReason::ApiUnreadable).await, TerminateOutcome::TerminatedUnsealed { .. }));
    assert_eq!(g2.authority_health(), AuthorityHealth::Healthy);
    assert_eq!(mraw(&g2).iter().filter(|b| **b == b'\n').count(), before_term.iter().filter(|b| **b == b'\n').count() + 1);
}

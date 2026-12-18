#![cfg(feature = "test-utils")]
//! P0-2 task-25 public library seal interface tests (real temp ledgers, deterministic reader/faults).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sha2::{Digest, Sha256};
use xrayr::api::*;
use xrayr::service::traffic::*;
use xrayr::xray::grpc::StatRead;
use xrayr::xray::XrayClient;

const GEN: &str = "gen-seal";
const TAG: &str = "vless-in|alice@example.test|101";
const UID: i64 = 101;
const EMAIL: &str = "alice@example.test";

struct WorkDir(PathBuf);
impl WorkDir {
    fn new(label: &str) -> Self {
        static C: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_TRAFFIC_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let p = root.join(format!("xrayr-seal-{}-{}-{}", label, std::process::id(), C.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path { &self.0 }
    fn ledger(&self) -> PathBuf { self.0.join(TRAFFIC_LEDGER_FILE) }
    fn raw(&self) -> Vec<u8> { std::fs::read(self.ledger()).unwrap() }
    fn frames(&self) -> Vec<serde_json::Value> { String::from_utf8(self.raw()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect() }
}
impl Drop for WorkDir {
    fn drop(&mut self) {
        if std::env::var_os("XRAYR_SEAL_KEEP").is_some() {
            eprintln!("XRAYR_SEAL_KEEP kept {}", self.0.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn mgr(w: &WorkDir, gen: &str) -> TrafficManager { TrafficManager::open_with_generation(w.path(), gen.to_string()) }
fn up(v: i64) -> StatRead { StatRead::Value(v) }
fn missing() -> StatRead { StatRead::Missing }
fn su(uid: i64, tag: &str, u: StatRead, d: StatRead) -> SampledUser { SampledUser { uid, user_tag: tag.to_string(), up: u, down: d } }

#[derive(Clone, Default)]
struct FakeReader { values: Arc<Mutex<HashMap<String, StatRead>>>, reads: Arc<AtomicUsize> }
impl FakeReader {
    fn new(pairs: &[(&str, StatRead)]) -> Self {
        let r = Self::default();
        for (name, v) in pairs { r.set(name, v.clone()); }
        r
    }
    fn set(&self, name: &str, v: StatRead) { self.values.lock().unwrap().insert(name.to_string(), v); }
    fn set_pair(&self, tag: &str, u: StatRead, d: StatRead) {
        self.set(&format!("user>>>{}>>>traffic>>>uplink", tag), u);
        self.set(&format!("user>>>{}>>>traffic>>>downlink", tag), d);
    }
    fn reads(&self) -> usize { self.reads.load(Ordering::SeqCst) }
}
#[async_trait::async_trait]
impl SealStatReader for FakeReader {
    async fn read_stat(&self, counter: &str) -> StatRead {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.values.lock().unwrap().get(counter).cloned().unwrap_or(StatRead::Missing)
    }
}
fn plan_one(target: &str) -> SealPlan {
    SealPlan { targets: vec![SealTargetPlan { target: target.to_string(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] }] }
}
fn target(n: char) -> String { n.to_string().repeat(64) }
fn mraw(m: &TrafficManager) -> Vec<u8> { m.test_read_ledger_bytes().unwrap() }
fn mframes(m: &TrafficManager) -> Vec<serde_json::Value> { String::from_utf8(mraw(m)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect() }
fn disk_status(m: &TrafficManager) -> TrafficStatus {
    serde_json::from_str(&std::fs::read_to_string(m.status_path()).expect("derived live status file")).expect("valid derived status JSON")
}

struct FakeApi { fail: AtomicBool, calls: AtomicUsize, batches: Mutex<Vec<Vec<UserTraffic>>> }
impl FakeApi {
    fn ok() -> Arc<Self> { Arc::new(Self { fail: AtomicBool::new(false), calls: AtomicUsize::new(0), batches: Mutex::new(Vec::new()) }) }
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
        if self.fail.load(Ordering::SeqCst) { Err(ApiError::other("ambiguous fake")) } else { Ok(()) }
    }
    fn describe(&self) -> ClientInfo { ClientInfo::default() }
    async fn get_node_rule(&self) -> ApiResult<Vec<DetectRule>> { Ok(Vec::new()) }
    async fn report_illegal(&self, _: &[DetectResult]) -> ApiResult<()> { Ok(()) }
    fn debug(&self) {}
}
fn user() -> UserInfo { UserInfo { uid: UID, email: EMAIL.to_string(), ..Default::default() } }
fn receipt(o: SealOutcome) -> SealedGeneration { match o { SealOutcome::Sealed(r) => r, other => panic!("expected Sealed, got {:?}", other) } }
fn definite(o: SealOutcome) -> &'static str { match o { SealOutcome::NotSealedDefinite { reason } => reason, other => panic!("expected NotSealedDefinite got {:?}", other) } }
fn degraded(o: SealOutcome) -> &'static str { match o { SealOutcome::IndeterminatePersistence { reason } => reason, other => panic!("expected IndeterminatePersistence got {:?}", other) } }

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_with_delta_atomic_v2_idempotent_restart_old_obligation_delivery_and_new_generation() {
    let w = WorkDir::new("delta");
    let t = target('a');
    let m = mgr(&w, GEN);
    let sampled0 = m.sample(&t, &[su(UID, TAG, up(100), up(200))], false);
    assert!(sampled0.ledger_error.is_none());
    let old_pending = sampled0.created[0].id.clone();
    let r = FakeReader::new(&[]);
    r.set_pair(TAG, up(150), up(260));
    let got = receipt(m.seal_generation(&r, GEN, &plan_one(&t)).await);
    assert_eq!((got.generation.as_str(), got.already_sealed, got.seal_seq, got.created_record_ids.len()), (GEN, false, 2, 1));
    assert_eq!(got.targets_disabled, Vec::<String>::new());
    assert_eq!(got.boundaries.len(), 2);
    assert!(got.boundaries.iter().all(|b| b.kind == "value" && b.observed == b.watermark && !b.reporting_disabled));
    assert_eq!(r.reads(), 2);
    let fs = mframes(&m);
    assert_eq!(fs.len(), 2);
    assert_eq!((fs[1]["v"].as_i64(), fs[1]["seq"].as_i64(), fs[1]["event"]["kind"].as_str()), (Some(2), Some(2), Some("seal")));
    assert_eq!(fs[1]["event"]["records"][0]["upload"], 50);
    assert_eq!(fs[1]["event"]["records"][0]["download"], 60);
    assert_eq!(fs[1]["event"]["records"][0]["generation"], GEN);
    let st = m.status();
    assert_eq!((st.collection_state.as_str(), st.current_generation_sealed, st.sealed_generations.len(), st.degraded_reason_kind.clone()), ("sealed", true, 1, None));
    // The real derived file consumed by live traffic-status CLI must be refreshed immediately, not
    // wait for an unrelated later cycle.
    let on_disk = disk_status(&m);
    assert_eq!(on_disk, st, "derived traffic-status.json must publish the fresh Sealed state");
    assert_eq!((on_disk.collection_state.as_str(), on_disk.current_generation_sealed, on_disk.sealed_generations.len()), ("sealed", true, 1));
    assert_eq!((on_disk.sealed_generations[0].generation.as_str(), on_disk.sealed_generations[0].seal_seq, on_disk.sealed_generations[0].created_record_ids.clone()), (GEN, 2, got.created_record_ids.clone()));
    assert_eq!((st.totals.pending, st.totals.acked), (2, 0), "old baseline pending + final seal pending are both retained");
    let sealed_rec = st.records.iter().find(|r| r.id == got.created_record_ids[0]).unwrap();
    assert_eq!((sealed_rec.attempts, sealed_rec.batch_id.clone(), sealed_rec.upload, sealed_rec.download), (0, None, 50, 60));
    assert_eq!(m.snapshot().collection_state, "sealed");
    // Idempotent same generation: no reader calls, no append.
    let before = mraw(&m);
    let again = receipt(m.seal_generation(&r, GEN, &plan_one(&t)).await);
    assert!(again.already_sealed && again.seal_seq == 2 && again.created_record_ids == got.created_record_ids);
    assert_eq!((r.reads(), mraw(&m)), (2, before.clone()));
    assert_eq!(definite(m.seal_generation(&r, "other-gen", &plan_one(&t)).await), "generation_mismatch");
    assert_eq!((r.reads(), mraw(&m)), (2, before.clone()));
    // Sealed gate rejects ordinary sampling without touching ledger/gate/halt.
    let skipped = m.sample(&t, &[su(UID, TAG, up(999), up(999))], false);
    assert_eq!(skipped.skipped.as_deref(), Some("generation_sealed"));
    assert!(skipped.created.is_empty() && skipped.ledger_error.is_none());
    assert_eq!((mraw(&m), m.status().collection_state.as_str()), (before.clone(), "sealed"));
    // Old final-seal pending obligation can still be delivered/acked after seal.
    let api = FakeApi::ok();
    let api_dyn: Arc<dyn Api> = api.clone();
    let out = m.dispatch_pending(&api_dyn, &t, "SSpanel", &[user()], false).await;
    let id = got.created_record_ids[0].clone();
    let mut both = vec![old_pending.clone(), id.clone()];
    both.sort();
    assert_eq!((out.attempted_ids, out.acked_ids), (both.clone(), both.clone()));
    let st2 = m.status();
    assert_eq!((st2.totals.acked, st2.totals.pending), (2, 0));
    assert!(st2.records.iter().all(|r| r.attempts == 1 && r.batch_id.is_some()) && st2.current_generation_sealed);
    // Sealed collect must not read_stat (dead port would fail/hang if read); it still dispatches old.
    let dead = XrayClient::new(9, Duration::from_millis(350)).unwrap();
    let sample_before = m.sample(&t, &[su(UID, TAG, up(999), up(999))], false);
    assert!(sample_before.skipped.is_some());
    let cyc = tokio::time::timeout(Duration::from_secs(2), m.collect_and_report(&dead, &api_dyn, &t, "SSpanel", "vless-in", &[user()], false)).await.expect("sealed collect must skip read");
    assert_eq!(cyc.sample.skipped.as_deref(), Some("generation_sealed"));
    assert!(cyc.sample.created.is_empty());
    assert_eq!(api.calls(), 1, "no old pending left => no new report");
    drop(m);
    assert_eq!((w.frames().len(), w.frames().last().unwrap()["event"]["kind"].as_str()), (4, Some("acked")));
    // Restart same sealed generation: disk fact => Sealed already, no read/no append, gate sealed.
    let m2 = mgr(&w, GEN);
    let raw_sealed = mraw(&m2);
    let reads = r.reads();
    let restarted = receipt(m2.seal_generation(&r, GEN, &plan_one(&t)).await);
    assert!(restarted.already_sealed && restarted.seal_seq == 2 && restarted.created_record_ids == vec![id.clone()]);
    assert_eq!((r.reads(), mraw(&m2), m2.snapshot().collection_state), (reads, raw_sealed.clone(), "sealed".to_string()));
    assert_eq!(m2.status().totals.acked, 2);
    // New generation on same ledger is independent and can sample/seal from its own zero baseline.
    drop(m2);
    let t2 = target('b');
    let m3 = mgr(&w, "gen-new");
    assert!(m3.sample(&t2, &[su(UID, TAG, up(7), up(9))], false).ledger_error.is_none());
    let r2 = FakeReader::new(&[]);
    r2.set_pair(TAG, up(12), up(19));
    let got3 = receipt(m3.seal_generation(&r2, "gen-new", &SealPlan { targets: vec![SealTargetPlan { target: t2.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] }] }).await);
    assert_eq!((got3.seal_seq, got3.created_record_ids.len(), got3.already_sealed), (6, 1, false));
    let st3 = m3.status();
    // S3 facade view is generation-scoped: current gen-new sees only its own facts.
    assert_eq!(st3.sealed_generations.len(), 1);
    assert_eq!(st3.totals.acked, 0);
    assert_eq!(st3.totals.pending, 2, "new generation has its earlier pending plus the final seal delta");
    assert!(st3.sealed_generations.iter().any(|s| s.generation == "gen-new" && s.seal_seq == 6));
    drop(m3);
    let old_view = mgr(&w, GEN).status();
    assert_eq!(old_view.sealed_generations.len(), 1);
    assert_eq!(old_view.totals.acked, 2);
    assert_eq!(old_view.totals.pending, 0);
    assert!(old_view.sealed_generations.iter().any(|s| s.generation == GEN && s.seal_seq == 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_no_delta_still_persists_missing_boundary_and_disabled_growth() {
    // Enabled existing counters unchanged after an earlier acked obligation: Seal-only frame, no fake delta.
    let w = WorkDir::new("no-delta");
    let t = target('c');
    let m = mgr(&w, GEN);
    assert!(m.sample(&t, &[su(UID, TAG, up(100), up(200))], false).ledger_error.is_none());
    let api = FakeApi::ok();
    let api_dyn: Arc<dyn Api> = api.clone();
    assert_eq!(m.dispatch_pending(&api_dyn, &t, "SSpanel", &[user()], false).await.acked_ids.len(), 1);
    let baseline = mraw(&m);
    let r = FakeReader::new(&[]);
    r.set_pair(TAG, up(100), up(200));
    let got = receipt(m.seal_generation(&r, GEN, &plan_one(&t)).await);
    assert!(got.created_record_ids.is_empty() && got.targets_disabled.is_empty());
    let fs = mframes(&m);
    assert_eq!(fs.len(), 4, "existing commit/attempt/acked + exactly one seal frame");
    assert_eq!((fs[3]["v"].as_i64(), fs[3]["event"]["kind"].as_str()), (Some(2), Some("seal")));
    assert_eq!(fs[3]["event"]["records"].as_array().unwrap().len(), 0);
    assert_eq!(fs[3]["event"]["watermarks"].as_array().unwrap().len(), 0, "unchanged watermarks are not falsely advanced");
    assert_eq!(fs[3]["event"]["boundaries"].as_array().unwrap().len(), 2);
    assert!(mraw(&m).starts_with(&baseline));
    let st = m.status();
    assert_eq!((st.totals.acked, st.totals.pending, st.records.len(), st.current_generation_sealed), (1, 0, 1, true));
    drop(m);
    // Missing never established: no numeric fabrication, no watermark, no obligations/totals.
    let wm = WorkDir::new("missing");
    let tm = target('d');
    let mm = mgr(&wm, "gen-missing");
    assert!(mm.sample(&tm, &[su(UID, TAG, missing(), missing())], false).ledger_error.is_none());
    assert_eq!(mframes(&mm).len(), 0, "known-zero missing sample writes no watermark frame");
    let rm = FakeReader::new(&[]);
    rm.set_pair(TAG, missing(), missing());
    let gm = receipt(mm.seal_generation(&rm, "gen-missing", &plan_one(&tm)).await);
    assert!(gm.created_record_ids.is_empty());
    assert_eq!(gm.boundaries.len(), 2);
    assert!(gm.boundaries.iter().all(|b| b.kind == "missing_never_established" && b.observed.is_none() && b.watermark.is_none() && !b.reporting_disabled));
    let fm = mframes(&mm);
    assert_eq!(fm.len(), 1);
    assert_eq!((fm[0]["event"]["kind"].as_str(), fm[0]["event"]["watermarks"].as_array().unwrap().len(), fm[0]["event"]["records"].as_array().unwrap().len()), (Some("seal"), 0, 0));
    let sm = mm.status();
    assert_eq!((sm.totals.pending, sm.totals.acked, sm.records.len(), sm.current_generation_sealed), (0, 0, 0, true));
    // First Value(0) is a real trusted value boundary and persists watermark 0 without obligation.
    let wz = WorkDir::new("zero");
    let tz = target('e');
    let mz = mgr(&wz, "gen-zero");
    assert!(mz.sample(&tz, &[su(UID, TAG, up(0), up(0))], false).ledger_error.is_none());
    let rz = FakeReader::new(&[]);
    rz.set_pair(TAG, up(0), up(0));
    let gz = receipt(mz.seal_generation(&rz, "gen-zero", &plan_one(&tz)).await);
    assert!(gz.created_record_ids.is_empty());
    assert!(gz.boundaries.iter().all(|b| b.kind == "value" && b.observed == Some(0) && b.watermark == Some(0)));
    assert_eq!(mz.status().totals.pending, 0);
    // Disabled target: final reads fully validated and watermarks advance, but no records/obligations.
    let wd = WorkDir::new("disabled");
    let td = target('f');
    let md = mgr(&wd, "gen-disabled");
    assert!(md.sample(&td, &[su(UID, TAG, up(100), up(200))], true).ledger_error.is_none());
    let rd = FakeReader::new(&[]);
    rd.set_pair(TAG, up(150), up(260));
    let gd = receipt(md.seal_generation(&rd, "gen-disabled", &plan_one(&td)).await);
    assert!(gd.created_record_ids.is_empty());
    assert_eq!(gd.targets_disabled, vec![td.clone()]);
    assert!(gd.boundaries.iter().all(|b| b.kind == "value" && b.observed == b.watermark && b.reporting_disabled));
    let sd = md.status();
    assert_eq!((sd.totals.pending, sd.totals.acked, sd.records.len(), sd.current_generation_sealed), (0, 0, 0, true));
    let fd = mframes(&md);
    assert_eq!(fd.len(), 2);
    assert_eq!(fd[1]["event"]["watermarks"].as_array().unwrap().len(), 2);
    assert_eq!(fd[1]["event"]["targets_disabled"], serde_json::json!([td]));
    // Disabled no-growth final seal also succeeds with no fake changes.
    let wd2 = WorkDir::new("disabled-no-growth");
    let md2 = mgr(&wd2, "gen-disabled-zero");
    assert!(md2.sample(&td, &[su(UID, TAG, up(300), up(400))], true).ledger_error.is_none());
    let rdn = FakeReader::new(&[]);
    rdn.set_pair(TAG, up(300), up(400));
    let gd2 = receipt(md2.seal_generation(&rdn, "gen-disabled-zero", &plan_one(&td)).await);
    assert!(gd2.created_record_ids.is_empty() && gd2.targets_disabled == vec![td]);
    assert_eq!(mframes(&md2).last().unwrap()["event"]["watermarks"].as_array().unwrap().len(), 0);
}

async fn baseline_acked(w: &WorkDir, t: &str) -> TrafficManager {
    let m = mgr(w, GEN);
    assert!(m.sample(t, &[su(UID, TAG, up(100), up(200))], false).ledger_error.is_none());
    let api: Arc<dyn Api> = FakeApi::ok();
    assert_eq!(m.dispatch_pending(&api, t, "SSpanel", &[user()], false).await.acked_ids.len(), 1);
    m
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_final_reads_are_definite_no_bytes_and_fixable_retry_is_exact() {
    let cases: Vec<(&str, (&str, &str), StatRead, StatRead, &'static str)> = vec![
        ("transport", ("transport", "down"), StatRead::TransportAmbiguous("injected".into()), up(260), "stat_read_transport_ambiguous"),
        ("other", ("transport", "other"), up(150), StatRead::OtherError("injected".into()), "stat_read_other_error"),
        ("missing-existing", ("transport", "missing-existing"), missing(), up(260), "counter_missing_after_watermark"),
        ("negative", ("transport", "negative"), up(-1), up(260), "counter_negative"),
        ("regression", ("transport", "regression"), up(50), up(260), "counter_regression"),
    ];
    for (label, _, bad_up, good_down, reason) in cases {
        let w = WorkDir::new(label);
        let t = target('1');
        let m = baseline_acked(&w, &t).await;
        let before = mraw(&m);
        let r = FakeReader::new(&[]);
        r.set_pair(TAG, bad_up.clone(), good_down.clone());
        assert_eq!(definite(m.seal_generation(&r, GEN, &plan_one(&t)).await), reason, "{}", label);
        assert_eq!(mraw(&m), before, "{} definite failure changed bytes", label);
        let snap = m.snapshot();
        assert_eq!((snap.collection_state.as_str(), snap.records.len(), snap.records[0].state), ("active", 1, RecordState::Acked));
        let st = m.status();
        assert_eq!((st.current_generation_sealed, st.degraded_reason_kind.clone(), st.totals.pending, st.totals.acked), (false, None, 0, 1));
        // Ordinary sampling still works after read failure (gate restored Active) and can consume new delta.
        let s = m.sample(&t, &[su(UID, TAG, up(180), up(250))], false);
        assert!(s.skipped.is_none() && s.ledger_error.is_none());
        assert_eq!(s.created.len(), 1);
        // Reset clean new manager/dir for retry-exactness check on same baseline state.
        drop(m);
        let w2 = WorkDir::new(&format!("{}-retry", label));
        let m2 = baseline_acked(&w2, &t).await;
        let before2 = mraw(&m2);
        let r2 = FakeReader::new(&[]);
        r2.set_pair(TAG, bad_up.clone(), good_down.clone());
        assert_eq!(definite(m2.seal_generation(&r2, GEN, &plan_one(&t)).await), reason);
        assert_eq!(mraw(&m2), before2);
        r2.set_pair(TAG, up(150), up(260));
        let retry = receipt(m2.seal_generation(&r2, GEN, &plan_one(&t)).await);
        assert_eq!(retry.created_record_ids.len(), 1, "{}", label);
        let st2 = m2.status();
        assert_eq!((st2.totals.acked, st2.totals.pending), (1, 1), "{} retry must create only exact delta", label);
        let seal = mframes(&m2).last().unwrap().clone();
        assert_eq!(seal["event"]["kind"], "seal");
        assert_eq!((seal["event"]["records"][0]["upload"].as_i64(), seal["event"]["records"][0]["download"].as_i64()), (Some(50), Some(60)));
    }
    // Existing frozen is incomplete even if a later reader value is non-negative/growing.
    let wf = WorkDir::new("frozen");
    let tf = target('2');
    let mf = baseline_acked(&wf, &tf).await;
    assert!(mf.sample(&tf, &[su(UID, TAG, up(50), up(200))], false).ledger_error.is_none());
    assert_eq!(mf.snapshot().frozen.len(), 1);
    let raw_f = mraw(&mf);
    let rf = FakeReader::new(&[]);
    rf.set_pair(TAG, up(120), up(260));
    assert_eq!(definite(mf.seal_generation(&rf, GEN, &plan_one(&tf)).await), "existing_frozen");
    assert_eq!(mraw(&mf), raw_f);
    assert_eq!(mf.snapshot().collection_state, "active");
    // Partial multi-user error: no partial record/watermark; fixing second user yields both exactly once.
    let wp = WorkDir::new("partial");
    let tp = target('3');
    let tag2 = "vless-in|bob@example.test|202";
    let mp = mgr(&wp, "gen-partial");
    assert!(mp.sample(&tp, &[su(UID, TAG, up(100), up(200)), su(202, tag2, up(10), up(20))], false).ledger_error.is_none());
    let api = FakeApi::ok();
    let api_dyn: Arc<dyn Api> = api.clone();
    assert_eq!(mp.dispatch_pending(&api_dyn, &tp, "SSpanel", &[user(), UserInfo { uid: 202, email: "bob@example.test".into(), ..Default::default() }], false).await.acked_ids.len(), 2);
    let beforep = mraw(&mp);
    let rp = FakeReader::new(&[]);
    rp.set_pair(TAG, up(150), up(260));
    rp.set_pair(tag2, StatRead::TransportAmbiguous("second user".into()), up(20));
    let planp = SealPlan { targets: vec![SealTargetPlan { target: tp.clone(), tag: "vless-in".into(), users: vec![
        SealUser { uid: UID, user_tag: TAG.into() }, SealUser { uid: 202, user_tag: tag2.into() },
    ] }] };
    assert_eq!(definite(mp.seal_generation(&rp, "gen-partial", &planp).await), "stat_read_transport_ambiguous");
    assert_eq!(mraw(&mp), beforep, "no partial watermark/record from valid first user");
    assert_eq!((mp.status().totals.pending, mp.status().totals.acked), (0, 2));
    rp.set_pair(tag2, up(15), up(28));
    let gp = receipt(mp.seal_generation(&rp, "gen-partial", &planp).await);
    assert_eq!(gp.created_record_ids.len(), 2);
    let sp = mp.status();
    assert_eq!((sp.totals.pending, sp.totals.acked), (2, 2));
    let wpf = mframes(&mp);
    let records = &wpf.last().unwrap()["event"]["records"];
    assert_eq!((records[0]["uid"].as_i64(), records[0]["upload"].as_i64(), records[0]["download"].as_i64()), (Some(UID), Some(50), Some(60)));
    assert_eq!((records[1]["uid"].as_i64(), records[1]["upload"].as_i64(), records[1]["download"].as_i64()), (Some(202), Some(5), Some(8)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_write_sync_failure_is_indeterminate_frozen_degraded_rollback_raw_and_retry_or_restart() {
    for (fault, mode) in [("sync", TestFailure::SyncFailure), ("partial", TestFailure::PartialWrite)] {
        let w = WorkDir::new(&format!("fault-{}", fault));
        let t = target('4');
        let m = baseline_acked(&w, &t).await;
        let before = mraw(&m);
        let r = FakeReader::new(&[]);
        r.set_pair(TAG, up(150), up(260));
        assert!(m.test_inject_next_append_failure(TestEventTag::Seal, mode));
        assert_eq!(degraded(m.seal_generation(&r, GEN, &plan_one(&t)).await), "seal_persistence_indeterminate");
        assert_eq!(mraw(&m), before, "rollback must restore original bytes for {}", fault);
        let st = m.status();
        assert_eq!((st.collection_state.as_str(), st.degraded_reason_kind.clone(), st.current_generation_sealed, st.sealed_generations.len()), ("frozen_degraded", Some("seal_persistence_indeterminate".to_string()), false, 0));
        let on_disk = disk_status(&m);
        assert_eq!(on_disk, st, "derived status must publish FrozenDegraded immediately for {}", fault);
        assert_eq!((on_disk.collection_state.as_str(), on_disk.degraded_reason_kind.as_deref(), on_disk.current_generation_sealed, on_disk.sealed_generations.len()), ("frozen_degraded", Some("seal_persistence_indeterminate"), false, 0));
        assert_eq!((st.totals.acked, st.totals.pending), (1, 0));
        assert_eq!(m.snapshot().collection_state, "frozen_degraded");
        // Ordinary sample is skipped without ledger append and never reports a new obligation.
        let s = m.sample(&t, &[su(UID, TAG, up(999), up(999))], false);
        assert_eq!(s.skipped.as_deref(), Some("collection_frozen_degraded"));
        assert!(s.created.is_empty() && s.ledger_error.is_none());
        assert_eq!(mraw(&m), before);
        if fault == "sync" {
            // seal retry on the same FrozenDegraded manager succeeds once; reads are deterministic.
            let retry = receipt(m.seal_generation(&r, GEN, &plan_one(&t)).await);
            assert_eq!(retry.created_record_ids.len(), 1);
            let st = m.status();
            assert_eq!((st.collection_state.as_str(), st.degraded_reason_kind.clone(), st.totals.pending), ("sealed", None, 1));
            let on_disk = disk_status(&m);
            assert_eq!(on_disk, st);
            assert_eq!((on_disk.collection_state.as_str(), on_disk.current_generation_sealed, on_disk.sealed_generations.len(), on_disk.degraded_reason_kind.clone()), ("sealed", true, 1, None));
            assert_eq!(mraw(&m).iter().filter(|b| **b == b'\n').count(), before.iter().filter(|b| **b == b'\n').count() + 1);
        } else {
            // Restart only trusts disk: failed append left no Seal/torn bytes, so fresh manager Active.
            drop(m);
            assert_eq!(w.raw(), before);
            let m2 = mgr(&w, GEN);
            let st = m2.status();
            assert_eq!((st.collection_state.as_str(), st.current_generation_sealed, st.degraded_reason_kind.clone(), st.sealed_generations.len()), ("active", false, None, 0));
            assert_eq!(disk_status(&m2), st, "fresh open after failed append publishes disk truth Active");
            // In-memory policy is not recoverable from old raw events; an equal-counter normal sample
            // re-establishes enabled policy without appending a frame, then the seal retry succeeds.
            let equal = m2.sample(&t, &[su(UID, TAG, up(100), up(200))], false);
            assert!(equal.skipped.is_none() && equal.ledger_error.is_none() && equal.created.is_empty() && equal.committed_seq.is_none());
            assert_eq!(mraw(&m2), before);
            let retry = receipt(m2.seal_generation(&r, GEN, &plan_one(&t)).await);
            assert_eq!((retry.already_sealed, retry.created_record_ids.len()), (false, 1));
            assert_eq!(m2.status().collection_state, "sealed");
            assert_eq!(disk_status(&m2).collection_state, "sealed");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_and_generation_validation_zero_state_and_policy_unknown_safe() {
    let w = WorkDir::new("plan");
    let ta = target('5');
    let tb = target('6');
    let m = mgr(&w, GEN);
    assert!(m.sample(&ta, &[su(UID, TAG, up(10), up(20))], false).ledger_error.is_none());
    assert!(m.sample(&tb, &[su(UID, TAG, up(30), up(40))], false).ledger_error.is_none());
    let before = mraw(&m);
    let r = FakeReader::new(&[]);
    r.set_pair(TAG, up(100), up(200));
    assert_eq!(definite(m.seal_generation(&r, "stale-generation", &SealPlan::default()).await), "generation_mismatch");
    assert_eq!(definite(m.seal_generation(&r, GEN, &SealPlan::default()).await), "plan_empty");
    let plan_a = SealPlan { targets: vec![SealTargetPlan { target: ta.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] }] };
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_a).await), "plan_missing_target");
    let mut plan_extra = plan_a.clone();
    plan_extra.targets.push(SealTargetPlan { target: target('9'), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] });
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_extra).await), "plan_unknown_target");
    let mut plan_dup_target = plan_a.clone();
    plan_dup_target.targets.push(plan_a.targets[0].clone());
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_dup_target).await), "plan_duplicate_target");
    let plan_dup_uid = SealPlan { targets: vec![SealTargetPlan { target: ta.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }, SealUser { uid: UID, user_tag: "other-tag".into() }] }] };
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_dup_uid).await), "plan_invalid_user");
    let plan_empty_users = SealPlan { targets: vec![SealTargetPlan { target: ta.clone(), tag: "vless-in".into(), users: vec![] }] };
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_empty_users).await), "plan_invalid");
    assert_eq!((r.reads(), mraw(&m)), (0, before.clone()), "all plan/generation rejects happen before any read/write");
    assert_eq!((m.snapshot().collection_state.as_str(), m.status().current_generation_sealed), ("active", false));
    // Still Active: ordinary sample commits normally.
    let s = m.sample(&ta, &[su(UID, TAG, up(15), up(25))], true);
    assert!(s.skipped.is_none() && s.ledger_error.is_none());
    assert!(mraw(&m).len() > before.len());
    drop(m);
    // Restart on unsealed durable state has no in-memory policy for targets: refuse to guess enabled.
    let m2 = mgr(&w, GEN);
    let before2 = mraw(&m2);
    let plan_both = SealPlan { targets: vec![plan_a.targets[0].clone(), SealTargetPlan { target: tb.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: UID, user_tag: TAG.into() }] }] };
    assert_eq!(definite(m2.seal_generation(&r, GEN, &plan_both).await), "policy_unknown");
    assert_eq!((r.reads(), mraw(&m2)), (0, before2));
    assert_eq!(m2.snapshot().collection_state, "active");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_cancellation_restores_active_and_dispatch_during_sealing_is_single_writer_no_duplicate() {
    use tokio::sync::{Notify, Semaphore};
    struct BlockingReader { started: Arc<Notify>, release: Arc<Semaphore>, vals: Mutex<Vec<StatRead>> }
    #[async_trait::async_trait]
    impl SealStatReader for BlockingReader {
        async fn read_stat(&self, _counter: &str) -> StatRead {
            self.started.notify_one();
            let _ = self.release.acquire().await;
            self.vals.lock().unwrap().remove(0)
        }
    }
    // Cancellation while awaiting final read: gate Sealing is observable, abort restores Active.
    let w = WorkDir::new("cancel");
    let t = target('7');
    let m = Arc::new(mgr(&w, GEN));
    assert!(m.sample(&t, &[su(UID, TAG, up(100), up(200))], false).ledger_error.is_none());
    let before = mraw(&m);
    let started = Arc::new(Notify::new());
    let release = Arc::new(Semaphore::new(0));
    let br = BlockingReader { started: started.clone(), release: release.clone(), vals: Mutex::new(vec![up(150), up(260)]) };
    let mm = m.clone();
    let plan_cancel = plan_one(&t);
    let handle = tokio::spawn(async move { mm.seal_generation(&br, GEN, &plan_cancel).await });
    tokio::time::timeout(Duration::from_secs(3), started.notified()).await.expect("reader started");
    assert_eq!(m.snapshot().collection_state, "sealing");
    // Ordinary sync sample while Sealing must not read/commit/update policy.
    let during = m.sample(&t, &[su(UID, TAG, up(999), up(999))], true);
    assert_eq!(during.skipped.as_deref(), Some("sealing"));
    assert!(during.created.is_empty() && mraw(&m) == before);
    handle.abort();
    let _ = handle.await;
    assert_eq!(m.snapshot().collection_state, "active");
    assert_eq!(m.status().current_generation_sealed, false);
    // Gate is usable again: normal sample commits the delta.
    let normal = m.sample(&t, &[su(UID, TAG, up(150), up(260))], false);
    assert!(normal.skipped.is_none() && normal.ledger_error.is_none() && normal.created.len() == 1);
    drop(m);

    // Dispatch old pending while seal is awaiting reader: old ACK appends serially, seal then commits
    // only new increment; raw seq gapless, no duplicate obligation/Double ack.
    let w2 = WorkDir::new("dispatch-during-read");
    let t2 = target('8');
    let m2 = Arc::new(mgr(&w2, GEN));
    let baseline = m2.sample(&t2, &[su(UID, TAG, up(100), up(200))], false);
    assert_eq!(baseline.created.len(), 1);
    let started = Arc::new(Notify::new());
    let release = Arc::new(Semaphore::new(0));
    let br = BlockingReader { started: started.clone(), release: release.clone(), vals: Mutex::new(vec![up(150), up(260)]) };
    let mm = m2.clone();
    let plan2 = plan_one(&t2);
    let seal_task = tokio::spawn(async move { mm.seal_generation(&br, GEN, &plan2).await });
    tokio::time::timeout(Duration::from_secs(3), started.notified()).await.expect("reader started");
    assert_eq!(m2.snapshot().collection_state, "sealing");
    let api = FakeApi::ok();
    let api_dyn: Arc<dyn Api> = api.clone();
    let out = tokio::time::timeout(Duration::from_secs(3), m2.dispatch_pending(&api_dyn, &t2, "SSpanel", &[user()], false)).await.expect("dispatch during seal");
    assert_eq!(out.acked_ids, vec![baseline.created[0].id.clone()]);
    assert_eq!(api.calls(), 1);
    release.add_permits(2);
    let seal = receipt(tokio::time::timeout(Duration::from_secs(3), seal_task).await.expect("seal join").expect("seal task"));
    assert_eq!(seal.created_record_ids.len(), 1, "only new 50/60 delta becomes final pending");
    drop(m2);
    let frames = w2.frames();
    let kinds: Vec<&str> = frames.iter().map(|f| f["event"]["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["commit", "attempt_started", "acked", "seal"]);
    assert_eq!(frames.iter().enumerate().map(|(i, f)| (f["seq"].as_u64().unwrap(), i as u64 + 1)).all(|(a, b)| a == b), true);
    let states: Vec<(String, u32)> = {
        let m3 = mgr(&w2, GEN);
        let v = m3.snapshot().records.iter().map(|r| (r.state.as_str().to_string(), r.attempts)).collect();
        assert_eq!(m3.snapshot().collection_state, "sealed");
        v
    };
    assert_eq!(states, vec![("acked".to_string(), 1), ("pending".to_string(), 0)], "lower id is old baseline acked; higher id is final seal pending");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seal_plan_must_cover_all_taken_over_users_including_after_restart_resample() {
    let ta = "vless-in|alice@example.test|101";
    let tb = "vless-in|bob@example.test|202";
    let t = target('a');
    let plan_ab = || SealPlan { targets: vec![SealTargetPlan { target: t.clone(), tag: "vless-in".into(), users: vec![
        SealUser { uid: 101, user_tag: ta.into() }, SealUser { uid: 202, user_tag: tb.into() },
    ] }] };
    let plan_a = || SealPlan { targets: vec![SealTargetPlan { target: t.clone(), tag: "vless-in".into(), users: vec![SealUser { uid: 101, user_tag: ta.into() }] }] };
    let w = WorkDir::new("coverage-same-process");
    let m = mgr(&w, GEN);
    let base = m.sample(&t, &[su(101, ta, up(100), up(200)), su(202, tb, up(300), up(400))], false);
    assert!(base.ledger_error.is_none() && base.created.len() == 2);
    let before = mraw(&m);
    let r = FakeReader::new(&[]);
    r.set_pair(ta, up(150), up(260));
    r.set_pair(tb, up(330), up(440));
    assert_eq!(definite(m.seal_generation(&r, GEN, &plan_a()).await), "plan_user_coverage_mismatch");
    assert_eq!((r.reads(), mraw(&m)), (0, before.clone()), "omitting taken-over B must reject before any read/write");
    assert_eq!((m.snapshot().collection_state.as_str(), m.status().current_generation_sealed), ("active", false));
    let ok = receipt(m.seal_generation(&r, GEN, &plan_ab()).await);
    assert_eq!((ok.created_record_ids.len(), r.reads()), (2, 4));
    let fs = mframes(&m);
    assert_eq!((fs.len(), fs[1]["event"]["kind"].as_str()), (2, Some("seal")));
    let recs = fs[1]["event"]["records"].as_array().unwrap();
    assert_eq!((recs[0]["uid"].as_i64(), recs[0]["upload"].as_i64(), recs[0]["download"].as_i64()), (Some(101), Some(50), Some(60)));
    assert_eq!((recs[1]["uid"].as_i64(), recs[1]["upload"].as_i64(), recs[1]["download"].as_i64()), (Some(202), Some(30), Some(40)));
    let bnds = fs[1]["event"]["boundaries"].as_array().unwrap();
    assert_eq!(bnds.len(), 4);
    assert!(bnds.iter().any(|b| b["uid"] == 101 && b["direction"] == "uplink" && b["observed"] == 150));
    assert!(bnds.iter().any(|b| b["uid"] == 202 && b["direction"] == "downlink" && b["observed"] == 440));
    drop(m);

    // Restart loses the transient tag mapping. A normal equal-counter sample re-establishes only A;
    // durable B watermarks/records must still make an A-only plan definite-reject with zero reads.
    let w2 = WorkDir::new("coverage-restart");
    let t2 = "a".repeat(64);
    let plan = |users: Vec<SealUser>| SealPlan { targets: vec![SealTargetPlan { target: t2.clone(), tag: "vless-in".into(), users }] };
    let a_only = plan(vec![SealUser { uid: 101, user_tag: ta.into() }]);
    let both = plan(vec![SealUser { uid: 101, user_tag: ta.into() }, SealUser { uid: 202, user_tag: tb.into() }]);
    let m = mgr(&w2, GEN);
    assert!(m.sample(&t2, &[su(101, ta, up(100), up(200)), su(202, tb, up(300), up(400))], false).created.len() == 2);
    drop(m);
    let m2 = mgr(&w2, GEN);
    let raw0 = mraw(&m2);
    let equal_a = m2.sample(&t2, &[su(101, ta, up(100), up(200))], false);
    assert!(equal_a.skipped.is_none() && equal_a.committed_seq.is_none() && equal_a.ledger_error.is_none());
    assert_eq!(mraw(&m2), raw0, "equal-counter mapping sample writes no frame");
    let r2 = FakeReader::new(&[]);
    r2.set_pair(ta, up(150), up(260));
    r2.set_pair(tb, up(330), up(440));
    assert_eq!(definite(m2.seal_generation(&r2, GEN, &a_only).await), "plan_user_coverage_mismatch");
    assert_eq!((r2.reads(), mraw(&m2)), (0, raw0.clone()));
    assert_eq!(m2.snapshot().collection_state, "active");
    let equal_b = m2.sample(&t2, &[su(202, tb, up(300), up(400))], false);
    assert!(equal_b.committed_seq.is_none() && equal_b.ledger_error.is_none());
    assert_eq!(mraw(&m2), raw0);
    let ok2 = receipt(m2.seal_generation(&r2, GEN, &both).await);
    assert_eq!((ok2.created_record_ids.len(), r2.reads()), (2, 4));
    let fs2 = mframes(&m2);
    assert_eq!(fs2.len(), 2);
    let recs2 = fs2[1]["event"]["records"].as_array().unwrap();
    assert_eq!((recs2[0]["upload"].as_i64(), recs2[0]["download"].as_i64()), (Some(50), Some(60)));
    assert_eq!((recs2[1]["upload"].as_i64(), recs2[1]["download"].as_i64()), (Some(30), Some(40)));
    // Tampered but correctly re-checksummed Seal frame: dropping a required record must fail replay.
    drop(m2);
    let uh = hex::encode(Sha256::digest(format!("user>>>{}>>>traffic>>>uplink", ta).as_bytes()));
    let dh = hex::encode(Sha256::digest(format!("user>>>{}>>>traffic>>>downlink", ta).as_bytes()));
    let event_json = format!(concat!(
        r#"{{"kind":"seal","generation":"{}","records":[],"watermarks":["#,
        r#"{{"target":"{}","generation":"{}","counter":"{}","value":50}},"#,
        r#"{{"target":"{}","generation":"{}","counter":"{}","value":60}}],"#,
        r#""boundaries":["#,
        r#"{{"target":"{}","generation":"{}","counter_hash":"{}","kind":"value","observed":50,"watermark":50,"reporting_disabled":false,"uid":101,"direction":"uplink"}},"#,
        r#"{{"target":"{}","generation":"{}","counter_hash":"{}","kind":"value","observed":60,"watermark":60,"reporting_disabled":false,"uid":101,"direction":"downlink"}}],"#,
        r#""targets_disabled":[]}}"#),
        GEN, t2, GEN, uh, t2, GEN, dh, t2, GEN, uh, t2, GEN, dh
    );
    let checksum = hex::encode(Sha256::digest(format!("v=2|seq=1|event={}", event_json).as_bytes()));
    let bad_line = format!("{{\"v\":2,\"seq\":1,\"checksum\":\"{}\",\"event\":{}}}\n", checksum, event_json);
    std::fs::write(w2.ledger(), bad_line).unwrap();
    let raw_bad = w2.raw();
    let broken = mgr(&w2, GEN);
    let err = broken.ledger_error().expect("tampered seal must fail closed");
    assert!(err.contains("missing obligation") || err.contains("invalid event"), "{}", err);
    assert_eq!(raw_bad, w2.raw(), "failed validation preserves bad ledger bytes");
}

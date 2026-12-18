//! S2 public-boundary tests: real filesystem samples + explicitly injected monotonic clock.
//! The real official-Xray black-box coverage lives in the archived/updated `reload_s1` main-loop
//! regression test; this file has no binary dependency and runs everywhere.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use xrayr::reload::{
    read_config_sample, ConfigReloadTracker, ConfigTrackerState, ObserveErrorKind, RELOAD_DEBOUNCE_MS,
};

fn valid(level: &str) -> Vec<u8> {
    format!(
        "Log:\n  Level: {level}\nNodes:\n  - PanelType: \"SSpanel\"\n    ApiConfig:\n      ApiHost: \"http://127.0.0.1:1\"\n      ApiKey: \"s2-public-test\"\n      NodeID: 41\n      NodeType: \"Shadowsocks\"\n"
    )
    .into_bytes()
}

struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join(format!(
            "xrayr-s2-api-{}-{}-{}",
            std::process::id(),
            label,
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

fn restored_mtime_write(path: &Path, bytes: &[u8], old: std::time::SystemTime) {
    write(path, bytes);
    std::fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(old).unwrap();
    assert_eq!(std::fs::metadata(path).unwrap().modified().unwrap(), old);
}

#[test]
fn public_tracker_real_files_fake_clock_mtime_restore_touch_rejections_and_io_recovery() {
    assert_eq!(RELOAD_DEBOUNCE_MS, 300);
    assert_eq!(Duration::from_millis(RELOAD_DEBOUNCE_MS), Duration::from_millis(300));
    let scratch = Scratch::new("identity");
    let path = scratch.dir.join("config.yml");
    let loaded = valid("info");
    write(&path, &loaded);
    let mut tracker = ConfigReloadTracker::new(&loaded, &path);
    let applied = tracker.status().applied_digest;
    tracker.observe(0, read_config_sample(&path));
    assert_eq!(tracker.status().state, ConfigTrackerState::Applied);

    // Only touch/identical bytes: real mtime moves but no candidate or report appears.
    let mtime0 = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    write(&path, &loaded);
    let mtime1 = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_ne!(mtime0, mtime1, "real rewrite must move mtime");
    for now in [1000, 2000, 5000] {
        tracker.observe(now, read_config_sample(&path));
    }
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Applied);
    assert_eq!(s.observed_digest.as_deref(), Some(applied.as_str()));
    assert_eq!((s.pending_reports, s.rejected_reports, s.observe_error_reports), (0, 0, 0));

    // Same byte length, different legal content, restore the exact old mtime: hash detects it.
    let old_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    let fixed = valid("INFO");
    assert_eq!(fixed.len(), loaded.len());
    assert_ne!(fixed, loaded);
    restored_mtime_write(&path, &fixed, old_mtime);
    tracker.observe(6000, read_config_sample(&path));
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Stabilizing);
    assert_ne!(s.observed_digest.as_deref(), Some(applied.as_str()));
    assert_eq!(s.observed_digest.as_deref(), Some(tracker.status().observed_digest.as_deref().unwrap()));
    assert_eq!(s.quiet_elapsed_ms, Some(0));
    tracker.observe(6299, read_config_sample(&path));
    assert_eq!(tracker.status().state, ConfigTrackerState::Stabilizing);
    assert_eq!(tracker.status().quiet_elapsed_ms, Some(299));
    assert_eq!(tracker.status().pending_reports, 0);
    tracker.observe(6300, read_config_sample(&path));
    let pending_digest = tracker.status().observed_digest.unwrap();
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Pending);
    assert_eq!(s.candidate_digest.as_deref(), Some(pending_digest.as_str()));
    assert_eq!(s.candidate_reason, Some("awaiting_future_reload_application"));
    assert_eq!((s.pending_reports, s.rejected_reports), (1, 0));
    for now in [7000, 8000] {
        tracker.observe(now, read_config_sample(&path));
        assert_eq!(tracker.status().state, ConfigTrackerState::Pending);
        assert_eq!(tracker.status().pending_reports, 1, "same digest not reported twice");
    }

    // New bad YAML digest: immediate fresh observation, then Rejected once at its own 300 ms edge.
    let bad = b"Log: [unterminated\n".to_vec();
    write(&path, &bad);
    tracker.observe(9000, read_config_sample(&path));
    assert_eq!(tracker.status().state, ConfigTrackerState::Stabilizing);
    tracker.observe(9299, read_config_sample(&path));
    assert_eq!(tracker.status().state, ConfigTrackerState::Stabilizing);
    tracker.observe(9300, read_config_sample(&path));
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Rejected);
    assert_eq!(s.candidate_reason, Some("yaml_or_schema_invalid"));
    assert_eq!((s.pending_reports, s.rejected_reports), (1, 1));
    assert_ne!(s.candidate_digest.as_deref(), Some(pending_digest.as_str()));
    for now in [10_000, 11_000] {
        tracker.observe(now, read_config_sample(&path));
        assert_eq!(tracker.status().rejected_reports, 1, "stable bad digest reports once");
    }

    // Real missing-file read is a retryable ObserveError, never Rejected/Applied.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(read_config_sample(&path), Err(ObserveErrorKind::NotFound));
    tracker.observe(12_000, read_config_sample(&path));
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::ObserveError);
    assert_eq!(s.last_observe_error_kind, Some(ObserveErrorKind::NotFound));
    assert_eq!(s.observe_error_reports, 1);
    assert_eq!(s.candidate_digest, None);
    assert_eq!((s.pending_reports, s.rejected_reports), (1, 1));
    for now in [13_000, 14_000] {
        tracker.observe(now, read_config_sample(&path));
        assert_eq!(tracker.status().state, ConfigTrackerState::ObserveError);
        assert_eq!(tracker.status().observe_error_reports, 1);
    }

    // Final legal bytes written during outage win after recovery with a fresh quiet window.
    let final_bytes = valid("debug");
    write(&path, &final_bytes);
    tracker.observe(15_000, read_config_sample(&path));
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Stabilizing);
    assert_eq!(s.quiet_elapsed_ms, Some(0));
    let expected_final = hex::encode(Sha256::digest(&final_bytes));
    assert_eq!(s.observed_digest.as_deref(), Some(expected_final.as_str()));
    tracker.observe(15_299, read_config_sample(&path));
    assert_eq!(tracker.status().state, ConfigTrackerState::Stabilizing);
    assert_eq!(tracker.status().pending_reports, 1);
    tracker.observe(15_300, read_config_sample(&path));
    let s = tracker.status();
    assert_eq!(s.state, ConfigTrackerState::Pending);
    assert_eq!((s.pending_reports, s.rejected_reports, s.observe_error_reports), (2, 1, 1));
    assert_ne!(s.candidate_digest.as_deref(), Some(pending_digest.as_str()));
}

#[test]
fn main_true_initial_invalid_config_and_missing_file_keep_original_startup_errors() {
    let scratch = Scratch::new("initial-errors");
    let bad = scratch.dir.join("bad.yml");
    write(&bad, b"Log: [unterminated\nNodes:\n  - not: valid yaml\n");
    let bin = env!("CARGO_BIN_EXE_xrayr");
    let out = std::process::Command::new(bin)
        .arg("-c")
        .arg(&bad)
        .args(["--xray", "does-not-matter-invalid-config-fails-before-spawn"])
        .output()
        .expect("run xrayr with truly invalid initial config");
    assert!(!out.status.success(), "invalid initial config must still fail startup");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Error: parse config file"), "original parse-error startup shape must stay: {err}");
    assert!(!err.contains("s2_initial_unstable_read"), "{err}");

    let missing = scratch.dir.join("missing.yml");
    let out = std::process::Command::new(bin)
        .arg("-c")
        .arg(&missing)
        .args(["--xray", "does-not-matter"])
        .output()
        .expect("run xrayr with missing initial config");
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Error: read config file") && err.contains("failed:"), "missing initial config keeps read-error shape: {err}");
}

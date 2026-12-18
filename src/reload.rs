//! Narrow managed-Xray ownership boundary plus S2 read-only file-content tracking.
//!
//! This is deliberately not a scheduler, actor, event bus, or general state machine. It owns
//! the one `XrayInstance` after `App::start` performs the single initial launch, and is the only
//! module holding the private lifecycle capability accepted by the low-level process methods.
//! S1 established sole ownership and shutdown. S2 adds a pure, clock-driven observation tracker:
//! it reads/hashes the real config bytes, debounces stable content, and reports only Pending or
//! Rejected. It never applies a new config, starts a candidate, seals, dispatches, or collects.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::api::{build_api, NodeInfo};
use crate::config::{ConfigError, PanelConfig};
use crate::xray::inbound::build_inbound;
use crate::xray::XrayInstance;

/// Private construction capability: `xray` can require it, but only this module can create it.
pub(crate) struct LifecycleToken(());

/// Observable lifecycle of the one instance owned by this executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadLifecycle {
    Serving,
    StopUnconfirmed,
    Stopped,
}

/// What happened to the single shutdown attempt. `Unconfirmed` is never reported as success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub pid: Option<u32>,
    pub confirmed_exit: bool,
    pub exit_code: Option<i32>,
    pub exit_success: Option<bool>,
    pub signal_sent: bool,
    pub stop_attempts: u32,
    /// True only on a duplicate caller after the first shutdown attempt was already recorded.
    pub already_requested: bool,
    pub detail: String,
}

/// S1 only defers automatic reload intents; no configuration is parsed or applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentDisposition {
    Deferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentReport {
    pub disposition: IntentDisposition,
    pub reason: &'static str,
}

/// Public, read-only observation for diagnostics and tests. It exposes no process handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadStatus {
    pub lifecycle: ReloadLifecycle,
    pub pid: Option<u32>,
    pub stop_attempts: u32,
    pub file_deferred_reports: u64,
    pub node_deferred_reports: u64,
}

struct OwnedRuntime {
    instance: Option<XrayInstance>,
    lifecycle: ReloadLifecycle,
    last_shutdown: Option<ShutdownReport>,
}

/// Sole owner after initial launch. The mutex serializes the (currently only shutdown) lifecycle
/// action; reporting intents is lock-free and cannot touch the process.
pub struct ReloadExecutor {
    inner: Mutex<OwnedRuntime>,
    node_deferred: AtomicU64,
}

impl ReloadExecutor {
    /// Called only by `runtime::App::start` for the one initial launch. On success the instance is
    /// moved into the executor before this function returns.
    pub(crate) async fn initial_start(
        xray_bin: PathBuf,
        work_dir: PathBuf,
        api_port: u16,
        access_log: String,
        config: &Value,
    ) -> Result<Arc<Self>, String> {
        let token = LifecycleToken(());
        let mut instance = XrayInstance::new_with_token(&token, xray_bin, work_dir, api_port, access_log)?;
        instance.launch_initial(&token, config).await?;
        tracing::info!(
            event = "reload_owner_ready",
            stage = "S2",
            pid = ?instance.pid(),
            "initial xray launched once; reload lifecycle ownership transferred to the sole executor"
        );
        Ok(Arc::new(Self {
            inner: Mutex::new(OwnedRuntime {
                instance: Some(instance),
                lifecycle: ReloadLifecycle::Serving,
                last_shutdown: None,
            }),
            node_deferred: AtomicU64::new(0),
        }))
    }

    /// Submit a normal shutdown intent. The first call performs at most one stop attempt and waits
    /// for its real result; repeated calls return that recorded result and never signal again.
    pub async fn request_shutdown(&self) -> ShutdownReport {
        let mut inner = self.inner.lock().await;
        if let Some(previous) = &inner.last_shutdown {
            let mut duplicate = previous.clone();
            duplicate.already_requested = true;
            return duplicate;
        }
        let token = LifecycleToken(());
        let report = match inner.instance.as_mut() {
            Some(instance) => instance.stop_once(&token, Duration::from_secs(5)).await,
            None => ShutdownReport {
                pid: None,
                confirmed_exit: true,
                exit_code: None,
                exit_success: None,
                signal_sent: false,
                stop_attempts: 0,
                already_requested: false,
                detail: "no owned instance".into(),
            },
        };
        inner.lifecycle = if report.confirmed_exit {
            ReloadLifecycle::Stopped
        } else {
            ReloadLifecycle::StopUnconfirmed
        };
        if report.confirmed_exit {
            tracing::info!(
                event = "xray_stopped",
                stage = "S1",
                pid = ?report.pid,
                exit_code = ?report.exit_code,
                signal_sent = report.signal_sent,
                stop_attempts = report.stop_attempts,
                "managed xray exit confirmed by the sole executor"
            );
        } else {
            tracing::warn!(
                event = "xray_stop_unconfirmed",
                stage = "S1",
                pid = ?report.pid,
                signal_sent = report.signal_sent,
                stop_attempts = report.stop_attempts,
                detail = %report.detail,
                "stop was attempted once but exit was not confirmed; not claiming stopped"
            );
        }
        inner.last_shutdown = Some(report.clone());
        report
    }

    /// Report a node desire observed by a controller. The controller does not mutate effective
    /// node/tag/users and this method cannot touch the process.
    pub fn defer_node_change(
        &self,
        node_id: i64,
        effective_port: u32,
        desired_port: u32,
        desired_type: &str,
    ) -> IntentReport {
        self.node_deferred.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            event = "reload_deferred",
            stage = "S1",
            intent = "node",
            reason = "automatic_reload_unavailable_in_S1",
            node_id = node_id,
            effective_port = effective_port,
            desired_port = desired_port,
            desired_type = desired_type,
            "node desire changed; S1 only defers it and keeps effective node/users and running xray unchanged"
        );
        IntentReport {
            disposition: IntentDisposition::Deferred,
            reason: "automatic_reload_unavailable_in_S1",
        }
    }

    pub async fn status(&self) -> ReloadStatus {
        let inner = self.inner.lock().await;
        ReloadStatus {
            lifecycle: inner.lifecycle,
            pid: inner.instance.as_ref().and_then(XrayInstance::pid),
            stop_attempts: inner.last_shutdown.as_ref().map(|r| r.stop_attempts).unwrap_or(0),
            // Legacy S1 status field retained for API compatibility. File observations now live in
            // the S2 ConfigReloadTracker; no file intent is reported as S1 Deferred anymore.
            file_deferred_reports: 0,
            node_deferred_reports: self.node_deferred.load(Ordering::Relaxed),
        }
    }
}

/// Monotonic quiet window before a changed content digest may be evaluated.
pub const RELOAD_DEBOUNCE_MS: u64 = 300;

/// Safe, secret-free file observation error category. Never carries raw file content or OS text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveErrorKind {
    NotFound,
    PermissionDenied,
    UnstableRead,
    Io,
}

impl ObserveErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::PermissionDenied => "permission_denied",
            Self::UnstableRead => "unstable_read",
            Self::Io => "io_error",
        }
    }
}

/// Observable S2 state for the latest file sample. S1 `Deferred` is intentionally absent here:
/// file changes are Pending, Rejected, ObserveError, Stabilizing, or equivalent to Applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTrackerState {
    Applied,
    Stabilizing,
    Pending,
    Rejected,
    ObserveError,
}

impl ConfigTrackerState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "Applied",
            Self::Stabilizing => "Stabilizing",
            Self::Pending => "Pending",
            Self::Rejected => "Rejected",
            Self::ObserveError => "ObserveError",
        }
    }
}

/// Read-only status exposed by the pure tracker (and usable by main/tests for observation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigTrackerStatus {
    pub applied_digest: String,
    pub state: ConfigTrackerState,
    /// Digest of the latest successful read, including a change still inside the quiet window.
    pub observed_digest: Option<String>,
    /// Digest of the currently stable non-applied candidate (only Pending/Rejected).
    pub candidate_digest: Option<String>,
    pub candidate_reason: Option<&'static str>,
    pub quiet_elapsed_ms: Option<u64>,
    pub pending_reports: u64,
    pub rejected_reports: u64,
    pub observe_error_reports: u64,
    pub cleared_reports: u64,
    pub samples: u64,
    pub last_sample_ms: Option<u64>,
    pub last_observe_error_kind: Option<ObserveErrorKind>,
    /// The digest/state most recently reported by a Pending/Rejected log transition.
    pub last_report_digest: Option<String>,
    pub last_report_state: Option<ConfigTrackerState>,
}

fn sha256_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn map_io_kind(kind: std::io::ErrorKind) -> ObserveErrorKind {
    match kind {
        std::io::ErrorKind::NotFound => ObserveErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => ObserveErrorKind::PermissionDenied,
        _ => ObserveErrorKind::Io,
    }
}

fn read_pass(path: &Path) -> Result<Vec<u8>, ObserveErrorKind> {
    let mut file = File::open(path).map_err(|e| map_io_kind(e.kind()))?;
    let before = file.metadata().map_err(|e| map_io_kind(e.kind()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| map_io_kind(e.kind()))?;
    let after = file.metadata().map_err(|e| map_io_kind(e.kind()))?;
    if bytes.len() as u64 != after.len()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(ObserveErrorKind::UnstableRead);
    }
    Ok(bytes)
}

/// Bounded synchronous read used by the production ticker and fake-clock tracker tests.
/// Two complete same-handle-metadata-checked passes must agree on every byte. A write in progress
/// is reported as `UnstableRead` (an ObserveError), never classified as an illegal config.
pub fn read_config_sample(path: &Path) -> Result<Vec<u8>, ObserveErrorKind> {
    let first = read_pass(path)?;
    let second = read_pass(path)?;
    if first != second {
        return Err(ObserveErrorKind::UnstableRead);
    }
    Ok(first)
}

/// Pure classification boundary from the exact bytes that were hashed. Only deterministic local
/// parse/config-builder refusals are Rejected. No certificate contents/keys/validity/chain are
/// parsed here; no Xray process is spawned and no external payload is treated as proven valid.
fn classify_candidate(bytes: &[u8], path: &Path) -> Result<(), &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "config_not_utf8")?;
    let cfg = PanelConfig::from_yaml_str(text, path).map_err(|e| match e {
        ConfigError::Parse(_, _) => "yaml_or_schema_invalid",
        ConfigError::Io(_, _) => "config_io_invalid",
        ConfigError::Invalid(_) => "config_invalid",
    })?;
    for (idx, node) in cfg.nodes.iter().enumerate() {
        // Existing pure panel-client factory: unknown PanelType is a deterministic startup refusal.
        if build_api(&node.panel_type, node.api_config.clone()).is_err() {
            return Err("unsupported_panel_type");
        }
        // Existing pure inbound builder with a minimal in-memory node view. Panel-issued node
        // parameters and certificate material are deliberately out of S2's claim; unsupported
        // configured NodeType (e.g. an unknown protocol) or deterministic builder refusal is real.
        let synthetic = NodeInfo {
            node_type: node.api_config.node_type.clone(),
            node_id: idx as i64,
            port: 1,
            transport_protocol: "tcp".into(),
            enable_vless: node.api_config.enable_vless,
            ..Default::default()
        };
        let tag = format!("s2_preflight_{idx}");
        if build_inbound(&node.controller_config, &synthetic, &tag, None).is_err() {
            return Err("unsupported_node_protocol_or_config");
        }
    }
    Ok(())
}

struct QuietSample {
    digest: String,
    bytes: Vec<u8>,
    since_ms: u64,
}

/// Pure, clock-injected S2 content tracker. It owns no task, handle, or runtime side effect other
/// than emitting structured observation logs. The caller supplies monotonic milliseconds and the
/// result of a read; production uses the 1 s ticker + `read_config_sample`.
pub struct ConfigReloadTracker {
    config_path: PathBuf,
    applied_digest: String,
    quiet: Option<QuietSample>,
    /// Outcomes are cached only after a digest survived the full quiet window and was evaluated.
    evaluated: HashMap<String, (ConfigTrackerState, &'static str)>,
    state: ConfigTrackerState,
    observed_digest: Option<String>,
    candidate_digest: Option<String>,
    candidate_reason: Option<&'static str>,
    quiet_elapsed_ms: Option<u64>,
    active_error: Option<ObserveErrorKind>,
    last_observe_error_kind: Option<ObserveErrorKind>,
    /// Survives ObserveError and un-evaluated raw writes. Used only to keep status and the latest
    /// Pending/Rejected report consistent across real state transitions without spamming repeats.
    last_reported: Option<(String, ConfigTrackerState)>,
    pending_reports: u64,
    rejected_reports: u64,
    observe_error_reports: u64,
    cleared_reports: u64,
    samples: u64,
    last_sample_ms: Option<u64>,
}

impl ConfigReloadTracker {
    /// Baseline is the digest of the exact bytes that were parsed and launched, captured before
    /// `App::start`. Nothing captured after start is substituted for this identity.
    pub fn new(applied_bytes: &[u8], config_path: &Path) -> Self {
        let applied_digest = sha256_digest(applied_bytes);
        tracing::info!(
            event = "reload_tracker_baseline",
            stage = "S2",
            applied_digest = %applied_digest,
            "captured loaded configuration identity from the exact parsed bytes"
        );
        Self {
            config_path: config_path.to_path_buf(),
            applied_digest: applied_digest.clone(),
            quiet: None,
            evaluated: HashMap::new(),
            state: ConfigTrackerState::Applied,
            observed_digest: Some(applied_digest),
            candidate_digest: None,
            candidate_reason: None,
            quiet_elapsed_ms: None,
            active_error: None,
            last_observe_error_kind: None,
            last_reported: None,
            pending_reports: 0,
            rejected_reports: 0,
            observe_error_reports: 0,
            cleared_reports: 0,
            samples: 0,
            last_sample_ms: None,
        }
    }

    pub fn status(&self) -> ConfigTrackerStatus {
        ConfigTrackerStatus {
            applied_digest: self.applied_digest.clone(),
            state: self.state,
            observed_digest: self.observed_digest.clone(),
            candidate_digest: self.candidate_digest.clone(),
            candidate_reason: self.candidate_reason,
            quiet_elapsed_ms: self.quiet_elapsed_ms,
            pending_reports: self.pending_reports,
            rejected_reports: self.rejected_reports,
            observe_error_reports: self.observe_error_reports,
            cleared_reports: self.cleared_reports,
            samples: self.samples,
            last_sample_ms: self.last_sample_ms,
            last_observe_error_kind: self.last_observe_error_kind,
            last_report_digest: self.last_reported.as_ref().map(|(d, _)| d.clone()),
            last_report_state: self.last_reported.as_ref().map(|(_, s)| *s),
        }
    }

    fn clear_candidate(&mut self) {
        self.candidate_digest = None;
        self.candidate_reason = None;
        self.quiet_elapsed_ms = None;
    }

    fn emit_recovered_if_needed(&self, recovered: Option<ObserveErrorKind>) {
        if let Some(kind) = recovered {
            tracing::info!(
                event = "reload_observer_recovered",
                stage = "S2",
                state = self.state.as_str(),
                previous_error_kind = kind.as_str(),
                "configuration observation recovered; content is evaluated by digest, not error history"
            );
        }
    }

    fn report_candidate(&mut self, now_ms: u64, digest: &str, state: ConfigTrackerState, reason: &'static str, recovered: Option<ObserveErrorKind>) {
        self.state = state;
        self.observed_digest = Some(digest.to_string());
        self.candidate_digest = Some(digest.to_string());
        self.candidate_reason = Some(reason);
        self.quiet = None;
        self.quiet_elapsed_ms = None;
        self.last_reported = Some((digest.to_string(), state));
        match state {
            ConfigTrackerState::Pending => {
                self.pending_reports += 1;
                tracing::info!(
                    event = "reload_candidate_pending",
                    stage = "S2",
                    state = "Pending",
                    intent = "file",
                    digest = %digest,
                    reason = reason,
                    stable_ms = RELOAD_DEBOUNCE_MS,
                    sample_ms = now_ms,
                    "stable changed configuration is locally evaluable; only Pending is recorded, automatic application is not enabled"
                );
            }
            ConfigTrackerState::Rejected => {
                self.rejected_reports += 1;
                tracing::warn!(
                    event = "reload_candidate_rejected",
                    stage = "S2",
                    state = "Rejected",
                    intent = "file",
                    digest = %digest,
                    reason = reason,
                    stable_ms = RELOAD_DEBOUNCE_MS,
                    sample_ms = now_ms,
                    "stable changed configuration was rejected by local validation; effective service stays unchanged"
                );
            }
            _ => {}
        }
        self.emit_recovered_if_needed(recovered);
    }

    fn evaluate(&mut self, now_ms: u64, quiet: QuietSample, recovered: Option<ObserveErrorKind>) {
        let digest = quiet.digest;
        let result = classify_candidate(&quiet.bytes, &self.config_path);
        let (state, reason) = match result {
            Ok(()) => (ConfigTrackerState::Pending, "awaiting_future_reload_application"),
            Err(reason) => (ConfigTrackerState::Rejected, reason),
        };
        self.evaluated.insert(digest.clone(), (state, reason));
        self.report_candidate(now_ms, &digest, state, reason, recovered);
    }

    /// Feed one sample. `now_ms` is a caller-supplied monotonic clock in milliseconds; no wall
    /// clock or internal sleep is used for the quiet window. Each `Err` is a safe ObserveError
    /// kind and is retried by the caller on the next sample.
    pub fn observe(&mut self, now_ms: u64, sample: Result<Vec<u8>, ObserveErrorKind>) {
        self.samples = self.samples.saturating_add(1);
        self.last_sample_ms = Some(now_ms);
        let bytes = match sample {
            Err(kind) => {
                // A read error cannot prove the quiet window or any content. Drop the unclassified
                // pending bytes (never cache/report them) and expose one error per contiguous kind.
                self.quiet = None;
                self.state = ConfigTrackerState::ObserveError;
                self.observed_digest = None;
                self.clear_candidate();
                let newly_visible = self.active_error != Some(kind);
                self.active_error = Some(kind);
                self.last_observe_error_kind = Some(kind);
                if newly_visible {
                    self.observe_error_reports += 1;
                    tracing::warn!(
                        event = "reload_observe_error",
                        stage = "S2",
                        state = "ObserveError",
                        intent = "file",
                        kind = kind.as_str(),
                        sample_ms = now_ms,
                        "configuration file read failed; will retry on next poll, effective service stays unchanged"
                    );
                }
                return;
            }
            Ok(bytes) => bytes,
        };
        let recovered = self.active_error.take();
        let digest = sha256_digest(&bytes);
        self.observed_digest = Some(digest.clone());

        if digest == self.applied_digest {
            self.quiet = None;
            self.clear_candidate();
            self.state = ConfigTrackerState::Applied;
            self.observed_digest = Some(self.applied_digest.clone());
            if let Some((previous_digest, previous_state)) = self.last_reported.take() {
                self.cleared_reports += 1;
                tracing::info!(
                    event = "reload_candidate_cleared",
                    stage = "S2",
                    state = "Applied",
                    intent = "file",
                    digest = %self.applied_digest,
                    previous_digest = %previous_digest,
                    previous_state = previous_state.as_str(),
                    sample_ms = now_ms,
                    "current configuration matches the loaded/applied bytes; no pending or rejected candidate"
                );
            }
            self.emit_recovered_if_needed(recovered);
            return;
        }

        // Already evaluated digest: keep the pure classification cache, but if this observation is
        // a new transition from another reported digest/applied, emit and count a report again so
        // status and the latest operator-visible state match. Consecutive polling of the same
        // reported digest, or recovery from ObserveError of that same digest, stays suppressed.
        if let Some((state, reason)) = self.evaluated.get(&digest).copied() {
            let already_reported = self.last_reported.as_ref().map(|(d, s)| d == &digest && *s == state).unwrap_or(false);
            if already_reported {
                self.quiet = None;
                self.quiet_elapsed_ms = None;
                self.state = state;
                self.candidate_digest = Some(digest.clone());
                self.candidate_reason = Some(reason);
                self.emit_recovered_if_needed(recovered);
            } else {
                self.report_candidate(now_ms, &digest, state, reason, recovered);
            }
            return;
        }

        match self.quiet.as_mut() {
            Some(pending) if pending.digest == digest => {
                let elapsed = now_ms.saturating_sub(pending.since_ms);
                if elapsed >= RELOAD_DEBOUNCE_MS {
                    let quiet = self.quiet.take().expect("quiet sample present");
                    self.evaluate(now_ms, quiet, recovered);
                } else {
                    self.state = ConfigTrackerState::Stabilizing;
                    self.clear_candidate();
                    self.quiet_elapsed_ms = Some(elapsed);
                    self.emit_recovered_if_needed(recovered);
                }
            }
            _ => {
                // New raw digest replaces any un-evaluated one; superseded content is never
                // classified, cached, counted, or allowed to delay a newer fingerprint.
                self.quiet = Some(QuietSample { digest, bytes, since_ms: now_ms });
                self.state = ConfigTrackerState::Stabilizing;
                self.clear_candidate();
                self.quiet_elapsed_ms = Some(0);
                self.emit_recovered_if_needed(recovered);
            }
        }
    }
}

/// Test-only raw launch/stop facade for the existing real-Xray protocol tests. This feature is
/// never enabled by the production binary and exposes no lockfile or runtime switch.
#[cfg(feature = "test-utils")]
#[doc(hidden)]
impl XrayInstance {
    pub fn new(bin: PathBuf, work_dir: PathBuf, api_port: u16, access_log: String) -> Result<Self, String> {
        Self::new_with_token(&LifecycleToken(()), bin, work_dir, api_port, access_log)
    }

    pub async fn start(&mut self, config: &Value) -> Result<(), String> {
        self.launch_initial(&LifecycleToken(()), config).await
    }

    pub async fn stop(&mut self) -> ShutdownReport {
        self.stop_once(&LifecycleToken(()), Duration::from_secs(5)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dir(label: &str) -> PathBuf {
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&root).unwrap();
        let d = root.join(format!(
            "xrayr-reload-s1-unit-{}-{}-{}",
            std::process::id(),
            label,
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn official_xray() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("XRAYR_TEST_XRAY") {
            if !p.is_empty() {
                return Some(PathBuf::from(p));
            }
        }
        let default = PathBuf::from(r"D:\xingneihe\artifacts\e2e-xray-v1.8.20\extracted\xray.exe");
        default.is_file().then_some(default)
    }

    #[tokio::test]
    async fn initial_launch_missing_binary_is_one_failed_attempt_with_no_child() {
        let dir = test_dir("missing");
        let token = LifecycleToken(());
        let mut instance = XrayInstance::new_with_token(
            &token,
            dir.join("does-not-exist-xray.exe"),
            dir.clone(),
            1,
            dir.join("access.log").display().to_string(),
        )
        .unwrap();
        let err = instance
            .launch_initial(&token, &serde_json::json!({"inbounds": [], "outbounds": []}))
            .await
            .expect_err("missing binary must fail the initial launch");
        assert!(err.contains("failed to spawn xray binary"), "{err}");
        assert_eq!(instance.pid(), None);
        assert_eq!(instance.stop_attempts_for_test(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn initial_launch_bad_config_exits_early_without_claiming_stop() {
        let Some(xray) = official_xray() else {
            eprintln!("SKIP initial_launch_bad_config: fixed official Xray not present");
            return;
        };
        let dir = test_dir("bad-config");
        let token = LifecycleToken(());
        let mut instance = XrayInstance::new_with_token(
            &token,
            xray,
            dir.clone(),
            1,
            dir.join("access.log").display().to_string(),
        )
        .unwrap();
        let err = instance
            .launch_initial(&token, &serde_json::json!({"inbounds": [{"broken": true,}], "outbounds": []}))
            .await
            .expect_err("bad config must fail initial launch");
        assert!(err.contains("xray exited early"), "{err}");
        assert_eq!(instance.pid(), None);
        assert_eq!(instance.stop_attempts_for_test(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod s2_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn valid(level: &str) -> Vec<u8> {
        format!(
            "Log:\n  Level: {level}\nNodes:\n  - PanelType: \"SSpanel\"\n    ApiConfig:\n      ApiHost: \"http://127.0.0.1:1\"\n      ApiKey: \"test-only\"\n      NodeID: 41\n      NodeType: \"Shadowsocks\"\n"
        )
        .into_bytes()
    }

    fn tracker(loaded: &[u8]) -> ConfigReloadTracker {
        ConfigReloadTracker::new(loaded, Path::new("s2-unit-config.yml"))
    }

    fn with_node_type(node_type: &str) -> Vec<u8> {
        String::from_utf8(valid("info"))
            .unwrap()
            .replace("\"Shadowsocks\"", &format!("\"{node_type}\""))
            .into_bytes()
    }

    fn ok(bytes: &[u8]) -> Result<Vec<u8>, ObserveErrorKind> {
        Ok(bytes.to_vec())
    }

    #[test]
    fn baseline_and_identical_touch_bytes_never_create_candidate_or_report() {
        let loaded = valid("info");
        let mut t = tracker(&loaded);
        let digest = sha256_digest(&loaded);
        assert_eq!(digest.len(), 64);
        let s = t.status();
        assert_eq!(s.applied_digest, digest);
        assert_eq!(s.state, ConfigTrackerState::Applied);
        assert_eq!((s.pending_reports, s.rejected_reports, s.observe_error_reports), (0, 0, 0));
        for (idx, now) in [0, 100, 300, 1000, 5000].into_iter().enumerate() {
            t.observe(now, ok(&loaded));
            let s = t.status();
            assert_eq!(s.state, ConfigTrackerState::Applied);
            assert_eq!(s.candidate_digest, None);
            assert_eq!(s.candidate_reason, None);
            assert_eq!(s.quiet_elapsed_ms, None);
            assert_eq!((s.pending_reports, s.rejected_reports, s.cleared_reports), (0, 0, 0));
            assert_eq!(s.samples, idx as u64 + 1);
        }
    }

    #[test]
    fn debounce_is_exactly_299_not_evaluated_and_300_stable_evaluates_once() {
        let loaded = valid("info");
        let changed = valid("debug");
        let mut t = tracker(&loaded);
        t.observe(10_000, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.observed_digest.as_deref(), Some(sha256_digest(&changed).as_str()));
        assert_eq!(s.candidate_digest, None);
        assert_eq!(s.quiet_elapsed_ms, Some(0));
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 0));

        t.observe(10_299, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing, "299 ms must not evaluate");
        assert_eq!(s.quiet_elapsed_ms, Some(299));
        assert_eq!(s.candidate_digest, None);
        assert_eq!(s.candidate_reason, None);
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 0));

        t.observe(10_300, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!(s.observed_digest.as_deref(), Some(sha256_digest(&changed).as_str()));
        assert_eq!(s.candidate_digest, s.observed_digest);
        assert_eq!(s.candidate_reason, Some("awaiting_future_reload_application"));
        assert_eq!(s.quiet_elapsed_ms, None);
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 0));

        for now in [10_301, 10_600, 20_000] {
            t.observe(now, ok(&changed));
            let s = t.status();
            assert_eq!(s.state, ConfigTrackerState::Pending);
            assert_eq!((s.pending_reports, s.rejected_reports, s.cleared_reports), (1, 0, 0));
        }
    }

    #[test]
    fn a_then_b_then_c_superseded_versions_never_evaluated_or_cached() {
        let loaded = valid("info");
        let a = b"Log: [broken A that is superseded\n".to_vec();
        let b = with_node_type("Definitely-unknown-protocol");
        let c = valid("debug");
        let mut t = tracker(&loaded);
        t.observe(100, ok(&a));
        t.observe(200, ok(&b));
        t.observe(350, ok(&c));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.observed_digest.as_deref(), Some(sha256_digest(&c).as_str()));
        assert_eq!(s.quiet_elapsed_ms, Some(0));
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 0));
        assert!(t.evaluated.is_empty(), "A/B/C must not enter outcome cache while still quiet");
        t.observe(649, ok(&c));
        assert_eq!(t.status().state, ConfigTrackerState::Stabilizing);
        assert_eq!((t.status().pending_reports, t.status().rejected_reports), (0, 0));
        t.observe(650, ok(&c));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!(s.candidate_digest.as_deref(), Some(sha256_digest(&c).as_str()));
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 0));
        assert_eq!(t.evaluated.len(), 1, "only stable C was evaluated/cached");
        assert!(t.evaluated.contains_key(&sha256_digest(&c)));
        assert!(!t.evaluated.contains_key(&sha256_digest(&a)));
        assert!(!t.evaluated.contains_key(&sha256_digest(&b)));

        // If superseded A returns and now survives its own quiet window it is evaluated then,
        // proving it was not silently marked Rejected/cached earlier.
        t.observe(1000, ok(&a));
        t.observe(1300, ok(&a));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Rejected);
        assert_eq!(s.candidate_reason, Some("yaml_or_schema_invalid"));
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 1));
    }

    #[test]
    fn deterministic_rejections_once_per_digest_and_new_versions_unlock() {
        let loaded = valid("info");
        let bad_yaml = b"Log: [unterminated\nNodes:\n  - not: valid yaml\n".to_vec();
        let bad_proto = with_node_type("DefinitelyNoSuchProtocol");
        let legal = valid("debug");
        let mut t = tracker(&loaded);
        t.observe(0, ok(&bad_yaml));
        t.observe(299, ok(&bad_yaml));
        assert_eq!(t.status().state, ConfigTrackerState::Stabilizing);
        t.observe(300, ok(&bad_yaml));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Rejected);
        assert_eq!(s.candidate_reason, Some("yaml_or_schema_invalid"));
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 1));
        for now in [301, 1000, 5000, 9000] {
            t.observe(now, ok(&bad_yaml));
            let s = t.status();
            assert_eq!(s.state, ConfigTrackerState::Rejected);
            assert_eq!((s.pending_reports, s.rejected_reports, s.cleared_reports), (0, 1, 0));
        }

        // New illegal digest replaces old rejection; no delay/cache from the old bad version.
        t.observe(10_000, ok(&bad_proto));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.candidate_digest, None);
        assert_eq!(s.candidate_reason, None);
        t.observe(10_300, ok(&bad_proto));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Rejected);
        assert_eq!(s.candidate_reason, Some("unsupported_node_protocol_or_config"));
        assert_eq!(s.candidate_digest.as_deref(), Some(sha256_digest(&bad_proto).as_str()));
        assert_eq!(s.rejected_reports, 2);

        // New valid digest enters its own fresh quiet window and clears the old rejection.
        t.observe(11_000, ok(&legal));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.candidate_digest, None);
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 2));
        t.observe(11_299, ok(&legal));
        assert_eq!(t.status().state, ConfigTrackerState::Stabilizing);
        t.observe(11_300, ok(&legal));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!(s.candidate_reason, Some("awaiting_future_reload_application"));
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 2));

        // Returning to the original loaded bytes clears the pending candidate without a new report.
        t.observe(12_000, ok(&loaded));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Applied);
        assert_eq!(s.candidate_digest, None);
        assert_eq!(s.candidate_reason, None);
        assert_eq!((s.pending_reports, s.rejected_reports, s.cleared_reports), (1, 2, 1));
        // Previously evaluated digests are deduplicated by digest on return.
        t.observe(13_000, ok(&legal));
        assert_eq!(t.status().state, ConfigTrackerState::Pending, "known digest resolves immediately without a new quiet wait");
        assert_eq!((t.status().pending_reports, t.status().rejected_reports), (2, 2), "return after Applied is a new reported transition");
        t.observe(13_300, ok(&legal));
        assert_eq!(t.status().state, ConfigTrackerState::Pending);
        assert_eq!(t.status().pending_reports, 2, "consecutive polls of same digest are not reported twice");
        t.observe(14_000, ok(&bad_yaml));
        t.observe(14_300, ok(&bad_yaml));
        assert_eq!(t.status().state, ConfigTrackerState::Rejected);
        assert_eq!(t.status().rejected_reports, 3, "returning after another reported state emits matching Rejected again");
        for now in [15_000, 16_000, 17_000] {
            t.observe(now, ok(&bad_yaml));
            assert_eq!(t.status().rejected_reports, 3, "persistent same bad digest still reports only once");
            assert_eq!(t.status().last_report_digest.as_deref(), Some(sha256_digest(&bad_yaml).as_str()));
            assert_eq!(t.status().last_report_state, Some(ConfigTrackerState::Rejected));
        }
    }

    #[test]
    fn reported_state_follows_digest_transitions_and_observe_error_recovery_without_spam() {
        let loaded = valid("info");
        let b = valid("debug");
        let c = with_node_type("DefinitelyNoSuchProtocol");
        let bad = b"Log: [broken B that becomes the persistent rejected candidate\n".to_vec();
        let db = sha256_digest(&b);
        let dc = sha256_digest(&c);
        let dbad = sha256_digest(&bad);
        let mut t = tracker(&loaded);

        // A(applied) -> B: new observation reports Pending, status/log target B match.
        t.observe(0, ok(&b));
        t.observe(300, ok(&b));
        let s = t.status();
        assert_eq!((s.state, s.pending_reports, s.rejected_reports), (ConfigTrackerState::Pending, 1, 0));
        assert_eq!(s.last_report_digest.as_deref(), Some(db.as_str()));
        assert_eq!(s.last_report_state, Some(ConfigTrackerState::Pending));
        // Consecutive B ticks remain one report.
        for now in [1000, 2000, 3000] {
            t.observe(now, ok(&b));
            assert_eq!(t.status().pending_reports, 1);
            assert_eq!(t.status().state, ConfigTrackerState::Pending);
        }

        // B -> C: new digest reports Rejected once and last report becomes C (not stale B).
        t.observe(4000, ok(&c));
        t.observe(4300, ok(&c));
        let s = t.status();
        assert_eq!((s.state, s.pending_reports, s.rejected_reports), (ConfigTrackerState::Rejected, 1, 1));
        assert_eq!(s.last_report_digest.as_deref(), Some(dc.as_str()));
        assert_eq!(s.last_report_state, Some(ConfigTrackerState::Rejected));
        t.observe(5000, ok(&c));
        assert_eq!(t.status().rejected_reports, 1);

        // C -> back to previously evaluated B: status Pending and a fresh matching Pending report.
        t.observe(6000, ok(&b));
        let s = t.status();
        assert_eq!((s.state, s.pending_reports, s.rejected_reports), (ConfigTrackerState::Pending, 2, 1));
        assert_eq!(s.candidate_digest.as_deref(), Some(db.as_str()));
        assert_eq!(s.last_report_digest.as_deref(), Some(db.as_str()));
        assert_eq!(s.last_report_state, Some(ConfigTrackerState::Pending), "latest report matches current status");
        for now in [7000, 8000] {
            t.observe(now, ok(&b));
            assert_eq!(t.status().pending_reports, 2, "persistent B after transition still reports once");
            assert_eq!(t.status().last_report_digest.as_deref(), Some(db.as_str()));
        }

        // B -> applied A clears; A -> B again is another observable Pending transition.
        t.observe(9000, ok(&loaded));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Applied);
        assert_eq!((s.pending_reports, s.cleared_reports), (2, 1));
        assert_eq!(s.last_report_digest, None);
        assert_eq!(s.last_report_state, None);
        t.observe(10_000, ok(&b));
        let s = t.status();
        assert_eq!((s.state, s.pending_reports, s.cleared_reports), (ConfigTrackerState::Pending, 3, 1));
        assert_eq!(s.last_report_digest.as_deref(), Some(db.as_str()));
        assert_eq!(s.last_report_state, Some(ConfigTrackerState::Pending));

        // Persistent bad B reports Rejected once; ObserveError then recovery of the same B emits
        // only the recovery transition, no duplicate Rejected and no counter increment.
        t.observe(11_000, ok(&bad));
        t.observe(11_300, ok(&bad));
        let s = t.status();
        assert_eq!((s.state, s.rejected_reports), (ConfigTrackerState::Rejected, 2));
        assert_eq!(s.last_report_digest.as_deref(), Some(dbad.as_str()));
        for now in [12_000, 13_000] {
            t.observe(now, ok(&bad));
            assert_eq!(t.status().rejected_reports, 2, "same persistent bad digest stays one report");
        }
        t.observe(14_000, Err(ObserveErrorKind::NotFound));
        let s = t.status();
        assert_eq!((s.state, s.rejected_reports, s.observe_error_reports), (ConfigTrackerState::ObserveError, 2, 1));
        assert_eq!(s.last_report_digest.as_deref(), Some(dbad.as_str()), "error does not erase last reported candidate identity");
        t.observe(15_000, ok(&bad));
        let s = t.status();
        assert_eq!((s.state, s.rejected_reports, s.pending_reports), (ConfigTrackerState::Rejected, 2, 3));
        assert_eq!(s.last_report_digest.as_deref(), Some(dbad.as_str()));
        assert_eq!(s.last_report_state, Some(ConfigTrackerState::Rejected));
        assert_eq!(s.candidate_digest.as_deref(), Some(dbad.as_str()));
    }

    #[test]
    fn observe_error_retries_recovery_restarts_quiet_and_same_digest_is_not_reported_twice() {
        let loaded = valid("info");
        let changed = valid("debug");
        let mut t = tracker(&loaded);
        t.observe(0, ok(&changed));
        t.observe(100, Err(ObserveErrorKind::NotFound));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::ObserveError);
        assert_eq!(s.candidate_digest, None);
        assert_eq!(s.observed_digest, None);
        assert_eq!(s.last_observe_error_kind, Some(ObserveErrorKind::NotFound));
        assert_eq!(s.observe_error_reports, 1);
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 0));
        for now in [200, 300, 1000] {
            t.observe(now, Err(ObserveErrorKind::NotFound));
            assert_eq!(t.status().state, ConfigTrackerState::ObserveError);
            assert_eq!(t.status().observe_error_reports, 1, "stable same error not spammed");
        }
        t.observe(1100, Err(ObserveErrorKind::Io));
        assert_eq!(t.status().observe_error_reports, 2, "changed safe error kind is visible once");
        t.observe(1200, Err(ObserveErrorKind::Io));
        assert_eq!(t.status().observe_error_reports, 2);

        // Recovery does not inherit the pre-error quiet progress: fresh 300 ms from recovery.
        t.observe(1500, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.quiet_elapsed_ms, Some(0));
        assert_eq!(s.last_observe_error_kind, Some(ObserveErrorKind::Io));
        t.observe(1799, ok(&changed));
        assert_eq!(t.status().state, ConfigTrackerState::Stabilizing);
        assert_eq!(t.status().quiet_elapsed_ms, Some(299));
        assert_eq!((t.status().pending_reports, t.status().rejected_reports), (0, 0));
        t.observe(1800, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 0));

        // Error after a stable Pending result is visible but recovery of the same cached digest
        // neither duplicates Pending nor loses the candidate identity.
        t.observe(1900, Err(ObserveErrorKind::PermissionDenied));
        assert_eq!(t.status().state, ConfigTrackerState::ObserveError);
        assert_eq!(t.status().candidate_digest, None);
        t.observe(2000, ok(&changed));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!(s.candidate_digest.as_deref(), Some(sha256_digest(&changed).as_str()));
        assert_eq!(s.observe_error_reports, 3);
        assert_eq!(s.pending_reports, 1);
    }

    #[test]
    fn startup_loaded_identity_is_never_replaced_by_first_post_start_sample() {
        let loaded = valid("info");
        let startup_final = valid("debug");
        let mut t = tracker(&loaded);
        // First observation after App::start at fake monotonic 25_000 ms.
        t.observe(25_000, ok(&startup_final));
        let s = t.status();
        assert_eq!(s.applied_digest, sha256_digest(&loaded));
        assert_ne!(s.applied_digest, sha256_digest(&startup_final));
        assert_eq!(s.state, ConfigTrackerState::Stabilizing);
        assert_eq!(s.observed_digest.as_deref(), Some(sha256_digest(&startup_final).as_str()));
        t.observe(25_299, ok(&startup_final));
        assert_eq!(t.status().state, ConfigTrackerState::Stabilizing);
        t.observe(25_300, ok(&startup_final));
        let s = t.status();
        assert_eq!(s.state, ConfigTrackerState::Pending);
        assert_eq!((s.pending_reports, s.rejected_reports), (1, 0));

        // If startup changes eventually restore exactly the loaded bytes, there is no pending.
        let mut restored = tracker(&loaded);
        restored.observe(50_000, ok(&startup_final));
        restored.observe(50_100, ok(&loaded));
        let s = restored.status();
        assert_eq!(s.state, ConfigTrackerState::Applied);
        assert_eq!(s.candidate_digest, None);
        assert_eq!((s.pending_reports, s.rejected_reports), (0, 0));
    }

    #[test]
    fn pure_classifier_boundaries_bad_yaml_panel_protocol_and_non_utf8() {
        let path = Path::new("s2-classify.yml");
        assert_eq!(classify_candidate(&valid("info"), path), Ok(()));
        assert_eq!(classify_candidate(b"Log: [unterminated\n", path), Err("yaml_or_schema_invalid"));
        assert_eq!(classify_candidate(&[0xff, 0xfe, 0xfd], path), Err("config_not_utf8"));
        let unknown_panel = br#"Log:
  Level: info
Nodes:
  - PanelType: "NoSuchPanelType"
    ApiConfig:
      NodeType: "Shadowsocks"
"#;
        assert_eq!(classify_candidate(unknown_panel, path), Err("unsupported_panel_type"));
        let unknown_protocol = br#"Log:
  Level: info
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      NodeType: "DefinitelyNotAProtocol"
"#;
        assert_eq!(classify_candidate(unknown_protocol, path), Err("unsupported_node_protocol_or_config"));
        // S2 does not inspect certificate contents/expiry/key pairing: a syntactically legal node
        // config merely naming cert files stays locally evaluable.
        let legal_with_unchecked_cert = br#"Log:
  Level: info
Nodes:
  - PanelType: "SSpanel"
    ApiConfig:
      NodeType: "Shadowsocks"
    ControllerConfig:
      CertConfig:
        CertMode: "file"
        CertDomain: "example.invalid"
        CertFile: "/path/not/read/by/s2.crt"
        KeyFile: "/path/not/read/by/s2.key"
"#;
        assert_eq!(classify_candidate(legal_with_unchecked_cert, path), Ok(()));
    }

    #[test]
    fn real_read_sample_is_complete_and_missing_is_safe_observe_error() {
        let root = std::env::var_os("XRAYR_S1_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join(format!(
            "xrayr-reload-s2-read-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("candidate.yml");
        let bytes = valid("debug");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(read_config_sample(&path), Ok(bytes));
        assert_eq!(read_config_sample(&dir.join("missing.yml")), Err(ObserveErrorKind::NotFound));
        let _ = std::fs::remove_dir_all(dir);
    }
}

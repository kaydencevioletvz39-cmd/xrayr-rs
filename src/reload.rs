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

/// Immutable snapshot captured before the single initial launch. The generation configuration is
/// never rewritten by candidate preparation; only a future separately-authorized commit may use it.
#[derive(Clone)]
pub struct LastGoodConfig {
    bytes: Vec<u8>,
    path: PathBuf,
    digest: String,
}

impl LastGoodConfig {
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

}

impl std::fmt::Debug for LastGoodConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render config bytes here: generated JSON contains panel credentials/tokens.
        f.debug_struct("LastGoodConfig").field("digest", &self.digest).field("len", &self.bytes.len()).finish_non_exhaustive()
    }
}

struct OwnedRuntime {
    instance: Option<XrayInstance>,
    lifecycle: ReloadLifecycle,
    last_shutdown: Option<ShutdownReport>,
    last_good: LastGoodConfig,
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
        let bytes = serde_json::to_string_pretty(config)
            .map_err(|e| format!("snapshot initial xray config failed: {}", e))?
            .into_bytes();
        let digest = sha256_digest(&bytes);
        let path = instance.config_path().to_path_buf();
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
                last_good: LastGoodConfig { bytes, path, digest },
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

    /// Read-only metadata for the immutable last-good snapshot (no config contents exposed).
    pub async fn last_good_summary(&self) -> (&'static str, usize, PathBuf) {
        let inner = self.inner.lock().await;
        let _ = (&inner.last_good.digest, &inner.last_good.bytes);
        ("last_good_immutable", inner.last_good.bytes.len(), inner.last_good.path.clone())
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

#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod s4 {
    //! S4 transactional *process* primitives for independent fault acceptance. This module is
    //! absent from the default production build. It consumes the real archived S3 authority API;
    //! it never applies config to the live controllers, never selects/retries/rolls back a
    //! candidate, and never exposes a production bypass of S1 ownership.
    use super::*;
    use crate::api::Api;
    use crate::service::controller::Controller;
    use crate::service::traffic::{
        target_key, ActivateOutcome, ActivateReject, AuthorityHealth, CandidateReadyEvidence, CleanupConfirmedEvidence,
        CycleReport, GenerationState, ReserveEvidence, ReserveOutcome, ReserveReject, SealOutcome, SealPlan, SealTargetPlan, SealUser,
        TerminateOutcome, TerminateReason, TerminateReject, TrafficManager,
    };
    use crate::xray::user::build_user_tag;
    use crate::xray::grpc::StatRead;
    use crate::xray::XrayClient;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::Notify;

    pub const S4_EXECUTOR_ID: &str = "s4-reload-executor";

    #[derive(Debug, Clone)]
    pub struct S4Timings {
        pub t_exit: Duration,
        pub t_ready: Duration,
        pub t_live: Duration,
        pub t_cleanup: Duration,
        pub rpc_timeout: Duration,
        pub poll_interval: Duration,
    }

    impl Default for S4Timings {
        fn default() -> Self {
            Self {
                t_exit: Duration::from_secs(5),
                t_ready: Duration::from_secs(15),
                t_live: Duration::from_millis(200),
                t_cleanup: Duration::from_secs(5),
                rpc_timeout: Duration::from_millis(500),
                poll_interval: Duration::from_millis(25),
            }
        }
    }

    /// Explicit injectable monotonic clock for S4 deadlines and waits.
    pub trait MonotonicClock: Send + Sync {
        fn now(&self) -> Duration;
        fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    }

    pub struct RealClock {
        origin: tokio::time::Instant,
    }

    impl RealClock {
        pub fn new() -> Self {
            Self { origin: tokio::time::Instant::now() }
        }
    }

    impl Default for RealClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MonotonicClock for RealClock {
        fn now(&self) -> Duration {
            self.origin.elapsed()
        }

        fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(tokio::time::sleep(d))
        }
    }

    /// Test-only manual monotonic clock. Advance from a test task; sleeps wake and re-check.
    pub struct ManualClock {
        now: StdMutex<Duration>,
        notify: Notify,
    }

    impl ManualClock {
        pub fn new() -> Self {
            Self { now: StdMutex::new(Duration::ZERO), notify: Notify::new() }
        }

        pub fn advance(&self, d: Duration) {
            {
                let mut now = self.now.lock().unwrap_or_else(|p| p.into_inner());
                *now = now.saturating_add(d);
            }
            self.notify.notify_waiters();
        }
    }

    impl Default for ManualClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MonotonicClock for ManualClock {
        fn now(&self) -> Duration {
            *self.now.lock().unwrap_or_else(|p| p.into_inner())
        }

        fn sleep(&self, d: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                let target = self.now().saturating_add(d);
                loop {
                    let notified = self.notify.notified();
                    if self.now() >= target {
                        break;
                    }
                    notified.await;
                }
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ManagedPortView {
        pub port: u16,
        pub tcp_pids: Vec<u32>,
        pub udp_pids: Vec<u32>,
    }

    fn parse_port_owners(text: &str, port: u16, udp: bool) -> Vec<u32> {
        let suffix = format!(":{port}");
        let mut pids = Vec::new();
        for line in text.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.is_empty() {
                continue;
            }
            let (kind, want_pid_index, state_ok) = if udp {
                ("UDP", 3usize, true)
            } else {
                ("TCP", 4usize, p.len() >= 5 && p[3].eq_ignore_ascii_case("LISTENING"))
            };
            if !p[0].eq_ignore_ascii_case(kind) || p.len() <= want_pid_index || !p[1].ends_with(&suffix) || !state_ok {
                continue;
            }
            if let Ok(pid) = p[want_pid_index].parse::<u32>() {
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids
    }

    /// Real OS listener ownership probe on Windows via system netstat (TCP LISTENING + UDP binds).
    /// On platforms where this minimal probe has not been implemented/tested, returns
    /// `probe_unavailable` so callers must never claim Ready or confirmed cleanup.
    pub fn managed_port_views(ports: &[u16]) -> Result<Vec<ManagedPortView>, &'static str> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            let tcp = std::process::Command::new("netstat")
                .args(["-ano", "-p", "tcp"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|_| "probe_unavailable")?;
            let udp = std::process::Command::new("netstat")
                .args(["-ano", "-p", "udp"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|_| "probe_unavailable")?;
            if !tcp.status.success() || !udp.status.success() {
                return Err("probe_unavailable");
            }
            let tcp_text = String::from_utf8_lossy(&tcp.stdout);
            let udp_text = String::from_utf8_lossy(&udp.stdout);
            let mut out = Vec::with_capacity(ports.len());
            for &port in ports {
                out.push(ManagedPortView {
                    port,
                    tcp_pids: parse_port_owners(&tcp_text, port, false),
                    udp_pids: parse_port_owners(&udp_text, port, true),
                });
            }
            Ok(out)
        }
        #[cfg(not(windows))]
        {
            let _ = (ports, parse_port_owners);
            Err("probe_unavailable")
        }
    }

    /// All expected endpoints must be owned only by `pid` on TCP and, if present, UDP. At least
    /// one TCP listener is required for every declared expected endpoint.
    pub fn ownership_ready(pid: u32, ports: &[u16]) -> Result<bool, &'static str> {
        let views = managed_port_views(ports)?;
        Ok(views.iter().all(|v| !v.tcp_pids.is_empty() && v.tcp_pids.iter().all(|p| *p == pid) && v.udp_pids.iter().all(|p| *p == pid)))
    }

    pub fn all_ports_released(ports: &[u16]) -> Result<bool, &'static str> {
        Ok(managed_port_views(ports)?.iter().all(|v| v.tcp_pids.is_empty() && v.udp_pids.is_empty()))
    }

    fn expected_ports_from_config(config: &Value) -> Vec<u16> {
        let mut out = Vec::new();
        if let Some(inbounds) = config.get("inbounds").and_then(Value::as_array) {
            for inbound in inbounds {
                if let Some(port) = inbound.get("port").and_then(Value::as_u64) {
                    if port > 0 && port <= u16::MAX as u64 {
                        let p = port as u16;
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }

    fn valid_stats_probe(reading: &StatRead) -> bool {
        matches!(reading, StatRead::Missing) || matches!(reading, StatRead::Value(v) if *v >= 0)
    }

    /// Test-fixture classification hook for a deliberately labelled controlled RPC double.
    /// Only a real gRPC server's version-valid missing/zero/nonnegative stats response passes;
    /// transport errors, malformed replies, PermissionDenied and internal errors do not.
    pub async fn version_rpc_valid(port: u16, timeout: Duration) -> bool {
        match XrayClient::new(port, timeout) {
            Ok(client) => valid_stats_probe(&client.read_stat("__xrayr_probe__").await),
            Err(_) => false,
        }
    }

    pub struct S4CandidateSpec {
        pub xray_bin: PathBuf,
        pub work_dir: PathBuf,
        pub api_port: u16,
        pub access_log: String,
        pub config: Value,
        pub expected_tcp_ports: Vec<u16>,
    }

    impl std::fmt::Debug for S4CandidateSpec {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("S4CandidateSpec")
                .field("api_port", &self.api_port)
                .field("expected_tcp_ports", &self.expected_tcp_ports)
                .finish_non_exhaustive()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct S4UserCounts {
        pub desired: u32,
        pub applied: u32,
        pub pending: u32,
        pub converged: bool,
    }

    /// Fresh P0-1 reconciliation probe. It copies desired state from the live controller but owns
    /// a separate confirmed-user state, so candidate reinstallation never mutates old G0 progress.
    pub struct S4UserProbe {
        controller: Arc<Controller>,
    }

    impl S4UserProbe {
        pub fn from_controller(old: &Arc<Controller>) -> Self {
            let probe = Controller::new(old.panel_type.clone(), old.api.clone(), old.config.clone());
            *probe.node_info.write().unwrap() = old.node();
            *probe.tag.write().unwrap() = old.current_tag();
            *probe.users.write().unwrap() = old.current_users();
            Self { controller: probe }
        }

        pub fn counts(&self) -> S4UserCounts {
            let r = self.controller.user_sync_snapshot();
            S4UserCounts { desired: r.desired as u32, applied: r.applied as u32, pending: r.pending as u32, converged: r.converged }
        }

        /// Test-only purposeful P0-1 non-convergence control: desired users stay unchanged but
        /// are reconciled against a non-existent inbound tag. Never used on the success path.
        pub fn with_unmatched_inbound_tag_for_test(self, tag: &str) -> Self {
            *self.controller.tag.write().unwrap() = tag.to_string();
            self
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum S4ReserveReport {
        Reserved { generation: String },
        Rejected { reason: &'static str },
        Indeterminate { reason: &'static str, attempted_generation: String, rollback_succeeded: bool },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum S4SpawnReport {
        Spawned { pid: u32, generation: String, candidate_kind: &'static str },
        RefusedNoToken,
        RefusedUnsafeLayout,
        Failed { code: &'static str },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum S4ActivateReport {
        Activated { generation: String, pid: u32 },
        Rejected { reason: &'static str },
        Indeterminate { reason: &'static str, attempted_generation: String, candidate_pid: u32, rollback_succeeded: bool },
        NotReadable { code: &'static str },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum S4ReadyReport {
        Ready { generation: String, pid: u32, stable_ms: u128, users: Vec<S4UserCounts>, tcp_rpc_valid: bool },
        NotReady { code: &'static str, users: Vec<S4UserCounts> },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum S4SealReport {
        Sealed { generation: String, already_sealed: bool },
        NotSealed { reason: &'static str },
        Indeterminate { reason: &'static str },
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct S4StopReport {
        pub pid: Option<u32>,
        pub pid_exit_confirmed: bool,
        pub ports_released: bool,
        pub confirmed: bool,
        pub elapsed_ms: u128,
        pub code: &'static str,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct S4SampleReport {
        pub generation: String,
        pub committed: bool,
        pub created_obligations: usize,
        pub skipped: Option<&'static str>,
        pub code: &'static str,
    }

    #[derive(Debug)]
    pub struct S4CleanupReport {
        pub generation: String,
        pub candidate_pid: Option<u32>,
        pub pid_exit_confirmed: bool,
        pub ports_released: bool,
        pub cleanup_confirmed: bool,
        pub final_seal: Option<S4SealReport>,
        pub termination: Option<TerminateOutcome>,
        pub p0_2_closed: bool,
        pub code: &'static str,
    }

    fn reserve_reason(reason: &ReserveReject) -> &'static str {
        match reason {
            ReserveReject::StaleGenerationHandle => "stale_generation_handle",
            ReserveReject::CurrentNotClosed => "current_not_closed",
            ReserveReject::InvalidEvidence => "invalid_evidence",
            ReserveReject::CleanupUnconfirmed => "cleanup_unconfirmed",
            ReserveReject::PredecessorMismatch => "predecessor_mismatch",
            ReserveReject::RecoveryReviewRequired => "recovery_review_required",
            ReserveReject::LedgerFailClosed => "ledger_fail_closed",
            ReserveReject::BindingDegraded => "binding_degraded",
        }
    }

    fn activate_reason(reason: &ActivateReject) -> &'static str {
        match reason {
            ActivateReject::StaleOrForeignAttempt => "stale_or_foreign_attempt",
            ActivateReject::NoCurrentReservation => "no_current_reservation",
            ActivateReject::ReservationMismatch => "reservation_mismatch",
            ActivateReject::AlreadyActivated => "already_activated",
            ActivateReject::InvalidEvidence => "invalid_evidence",
            ActivateReject::RecoveryReviewRequired => "recovery_review_required",
            ActivateReject::LedgerFailClosed => "ledger_fail_closed",
            ActivateReject::BindingDegraded => "binding_degraded",
        }
    }

    fn terminate_reason_code(reason: &TerminateReject) -> &'static str {
        match reason {
            TerminateReject::StaleGenerationHandle => "stale_generation_handle",
            TerminateReject::NeverActivated => "never_activated",
            TerminateReject::NotReservedOrActivated => "not_reserved_or_activated",
            TerminateReject::InvalidEvidence => "invalid_evidence",
            TerminateReject::CleanupUnconfirmed => "cleanup_unconfirmed",
            TerminateReject::PidOrExecutorMismatch => "pid_or_executor_mismatch",
            TerminateReject::AlreadySealed => "already_sealed",
            TerminateReject::TerminationConflict => "termination_conflict",
            TerminateReject::LedgerFailClosed => "ledger_fail_closed",
        }
    }

    /// Frozen safe report for `run_attempt`. `None` means the stage was not reached/attempted.
    #[derive(Debug)]
    pub struct S4AttemptReport {
        pub candidate_kind: &'static str,
        pub last_good_digest: String,
        pub generation: String,
        pub pid: Option<u32>,
        pub reserve: Option<S4ReserveReport>,
        pub spawn: Option<S4SpawnReport>,
        pub activate: Option<S4ActivateReport>,
        pub ready: Option<S4ReadyReport>,
        pub seal: Option<S4SealReport>,
        pub cleanup: Option<S4CleanupReport>,
    }

    struct S4Inner {
        executor: Arc<ReloadExecutor>,
        controller: Option<Arc<TrafficManager>>,
        active_facade: Option<Arc<TrafficManager>>,
        current_generation: String,
        predecessor_pid: Option<u32>,
        last_good_digest: String,
        last_good_ports: Vec<u16>,
        can_reserve: bool,
        reserved: Option<crate::service::traffic::GenerationAttempt>,
        candidate: Option<XrayInstance>,
        candidate_pid: Option<u32>,
        candidate_ports: Vec<u16>,
        candidate_api_port: Option<u16>,
        spawned_at: Option<Duration>,
        probe_client: Option<XrayClient>,
        activated: bool,
        ready: bool,
        degraded: Option<&'static str>,
        sticky_degraded: Option<&'static str>,
        activation_outcome_unknown: bool,
        timings: S4Timings,
        clock: Arc<dyn MonotonicClock>,
    }

    pub struct S4Transaction {
        inner: S4Inner,
    }

    impl S4Transaction {
        pub async fn new(
            executor: Arc<ReloadExecutor>,
            initial_facade: Arc<TrafficManager>,
            timings: S4Timings,
            clock: Arc<dyn MonotonicClock>,
        ) -> Self {
            let (bytes, digest, initial_pid) = {
                let inner = executor.inner.lock().await;
                (inner.last_good.bytes.clone(), inner.last_good.digest.clone(), inner.instance.as_ref().and_then(XrayInstance::pid))
            };
            let cfg: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let ports = expected_ports_from_config(&cfg);
            let generation = initial_facade.generation().to_string();
            Self {
                inner: S4Inner {
                    executor,
                    controller: Some(initial_facade),
                    active_facade: None,
                    current_generation: generation,
                    predecessor_pid: initial_pid,
                    last_good_digest: digest,
                    last_good_ports: ports,
                    can_reserve: false,
                    reserved: None,
                    candidate: None,
                    candidate_pid: None,
                    candidate_ports: Vec::new(),
                    candidate_api_port: None,
                    spawned_at: None,
                    probe_client: None,
                    activated: false,
                    ready: false,
                    degraded: None,
                    sticky_degraded: None,
                    activation_outcome_unknown: false,
                    timings,
                    clock,
                },
            }
        }

        pub fn last_good_digest(&self) -> &str {
            &self.inner.last_good_digest
        }

        pub fn current_generation(&self) -> &str {
            &self.inner.current_generation
        }

        pub fn active_facade(&self) -> Option<Arc<TrafficManager>> {
            if self.inner.activated {
                self.inner.active_facade.clone()
            } else {
                None
            }
        }

        pub fn candidate_pid(&self) -> Option<u32> {
            self.inner.candidate_pid
        }

        pub fn authority_health(&self) -> Option<AuthorityHealth> {
            self.inner.controller.as_ref().map(|f| f.authority_health())
        }

        pub fn authority_generation_state(&self, generation: &str) -> Option<GenerationState> {
            self.inner.controller.as_ref().map(|f| f.generation_state(generation))
        }

        /// Fault-injection hook compiled only in this cfg(test/test-utils) module. It simulates a
        /// dropped S3 activation future whose durable outcome is unknown, after a real token/
        /// candidate exists. Production has no such hook or state.
        pub fn simulate_activation_outcome_uncertain_for_test(&mut self) -> bool {
            if self.inner.reserved.is_some() && self.inner.candidate.is_some() {
                self.inner.activation_outcome_unknown = true;
                true
            } else {
                false
            }
        }

        /// Stop the actual current old instance once and confirm BOTH PID exit and release of all
        /// declared last-good listeners (TCP/UDP owners empty) within injected T_exit.
        pub async fn stop_current_confirmed(&mut self) -> S4StopReport {
            if self.inner.sticky_degraded.is_some() {
                return S4StopReport { pid: self.inner.predecessor_pid, pid_exit_confirmed: false, ports_released: false, confirmed: false, elapsed_ms: 0, code: self.inner.sticky_degraded.unwrap_or("sticky_degraded") };
            }
            let start = self.inner.clock.now();
            let deadline = start + self.inner.timings.t_exit;
            let token = LifecycleToken(());
            let stop = {
                let mut inner = self.inner.executor.inner.lock().await;
                let report = match inner.instance.as_mut() {
                    Some(instance) => instance.stop_once(&token, self.inner.timings.t_exit).await,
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
                inner.lifecycle = if report.confirmed_exit { ReloadLifecycle::Stopped } else { ReloadLifecycle::StopUnconfirmed };
                inner.last_shutdown = Some(report.clone());
                report
            };
            let mut released = false;
            let mut probe_ok = true;
            loop {
                match all_ports_released(&self.inner.last_good_ports) {
                    Ok(true) => {
                        released = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        probe_ok = false;
                        break;
                    }
                }
                let now = self.inner.clock.now();
                if now >= deadline {
                    break;
                }
                let wait = (deadline - now).min(self.inner.timings.poll_interval);
                self.inner.clock.sleep(wait).await;
            }
            let confirmed = stop.confirmed_exit && released && probe_ok;
            self.inner.can_reserve = confirmed;
            if !confirmed {
                self.inner.sticky_degraded = Some(if !probe_ok { "probe_unavailable" } else if !stop.confirmed_exit { "pid_exit_unconfirmed" } else { "ports_not_released" });
            }
            let elapsed = self.inner.clock.now().saturating_sub(start).as_millis();
            S4StopReport {
                pid: stop.pid.or(self.inner.predecessor_pid),
                pid_exit_confirmed: stop.confirmed_exit,
                ports_released: released,
                confirmed,
                elapsed_ms: elapsed,
                code: if confirmed {
                    "stopped_ports_released"
                } else if !probe_ok {
                    "probe_unavailable"
                } else if !stop.confirmed_exit {
                    "pid_exit_unconfirmed"
                } else {
                    "ports_not_released"
                },
            }
        }

        pub async fn reserve_next_generation(&mut self) -> S4ReserveReport {
            if let Some(code) = self.inner.sticky_degraded {
                return S4ReserveReport::Rejected { reason: code };
            }
            if self.inner.activation_outcome_unknown {
                return S4ReserveReport::Rejected { reason: "activation_outcome_unknown_cleanup_only" };
            }
            if let Some(code) = self.inner.degraded {
                return S4ReserveReport::Rejected { reason: code };
            }
            let Some(facade) = self.inner.controller.clone() else {
                return S4ReserveReport::Rejected { reason: "no_controller" };
            };
            let ev = ReserveEvidence {
                executor_id: S4_EXECUTOR_ID.to_string(),
                predecessor_generation: self.inner.current_generation.clone(),
                predecessor_pid: self.inner.predecessor_pid,
                predecessor_cleanup_confirmed: self.inner.can_reserve,
            };
            match facade.reserve_generation_attempt(&ev).await {
                ReserveOutcome::Reserved(attempt) => {
                    let generation = attempt.generation().to_string();
                    self.inner.current_generation = generation.clone();
                    self.inner.reserved = Some(attempt);
                    self.inner.can_reserve = false;
                    self.inner.predecessor_pid = None;
                    self.inner.candidate = None;
                    self.inner.candidate_pid = None;
                    self.inner.spawned_at = None;
                    self.inner.probe_client = None;
                    self.inner.activated = false;
                    self.inner.ready = false;
                    S4ReserveReport::Reserved { generation }
                }
                ReserveOutcome::Rejected { reason } => S4ReserveReport::Rejected { reason: reserve_reason(&reason) },
                ReserveOutcome::IndeterminatePersistence { reason, report } => {
                    self.inner.degraded = Some("reserve_binding_degraded");
                    S4ReserveReport::Indeterminate { reason, attempted_generation: report.attempted_generation, rollback_succeeded: report.rollback_succeeded }
                }
            }
        }

        pub async fn spawn_with_token(&mut self, spec: S4CandidateSpec) -> S4SpawnReport {
            if self.inner.sticky_degraded.is_some() {
                return S4SpawnReport::Failed { code: "sticky_degraded" };
            }
            if self.inner.activation_outcome_unknown {
                return S4SpawnReport::Failed { code: "activation_outcome_unknown_cleanup_only" };
            }
            let Some(attempt) = self.inner.reserved.as_ref() else {
                return S4SpawnReport::RefusedNoToken;
            };
            let generation = attempt.generation().to_string();
            if self.inner.candidate.is_some() || self.inner.activated {
                return S4SpawnReport::Failed { code: "already_spawned" };
            }
            let candidate_path = spec.work_dir.join("config.json");
            let last_good_path = { self.inner.executor.inner.lock().await.last_good.path.clone() };
            if candidate_path == last_good_path {
                return S4SpawnReport::RefusedUnsafeLayout;
            }
            let token = LifecycleToken(());
            let mut instance = match XrayInstance::new_with_token(&token, spec.xray_bin, spec.work_dir, spec.api_port, spec.access_log) {
                Ok(i) => i,
                Err(_) => return S4SpawnReport::Failed { code: "instance_init_failed" },
            };
            match instance.s4_spawn_with_token(&token, &spec.config) {
                Ok(pid) => {
                    let client = XrayClient::new(spec.api_port, self.inner.timings.rpc_timeout).ok();
                    let expected = if spec.expected_tcp_ports.is_empty() { expected_ports_from_config(&spec.config) } else { spec.expected_tcp_ports.clone() };
                    self.inner.candidate = Some(instance);
                    self.inner.candidate_pid = Some(pid);
                    self.inner.candidate_ports = expected;
                    self.inner.candidate_api_port = Some(spec.api_port);
                    self.inner.spawned_at = Some(self.inner.clock.now());
                    self.inner.probe_client = client;
                    S4SpawnReport::Spawned { pid, generation, candidate_kind: "official_xray" }
                }
                Err(_) => S4SpawnReport::Failed { code: "spawn_failed" },
            }
        }

        fn api_client(&self) -> Option<XrayClient> {
            if self.inner.probe_client.is_some() {
                self.inner.probe_client.clone()
            } else if let Some(instance) = self.inner.candidate.as_ref() {
                XrayClient::new(instance.api_port(), self.inner.timings.rpc_timeout).ok()
            } else {
                None
            }
        }

        pub async fn activate_if_readable(&mut self) -> S4ActivateReport {
            if self.inner.sticky_degraded.is_some() {
                return S4ActivateReport::Rejected { reason: "sticky_degraded" };
            }
            if self.inner.activation_outcome_unknown {
                return S4ActivateReport::Rejected { reason: "activation_outcome_unknown" };
            }
            let (Some(attempt), Some(pid), Some(spawned_at)) = (self.inner.reserved.as_ref(), self.inner.candidate_pid, self.inner.spawned_at) else {
                return S4ActivateReport::NotReadable { code: "not_reserved_or_spawned" };
            };
            let generation = attempt.generation().to_string();
            let Some(client) = self.api_client() else {
                return S4ActivateReport::NotReadable { code: "rpc_client_unavailable" };
            };
            let deadline = spawned_at + self.inner.timings.t_ready;
            let mut readable = false;
            loop {
                let alive = self.inner.candidate.as_mut().map(XrayInstance::is_running).unwrap_or(false);
                if !alive {
                    return S4ActivateReport::NotReadable { code: "candidate_exited_before_api" };
                }
                if valid_stats_probe(&client.read_stat("__xrayr_probe__").await) {
                    readable = true;
                    break;
                }
                let now = self.inner.clock.now();
                if now >= deadline {
                    break;
                }
                self.inner.clock.sleep((deadline - now).min(self.inner.timings.poll_interval)).await;
            }
            if !readable {
                return S4ActivateReport::NotReadable { code: "api_not_readable_in_budget" };
            }
            let evidence = CandidateReadyEvidence {
                candidate_pid: pid,
                api_ready_asserted: true,
                api_port: self.inner.candidate_api_port,
                readiness_evidence_sha256: None,
            };
            // Once this flag is set, dropping the future is treated as an unknown activation
            // outcome; cleanup is the only permitted next operation.
            self.inner.activation_outcome_unknown = true;
            let outcome = TrafficManager::activate_reserved_generation(attempt, &evidence).await;
            self.inner.activation_outcome_unknown = false;
            match outcome {
                ActivateOutcome::Activated(facade) => {
                    self.inner.controller = Some(facade.clone());
                    self.inner.active_facade = Some(facade);
                    self.inner.reserved = None;
                    self.inner.activated = true;
                    self.inner.ready = false;
                    self.inner.predecessor_pid = Some(pid);
                    S4ActivateReport::Activated { generation, pid }
                }
                ActivateOutcome::Rejected { reason } => {
                    let code = activate_reason(&reason);
                    self.inner.degraded = Some(code);
                    S4ActivateReport::Rejected { reason: code }
                }
                ActivateOutcome::IndeterminatePersistence { reason, report } => {
                    self.inner.degraded = Some("activation_binding_degraded");
                    S4ActivateReport::Indeterminate {
                        reason,
                        attempted_generation: report.attempted_generation,
                        candidate_pid: report.candidate_pid,
                        rollback_succeeded: report.rollback_succeeded,
                    }
                }
            }
        }

        fn snapshot_counts(probes: &[S4UserProbe]) -> Vec<S4UserCounts> {
            probes.iter().map(S4UserProbe::counts).collect()
        }

        /// Narrow control-plane readiness: same candidate PID stays alive through T_live; every
        /// expected endpoint is owned only by it; a version-valid RPC succeeds; fresh real P0-1
        /// reconciliations all report applied==desired, pending==0, converged. No protocol probe.
        pub async fn confirm_users_and_readiness(&mut self, probes: &mut [S4UserProbe]) -> S4ReadyReport {
            if let Some(code) = self.inner.sticky_degraded {
                return S4ReadyReport::NotReady { code, users: Self::snapshot_counts(probes) };
            }
            let (Some(pid), Some(spawned_at)) = (self.inner.candidate_pid, self.inner.spawned_at) else {
                return S4ReadyReport::NotReady { code: "not_activated_or_spawned", users: Self::snapshot_counts(probes) };
            };
            if !self.inner.activated || self.inner.active_facade.is_none() {
                return S4ReadyReport::NotReady { code: "not_activated", users: Self::snapshot_counts(probes) };
            }
            let Some(client) = self.api_client() else {
                return S4ReadyReport::NotReady { code: "rpc_client_unavailable", users: Self::snapshot_counts(probes) };
            };
            let deadline = spawned_at + self.inner.timings.t_ready;
            let generation = self.inner.current_generation.clone();
            let ports = self.inner.candidate_ports.clone();
            let mut stable_since: Option<Duration> = None;
            let mut last_counts = Self::snapshot_counts(probes);
            loop {
                let alive = self.inner.candidate.as_mut().map(XrayInstance::is_running).unwrap_or(false);
                if !alive {
                    let code = if stable_since.is_some() { "candidate_exited_in_live_window" } else { "candidate_exited" };
                    return S4ReadyReport::NotReady { code, users: last_counts };
                }
                let rpc_ok = valid_stats_probe(&client.read_stat("__xrayr_probe__").await);
                let ports_ok = ownership_ready(pid, &ports).unwrap_or(false);
                let mut users_ok = true;
                if rpc_ok && ports_ok {
                    last_counts.clear();
                    for probe in probes.iter() {
                        let report = probe.controller.reconcile_users(&client).await;
                        let counts = S4UserCounts {
                            desired: report.desired as u32,
                            applied: report.applied as u32,
                            pending: report.pending as u32,
                            converged: report.converged,
                        };
                        if !counts.converged || counts.applied != counts.desired || counts.pending != 0 {
                            users_ok = false;
                        }
                        last_counts.push(counts);
                    }
                } else {
                    last_counts = Self::snapshot_counts(probes);
                    users_ok = false;
                }
                let now = self.inner.clock.now();
                let all_ok = rpc_ok && ports_ok && users_ok;
                if all_ok {
                    let since = *stable_since.get_or_insert(now);
                    if now.saturating_sub(since) >= self.inner.timings.t_live {
                        // Final non-blocking rechecks at the boundary.
                        let still_alive = self.inner.candidate.as_mut().map(XrayInstance::is_running).unwrap_or(false);
                        let still_ports = ownership_ready(pid, &ports).unwrap_or(false);
                        if still_alive && still_ports && self.inner.candidate_pid == Some(pid) {
                            self.inner.ready = true;
                            return S4ReadyReport::Ready {
                                generation,
                                pid,
                                stable_ms: now.saturating_sub(since).as_millis(),
                                users: last_counts,
                                tcp_rpc_valid: true,
                            };
                        }
                        stable_since = None;
                    }
                } else {
                    stable_since = None;
                }
                if now >= deadline {
                    let code = if !rpc_ok {
                        "rpc_not_valid_in_budget"
                    } else if !ports_ok {
                        "listener_ownership_not_ready"
                    } else if !users_ok {
                        "p0_1_not_converged"
                    } else if stable_since.is_some() {
                        "live_window_not_met"
                    } else {
                        "readiness_timeout"
                    };
                    return S4ReadyReport::NotReady { code, users: last_counts };
                }
                self.inner.clock.sleep((deadline - now).min(self.inner.timings.poll_interval)).await;
            }
        }

        fn seal_plan(probes: &[S4UserProbe]) -> SealPlan {
            let mut targets = Vec::new();
            for probe in probes {
                let c = &probe.controller;
                let target = target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
                if targets.iter().any(|t: &SealTargetPlan| t.target == target) {
                    continue;
                }
                let tag = c.current_tag();
                let users = c
                    .current_users()
                    .into_iter()
                    .map(|u| SealUser { uid: u.uid, user_tag: build_user_tag(&tag, &u) })
                    .collect::<Vec<_>>();
                targets.push(SealTargetPlan { target, tag, users });
            }
            SealPlan { targets }
        }

        /// Train S3's real target policy/user coverage and persist one real sample for the newly
        /// Activated generation. No automatic loop, retry, or policy override.
        pub async fn sample_active_once(&self, probe: &S4UserProbe, disabled: bool) -> S4SampleReport {
            let Some(facade) = self.active_facade() else {
                return S4SampleReport { generation: self.inner.current_generation.clone(), committed: false, created_obligations: 0, skipped: None, code: "not_activated" };
            };
            let Some(client) = self.api_client() else {
                return S4SampleReport { generation: facade.generation().to_string(), committed: false, created_obligations: 0, skipped: None, code: "rpc_client_unavailable" };
            };
            let c = &probe.controller;
            let target = target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
            let tag = c.current_tag();
            let users = c.current_users();
            let api: Arc<dyn Api> = c.api.clone();
            let report: CycleReport = facade
                .collect_and_report(&client, &api, &target, &c.panel_type, &tag, &users, disabled)
                .await;
            let skipped = report.sample.skipped.as_deref().map(|s| match s {
                "sealing" => "sealing",
                "generation_sealed" => "generation_sealed",
                "collection_frozen_degraded" => "collection_frozen_degraded",
                _ => "skipped",
            });
            let committed = report.sample.committed_seq.is_some();
            let code = if report.sample.ledger_error.is_some() {
                "ledger_error"
            } else if let Some(skip) = skipped {
                skip
            } else if committed {
                "sampled"
            } else {
                "not_committed"
            };
            S4SampleReport {
                generation: facade.generation().to_string(),
                committed,
                created_obligations: report.sample.created.len(),
                skipped,
                code,
            }
        }

        /// Non-destructive final seal attempt on the Activated candidate through its real API.
        /// Only a durable S3 `Sealed` result is reported as sealed. Never fabricates zero/sealed.
        pub async fn seal_if_possible(&self, probes: &[S4UserProbe]) -> S4SealReport {
            if !self.inner.activated {
                return S4SealReport::NotSealed { reason: "not_activated" };
            }
            let Some(facade) = self.active_facade() else {
                return S4SealReport::NotSealed { reason: "no_active_facade" };
            };
            let Some(client) = self.api_client() else {
                return S4SealReport::NotSealed { reason: "rpc_client_unavailable" };
            };
            let generation = facade.generation().to_string();
            let plan = Self::seal_plan(probes);
            match facade.seal_generation(&client, &generation, &plan).await {
                SealOutcome::Sealed(receipt) => S4SealReport::Sealed { generation: receipt.generation, already_sealed: receipt.already_sealed },
                SealOutcome::NotSealedDefinite { reason } => S4SealReport::NotSealed { reason },
                SealOutcome::IndeterminatePersistence { reason } => S4SealReport::Indeterminate { reason },
            }
        }

        /// Failure closure. Activated candidate first gets a bounded best-effort final seal through
        /// its real API. Then kill+wait and real port-release probe under T_cleanup. Only after
        /// physical confirmation may S3 terminate_unsealed record risk Possible; never on
        /// unconfirmed exit/ports. A durably Sealed generation is not terminated.
        pub async fn cleanup_failed(&mut self, probes: &[S4UserProbe], reason: TerminateReason) -> S4CleanupReport {
            let generation = self.inner.current_generation.clone();
            if self.inner.activation_outcome_unknown {
                // Cannot safely claim reserved/Never or fabricate a new facade after cancellation.
                // Still perform only physical cleanup of the known real PID if present, then
                // report P0-2 authority unresolved for RecoveryReview; never fake zero/closed.
                let mut pid_exit_confirmed = true;
                let pid = self.inner.candidate_pid;
                if let Some(candidate) = self.inner.candidate.as_mut() {
                    let token = LifecycleToken(());
                    pid_exit_confirmed = candidate.stop_once(&token, self.inner.timings.t_cleanup).await.confirmed_exit;
                }
                let released = pid_exit_confirmed && all_ports_released(&self.inner.candidate_ports).unwrap_or(false);
                self.inner.degraded = Some("activation_outcome_unknown_risk");
                self.inner.sticky_degraded = Some("activation_outcome_unknown_risk");
                return S4CleanupReport {
                    generation,
                    candidate_pid: pid,
                    pid_exit_confirmed,
                    ports_released: released,
                    cleanup_confirmed: pid_exit_confirmed && released,
                    final_seal: None,
                    termination: None,
                    p0_2_closed: false,
                    code: "activation_outcome_unknown_risk",
                };
            }
            let final_seal = if self.inner.activated {
                Some(self.seal_if_possible(probes).await)
            } else {
                None
            };
            let sealed = matches!(final_seal, Some(S4SealReport::Sealed { .. }));
            let start = self.inner.clock.now();
            let deadline = start + self.inner.timings.t_cleanup;
            let pid_exit_confirmed;
            let mut actual_pid = self.inner.candidate_pid;
            if let Some(candidate) = self.inner.candidate.as_mut() {
                let remaining = deadline.saturating_sub(self.inner.clock.now());
                let token = LifecycleToken(());
                let stop = candidate.stop_once(&token, remaining).await;
                pid_exit_confirmed = stop.confirmed_exit;
                actual_pid = stop.pid.or(actual_pid);
            } else {
                // Reservation with no spawned child (or confined spawn failure) has no PID.
                pid_exit_confirmed = true;
            }
            let mut ports_released = false;
            let mut probe_ok = true;
            if pid_exit_confirmed {
                loop {
                    match all_ports_released(&self.inner.candidate_ports) {
                        Ok(true) => {
                            ports_released = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(_) => {
                            probe_ok = false;
                            break;
                        }
                    }
                    let now = self.inner.clock.now();
                    if now >= deadline {
                        break;
                    }
                    self.inner.clock.sleep((deadline - now).min(self.inner.timings.poll_interval)).await;
                }
            }
            let physical = pid_exit_confirmed && ports_released && probe_ok && self.can_or_was_allocated();
            if !physical {
                self.inner.degraded = Some("cleanup_unconfirmed");
                self.inner.sticky_degraded = Some("cleanup_unconfirmed");
                self.inner.ready = false;
                return S4CleanupReport {
                    generation,
                    candidate_pid: actual_pid,
                    pid_exit_confirmed,
                    ports_released,
                    cleanup_confirmed: false,
                    final_seal,
                    termination: None,
                    p0_2_closed: sealed,
                    code: if sealed {
                        "sealed_fact_but_cleanup_unconfirmed"
                    } else if !probe_ok {
                        "probe_unavailable"
                    } else if !pid_exit_confirmed {
                        "pid_exit_unconfirmed"
                    } else {
                        "ports_not_released"
                    },
                };
            }
            self.inner.activated = false;
            self.inner.ready = false;
            if sealed {
                self.inner.predecessor_pid = actual_pid;
                self.inner.can_reserve = true;
                self.inner.reserved = None;
                self.inner.degraded = None;
                return S4CleanupReport {
                    generation,
                    candidate_pid: actual_pid,
                    pid_exit_confirmed,
                    ports_released,
                    cleanup_confirmed: true,
                    final_seal,
                    termination: None,
                    p0_2_closed: true,
                    code: "sealed_then_cleanup_confirmed",
                };
            }
            let term_reason = if matches!(final_seal, Some(S4SealReport::Indeterminate { .. })) {
                TerminateReason::SealIndeterminate
            } else {
                reason
            };
            let (controller, attempt_gen, candidate_pid) = if let Some(attempt) = self.inner.reserved.as_ref() {
                (self.inner.controller.clone(), attempt.generation().to_string(), actual_pid)
            } else if let Some(facade) = self.inner.controller.clone() {
                (Some(facade), generation.clone(), actual_pid)
            } else {
                (None, generation.clone(), actual_pid)
            };
            let Some(facade) = controller else {
                self.inner.degraded = Some("no_controller_for_termination");
                return S4CleanupReport {
                    generation,
                    candidate_pid: actual_pid,
                    pid_exit_confirmed,
                    ports_released,
                    cleanup_confirmed: true,
                    final_seal,
                    termination: None,
                    p0_2_closed: false,
                    code: "no_controller_for_termination",
                };
            };
            let cleanup = CleanupConfirmedEvidence {
                executor_id: S4_EXECUTOR_ID.to_string(),
                generation: attempt_gen.clone(),
                candidate_pid,
                cleanup_confirmed: true,
            };
            let outcome = facade.terminate_unsealed(&cleanup, term_reason).await;
            let (closed, code) = match &outcome {
                TerminateOutcome::TerminatedUnsealed { receipt } => (receipt.cleanup_confirmed && receipt.unknown_tail_possible, "terminated_unsealed_risk_possible"),
                TerminateOutcome::AlreadyApplied { receipt } => (receipt.cleanup_confirmed && receipt.unknown_tail_possible, "already_terminated_risk_possible"),
                TerminateOutcome::Rejected { reason } => (false, terminate_reason_code(reason)),
                TerminateOutcome::IndeterminatePersistence { .. } => (false, "termination_persistence_indeterminate"),
            };
            if closed {
                self.inner.predecessor_pid = candidate_pid;
                self.inner.can_reserve = true;
                self.inner.reserved = None;
                self.inner.degraded = None;
            } else {
                self.inner.can_reserve = false;
                self.inner.degraded = Some(code);
            }
            S4CleanupReport {
                generation: attempt_gen,
                candidate_pid,
                pid_exit_confirmed,
                ports_released,
                cleanup_confirmed: true,
                final_seal,
                termination: Some(outcome),
                p0_2_closed: closed,
                code,
            }
        }

        /// Explicit read-only recovery after a physical sticky failure. This never signals/kills a
        /// second time and never retries an operation. It only observes try_wait + real TCP/UDP
        /// owners. Success clears ONLY the physical sticky; activation_outcome_unknown remains
        /// sticky and reserve/spawn/activate/terminate stay refused.
        pub async fn reconfirm_after_unconfirmed(&mut self) -> S4StopReport {
            let sticky = self.inner.sticky_degraded;
            let activation_uncertain = self.inner.activation_outcome_unknown || matches!(sticky, Some("activation_outcome_unknown_risk"));
            let start = self.inner.clock.now();
            let (pid, exit_confirmed, ports, ports_probe_ok, was_candidate) = if let Some(candidate) = self.inner.candidate.as_mut() {
                let exit = matches!(candidate.s4_poll_exit(), Ok(Some(_)));
                let pid = self.inner.candidate_pid;
                let (ports, ok) = if exit {
                    match all_ports_released(&self.inner.candidate_ports) {
                        Ok(v) => (v, true),
                        Err(_) => (false, false),
                    }
                } else {
                    (false, true)
                };
                (pid, exit, ports, ok, true)
            } else {
                let mut inner = self.inner.executor.inner.lock().await;
                let (pid, exit) = match inner.instance.as_mut() {
                    Some(instance) => (instance.pid().or(self.inner.predecessor_pid), matches!(instance.s4_poll_exit(), Ok(Some(_)))),
                    None => (self.inner.predecessor_pid, true),
                };
                let (ports, ok) = if exit {
                    match all_ports_released(&self.inner.last_good_ports) {
                        Ok(v) => (v, true),
                        Err(_) => (false, false),
                    }
                } else {
                    (false, true)
                };
                (pid, exit, ports, ok, false)
            };
            let cleared = exit_confirmed && ports && ports_probe_ok;
            let keep_activation_sticky = activation_uncertain;
            if cleared && !keep_activation_sticky && sticky.is_some() {
                self.inner.sticky_degraded = None;
                if !was_candidate {
                    self.inner.can_reserve = true;
                }
            }
            S4StopReport {
                pid,
                pid_exit_confirmed: exit_confirmed,
                ports_released: ports,
                confirmed: cleared,
                elapsed_ms: self.inner.clock.now().saturating_sub(start).as_millis(),
                code: if cleared && keep_activation_sticky {
                    "physical_reconfirmed_activation_unknown_remains"
                } else if cleared && sticky.is_none() {
                    "observed_physical_released"
                } else if cleared {
                    "reconfirmed_physical_only"
                } else if !ports_probe_ok {
                    "probe_unavailable"
                } else if !exit_confirmed {
                    "still_exit_unconfirmed"
                } else {
                    "still_ports_not_released"
                },
            }
        }

        /// Acceptance-only sequential composition of the primitives exactly once. It never
        /// retries, selects a rollback candidate, samples for the caller, or commits production
        /// state. An Activated candidate is cleaned up with `abort_reason`; if it was never sampled
        /// the real S3 seal may truthfully return policy_unknown and risk Possible termination.
        pub async fn run_attempt(&mut self, spec: S4CandidateSpec, probes: &mut [S4UserProbe], abort_reason: TerminateReason) -> S4AttemptReport {
            let mut report = S4AttemptReport {
                candidate_kind: "official_xray",
                last_good_digest: self.inner.last_good_digest.clone(),
                generation: self.inner.current_generation.clone(),
                pid: None,
                reserve: None,
                spawn: None,
                activate: None,
                ready: None,
                seal: None,
                cleanup: None,
            };
            let reserved = self.reserve_next_generation().await;
            report.reserve = Some(reserved.clone());
            match reserved {
                S4ReserveReport::Reserved { generation } => report.generation = generation,
                _ => return report,
            }
            let spawn = self.spawn_with_token(spec).await;
            report.spawn = Some(spawn.clone());
            match spawn {
                S4SpawnReport::Spawned { pid, generation, candidate_kind } => {
                    report.pid = Some(pid);
                    report.generation = generation;
                    report.candidate_kind = candidate_kind;
                }
                _ => {
                    report.cleanup = Some(self.cleanup_failed(probes, TerminateReason::SpawnFailed).await);
                    return report;
                }
            }
            let activate = self.activate_if_readable().await;
            report.activate = Some(activate.clone());
            if !matches!(activate, S4ActivateReport::Activated { .. }) {
                report.cleanup = Some(self.cleanup_failed(probes, abort_reason).await);
                return report;
            }
            let ready = self.confirm_users_and_readiness(probes).await;
            let is_ready = matches!(ready, S4ReadyReport::Ready { .. });
            report.ready = Some(ready);
            if is_ready {
                // S4 never commits or chooses to keep a production replacement. The acceptance
                // driver closes this uncommitted candidate with the caller's abort reason.
                let cleanup = self.cleanup_failed(probes, abort_reason).await;
                report.seal = cleanup.final_seal.clone();
                report.cleanup = Some(cleanup);
            } else {
                let cleanup = self.cleanup_failed(probes, abort_reason).await;
                report.seal = cleanup.final_seal.clone();
                report.cleanup = Some(cleanup);
            }
            report
        }

        fn can_or_was_allocated(&self) -> bool {
            self.inner.candidate_pid.is_some() || self.inner.reserved.is_some() || self.inner.activated
        }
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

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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

    pub async fn last_good_digest(&self) -> String {
        self.inner.lock().await.last_good.digest.clone()
    }

    /// S5 production bridge. Only the sole `ReloadExecutor` can hand its owned process/token state
    /// to the crate-private S4 transaction engine. Nothing in the default binary calls this yet;
    /// enabling automatic scheduling is a separate, explicit S5 milestone.
    #[allow(dead_code)]
    pub(crate) async fn s5_transaction(
        self: &Arc<Self>,
        initial_facade: Arc<crate::service::traffic::TrafficManager>,
        timings: s4_impl::S4Timings,
        clock: Arc<dyn s4_impl::MonotonicClock>,
    ) -> s4_impl::S4Transaction {
        s4_impl::S4Transaction::new(self.clone(), initial_facade, timings, clock).await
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
        // P1-9: the S2 pure observation boundary deliberately does not contact the panel, so panel-
        // issued Shadowsocks parameters (including the real cipher/key) are unavailable here. The
        // synthetic view is a representative *observation probe*, never an effective config. Give
        // Shadowsocks node types a representative valid classic cipher so the now-strict builder
        // preflight still classifies the node type locally; empty/unknown method text remains
        // rejected in real candidate preparation and S5/S6 generation. This does not make an empty
        // cipher valid and is not used to launch anything.
        let observation_cipher = match node.api_config.node_type.as_str() {
            "Shadowsocks" | "Shadowsocks-Plugin" => "aes-256-gcm",
            _ => "",
        };
        let synthetic = NodeInfo {
            node_type: node.api_config.node_type.clone(),
            node_id: idx as i64,
            port: 1,
            transport_protocol: "tcp".into(),
            enable_vless: node.api_config.enable_vless,
            cypher_method: observation_cipher.into(),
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
    /// Exact immutable stable bytes for locally legal evaluated digests. Never logged or exposed
    /// publicly; only the sole S5 executor asks for them when it is ready to prepare a candidate.
    evaluated_bytes: HashMap<String, Vec<u8>>,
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
            evaluated_bytes: HashMap::new(),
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
        if state == ConfigTrackerState::Pending {
            self.evaluated_bytes.insert(digest.clone(), quiet.bytes);
        }
        self.evaluated.insert(digest.clone(), (state, reason));
        self.report_candidate(now_ms, &digest, state, reason, recovered);
    }

    /// Exact stable bytes of the latest locally legal Pending candidate, if still current. The
    /// sole S5 executor is the only production caller.
    pub(crate) fn stable_candidate_bytes(&self) -> Option<(String, Vec<u8>)> {
        if self.state != ConfigTrackerState::Pending {
            return None;
        }
        let digest = self.candidate_digest.as_ref()?;
        let bytes = self.evaluated_bytes.get(digest)?;
        Some((digest.clone(), bytes.clone()))
    }

    /// Record that the S5 executor durably installed the exact stable bytes with this raw-file
    /// digest. Any newer raw observation already in the quiet window is retained.
    pub(crate) fn mark_applied(&mut self, digest: &str) {
        self.applied_digest = digest.to_string();
        if self.observed_digest.as_deref() == Some(digest) {
            self.quiet = None;
            self.clear_candidate();
            self.state = ConfigTrackerState::Applied;
            self.observed_digest = Some(digest.to_string());
            if let Some((previous_digest, previous_state)) = self.last_reported.take() {
                if previous_digest != digest || previous_state != ConfigTrackerState::Applied {
                    self.cleared_reports = self.cleared_reports.saturating_add(1);
                }
            }
            self.emit_recovered_if_needed(None);
        }
    }

    /// S5 preflight found a deterministic local refusal beyond S2's shallow classifier. Cache it
    /// as Rejected without consuming any runtime attempt or starting a cooldown.
    pub(crate) fn mark_permanent_rejected(&mut self, digest: &str, reason: &'static str) {
        self.evaluated.insert(digest.to_string(), (ConfigTrackerState::Rejected, reason));
        self.evaluated_bytes.remove(digest);
        if self.candidate_digest.as_deref() == Some(digest) {
            self.state = ConfigTrackerState::Rejected;
            self.candidate_reason = Some(reason);
            self.last_reported = Some((digest.to_string(), ConfigTrackerState::Rejected));
        }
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

#[allow(dead_code)] // Production bridge: only ReloadExecutor hands this crate-private surface to its sole executor.
pub(crate) mod s4_impl {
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
    use std::sync::atomic::AtomicBool;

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

        /// The fresh snapshot controller. After successful readiness confirmation this object holds
        /// the real kernel-confirmed P0-1 state and may become the next committed plane's controller.
        pub fn controller_arc(&self) -> Arc<Controller> {
            self.controller.clone()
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

    #[derive(Debug)]
    pub struct S4AdoptReport {
        pub generation: String,
        pub pid: u32,
        pub bytes: Vec<u8>,
        pub digest: String,
        pub path: PathBuf,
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
        cancel: Option<Arc<AtomicBool>>,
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
                    cancel: None,
                },
            }
        }

        /// S5 supplies an abort flag observed only at safe wait boundaries. It is never consulted
        /// while SIGKILL/wait or a durable S3 transition future is in flight.
        pub fn set_cancel_flag(&mut self, flag: Arc<AtomicBool>) {
            self.inner.cancel = Some(flag);
        }

        fn cancel_requested(&self) -> bool {
            self.inner.cancel.as_ref().map(|f| f.load(Ordering::SeqCst)).unwrap_or(false)
        }

        /// Rollback instances use the dedicated T_rollback readiness budget.
        pub fn set_ready_budget(&mut self, budget: Duration) {
            self.inner.timings.t_ready = budget;
        }

        pub fn active_client(&self) -> Option<XrayClient> {
            if self.inner.activated {
                self.api_client()
            } else {
                None
            }
        }

        /// True only when this transaction can still own a live/unresolved candidate child that a
        /// normal shutdown must explicitly close from observed facts.
        pub fn unresolved_owned_candidate(&self) -> bool {
            self.inner.candidate.is_some()
                && (self.inner.activated
                    || self.inner.activation_outcome_unknown
                    || self.inner.reserved.is_some()
                    || self.inner.sticky_degraded.is_some())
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
        #[cfg(any(test, feature = "test-utils"))]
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
                if self.cancel_requested() {
                    return S4ActivateReport::NotReadable { code: "cancelled_before_activation" };
                }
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
            if self.cancel_requested() {
                return S4ActivateReport::NotReadable { code: "cancelled_before_activation" };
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
                if self.cancel_requested() {
                    return S4ReadyReport::NotReady { code: "cancelled", users: Self::snapshot_counts(probes) };
                }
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
                        if self.cancel_requested() {
                            return S4ReadyReport::NotReady { code: "cancelled", users: Self::snapshot_counts(probes) };
                        }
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
                    .map(|u| {
                        let user_tag = build_user_tag(&tag, &u).unwrap_or_else(|_| format!("<unbound uid={}>", u.uid));
                        SealUser { uid: u.uid, user_tag }
                    })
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

        /// Final non-destructive seal attempt on the currently active old generation, before any
        /// stop signal is allowed. Uses the real old API client owned by the executor and the
        /// complete plan derived from the old effective controllers. Only a durable S3 Sealed
        /// receipt authorizes the caller to stop the old process.
        pub async fn seal_current_generation(&self, probes: &[S4UserProbe]) -> S4SealReport {
            let Some(facade) = self.inner.controller.clone() else {
                return S4SealReport::NotSealed { reason: "no_current_facade" };
            };
            let client = {
                let inner = self.inner.executor.inner.lock().await;
                inner.instance.as_ref().map(XrayInstance::client)
            };
            let Some(client) = client else {
                return S4SealReport::NotSealed { reason: "no_owned_old_instance" };
            };
            let generation = facade.generation().to_string();
            let plan = Self::seal_plan(probes);
            match facade.seal_generation(&client, &generation, &plan).await {
                SealOutcome::Sealed(receipt) => S4SealReport::Sealed { generation: receipt.generation, already_sealed: receipt.already_sealed },
                SealOutcome::NotSealedDefinite { reason } => S4SealReport::NotSealed { reason },
                SealOutcome::IndeterminatePersistence { reason } => S4SealReport::Indeterminate { reason },
            }
        }

        /// Final linearization recheck immediately before publication: the candidate must still be
        /// alive, own every expected endpoint exclusively, answer a valid version RPC, and have all
        /// fresh P0-1 probes converged. It never changes S3 authority or starts/stops anything.
        pub async fn recheck_ready_for_commit(&mut self, probes: &[S4UserProbe]) -> Result<(), &'static str> {
            if self.cancel_requested() {
                return Err("cancelled");
            }
            if !self.inner.activated || !self.inner.ready {
                return Err("not_ready");
            }
            let Some(facade) = self.inner.active_facade.clone() else {
                return Err("no_active_facade");
            };
            if facade.generation() != self.inner.current_generation {
                return Err("generation_mismatch");
            }
            let Some(pid) = self.inner.candidate_pid else {
                return Err("no_candidate_pid");
            };
            let Some(client) = self.api_client() else {
                return Err("rpc_client_unavailable");
            };
            let alive = self.inner.candidate.as_mut().map(XrayInstance::is_running).unwrap_or(false);
            if !alive {
                return Err("candidate_exited_before_commit");
            }
            if !valid_stats_probe(&client.read_stat("__xrayr_probe__").await) {
                return Err("rpc_not_valid_before_commit");
            }
            if !ownership_ready(pid, &self.inner.candidate_ports.clone()).unwrap_or(false) {
                return Err("listener_ownership_lost_before_commit");
            }
            for probe in probes {
                let c = probe.counts();
                if !c.converged || c.applied != c.desired || c.pending != 0 {
                    return Err("p0_1_not_converged_before_commit");
                }
            }
            if self.cancel_requested() {
                return Err("cancelled");
            }
            Ok(())
        }

        /// Sole linearization ownership transfer: after a Ready, still-current candidate is chosen
        /// for commit, move the real child handle into ReloadExecutor and replace the immutable
        /// last-good snapshot with the exact bytes this candidate ran. Publication to App happens
        /// separately and atomically through publish_active_plane. No old handle survives.
        pub async fn adopt_committed_into_owner(&mut self) -> Result<S4AdoptReport, &'static str> {
            if !self.inner.activated || !self.inner.ready {
                return Err("candidate_not_ready_for_adoption");
            }
            let generation = self.inner.current_generation.clone();
            let pid = self.inner.candidate_pid.ok_or("adoption_without_pid")?;
            let Some(instance) = self.inner.candidate.as_ref() else {
                return Err("adoption_without_instance");
            };
            let path = instance.config_path().to_path_buf();
            let bytes = std::fs::read(&path).map_err(|_| "adopted_config_unreadable")?;
            let digest = sha256_digest(&bytes);
            let candidate = self.inner.candidate.take().ok_or("adoption_without_instance")?;
            {
                let mut inner = self.inner.executor.inner.lock().await;
                // The previous live instance was the one this transaction stopped and confirmed.
                // Keeping its dead handle in the executor until here is deliberate: there is never
                // a moment with two owned live children.
                inner.instance = Some(candidate);
                inner.last_good = LastGoodConfig { bytes: bytes.clone(), path: path.clone(), digest: digest.clone() };
                inner.lifecycle = ReloadLifecycle::Serving;
                inner.last_shutdown = None;
            }
            self.inner.ready = false;
            self.inner.activated = false;
            self.inner.can_reserve = false;
            Ok(S4AdoptReport { generation, pid, bytes, digest, path })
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
            match spawn.clone() {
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

/// S5 file-config reload complete loop. This is deliberately not a generic actor/scheduler: one
/// ReloadExecutor task drives the approved narrow workflow using the real S2 tracker, real S3
/// authority, real S4 process primitives and a single atomically published ActivePlane.
pub(crate) mod s5_impl {
    #![allow(unused_mut)] // several locals are mutated only by cfg(test/test-utils) fault branches
    use super::*;
    use crate::api::{Api, DetectRule, UserInfo};
    use crate::common::limiter::Limiter;
    use crate::common::rule::RuleManager;
    use crate::config::{ControllerConfig, GlobalDeviceLimitConfig};
    use crate::runtime::{ActivePlane, App, EffectiveControllerView};
    use crate::service::controller::{node_needs_cert, node_tag, Controller};
    use crate::service::traffic::{target_key, SampledUser, TerminateReason};
    use crate::xray::config_gen::{build_config, NodeSpec};
    use crate::xray::grpc::StatRead;
    use crate::xray::user::build_user_tag;
    use s4_impl::{
        S4ActivateReport, S4CandidateSpec, S4CleanupReport, S4ReadyReport, S4ReserveReport, S4SealReport, S4SpawnReport,
        S4Timings, S4Transaction, S4UserProbe,
    };
    use std::collections::{BTreeMap, HashMap, VecDeque};
    use std::future::Future;
    use std::pin::Pin;
    #[cfg(any(test, feature = "test-utils"))]
    use std::sync::atomic::AtomicU16;
    use std::sync::{Mutex as StdMutex, Weak};
    use tokio::sync::{watch, RwLockWriteGuard};
    use tokio::task::JoinHandle;

    pub const S5_MAX_CANDIDATE_ATTEMPTS: u32 = 3;
    pub const S5_MAX_ROLLBACK_ATTEMPTS: u32 = 3;
    pub const S5_COOLDOWN_MS: u64 = 3000;
    pub const S5_BACKOFF_UPPER_1_MS: u64 = 1000;
    pub const S5_BACKOFF_UPPER_2_MS: u64 = 2000;
    pub const S5_T_ROLLBACK_MS: u64 = 15000;

    pub(crate) fn initial_raw_digest(bytes: &[u8]) -> String {
        sha256_digest(bytes)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum S5State {
        Idle,
        Pending,
        Cooling,
        BackingOff,
        Preparing,
        Sealed,
        Stopping,
        Starting,
        Binding,
        Ready,
        Blocked,
        Rollback,
        RecoveredLastGood,
        Exhausted,
        Manual,
        UnconfirmedDegraded,
        Committed,
        Stopped,
    }

    impl S5State {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Idle => "Idle",
                Self::Pending => "Pending",
                Self::Cooling => "Cooling",
                Self::BackingOff => "BackingOff",
                Self::Preparing => "Preparing",
                Self::Sealed => "Sealed",
                Self::Stopping => "Stopping",
                Self::Starting => "Starting",
                Self::Binding => "Binding",
                Self::Ready => "Ready",
                Self::Blocked => "Blocked",
                Self::Rollback => "Rollback",
                Self::RecoveredLastGood => "RecoveredLastGood",
                Self::Exhausted => "Exhausted",
                Self::Manual => "Manual",
                Self::UnconfirmedDegraded => "UnconfirmedDegraded",
                Self::Committed => "Committed",
                Self::Stopped => "Stopped",
            }
        }
    }

    /// Secret-free, operator-visible S5 report. Digests are SHA-256 identities, never config bytes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct S5Status {
        pub state: S5State,
        pub reason_code: &'static str,
        pub candidate_digest: Option<String>,
        pub candidate_kind: &'static str,
        pub applied_file_digest: Option<String>,
        pub applied_config_digest: Option<String>,
        pub applied_node_fingerprint: Option<String>,
        pub generation: Option<String>,
        pub active_generation: Option<String>,
        pub candidate_pid: Option<u32>,
        pub active_pid: Option<u32>,
        pub attempts: u32,
        pub max_candidate_attempts: u32,
        pub rollback_attempts: u32,
        pub max_rollback_attempts: u32,
        pub next_retry_ms: Option<u64>,
        pub manual_required: bool,
        pub failed_version_quarantined: bool,
        pub unconfirmed: bool,
        pub p0_2_unresolved: bool,
        pub last_seal_generation: Option<String>,
        pub sealed_fact: bool,
    }

    impl Default for S5Status {
        fn default() -> Self {
            Self {
                state: S5State::Idle,
                reason_code: "initial",
                candidate_digest: None,
                candidate_kind: "none",
                applied_file_digest: None,
                applied_config_digest: None,
                applied_node_fingerprint: None,
                generation: None,
                active_generation: None,
                candidate_pid: None,
                active_pid: None,
                attempts: 0,
                max_candidate_attempts: S5_MAX_CANDIDATE_ATTEMPTS,
                rollback_attempts: 0,
                max_rollback_attempts: S5_MAX_ROLLBACK_ATTEMPTS,
                next_retry_ms: None,
                manual_required: false,
                failed_version_quarantined: false,
                unconfirmed: false,
                p0_2_unresolved: false,
                last_seal_generation: None,
                sealed_fact: false,
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct S5Timings {
        pub s4: S4Timings,
        pub t_rollback: Duration,
        pub cooldown: Duration,
        pub backoff_upper_1: Duration,
        pub backoff_upper_2: Duration,
    }

    impl Default for S5Timings {
        fn default() -> Self {
            Self {
                s4: S4Timings::default(),
                t_rollback: Duration::from_millis(S5_T_ROLLBACK_MS),
                cooldown: Duration::from_millis(S5_COOLDOWN_MS),
                backoff_upper_1: Duration::from_millis(S5_BACKOFF_UPPER_1_MS),
                backoff_upper_2: Duration::from_millis(S5_BACKOFF_UPPER_2_MS),
            }
        }
    }

    pub trait S5Jitter: Send + Sync {
        /// Uniform fraction in [0, 1]. Full jitter delay = fraction * upper bound.
        fn fraction(&self) -> f64;
    }

    struct RandomJitter;
    impl S5Jitter for RandomJitter {
        fn fraction(&self) -> f64 {
            use rand::Rng;
            rand::thread_rng().gen_range(0.0..=1.0)
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    struct FixedJitter(f64);
    #[cfg(any(test, feature = "test-utils"))]
    impl S5Jitter for FixedJitter {
        fn fraction(&self) -> f64 {
            self.0.clamp(0.0, 1.0)
        }
    }

    pub(crate) struct S5RuntimeConfig {
        pub timings: S5Timings,
        pub clock: Arc<dyn s4_impl::MonotonicClock>,
        pub jitter: Arc<dyn S5Jitter>,
        #[cfg(any(test, feature = "test-utils"))]
        pub hooks: Option<Arc<S5TestHooks>>,
    }

    impl S5RuntimeConfig {
        pub fn production() -> Self {
            Self {
                timings: S5Timings::default(),
                clock: Arc::new(s4_impl::RealClock::new()),
                jitter: Arc::new(RandomJitter),
                #[cfg(any(test, feature = "test-utils"))]
                hooks: None,
            }
        }
    }

    /// Test-only deterministic fault controls. Compiled only under cfg(test/test-utils); production
    /// binaries built by default contain none of these branches.
    #[cfg(any(test, feature = "test-utils"))]
    pub struct S5TestHooks {
        pub skip_old_final_sample: AtomicBool,
        pub fail_old_final_sample: AtomicBool,
        pub unmatched_inbound_tag: StdMutex<Option<String>>,
        pub corrupt_candidate_config: AtomicBool,
        pub remove_candidate_api: AtomicBool,
        pub extra_expected_port: AtomicU16,
        pub simulate_activation_uncertain: AtomicBool,
        pub kill_candidate_on_activation: AtomicBool,
        pub corrupt_rollback_remaining: std::sync::atomic::AtomicU32,
    }

    #[cfg(any(test, feature = "test-utils"))]
    impl Default for S5TestHooks {
        fn default() -> Self {
            Self {
                skip_old_final_sample: AtomicBool::new(false),
                fail_old_final_sample: AtomicBool::new(false),
                unmatched_inbound_tag: StdMutex::new(None),
                corrupt_candidate_config: AtomicBool::new(false),
                remove_candidate_api: AtomicBool::new(false),
                extra_expected_port: AtomicU16::new(0),
                simulate_activation_uncertain: AtomicBool::new(false),
                kill_candidate_on_activation: AtomicBool::new(false),
                corrupt_rollback_remaining: std::sync::atomic::AtomicU32::new(0),
            }
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    impl S5TestHooks {
        pub fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        pub fn set_skip_old_final_sample(&self, v: bool) {
            self.skip_old_final_sample.store(v, Ordering::SeqCst);
        }
        pub fn set_fail_old_final_sample(&self, v: bool) {
            self.fail_old_final_sample.store(v, Ordering::SeqCst);
        }
        pub fn set_unmatched_inbound_tag(&self, tag: Option<&str>) {
            *self.unmatched_inbound_tag.lock().unwrap_or_else(|p| p.into_inner()) = tag.map(str::to_string);
        }
        pub fn set_corrupt_candidate_config(&self, v: bool) {
            self.corrupt_candidate_config.store(v, Ordering::SeqCst);
        }
        pub fn set_remove_candidate_api(&self, v: bool) {
            self.remove_candidate_api.store(v, Ordering::SeqCst);
        }
        pub fn set_extra_expected_port(&self, p: u16) {
            self.extra_expected_port.store(p, Ordering::SeqCst);
        }
        pub fn set_simulate_activation_uncertain(&self, v: bool) {
            self.simulate_activation_uncertain.store(v, Ordering::SeqCst);
        }
        pub fn set_kill_candidate_on_activation(&self, v: bool) {
            self.kill_candidate_on_activation.store(v, Ordering::SeqCst);
        }
        pub fn set_corrupt_rollback_attempts(&self, n: u32) {
            self.corrupt_rollback_remaining.store(n, Ordering::SeqCst);
        }
    }

    /// Public test-utils construction options. Integration tests may supply shortened *real*
    /// timings, a manual monotonic clock, deterministic full-jitter fraction, and labelled hooks.
    #[cfg(any(test, feature = "test-utils"))]
    #[derive(Clone)]
    pub struct S5TestOptions {
        pub timings: S5Timings,
        pub manual_clock: Option<Arc<s4_impl::ManualClock>>,
        pub jitter_fraction: Option<f64>,
        pub hooks: Option<Arc<S5TestHooks>>,
    }

    #[cfg(any(test, feature = "test-utils"))]
    impl Default for S5TestOptions {
        fn default() -> Self {
            Self { timings: S5Timings::default(), manual_clock: None, jitter_fraction: None, hooks: None }
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    impl S5TestOptions {
        pub fn fast_real() -> Self {
            let mut t = S5Timings::default();
            t.s4.t_exit = Duration::from_millis(1500);
            t.s4.t_ready = Duration::from_millis(2500);
            t.s4.t_cleanup = Duration::from_millis(1500);
            t.s4.t_live = Duration::from_millis(200);
            t.s4.rpc_timeout = Duration::from_millis(250);
            t.s4.poll_interval = Duration::from_millis(20);
            t.t_rollback = Duration::from_millis(2500);
            t.cooldown = Duration::from_millis(300);
            t.backoff_upper_1 = Duration::from_millis(80);
            t.backoff_upper_2 = Duration::from_millis(160);
            Self { timings: t, manual_clock: None, jitter_fraction: Some(1.0), hooks: None }
        }
        pub fn with_hooks(mut self, hooks: Arc<S5TestHooks>) -> Self {
            self.hooks = Some(hooks);
            self
        }
        pub fn with_manual_clock(mut self, clock: Arc<s4_impl::ManualClock>) -> Self {
            self.manual_clock = Some(clock);
            self
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn runtime_config_from_test(options: S5TestOptions) -> S5RuntimeConfig {
        let jitter: Arc<dyn S5Jitter> = match options.jitter_fraction {
            Some(f) => Arc::new(FixedJitter(f)),
            None => Arc::new(RandomJitter),
        };
        let clock: Arc<dyn s4_impl::MonotonicClock> = match options.manual_clock {
            Some(c) => c,
            None => Arc::new(s4_impl::RealClock::new()),
        };
        S5RuntimeConfig { timings: options.timings, clock, jitter, hooks: options.hooks }
    }

    struct ManualRequest {
        operator: String,
        reason: String,
    }

    /// Canonical, non-reversible identity of all effective node fields. `NodeInfo.headers` is a
    /// HashMap, so it is sorted explicitly; all other fields have deterministic Debug output.
    pub(crate) fn node_only_fingerprint(node: &NodeInfo) -> String {
        let mut normalized = node.clone();
        let sorted: BTreeMap<String, String> = normalized.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        normalized.headers.clear();
        sha256_digest(format!("{:?}|headers={:?}", normalized, sorted).as_bytes())
    }

    /// Version identity of a node desire covers every effective node field AND the full effective
    /// user set. Users are sorted by all visible fields so panel list order alone is not a version.
    fn node_full_fingerprint(node: &NodeInfo, users: &[UserInfo]) -> String {
        let nfp = node_only_fingerprint(node);
        let mut sorted = users.to_vec();
        sorted.sort_by(|a, b| {
            (a.uid, &a.email, &a.uuid, &a.passwd, a.port, a.alter_id, &a.method, a.speed_limit, a.device_limit)
                .cmp(&(b.uid, &b.email, &b.uuid, &b.passwd, b.port, b.alter_id, &b.method, b.speed_limit, b.device_limit))
        });
        // P1-15: UserInfo's Debug is redacted, so it must not be used as version material. Hash the
        // explicit raw fields into a domain-separated, length-prefixed digest. This keeps credential
        // rotation / email changes / limit changes visible to S6 without ever printing the values.
        fn field(h: &mut Sha256, bytes: &[u8]) {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        let mut h = Sha256::new();
        h.update(b"xrayr-node-full-fingerprint-v1\0");
        field(&mut h, nfp.as_bytes());
        h.update((sorted.len() as u64).to_be_bytes());
        for u in &sorted {
            h.update(u.uid.to_be_bytes());
            field(&mut h, u.email.as_bytes());
            field(&mut h, u.uuid.as_bytes());
            field(&mut h, u.passwd.as_bytes());
            h.update(u.port.to_be_bytes());
            h.update(u.alter_id.to_be_bytes());
            field(&mut h, u.method.as_bytes());
            h.update(u.speed_limit.to_be_bytes());
            h.update(u.device_limit.to_be_bytes());
            // Bound alias is part of UserInfo equality/Hash; include its safe derived value too.
            field(&mut h, u.kernel_alias.as_ref().map(|a| a.as_str()).unwrap_or("").as_bytes());
        }
        hex::encode(h.finalize())
    }

    #[derive(Clone)]
    struct NodeDesire {
        key: String,
        node_fp: String,
        fingerprint: String,
        node: NodeInfo,
        users: Vec<UserInfo>,
    }

    #[derive(Clone)]
    enum Inflight {
        File(String),
        Node { version: String, file_digest: String },
    }

    struct InputState {
        tracker: ConfigReloadTracker,
        inflight: Option<Inflight>,
        superseded: bool,
        manual: VecDeque<ManualRequest>,
        applied_file_digest: String,
        /// key -> canonical fingerprint of the EFFECTIVE committed node for that controller.
        applied_node: HashMap<String, String>,
        /// Latest valid panel node desire that differs from the effective committed node.
        pending_nodes: HashMap<String, NodeDesire>,
    }

    fn pending_node_combined(state: &InputState) -> Option<String> {
        if state.pending_nodes.is_empty() {
            return None;
        }
        let mut entries: Vec<(&String, &NodeDesire)> = state.pending_nodes.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let text = entries.iter().map(|(k, d)| format!("{}={}", k, d.fingerprint)).collect::<Vec<_>>().join(";");
        Some(sha256_digest(text.as_bytes()))
    }

    fn pending_node_version(state: &InputState, file_digest: &str) -> Option<String> {
        pending_node_combined(state).map(|fp| format!("node:{}:{}", file_digest, fp))
    }

    pub(crate) fn initial_applied_nodes(app: &App) -> HashMap<String, String> {
        app.current_plane()
            .controllers
            .iter()
            .map(|c| {
                let key = target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
                (key, node_only_fingerprint(&c.node()))
            })
            .collect()
    }

    /// Shared input boundary between the real main ticker/API and the sole executor task. Tracker
    /// observation is pure content tracking; this object never stops/starts/spawns anything.
    pub(crate) struct S5Input {
        state: StdMutex<InputState>,
        epoch: watch::Sender<u64>,
        abort: Arc<AtomicBool>,
        status: StdMutex<S5Status>,
    }

    impl S5Input {
        pub(crate) fn new(tracker: ConfigReloadTracker, abort: Arc<AtomicBool>, file_digest: String, applied_node: HashMap<String, String>) -> Arc<Self> {
            let (epoch, _) = watch::channel(0u64);
            Arc::new(Self {
                state: StdMutex::new(InputState {
                    tracker,
                    inflight: None,
                    superseded: false,
                    manual: VecDeque::new(),
                    applied_file_digest: file_digest,
                    applied_node,
                    pending_nodes: HashMap::new(),
                }),
                epoch,
                abort,
                status: StdMutex::new(S5Status::default()),
            })
        }

        pub fn subscribe(&self) -> watch::Receiver<u64> {
            self.epoch.subscribe()
        }

        fn bump(&self) {
            self.epoch.send_modify(|v| *v = v.wrapping_add(1));
        }

        pub fn observe(&self, now_ms: u64, sample: Result<Vec<u8>, ObserveErrorKind>) {
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                st.tracker.observe(now_ms, sample);
                if let Some(inflight) = st.inflight.clone() {
                    let ts = st.tracker.status();
                    let no_longer_same = match inflight {
                        Inflight::File(d) => {
                            ts.state == ConfigTrackerState::ObserveError
                                || ts.observed_digest.as_deref() != Some(d.as_str())
                                || ts.state == ConfigTrackerState::Rejected
                                || ts.state == ConfigTrackerState::Applied
                        }
                        Inflight::Node { version, file_digest } => {
                            let file_changed = ts.state == ConfigTrackerState::ObserveError
                                || ts.observed_digest.as_deref() != Some(file_digest.as_str())
                                || ts.state == ConfigTrackerState::Rejected;
                            let node_changed = pending_node_version(&st, &file_digest).as_deref() != Some(version.as_str());
                            file_changed || node_changed
                        }
                    };
                    if no_longer_same {
                        st.superseded = true;
                        self.abort.store(true, Ordering::SeqCst);
                    }
                }
            }
            self.bump();
        }

        pub fn tracker_status(&self) -> ConfigTrackerStatus {
            self.state.lock().unwrap_or_else(|p| p.into_inner()).tracker.status()
        }

        pub(crate) fn status_snapshot(&self) -> S5Status {
            self.status.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }

        fn set_status(&self, status: &S5Status) {
            *self.status.lock().unwrap_or_else(|p| p.into_inner()) = status.clone();
        }

        fn set_inflight(&self, digest: Option<String>) {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match digest {
                Some(d) => {
                    st.inflight = Some(Inflight::File(d));
                    st.superseded = false;
                    self.abort.store(false, Ordering::SeqCst);
                }
                None => {
                    st.inflight = None;
                    st.superseded = false;
                }
            }
        }

        fn set_inflight_node(&self, version: Option<(String, String)>) {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match version {
                Some((version, file_digest)) => {
                    st.inflight = Some(Inflight::Node { version, file_digest });
                    st.superseded = false;
                    self.abort.store(false, Ordering::SeqCst);
                }
                None => {
                    st.inflight = None;
                    st.superseded = false;
                }
            }
        }

        fn superseded(&self) -> bool {
            self.state.lock().unwrap_or_else(|p| p.into_inner()).superseded
        }

        fn track_snapshot(&self) -> ConfigTrackerStatus {
            self.state.lock().unwrap_or_else(|p| p.into_inner()).tracker.status()
        }

        fn stable(&self) -> Option<(String, Vec<u8>)> {
            self.state.lock().unwrap_or_else(|p| p.into_inner()).tracker.stable_candidate_bytes()
        }

        fn pending_nodes(&self) -> Vec<NodeDesire> {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let mut v: Vec<NodeDesire> = st.pending_nodes.values().cloned().collect();
            v.sort_by(|a, b| a.key.cmp(&b.key));
            v
        }

        fn node_request_identity(&self, file_digest: &str) -> Option<(String, String)> {
            let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let combined = pending_node_combined(&st)?;
            let version = pending_node_version(&st, file_digest)?;
            Some((combined, version))
        }

        /// Controller monitor boundary for a fully validated panel node+user snapshot. Only a
        /// node whose canonical effective fields differ from the committed effective node creates
        /// a pending node version. Same node with ordinary user edits stays normal P0-1. A valid
        /// return to the already-effective node cancels an uncommitted desire (A->B->A).
        pub(crate) fn submit_node_desire(&self, key: &str, node: &NodeInfo, users: &[UserInfo]) -> bool {
            let nfp = node_only_fingerprint(node);
            let full = node_full_fingerprint(node, users);
            let mut changed = false;
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                let effective = st.applied_node.get(key).cloned();
                if effective.as_deref() == Some(nfp.as_str()) {
                    changed = st.pending_nodes.remove(key).is_some();
                } else {
                    let same = st.pending_nodes.get(key).map(|d| d.fingerprint == full).unwrap_or(false);
                    if !same {
                        st.pending_nodes.insert(
                            key.to_string(),
                            NodeDesire { key: key.to_string(), node_fp: nfp, fingerprint: full, node: node.clone(), users: users.to_vec() },
                        );
                        changed = true;
                    }
                }
                if changed {
                    if let Some(Inflight::Node { version, file_digest }) = st.inflight.clone() {
                        if pending_node_version(&st, &file_digest).as_deref() != Some(version.as_str()) {
                            st.superseded = true;
                            self.abort.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
            if changed {
                self.bump();
            }
            changed
        }

        /// Record the committed effective nodes for all controllers. A newer pending observation
        /// that arrived during commit remains pending for the next serial version.
        fn mark_node_committed(&self, templates: &[ControllerTemplate]) {
            let mut changed = false;
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                for t in templates {
                    let nfp = node_only_fingerprint(&t.node);
                    st.applied_node.insert(t.key.clone(), nfp.clone());
                    if let Some(p) = st.pending_nodes.get(&t.key) {
                        if p.node_fp == nfp && p.fingerprint == node_full_fingerprint(&t.node, &t.users) {
                            st.pending_nodes.remove(&t.key);
                            changed = true;
                        }
                    }
                }
            }
            if changed {
                self.bump();
            }
        }

        fn mark_applied(&self, digest: &str) {
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                st.tracker.mark_applied(digest);
                st.applied_file_digest = digest.to_string();
            }
            self.bump();
        }

        fn mark_permanent_rejected(&self, digest: &str, reason: &'static str) {
            self.state.lock().unwrap_or_else(|p| p.into_inner()).tracker.mark_permanent_rejected(digest, reason);
        }

        fn request_manual_retry(&self, operator: &str, reason: &str) {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.manual.push_back(ManualRequest {
                operator: operator.chars().take(128).collect(),
                reason: reason.chars().take(256).collect(),
            });
            drop(st);
            self.bump();
        }

        fn take_manual(&self) -> Vec<ManualRequest> {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.manual.drain(..).collect()
        }

        fn reset_abort_if_running(&self, shutdown: &watch::Receiver<bool>) {
            if !*shutdown.borrow() {
                self.abort.store(false, Ordering::SeqCst);
            }
        }
    }

    pub(crate) struct S5Handle {
        pub(crate) input: Arc<S5Input>,
        pub(crate) abort: Arc<AtomicBool>,
        pub(crate) task: StdMutex<Option<JoinHandle<()>>>,
    }

    impl S5Handle {
        pub(crate) fn observe(&self, now_ms: u64, sample: Result<Vec<u8>, ObserveErrorKind>) {
            self.input.observe(now_ms, sample);
        }
        pub(crate) fn tracker_status(&self) -> ConfigTrackerStatus {
            self.input.tracker_status()
        }
        pub(crate) fn submit_node_desire(&self, key: &str, node: &NodeInfo, users: &[UserInfo]) -> bool {
            self.input.submit_node_desire(key, node, users)
        }
        pub(crate) fn status(&self) -> S5Status {
            self.input.status_snapshot()
        }
        pub(crate) fn manual_retry(&self, operator: &str, reason: &str) {
            tracing::warn!(event = "s5_manual_retry_requested", operator = %operator.chars().take(128).collect::<String>(), reason = %reason.chars().take(256).collect::<String>(), "explicit audited human reload retry requested for the current stable candidate");
            self.input.request_manual_retry(operator, reason);
        }
        pub(crate) fn cancel(&self) {
            self.abort.store(true, Ordering::SeqCst);
        }
        pub(crate) fn take_task(&self) -> Option<JoinHandle<()>> {
            self.task.lock().unwrap_or_else(|p| p.into_inner()).take()
        }
        pub(crate) fn install_task(&self, h: JoinHandle<()>) {
            *self.task.lock().unwrap_or_else(|p| p.into_inner()) = Some(h);
        }
    }

    #[derive(Clone)]
    struct ControllerTemplate {
        key: String,
        panel_type: String,
        api: Arc<dyn Api>,
        config: ControllerConfig,
        node: NodeInfo,
        tag: String,
        users: Vec<UserInfo>,
    }

    impl ControllerTemplate {
        fn capture(c: &Controller) -> Self {
            Self {
                key: target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id),
                panel_type: c.panel_type.clone(),
                api: c.api.clone(),
                config: c.config.clone(),
                node: c.node(),
                tag: c.current_tag(),
                users: c.current_users(),
            }
        }
        fn fresh_controller(&self) -> Arc<Controller> {
            let c = Controller::new(self.panel_type.clone(), self.api.clone(), self.config.clone());
            *c.node_info.write().unwrap_or_else(|p| p.into_inner()) = self.node.clone();
            *c.tag.write().unwrap_or_else(|p| p.into_inner()) = self.tag.clone();
            *c.users.write().unwrap_or_else(|p| p.into_inner()) = self.users.clone();
            c
        }
        fn fresh_probe(&self) -> S4UserProbe {
            S4UserProbe::from_controller(&self.fresh_controller())
        }
    }

    #[derive(Clone)]
    struct LimiterInbound {
        tag: String,
        panel_scope: String,
        speed_limit: u64,
        users: Vec<UserInfo>,
        global_limit: GlobalDeviceLimitConfig,
    }

    #[derive(Clone)]
    struct LimiterTemplate {
        online_window: Duration,
        inbounds: Vec<LimiterInbound>,
    }

    impl LimiterTemplate {
        fn from_controllers(controllers: &[Arc<Controller>]) -> Self {
            let seconds = controllers.iter().map(|c| c.config.update_periodic).max().unwrap_or(60).max(30) * 2;
            Self {
                online_window: Duration::from_secs(seconds),
                inbounds: controllers
                    .iter()
                    .map(|c| LimiterInbound {
                        tag: c.current_tag(),
                        panel_scope: crate::common::limiter::global_panel_scope(&c.panel_type, &c.client_info.api_host),
                        speed_limit: c.node().speed_limit,
                        users: c.current_users(),
                        global_limit: c.config.global_device_limit.clone(),
                    })
                    .collect(),
            }
        }
        fn build(&self) -> Arc<Limiter> {
            let limiter = Arc::new(Limiter::new(self.online_window));
            for i in &self.inbounds {
                if let Err(_e) = limiter.add_inbound_limiter(&i.tag, &i.panel_scope, i.speed_limit, &i.users, &i.global_limit) {
                    tracing::warn!(event = "s5_limiter_prepare_failed", reason = "limiter_inbound_add_failed", "failed to prepare limiter for a reload generation");
                }
            }
            limiter
        }
    }

    fn build_rules(lists: &[(String, Vec<DetectRule>)]) -> Arc<RuleManager> {
        let rules = Arc::new(RuleManager::new());
        for (tag, list) in lists {
            if !list.is_empty() {
                rules.update_rule(tag, list.clone());
            }
        }
        rules
    }

    /// Immutable last-good snapshot used only to start an independent rollback generation.
    #[derive(Clone)]
    struct BaselineRuntime {
        file_digest: String,
        raw_file_bytes: Vec<u8>,
        xray_bytes: Vec<u8>,
        access_log: String,
        controllers: Vec<ControllerTemplate>,
        limiter: LimiterTemplate,
        rule_lists: Vec<(String, Vec<DetectRule>)>,
        fallback_rules: Option<Arc<RuleManager>>,
    }

    impl BaselineRuntime {
        fn probes(&self) -> Vec<S4UserProbe> {
            self.controllers.iter().map(ControllerTemplate::fresh_probe).collect()
        }
        fn rules(&self) -> Arc<RuleManager> {
            match &self.fallback_rules {
                Some(r) => r.clone(),
                None => build_rules(&self.rule_lists),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum CandidateKind {
        File,
        Node,
    }

    impl CandidateKind {
        fn as_str(self) -> &'static str {
            match self {
                Self::File => "file",
                Self::Node => "node",
            }
        }
    }

    #[derive(Clone)]
    struct CandidateRequest {
        /// Version identity used in the per-version retry ledger. File-only versions are the raw
        /// file SHA-256; node versions are `node:<raw-file-digest>:<combined-node-fingerprint>`.
        version: String,
        kind: CandidateKind,
        raw_file_digest: String,
        raw_file_bytes: Vec<u8>,
        node_overrides: Vec<NodeDesire>,
        combined_node_fingerprint: Option<String>,
    }

    struct PreparedCandidate {
        digest: String,
        kind: CandidateKind,
        raw_file_digest: String,
        raw_file_bytes: Vec<u8>,
        combined_node_fingerprint: Option<String>,
        xray_config: Value,
        xray_bin: PathBuf,
        work_dir: PathBuf,
        api_port: u16,
        access_log: String,
        probes: Vec<S4UserProbe>,
        rule_lists: Vec<(String, Vec<DetectRule>)>,
        limiter: LimiterTemplate,
    }

    enum PrepareResult {
        Ready(PreparedCandidate),
        Permanent(&'static str),
        Transient(&'static str),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FailureClass {
        Transient,
        Unknown,
        Deterministic,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TerminalKind {
        ExhaustedCandidate,
        QuarantinedAfterRollback,
        ExhaustedRollback,
        DeterministicRollbackFailed,
        PermanentRejected,
        DeterministicBlocked,
    }

    #[derive(Default, Clone)]
    struct VersionRecord {
        attempts: u32,
        rollback_attempts: u32,
        terminal: Option<TerminalKind>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WaitResult {
        Expired,
        Cancelled,
        Input,
    }

    enum CandidateOutcome {
        Committed,
        SupersededClosed,
        FailedClosed { code: &'static str },
        ShutdownClosed,
        HaltedUnconfirmed,
        RollbackRequired { code: &'static str },
    }

    enum RollbackOutcome {
        Recovered,
        Retryable { code: &'static str },
        Exhausted,
        InterruptedByNewInput,
        Shutdown,
        HaltedUnconfirmed,
    }

    enum VersionOutcome {
        Committed,
        OldPreserved { code: &'static str },
        Exhausted,
        Shutdown,
        HaltedUnconfirmed,
        ContinueDetached,
    }

    fn safe_s4_timings(t: &S5Timings) -> S4Timings {
        t.s4.clone()
    }

    fn terminate_reason_for_not_ready(code: &str) -> TerminateReason {
        if code.starts_with("candidate_exited") {
            TerminateReason::EarlyExit
        } else if code.starts_with("rpc_") || code.starts_with("api_") || code.starts_with("listener") || code.starts_with("p0_1") || code == "live_window_not_met" || code == "readiness_timeout" {
            TerminateReason::ApiUnreadable
        } else if code.starts_with("cancelled") {
            TerminateReason::OperatorAbort
        } else {
            TerminateReason::RecoveryCleanup
        }
    }

    fn classify_reserve_reason(reason: &'static str) -> FailureClass {
        match reason {
            "ledger_fail_closed" | "binding_degraded" | "reserve_binding_degraded" | "stale_generation_handle" | "predecessor_mismatch" | "invalid_evidence" | "recovery_review_required" | "activation_binding_degraded" | "activation_outcome_unknown_cleanup_only" | "cleanup_unconfirmed" => FailureClass::Deterministic,
            _ => FailureClass::Unknown,
        }
    }

    fn classify_seal_failure(reason: &'static str) -> FailureClass {
        match reason {
            "stat_read_transport_ambiguous" | "stat_read_other_error" | "seal_in_progress" | "seal_interrupted" | "seal_persistence_indeterminate" | "ledger_rollback_failed" => FailureClass::Unknown,
            _ => FailureClass::Deterministic,
        }
    }

    fn terminal_state(kind: TerminalKind) -> (S5State, &'static str, bool) {
        match kind {
            TerminalKind::ExhaustedCandidate => (S5State::Exhausted, "candidate_attempts_exhausted_manual_required", true),
            TerminalKind::QuarantinedAfterRollback => (S5State::Manual, "failed_version_quarantined_after_rollback", true),
            TerminalKind::ExhaustedRollback => (S5State::Exhausted, "rollback_attempts_exhausted_manual_required", true),
            TerminalKind::DeterministicRollbackFailed => (S5State::Exhausted, "rollback_deterministic_failure_manual_required", true),
            TerminalKind::PermanentRejected => (S5State::Blocked, "permanent_local_reject", false),
            TerminalKind::DeterministicBlocked => (S5State::Blocked, "deterministic_seal_refusal_manual_required", true),
        }
    }

    pub(crate) struct S5Engine {
        app: Weak<App>,
        reload: Arc<ReloadExecutor>,
        input: Arc<S5Input>,
        abort: Arc<AtomicBool>,
        shutdown: watch::Receiver<bool>,
        timings: S5Timings,
        clock: Arc<dyn s4_impl::MonotonicClock+Sync>,
        jitter: Arc<dyn S5Jitter>,
        status: S5Status,
        baseline: BaselineRuntime,
        versions: HashMap<String, VersionRecord>,
        cooldown_until: Option<Duration>,
        tx: Option<S4Transaction>,
        seq: u64,
        halted_unconfirmed: bool,
        frozen: bool,
        #[cfg(any(test, feature = "test-utils"))]
        hooks: Option<Arc<S5TestHooks>>,
    }

    fn clock_arc_matches_manual(c: &Arc<dyn s4_impl::MonotonicClock>) -> Arc<dyn s4_impl::MonotonicClock> {
        c.clone()
    }

    impl S5Engine {
        pub(crate) async fn new(
            app: &Arc<App>,
            reload: Arc<ReloadExecutor>,
            input: Arc<S5Input>,
            abort: Arc<AtomicBool>,
            shutdown: watch::Receiver<bool>,
            config: S5RuntimeConfig,
            raw_file_bytes: Vec<u8>,
        ) -> Self {
            let raw_file_digest = sha256_digest(&raw_file_bytes);
            let (bytes, xray_digest) = {
                let inner = reload.inner.lock().await;
                (inner.last_good.bytes.clone(), inner.last_good.digest.clone())
            };
            let plane = app.current_plane();
            let mut rule_lists: Vec<(String, Vec<DetectRule>)> = Vec::new();
            let mut rules_fetch_failed = false;
            for c in &plane.controllers {
                if c.config.disable_get_rule {
                    continue;
                }
                match c.api.get_node_rule().await {
                    Ok(list) if !list.is_empty() => rule_lists.push((c.current_tag(), list)),
                    Ok(_) => {}
                    Err(_) => rules_fetch_failed = true,
                }
            }
            let fallback_rules = if rules_fetch_failed { Some(plane.rules.clone()) } else { None };
            let limiter = LimiterTemplate::from_controllers(&plane.controllers);
            let controllers = plane.controllers.iter().map(|c| ControllerTemplate::capture(c)).collect();
            let access_log = plane.access_log.clone();
            let baseline = BaselineRuntime { file_digest: raw_file_digest.clone(), raw_file_bytes, xray_bytes: bytes, access_log, controllers, limiter, rule_lists, fallback_rules };
            let timings = config.timings;
            let mut status = S5Status::default();
            status.applied_file_digest = Some(raw_file_digest);
            status.applied_config_digest = Some(xray_digest);
            status.generation = Some(plane.generation.clone());
            status.active_generation = Some(plane.generation.clone());
            status.applied_node_fingerprint = plane.controllers.first().map(|c| node_only_fingerprint(&c.node()));
            status.active_pid = plane.pid;
            let clock = clock_arc_matches_manual(&config.clock);
            Self {
                app: Arc::downgrade(app),
                reload,
                input,
                abort,
                shutdown,
                timings,
                clock,
                jitter: config.jitter,
                status,
                baseline,
                versions: HashMap::new(),
                cooldown_until: None,
                tx: None,
                seq: 0,
                halted_unconfirmed: false,
                frozen: false,
                #[cfg(any(test, feature = "test-utils"))]
                hooks: config.hooks,
            }
        }

        fn emit(&mut self, state: S5State, reason: &'static str) {
            let changed = self.status.state != state || self.status.reason_code != reason;
            self.status.state = state;
            self.status.reason_code = reason;
            if let Some(app) = self.app.upgrade() {
                let plane = app.current_plane();
                self.status.active_pid = plane.pid;
                self.status.active_generation = Some(plane.generation.clone());
            }
            self.input.set_status(&self.status);
            if !changed {
                return;
            }
            let warn = matches!(state, S5State::Blocked | S5State::Exhausted | S5State::Manual | S5State::UnconfirmedDegraded);
            if warn {
                tracing::warn!(
                    event = "s5_reload_state",
                    stage = "S5",
                    state = state.as_str(),
                    reason = reason,
                    candidate_digest = ?self.status.candidate_digest,
                    candidate_kind = self.status.candidate_kind,
                    applied_file_digest = ?self.status.applied_file_digest,
                    applied_config_digest = ?self.status.applied_config_digest,
                    applied_node_fingerprint = ?self.status.applied_node_fingerprint,
                    generation = ?self.status.generation,
                    candidate_pid = ?self.status.candidate_pid,
                    active_pid = ?self.status.active_pid,
                    attempts = self.status.attempts,
                    rollback_attempts = self.status.rollback_attempts,
                    max_candidate_attempts = self.status.max_candidate_attempts,
                    max_rollback_attempts = self.status.max_rollback_attempts,
                    next_retry_ms = ?self.status.next_retry_ms,
                    manual_required = self.status.manual_required,
                    unconfirmed = self.status.unconfirmed,
                    p0_2_unresolved = self.status.p0_2_unresolved,
                    last_seal_generation = ?self.status.last_seal_generation,
                    sealed_fact = self.status.sealed_fact,
                    "file reload state changed; only safe codes and SHA-256 identities are reported"
                );
            } else {
                tracing::info!(
                    event = "s5_reload_state",
                    stage = "S5",
                    state = state.as_str(),
                    reason = reason,
                    candidate_digest = ?self.status.candidate_digest,
                    candidate_kind = self.status.candidate_kind,
                    applied_file_digest = ?self.status.applied_file_digest,
                    applied_config_digest = ?self.status.applied_config_digest,
                    applied_node_fingerprint = ?self.status.applied_node_fingerprint,
                    generation = ?self.status.generation,
                    candidate_pid = ?self.status.candidate_pid,
                    active_pid = ?self.status.active_pid,
                    attempts = self.status.attempts,
                    rollback_attempts = self.status.rollback_attempts,
                    max_candidate_attempts = self.status.max_candidate_attempts,
                    max_rollback_attempts = self.status.max_rollback_attempts,
                    next_retry_ms = ?self.status.next_retry_ms,
                    manual_required = self.status.manual_required,
                    unconfirmed = self.status.unconfirmed,
                    p0_2_unresolved = self.status.p0_2_unresolved,
                    last_seal_generation = ?self.status.last_seal_generation,
                    sealed_fact = self.status.sealed_fact,
                    "file reload state changed; only safe codes and SHA-256 identities are reported"
                );
            }
        }

        fn set_candidate_status(&mut self, digest: &str) {
            self.status.candidate_digest = Some(digest.to_string());
            self.status.attempts = self.versions.get(digest).map(|v| v.attempts).unwrap_or(0);
            self.status.rollback_attempts = self.versions.get(digest).map(|v| v.rollback_attempts).unwrap_or(0);
            self.status.manual_required = false;
            self.status.next_retry_ms = None;
            self.status.candidate_pid = None;
            self.status.sealed_fact = false;
            self.status.last_seal_generation = None;
        }

        fn shutdown_requested(&self) -> bool {
            *self.shutdown.borrow()
        }

        async fn wait_until(&mut self, target: Duration) -> WaitResult {
            let mut input = self.input.subscribe();
            let mut shutdown = self.shutdown.clone();
            loop {
                if *shutdown.borrow() {
                    return WaitResult::Cancelled;
                }
                let now = self.clock.now();
                if now >= target {
                    return WaitResult::Expired;
                }
                let remaining = target.saturating_sub(now);
                let sleep: Pin<Box<dyn Future<Output = ()> + Send + '_>> = self.clock.sleep(remaining);
                tokio::pin!(sleep);
                tokio::select! {
                    _ = &mut sleep => {}
                    r = input.changed() => { if r.is_err() { return WaitResult::Input; } return WaitResult::Input; }
                    r = shutdown.changed() => { if r.is_err() || *shutdown.borrow() { return WaitResult::Cancelled; } }
                }
            }
        }

        async fn wait_for_change(&mut self) -> WaitResult {
            let mut input = self.input.subscribe();
            let mut shutdown = self.shutdown.clone();
            loop {
                if *shutdown.borrow() {
                    return WaitResult::Cancelled;
                }
                tokio::select! {
                    r = input.changed() => { if r.is_err() { return WaitResult::Input; } return WaitResult::Input; }
                    r = shutdown.changed() => { if r.is_err() || *shutdown.borrow() { return WaitResult::Cancelled; } }
                }
            }
        }

        fn backoff_upper(&self, k: u32) -> Duration {
            match k {
                0 | 1 => self.timings.backoff_upper_1,
                _ => self.timings.backoff_upper_2,
            }
        }

        fn backoff_delay(&self, k: u32) -> Duration {
            let upper = self.backoff_upper(k);
            let fraction = self.jitter.fraction().clamp(0.0, 1.0);
            let nanos = (upper.as_nanos() as f64 * fraction) as u128;
            Duration::from_nanos(nanos.min(upper.as_nanos()) as u64).min(upper)
        }

        async fn wait_backoff(&mut self, k: u32) -> WaitResult {
            let delay = self.backoff_delay(k);
            let target = self.clock.now().saturating_add(delay);
            self.status.next_retry_ms = Some(target.as_millis() as u64);
            self.input.set_status(&self.status);
            let r = self.wait_until(target).await;
            self.status.next_retry_ms = None;
            self.input.set_status(&self.status);
            r
        }

        fn note(&mut self, state: S5State, reason_code: &'static str) {
            self.emit(state, reason_code);
        }

        fn latest_desired(&self) -> Option<String> {
            if let Some(r) = self.resolve_request() {
                if self.versions.get(&r.version).and_then(|v| v.terminal).is_none() {
                    return Some(r.version);
                }
                return None;
            }
            let ts = self.input.track_snapshot();
            if ts.state == ConfigTrackerState::Applied && ts.applied_digest == self.baseline.file_digest {
                return Some(self.baseline.file_digest.clone());
            }
            None
        }

        fn apply_manual_requests(&mut self) {
            let reqs = self.input.take_manual();
            if reqs.is_empty() {
                return;
            }
            for req in reqs {
                let current = self.resolve_request();
                if let Some(current) = current.filter(|_| !self.halted_unconfirmed) {
                    let d = current.version;
                    self.versions.remove(&d);
                    self.status.manual_required = false;
                    self.status.attempts = 0;
                    self.status.rollback_attempts = 0;
                    tracing::warn!(
                        event = "s5_manual_retry_audited",
                        stage = "S5",
                        operator = %req.operator,
                        reason = %req.reason,
                        candidate_digest = %d,
                        "explicit audited human retry reset this version's automatic attempts and isolation"
                    );
                    self.set_candidate_status(&d);
                    self.status.candidate_kind = current.kind.as_str();
                    self.emit(S5State::Manual, "manual_retry_accepted");
                } else {
                    tracing::warn!(
                        event = "s5_manual_retry_refused",
                        stage = "S5",
                        operator = %req.operator,
                        reason_code = "manual_retry_not_eligible",
                        "manual retry refused while no stable legal non-quarantined Pending candidate is eligible"
                    );
                }
            }
        }

        async fn ensure_tx(&mut self) -> bool {
            if self.tx.is_some() {
                return true;
            }
            let Some(app) = self.app.upgrade() else { return false };
            let facade = app.current_plane().traffic.clone();
            let timings = safe_s4_timings(&self.timings);
            let clock: Arc<dyn s4_impl::MonotonicClock> = self.clock.clone();
            let tx = self.reload.s5_transaction(facade, timings, clock).await;
            self.tx = Some(tx);
            true
        }

        pub(crate) async fn run(mut self) {
            self.emit(S5State::Idle, "executor_started");
            loop {
                if self.shutdown_requested() {
                    break;
                }
                self.apply_manual_requests();
                if self.halted_unconfirmed {
                    if self.wait_for_change().await == WaitResult::Cancelled {
                        break;
                    }
                    continue;
                }
                let request = self.resolve_request();
                let Some(request) = request else {
                    let ts = self.input.track_snapshot();
                    match ts.state {
                        ConfigTrackerState::Stabilizing => self.note(S5State::Pending, "debouncing_stable_candidate"),
                        ConfigTrackerState::ObserveError => self.note(S5State::Pending, "file_observe_error_waiting"),
                        ConfigTrackerState::Rejected => self.note(S5State::Blocked, ts.candidate_reason.unwrap_or("local_candidate_rejected")),
                        _ => {}
                    }
                    if self.wait_for_change().await == WaitResult::Cancelled {
                        break;
                    }
                    continue;
                };
                let digest = request.version.clone();
                self.set_candidate_status(&digest);
                self.status.candidate_kind = request.kind.as_str();
                if let Some(kind) = self.versions.get(&digest).and_then(|v| v.terminal) {
                    if self.status.state == S5State::RecoveredLastGood && kind == TerminalKind::QuarantinedAfterRollback {
                        // Keep recovered-last-good visible; the same failed node/file version is
                        // quarantined and cannot automatically retake ports. A different valid
                        // fingerprint or audited manual retry starts the next transaction.
                        if self.wait_for_change().await == WaitResult::Cancelled {
                            break;
                        }
                        continue;
                    }
                    self.show_terminal(&digest, kind);
                    if self.wait_for_change().await == WaitResult::Cancelled {
                        break;
                    }
                    continue;
                }
                if let Some(until) = self.cooldown_until {
                    let now = self.clock.now();
                    if now < until {
                        self.status.next_retry_ms = Some(until.as_millis() as u64);
                        self.emit(S5State::Cooling, "success_cooldown_pending_input_preserved");
                        match self.wait_until(until).await {
                            WaitResult::Cancelled => break,
                            _ => continue,
                        }
                    }
                    self.cooldown_until = None;
                    self.status.next_retry_ms = None;
                }
                let outcome = if self.tx.is_some() {
                    // The previously serving baseline was already stopped. A new fingerprint may be
                    // tried directly; a terminal failed version was handled above.
                    match self.run_detached(digest.clone()).await {
                        VersionOutcome::Exhausted => {
                            if self.wait_for_change().await == WaitResult::Cancelled {
                                break;
                            }
                            continue;
                        }
                        VersionOutcome::Shutdown => break,
                        other => other,
                    }
                } else {
                    self.process_with_old(&digest).await
                };
                match outcome {
                    VersionOutcome::Shutdown => break,
                    VersionOutcome::HaltedUnconfirmed => {
                        if self.wait_for_change().await == WaitResult::Cancelled {
                            break;
                        }
                    }
                    VersionOutcome::OldPreserved { code } => {
                        let _safe_reason_code = code;
                    }
                    _ => {}
                }
            }
            self.final_shutdown().await;
        }
        fn show_terminal(&mut self, digest: &str, kind: TerminalKind) {
            let (state, reason, manual) = terminal_state(kind);
            self.status.candidate_digest = Some(digest.to_string());
            self.status.attempts = self.versions.get(digest).map(|v| v.attempts).unwrap_or(0);
            self.status.rollback_attempts = self.versions.get(digest).map(|v| v.rollback_attempts).unwrap_or(0);
            self.status.manual_required = manual;
            self.status.next_retry_ms = None;
            let full_reason: &'static str = match kind {
                TerminalKind::DeterministicBlocked => self.status.reason_code,
                _ => reason,
            };
            self.emit(state, full_reason);
        }

        #[cfg(any(test, feature = "test-utils"))]
        fn current_hooks(&self) -> Option<Arc<S5TestHooks>> {
            self.hooks.clone()
        }

        /// Resolve the single latest serial input for the one executor. A file change is only a
        /// candidate once S2's stable legal bytes exist. A node desire is combined with those bytes
        /// (or with the immutable applied raw file bytes when no file change is pending). Raw file
        /// writes still inside their quiet window or read errors never let an old-version node
        /// candidate commit.
        fn resolve_request(&self) -> Option<CandidateRequest> {
            let ts = self.input.track_snapshot();
            let pending_nodes = self.input.pending_nodes();
            match ts.state {
                ConfigTrackerState::Stabilizing | ConfigTrackerState::ObserveError | ConfigTrackerState::Rejected => None,
                ConfigTrackerState::Pending => {
                    let (file_digest, raw_bytes) = self.input.stable()?;
                    if pending_nodes.is_empty() {
                        if file_digest == self.baseline.file_digest {
                            return None;
                        }
                        Some(CandidateRequest {
                            version: file_digest.clone(),
                            kind: CandidateKind::File,
                            raw_file_digest: file_digest,
                            raw_file_bytes: raw_bytes,
                            node_overrides: Vec::new(),
                            combined_node_fingerprint: None,
                        })
                    } else {
                        let (combined, version) = self.input.node_request_identity(&file_digest)?;
                        Some(CandidateRequest {
                            version,
                            kind: CandidateKind::Node,
                            raw_file_digest: file_digest,
                            raw_file_bytes: raw_bytes,
                            node_overrides: pending_nodes,
                            combined_node_fingerprint: Some(combined),
                        })
                    }
                }
                ConfigTrackerState::Applied => {
                    if pending_nodes.is_empty() {
                        return None;
                    }
                    let file_digest = self.baseline.file_digest.clone();
                    let (combined, version) = self.input.node_request_identity(&file_digest)?;
                    Some(CandidateRequest {
                        version,
                        kind: CandidateKind::Node,
                        raw_file_digest: file_digest,
                        raw_file_bytes: self.baseline.raw_file_bytes.clone(),
                        node_overrides: pending_nodes,
                        combined_node_fingerprint: Some(combined),
                    })
                }
            }
        }

        async fn prepare_candidate_from_bytes(
            app: &Arc<App>,
            request: &CandidateRequest,
            seq: u64,
            baseline_for_node: Option<&BaselineRuntime>,
        ) -> PrepareResult {
            let bytes = &request.raw_file_bytes;
            let digest = request.version.clone();
            let node_mode = request.kind == CandidateKind::Node && !request.node_overrides.is_empty();
            let config_path = app.config_dir.join("config.yml");
            let text = match std::str::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => return PrepareResult::Permanent("config_not_utf8"),
            };
            let panel = match PanelConfig::from_yaml_str(text, &config_path) {
                Ok(p) => p,
                Err(ConfigError::Parse(_, _)) => return PrepareResult::Permanent("yaml_or_schema_invalid"),
                Err(ConfigError::Io(_, _)) => return PrepareResult::Permanent("config_io_invalid"),
                Err(ConfigError::Invalid(_)) => return PrepareResult::Permanent("config_invalid"),
            };
            let controllers: Vec<Arc<Controller>> = if node_mode {
                let Some(base) = baseline_for_node else { return PrepareResult::Permanent("node_baseline_unavailable") };
                let mut templates = base.controllers.clone();
                for d in &request.node_overrides {
                    let Some(t) = templates.iter_mut().find(|t| t.key == d.key) else {
                        return PrepareResult::Permanent("node_desire_unknown_controller");
                    };
                    if d.node.node_type.trim().is_empty()
                        || d.node.cypher_method.trim().is_empty()
                        || d.node.cypher_method.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return PrepareResult::Permanent("node_cipher_method_invalid");
                    }
                    t.node = d.node.clone();
                    t.tag = node_tag(&d.node, &t.config);
                    t.users = d.users.clone();
                }
                templates.iter().map(ControllerTemplate::fresh_controller).collect()
            } else {
                let mut out: Vec<Arc<Controller>> = Vec::new();
                for node_cfg in &panel.nodes {
                    let api = match build_api(&node_cfg.panel_type, node_cfg.api_config.clone()) {
                        Ok(a) => a,
                        Err(_) => return PrepareResult::Permanent("unsupported_panel_type"),
                    };
                    let ctrl = Controller::new(node_cfg.panel_type.clone(), api, node_cfg.controller_config.clone());
                    if ctrl.initialize().await.is_err() {
                        return PrepareResult::Transient("candidate_controller_init_failed");
                    }
                    out.push(ctrl);
                }
                out
            };
            let mut specs: Vec<NodeSpec> = Vec::new();
            for ctrl in &controllers {
                let node = ctrl.node();
                let cert_files = if node_needs_cert(&ctrl.config, &node) {
                    match app.cert_manager.ensure_cert(&ctrl.config.cert_config).await {
                        Ok(v) => Some(v),
                        Err(_) => return PrepareResult::Transient("candidate_certificate_prepare_failed"),
                    }
                } else {
                    None
                };
                specs.push(NodeSpec { tag: ctrl.current_tag(), node, controller: ctrl.config.clone(), cert_files });
            }
            let mut xray_config = match build_config(&panel, &specs, app.api_port, &app.access_log) {
                Ok(v) => v,
                Err(_) => return PrepareResult::Permanent("xray_config_build_rejected"),
            };
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(hooks) = app.s5_hooks.as_ref() {
                if hooks.corrupt_candidate_config.load(Ordering::SeqCst) {
                    if let Some(arr) = xray_config.get_mut("inbounds").and_then(Value::as_array_mut) {
                        for ib in arr {
                            if ib.get("tag").and_then(Value::as_str) != Some("api") {
                                ib["protocol"] = Value::String("definitely_invalid_protocol_s5_test".into());
                            }
                        }
                    }
                }
                if hooks.remove_candidate_api.load(Ordering::SeqCst) {
                    if let Some(arr) = xray_config.get_mut("inbounds").and_then(Value::as_array_mut) {
                        arr.retain(|ib| ib.get("tag").and_then(Value::as_str) != Some("api"));
                    }
                }
            }
            let mut rule_lists: Vec<(String, Vec<DetectRule>)> = if node_mode {
                baseline_for_node.map(|b| b.rule_lists.clone()).unwrap_or_default()
            } else {
                let mut lists: Vec<(String, Vec<DetectRule>)> = Vec::new();
                for ctrl in &controllers {
                    if ctrl.config.disable_get_rule {
                        continue;
                    }
                    match ctrl.api.get_node_rule().await {
                        Ok(list) if !list.is_empty() => lists.push((ctrl.current_tag(), list)),
                        Ok(_) => {}
                        Err(_) => {
                            tracing::warn!(event = "s5_rules_prepare_unavailable", stage = "S5", reason = "panel_rule_fetch_failed", "rule list could not be prepared for candidate; startup-compatible empty rules retained");
                        }
                    }
                }
                lists
            };
            let limiter = LimiterTemplate::from_controllers(&controllers);
            let mut probes = Vec::new();
            for (idx, ctrl) in controllers.iter().enumerate() {
                let mut probe = S4UserProbe::from_controller(ctrl);
                #[cfg(any(test, feature = "test-utils"))]
                if idx == 0 {
                    if let Some(hooks) = app.s5_hooks.as_ref() {
                        if let Some(tag) = hooks.unmatched_inbound_tag.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                            probe = probe.with_unmatched_inbound_tag_for_test(&tag);
                        }
                    }
                }
                let _ = idx;
                probes.push(probe);
            }
            let work_dir = app.config_dir.join(".xrayr-reload").join(format!("candidate-{}{}-{}", if node_mode { "node-" } else { "" }, std::process::id(), seq));
            if std::fs::create_dir_all(work_dir.join("runtime")).is_err() {
                return PrepareResult::Transient("candidate_staging_dir_failed");
            }
            PrepareResult::Ready(PreparedCandidate {
                digest,
                kind: request.kind,
                raw_file_digest: request.raw_file_digest.clone(),
                raw_file_bytes: request.raw_file_bytes.clone(),
                combined_node_fingerprint: request.combined_node_fingerprint.clone(),
                xray_config,
                xray_bin: app.xray_bin.clone(),
                work_dir,
                api_port: app.api_port,
                access_log: app.access_log.clone(),
                probes,
                rule_lists,
                limiter,
            })
        }

        /// One real non-destructive final read/sample of the old active generation on the already
        /// sealed maintenance gate. It uses S3's `sample` primitive directly (not the convenience
        /// `collect_and_report`, whose old-control dispatch could report before the durable seal).
        /// This trains/uses S3 policy and durably records the genuine final delta as old-generation
        /// Pending obligations/counters. Nothing is sent by the old control here: the sealed old
        /// obligations remain in the single ledger and are continued once, under their original
        /// identities, by the newly committed generation's current-control
        /// `dispatch_retired_pending` after the atomic publish.
        async fn final_sample_old(app: &Arc<App>) -> Result<(), &'static str> {
            let plane = app.current_plane();
            if plane.controllers.is_empty() {
                return Err("old_generation_has_no_controller");
            }
            for c in &plane.controllers {
                let target = target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
                let tag = c.current_tag();
                let users = c.current_users();
                let mut sampled = Vec::with_capacity(users.len());
                for user in &users {
                    let user_tag = build_user_tag(&tag, user).map_err(|_| "old_generation_has_unbound_kernel_identity")?;
                    let up_name = format!("user>>>{}>>>traffic>>>uplink", user_tag);
                    let down_name = format!("user>>>{}>>>traffic>>>downlink", user_tag);
                    let up: StatRead = plane.xray_client.read_stat(&up_name).await;
                    let down: StatRead = plane.xray_client.read_stat(&down_name).await;
                    sampled.push(SampledUser { uid: user.uid, user_tag, up, down });
                }
                let outcome = plane.traffic.sample(&target, &sampled, c.config.disable_upload_traffic);
                if outcome.ledger_error.is_some() {
                    return Err("old_final_sample_ledger_error");
                }
                if outcome.skipped.is_some() {
                    return Err("old_final_sample_skipped");
                }
            }
            Ok(())
        }

        /// One bounded continuation of retired sealed/terminated generations' pending or
        /// ResendApproved obligations through the newly current-control facade. Original record
        /// identities are used; G1's own zero baseline is never offset or credited. Local-only
        /// panels simply report skipped(local_only). No raw ids/errors are logged.
        async fn dispatch_retired_once(app: &Arc<App>, committed_digest: &str) {
            let plane = app.current_plane();
            for c in &plane.controllers {
                let target = target_key(&c.panel_type, &c.client_info.api_host, c.client_info.node_id);
                let users = c.current_users();
                let out = plane
                    .traffic
                    .dispatch_retired_pending(
                        &c.api,
                        &target,
                        &c.panel_type,
                        &users,
                        c.config.disable_upload_traffic,
                    )
                    .await;
                let outcome = if out.skipped.is_some() {
                    "skipped"
                } else if out.error.is_some() {
                    "error_retained"
                } else if !out.ambiguous_ids.is_empty() {
                    "ambiguous_quarantined"
                } else if !out.acked_ids.is_empty() {
                    "acked"
                } else if !out.attempted_ids.is_empty() {
                    "attempted"
                } else {
                    "none"
                };
                tracing::info!(
                    event = "s5_retired_pending_driven_once",
                    stage = "S5",
                    committed_digest = %committed_digest,
                    new_generation = %plane.generation,
                    outcome = outcome,
                    skipped_code = out.skipped.as_deref().unwrap_or("none"),
                    "old sealed/terminated pending obligations continued once through current-control dispatch; new generation baseline remains zero"
                );
            }
        }

        async fn charge_candidate_failure(&mut self, digest: &str, code: &'static str, class: FailureClass) -> Result<(), VersionOutcome> {
            if class == FailureClass::Deterministic {
                let rec = self.versions.entry(digest.to_string()).or_default();
                rec.terminal = Some(TerminalKind::DeterministicBlocked);
                self.status.attempts = rec.attempts;
                self.status.manual_required = true;
                self.status.next_retry_ms = None;
                self.emit(S5State::Blocked, code);
                return Err(VersionOutcome::OldPreserved { code });
            }
            let k = {
                let rec = self.versions.entry(digest.to_string()).or_default();
                rec.attempts = rec.attempts.saturating_add(1);
                rec.attempts
            };
            self.status.attempts = k;
            if k >= S5_MAX_CANDIDATE_ATTEMPTS {
                self.versions.entry(digest.to_string()).or_default().terminal = Some(TerminalKind::ExhaustedCandidate);
                self.status.manual_required = true;
                self.status.next_retry_ms = None;
                self.emit(S5State::Exhausted, code);
                return Err(VersionOutcome::Exhausted);
            }
            self.emit(S5State::BackingOff, code);
            match self.wait_backoff(k).await {
                WaitResult::Expired => Ok(()),
                WaitResult::Cancelled => Err(VersionOutcome::Shutdown),
                WaitResult::Input => {
                    if self.resolve_request().map(|r| r.version).as_deref() != Some(digest) {
                        Err(VersionOutcome::OldPreserved { code: "superseded_during_backoff" })
                    } else {
                        Ok(())
                    }
                }
            }
        }

        async fn process_with_old(&mut self, digest: &str) -> VersionOutcome {
            let d = digest.to_string();
            loop {
                if self.shutdown_requested() {
                    return VersionOutcome::Shutdown;
                }
                let Some(request) = self.resolve_request() else {
                    return VersionOutcome::OldPreserved { code: "candidate_no_longer_stable" };
                };
                if request.version != d {
                    return VersionOutcome::OldPreserved { code: "superseded_before_prepare" };
                }
                let Some(app) = self.app.upgrade() else { return VersionOutcome::Shutdown };
                self.set_candidate_status(&d);
                self.status.candidate_kind = request.kind.as_str();
                self.status.failed_version_quarantined = false;
                self.emit(S5State::Preparing, "preparing_candidate_immutably");
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                let prep = Self::prepare_candidate_from_bytes(&app, &request, seq, Some(&self.baseline)).await;
                if self.shutdown_requested() {
                    return VersionOutcome::Shutdown;
                }
                let prepared = match prep {
                    PrepareResult::Permanent(code) => {
                        self.input.mark_permanent_rejected(&d, code);
                        self.versions.entry(d.clone()).or_default().terminal = Some(TerminalKind::PermanentRejected);
                        self.status.attempts = 0;
                        self.status.manual_required = false;
                        self.emit(S5State::Blocked, code);
                        return VersionOutcome::OldPreserved { code };
                    }
                    PrepareResult::Transient(code) => {
                        if let Err(out) = self.charge_candidate_failure(&d, code, FailureClass::Transient).await {
                            return out;
                        }
                        continue;
                    }
                    PrepareResult::Ready(p) => p,
                };
                if self.resolve_request().map(|r| r.version).as_deref() != Some(d.as_str()) {
                    return VersionOutcome::OldPreserved { code: "superseded_before_stop_gate" };
                }
                let gate = app.reload_gate.write().await;
                if self.shutdown_requested() {
                    drop(gate);
                    return VersionOutcome::Shutdown;
                }
                if self.resolve_request().map(|r| r.version).as_deref() != Some(d.as_str()) {
                    drop(gate);
                    return VersionOutcome::OldPreserved { code: "superseded_at_stop_gate" };
                }
                let old_plane = app.current_plane();
                let old_probes: Vec<S4UserProbe> = old_plane.controllers.iter().map(|c| S4UserProbe::from_controller(c)).collect();
                let mut skip_sample = false;
                let mut fail_sample = false;
                #[cfg(any(test, feature = "test-utils"))]
                if let Some(hooks) = app.s5_hooks.as_ref() {
                    skip_sample = hooks.skip_old_final_sample.load(Ordering::SeqCst);
                    fail_sample = hooks.fail_old_final_sample.load(Ordering::SeqCst);
                }
                let sample_result = if fail_sample {
                    Err("old_final_sample_injected_failure")
                } else if skip_sample {
                    Ok(())
                } else {
                    Self::final_sample_old(&app).await
                };
                if sample_result.is_err() {
                    let code = sample_result.err().unwrap_or("old_final_sample_failed");
                    drop(gate);
                    if let Err(out) = self.charge_candidate_failure(&d, code, FailureClass::Unknown).await {
                        return out;
                    }
                    continue;
                }
                if !self.ensure_tx().await {
                    drop(gate);
                    return VersionOutcome::Shutdown;
                }
                let seal = match self.tx.as_ref() {
                    Some(tx) => tx.seal_current_generation(&old_probes).await,
                    None => S4SealReport::NotSealed { reason: "no_transaction" },
                };
                match seal {
                    S4SealReport::Sealed { generation, already_sealed } => {
                        self.status.last_seal_generation = Some(generation.clone());
                        self.status.sealed_fact = true;
                        self.status.generation = Some(generation.clone());
                        tracing::info!(event = "s5_old_generation_seal_fact", stage = "S5", generation = %generation, already_sealed = already_sealed, candidate_digest = %d, "old active generation has a real durable Sealed fact; stop is now permitted");
                        self.emit(S5State::Sealed, "old_generation_durably_sealed");
                        if self.shutdown_requested() {
                            self.tx = None;
                            drop(gate);
                            return VersionOutcome::Shutdown;
                        }
                        self.emit(S5State::Stopping, "stopping_sealed_old_generation");
                        let stop = match self.tx.as_mut() {
                            Some(tx) => tx.stop_current_confirmed().await,
                            None => return VersionOutcome::HaltedUnconfirmed,
                        };
                        tracing::info!(event = "s5_old_stop_report", stage = "S5", pid = ?stop.pid, confirmed = stop.confirmed, pid_exit_confirmed = stop.pid_exit_confirmed, ports_released = stop.ports_released, elapsed_ms = stop.elapsed_ms, code = stop.code, "old generation stop confirmation facts");
                        if !stop.confirmed {
                            app.s5_frozen.store(true, Ordering::SeqCst);
                            self.frozen = true;
                            self.halted_unconfirmed = true;
                            self.status.unconfirmed = true;
                            self.status.manual_required = true;
                            self.status.generation = Some(generation);
                            self.emit(S5State::UnconfirmedDegraded, stop.code);
                            self.tx = None;
                            drop(gate);
                            return VersionOutcome::HaltedUnconfirmed;
                        }
                        app.s5_frozen.store(true, Ordering::SeqCst);
                        self.frozen = true;
                        self.emit(S5State::Starting, "old_generation_stop_confirmed_starting_candidate");
                        return self.run_after_old_stopped(&app, d, Some(prepared), gate).await;
                    }
                    S4SealReport::NotSealed { reason } => {
                        self.tx = None;
                        drop(gate);
                        let class = classify_seal_failure(reason);
                        tracing::warn!(event = "s5_old_seal_not_durable", stage = "S5", outcome = "NotSealedDefinite", reason = reason, candidate_digest = %d, "old generation is not durably sealed; old process/ledger stay untouched and no stop/rollback is attempted");
                        if let Err(out) = self.charge_candidate_failure(&d, reason, class).await {
                            return out;
                        }
                        continue;
                    }
                    S4SealReport::Indeterminate { reason } => {
                        self.tx = None;
                        drop(gate);
                        tracing::warn!(event = "s5_old_seal_not_durable", stage = "S5", outcome = "IndeterminatePersistence", reason = reason, candidate_digest = %d, "old generation seal persistence is indeterminate; no stop/rollback is attempted");
                        if let Err(out) = self.charge_candidate_failure(&d, reason, FailureClass::Unknown).await {
                            return out;
                        }
                        continue;
                    }
                }
            }
        }

        async fn run_detached(&mut self, digest: String) -> VersionOutcome {
            let Some(app) = self.app.upgrade() else { return VersionOutcome::Shutdown };
            let gate = app.reload_gate.write().await;
            if self.shutdown_requested() {
                drop(gate);
                return VersionOutcome::Shutdown;
            }
            self.run_after_old_stopped(&app, digest, None, gate).await
        }

        async fn close_candidate(tx: &mut S4Transaction, probes: &[S4UserProbe], reason: TerminateReason, digest: &str) -> S4CleanupReport {
            let cleanup = tx.cleanup_failed(probes, reason).await;
            let seal_code = match &cleanup.final_seal {
                Some(S4SealReport::Sealed { .. }) => "sealed",
                Some(S4SealReport::NotSealed { .. }) => "not_sealed",
                Some(S4SealReport::Indeterminate { .. }) => "seal_indeterminate",
                None => "final_seal_not_attempted",
            };
            let termination_code = cleanup.termination.as_ref().map(|t| match t {
                crate::service::traffic::TerminateOutcome::TerminatedUnsealed { .. } => "terminated_unsealed_risk_possible",
                crate::service::traffic::TerminateOutcome::AlreadyApplied { .. } => "already_terminated_risk_possible",
                crate::service::traffic::TerminateOutcome::Rejected { .. } => "termination_rejected",
                crate::service::traffic::TerminateOutcome::IndeterminatePersistence { .. } => "termination_persistence_indeterminate",
            }).unwrap_or("no_termination_frame");
            tracing::warn!(
                event = "s5_candidate_cleanup_report",
                stage = "S5",
                candidate_digest = %digest,
                generation = %cleanup.generation,
                candidate_pid = ?cleanup.candidate_pid,
                pid_exit_confirmed = cleanup.pid_exit_confirmed,
                ports_released = cleanup.ports_released,
                cleanup_confirmed = cleanup.cleanup_confirmed,
                final_seal = seal_code,
                termination = termination_code,
                p0_2_closed = cleanup.p0_2_closed,
                code = cleanup.code,
                "failure closure facts for a real candidate; never reports an unsealed generation as sealed"
            );
            cleanup
        }

        fn finish_unconfirmed_cleanup(&mut self, app: &Arc<App>, cleanup: &S4CleanupReport, default_state: S5State) -> CandidateOutcome {
            self.status.unconfirmed = true;
            self.status.manual_required = true;
            self.status.p0_2_unresolved = !cleanup.p0_2_closed;
            if matches!(cleanup.final_seal, Some(S4SealReport::Sealed { .. })) {
                self.status.sealed_fact = true;
                self.status.last_seal_generation = Some(cleanup.generation.clone());
            }
            if cleanup.pid_exit_confirmed {
                // The owned child is confirmed reaped; only foreign occupants/P0-2 records remain.
                self.tx = None;
            }
            self.halted_unconfirmed = true;
            app.s5_frozen.store(true, Ordering::SeqCst);
            self.frozen = true;
            self.emit(default_state, cleanup.code);
            CandidateOutcome::HaltedUnconfirmed
        }

        async fn candidate_attempt(&mut self, app: &Arc<App>, digest: &str, prepared: PreparedCandidate) -> CandidateOutcome {
            let PreparedCandidate { digest: _pd, kind, raw_file_digest, raw_file_bytes, combined_node_fingerprint: _combined_node_fingerprint, xray_config, xray_bin, work_dir, api_port, access_log, mut probes, rule_lists, limiter } = prepared;
            let mut spec = S4CandidateSpec {
                xray_bin,
                work_dir,
                api_port,
                access_log,
                config: xray_config,
                expected_tcp_ports: Vec::new(),
            };
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(hooks) = self.current_hooks() {
                let extra = hooks.extra_expected_port.load(Ordering::SeqCst);
                if extra != 0 && !spec.expected_tcp_ports.contains(&extra) {
                    spec.expected_tcp_ports.push(extra);
                }
            }
            let cancel = self.abort.clone();
            if let Some(tx) = self.tx.as_mut() {
                tx.set_cancel_flag(cancel);
            }
            let reserve = match self.tx.as_mut() {
                Some(tx) => tx.reserve_next_generation().await,
                None => return CandidateOutcome::RollbackRequired { code: "no_transaction_for_reserve" },
            };
            let generation = match reserve {
                S4ReserveReport::Reserved { generation } => generation,
                S4ReserveReport::Rejected { reason } => {
                    tracing::warn!(event = "s5_candidate_reserve_rejected", stage = "S5", candidate_digest = %digest, reason = reason, "S3 refused a new generation reservation; no process was spawned");
                    return CandidateOutcome::FailedClosed { code: reason };
                }
                S4ReserveReport::Indeterminate { reason: _, attempted_generation, rollback_succeeded } => {
                    tracing::warn!(event = "s5_candidate_reserve_indeterminate", stage = "S5", candidate_digest = %digest, attempted_generation = %attempted_generation, rollback_succeeded = rollback_succeeded, reason = "reserve_persistence_indeterminate", "S3 reservation persistence is indeterminate; no process is spawned");
                    return CandidateOutcome::FailedClosed { code: "reserve_persistence_indeterminate" };
                }
            };
            self.status.generation = Some(generation.clone());
            tracing::info!(event = "s5_candidate_generation_reserved", stage = "S5", candidate_digest = %digest, generation = %generation, "fresh random S3 generation reserved for the official candidate");
            if self.shutdown_requested() {
                let cleanup = match self.tx.as_mut() {
                    Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::SpawnFailed, digest).await,
                    None => return CandidateOutcome::ShutdownClosed,
                };
                if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                    return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                }
                return CandidateOutcome::ShutdownClosed;
            }
            self.emit(S5State::Starting, "spawning_official_candidate_in_isolated_staging");
            let spawn = match self.tx.as_mut() {
                Some(tx) => tx.spawn_with_token(spec).await,
                None => return CandidateOutcome::RollbackRequired { code: "no_transaction_for_spawn" },
            };
            match spawn {
                S4SpawnReport::Spawned { pid, generation: gen2, candidate_kind } => {
                    self.status.candidate_pid = Some(pid);
                    self.status.generation = Some(gen2.clone());
                    tracing::info!(event = "s5_candidate_spawned", stage = "S5", candidate_digest = %digest, generation = %gen2, pid = pid, candidate_kind = candidate_kind, "official candidate process spawned under reserved generation");
                }
                S4SpawnReport::Failed { .. } | S4SpawnReport::RefusedNoToken | S4SpawnReport::RefusedUnsafeLayout => {
                    let code: &'static str = match &spawn {
                        S4SpawnReport::Failed { code } => code,
                        S4SpawnReport::RefusedNoToken => "refused_no_reserved_token",
                        S4SpawnReport::RefusedUnsafeLayout => "refused_unsafe_layout",
                        _ => "spawn_failed",
                    };
                    let cleanup = match self.tx.as_mut() {
                        Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::SpawnFailed, digest).await,
                        None => return CandidateOutcome::RollbackRequired { code },
                    };
                    if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                        return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                    }
                    if self.shutdown_requested() {
                        return CandidateOutcome::ShutdownClosed;
                    }
                    return CandidateOutcome::FailedClosed { code };
                }
            }
            if self.shutdown_requested() {
                let cleanup = match self.tx.as_mut() {
                    Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, digest).await,
                    None => return CandidateOutcome::ShutdownClosed,
                };
                if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                    return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                }
                return CandidateOutcome::ShutdownClosed;
            }
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(hooks) = self.current_hooks() {
                if hooks.simulate_activation_uncertain.load(Ordering::SeqCst) {
                    if let Some(tx) = self.tx.as_mut() {
                        let _ = tx.simulate_activation_outcome_uncertain_for_test();
                    }
                }
            }
            self.emit(S5State::Binding, "waiting_for_candidate_api_readability_before_s3_activation");
            let activate = match self.tx.as_mut() {
                Some(tx) => tx.activate_if_readable().await,
                None => return CandidateOutcome::RollbackRequired { code: "no_transaction_for_activation" },
            };
            match activate {
                S4ActivateReport::Activated { generation: gen3, pid } => {
                    self.status.candidate_pid = Some(pid);
                    self.status.generation = Some(gen3.clone());
                    tracing::info!(event = "s5_candidate_activated", stage = "S5", candidate_digest = %digest, generation = %gen3, pid = pid, "real candidate PID and readable API bound by S3; new generation is Activated, not yet published");
                }
                other => {
                    let code: &'static str = match &other {
                        S4ActivateReport::Rejected { reason } => reason,
                        S4ActivateReport::Indeterminate { .. } => "activation_persistence_indeterminate",
                        S4ActivateReport::NotReadable { code } => code,
                        S4ActivateReport::Activated { .. } => "unreachable",
                    };
                    let tr = match &other {
                        S4ActivateReport::NotReadable { code } if code.starts_with("cancelled") => TerminateReason::OperatorAbort,
                        S4ActivateReport::NotReadable { code } if *code == "candidate_exited_before_api" => TerminateReason::EarlyExit,
                        _ => TerminateReason::ApiUnreadable,
                    };
                    let cleanup = match self.tx.as_mut() {
                        Some(tx) => Self::close_candidate(tx, &probes, tr, digest).await,
                        None => return CandidateOutcome::RollbackRequired { code },
                    };
                    if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                        return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                    }
                    if self.shutdown_requested() {
                        return CandidateOutcome::ShutdownClosed;
                    }
                    return CandidateOutcome::FailedClosed { code };
                }
            }
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(hooks) = self.current_hooks() {
                if hooks.kill_candidate_on_activation.load(Ordering::SeqCst) {
                    if let Some(pid) = self.status.candidate_pid {
                        // Deliberately real OS termination of the labelled official candidate in the
                        // live window; this branch exists only in test/test-utils builds.
                        let _ = std::process::Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/F"])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                }
            }
            self.emit(S5State::Binding, "confirming_pid_liveness_ownership_rpc_and_p0_1_users");
            let ready = match self.tx.as_mut() {
                Some(tx) => tx.confirm_users_and_readiness(&mut probes).await,
                None => return CandidateOutcome::RollbackRequired { code: "no_transaction_for_readiness" },
            };
            match ready {
                S4ReadyReport::Ready { generation: gens, pid, stable_ms, users, tcp_rpc_valid } => {
                    let desired_sum: u32 = users.iter().map(|u| u.desired).sum();
                    let applied_sum: u32 = users.iter().map(|u| u.applied).sum();
                    let pending_sum: u32 = users.iter().map(|u| u.pending).sum();
                    tracing::info!(event = "s5_candidate_ready", stage = "S5", candidate_digest = %digest, generation = %gens, pid = pid, stable_ms = stable_ms, desired = desired_sum, applied = applied_sum, pending = pending_sum, tcp_rpc_valid = tcp_rpc_valid, "narrow control-plane readiness confirmed by real PID/liveness, exclusive listener ownership, version-valid RPC and converged P0-1");
                    self.status.candidate_pid = Some(pid);
                    self.emit(S5State::Ready, "candidate_narrow_ready_checking_linearization");
                    if self.shutdown_requested() {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, digest).await,
                            None => return CandidateOutcome::ShutdownClosed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                        }
                        return CandidateOutcome::ShutdownClosed;
                    }
                    if self.input.superseded() {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, digest).await,
                            None => return CandidateOutcome::RollbackRequired { code: "superseded_no_transaction" },
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                        }
                        return CandidateOutcome::SupersededClosed;
                    }
                    let recheck = match self.tx.as_mut() {
                        Some(tx) => tx.recheck_ready_for_commit(&probes).await,
                        None => Err("no_transaction_for_recheck"),
                    };
                    if let Err(code) = recheck {
                        let superseded = self.input.superseded() || code == "cancelled";
                        let tr = if superseded && !self.shutdown_requested() { TerminateReason::OperatorAbort } else { terminate_reason_for_not_ready(code) };
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, tr, digest).await,
                            None => return CandidateOutcome::RollbackRequired { code },
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                        }
                        if self.shutdown_requested() {
                            return CandidateOutcome::ShutdownClosed;
                        }
                        if self.input.superseded() {
                            return CandidateOutcome::SupersededClosed;
                        }
                        return CandidateOutcome::FailedClosed { code };
                    }
                    // Linearization point: at this instant the stable latest content must still be
                    // exactly the bytes this candidate ran. Inputs arriving after this check are
                    // queued for the next transaction and never retroactively invalidate commit.
                    let still_latest = self.resolve_request().map(|r| r.version).as_deref() == Some(digest) && !self.input.superseded();
                    if !still_latest && !self.shutdown_requested() {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, digest).await,
                            None => return CandidateOutcome::RollbackRequired { code: "superseded_at_linearization" },
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                        }
                        return CandidateOutcome::SupersededClosed;
                    }
                    if self.shutdown_requested() {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, digest).await,
                            None => return CandidateOutcome::ShutdownClosed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                        }
                        return CandidateOutcome::ShutdownClosed;
                    }
                    let (facade, client, tx_generation) = match self.tx.as_ref() {
                        Some(tx) => match (tx.active_facade(), tx.active_client()) {
                            (Some(f), Some(c)) => (f, c, tx.current_generation().to_string()),
                            _ => return CandidateOutcome::FailedClosed { code: "active_handles_unavailable_before_adopt" },
                        },
                        None => return CandidateOutcome::RollbackRequired { code: "no_transaction_for_adopt" },
                    };
                    if tx_generation != gens {
                        return CandidateOutcome::FailedClosed { code: "generation_changed_before_adopt" };
                    }
                    let adopted = match self.tx.as_mut() {
                        Some(tx) => tx.adopt_committed_into_owner().await,
                        None => Err("no_transaction_for_adopt"),
                    };
                    let adopted = match adopted {
                        Ok(a) => a,
                        Err(code) => return CandidateOutcome::FailedClosed { code },
                    };
                    let controllers: Vec<Arc<Controller>> = probes.iter().map(S4UserProbe::controller_arc).collect();
                    let templates: Vec<ControllerTemplate> = controllers.iter().map(|c| ControllerTemplate::capture(c)).collect();
                    let controller_views = templates
                        .iter()
                        .map(|t| EffectiveControllerView { node: t.node.clone(), tag: t.tag.clone(), users: t.users.clone() })
                        .collect();
                    let rules = build_rules(&rule_lists);
                    let limiter_arc = limiter.build();
                    let plane = ActivePlane {
                        generation: adopted.generation.clone(),
                        traffic: facade,
                        xray_client: client,
                        pid: Some(adopted.pid),
                        api_port: app.api_port,
                        access_log: app.access_log.clone(),
                        applied_digest: adopted.digest.clone(),
                        controllers,
                        controller_views,
                        rules,
                        limiter: limiter_arc,
                    };
                    app.publish_active_plane(plane);
                    app.s5_frozen.store(false, Ordering::SeqCst);
                    self.frozen = false;
                    self.input.mark_applied(&raw_file_digest);
                    self.input.mark_node_committed(&templates);
                    let effective_node_fp = templates.first().map(|t| node_only_fingerprint(&t.node));
                    self.baseline = BaselineRuntime {
                        file_digest: raw_file_digest.clone(),
                        raw_file_bytes,
                        xray_bytes: adopted.bytes,
                        access_log: app.access_log.clone(),
                        controllers: templates,
                        limiter,
                        rule_lists,
                        fallback_rules: None,
                    };
                    self.versions.clear();
                    self.cooldown_until = Some(self.clock.now().saturating_add(self.timings.cooldown));
                    self.status.applied_file_digest = Some(raw_file_digest.clone());
                    self.status.applied_config_digest = Some(adopted.digest.clone());
                    self.status.applied_node_fingerprint = effective_node_fp;
                    self.status.generation = Some(adopted.generation.clone());
                    self.status.candidate_pid = Some(adopted.pid);
                    self.status.attempts = 0;
                    self.status.rollback_attempts = 0;
                    self.status.manual_required = false;
                    self.status.next_retry_ms = None;
                    self.emit(S5State::Committed, "new_active_plane_atomically_committed");
                    tracing::info!(event = "s5_reload_committed", stage = "S5", intent = kind.as_str(), committed_version = %digest, committed_file_digest = %raw_file_digest, committed_config_digest = %adopted.digest, generation = %adopted.generation, pid = adopted.pid, "S5 linearization complete: new ActivePlane published; cooldown starts without consuming later inputs");
                    if kind == CandidateKind::Node {
                        tracing::info!(event = "s6_node_committed", stage = "S6", intent = "node", committed_version = %digest, generation = %adopted.generation, pid = adopted.pid, "validated node expectation committed atomically with new effective node/tag/users/rules/limiter");
                    }
                    // Linearization is complete and visible above. Continue the retired sealed
                    // obligations once through the new current-control facade; this never affects
                    // the already committed generation's zero baseline or its commit fact.
                    Self::dispatch_retired_once(app, &raw_file_digest).await;
                    self.tx = None;
                    return CandidateOutcome::Committed;
                }
                S4ReadyReport::NotReady { code, users: _ } => {
                    let superseded = self.input.superseded() || code == "cancelled";
                    let tr = if superseded && !self.shutdown_requested() { TerminateReason::OperatorAbort } else { terminate_reason_for_not_ready(code) };
                    let cleanup = match self.tx.as_mut() {
                        Some(tx) => Self::close_candidate(tx, &probes, tr, digest).await,
                        None => return CandidateOutcome::RollbackRequired { code },
                    };
                    if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                        return self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                    }
                    if self.shutdown_requested() {
                        return CandidateOutcome::ShutdownClosed;
                    }
                    if self.input.superseded() {
                        return CandidateOutcome::SupersededClosed;
                    }
                    return CandidateOutcome::FailedClosed { code };
                }
            }
        }

        async fn run_after_old_stopped(
            &mut self,
            app: &Arc<App>,
            mut current_digest: String,
            mut prepared: Option<PreparedCandidate>,
            _gate: RwLockWriteGuard<'_, ()>,
        ) -> VersionOutcome {
            loop {
                if self.shutdown_requested() {
                    return VersionOutcome::Shutdown;
                }
                let desired = self.latest_desired();
                if desired.as_deref() != Some(current_digest.as_str()) {
                    // No process was started from the replaced preparation; dropping prepared
                    // controllers/values touches neither ports nor the ledger.
                    prepared = None;
                    match desired {
                        Some(next) => {
                            current_digest = next;
                            self.set_candidate_status(&current_digest);
                            if current_digest == self.baseline.file_digest {
                                self.input.set_inflight(None);
                                self.input.reset_abort_if_running(&self.shutdown);
                                return match self.run_rollback(app, &current_digest).await {
                                    RollbackOutcome::Recovered => VersionOutcome::Committed,
                                    RollbackOutcome::Retryable { .. } | RollbackOutcome::InterruptedByNewInput => VersionOutcome::ContinueDetached,
                                    RollbackOutcome::Exhausted => VersionOutcome::Exhausted,
                                    RollbackOutcome::Shutdown => VersionOutcome::Shutdown,
                                    RollbackOutcome::HaltedUnconfirmed => VersionOutcome::HaltedUnconfirmed,
                                };
                            }
                        }
                        None => {
                            let ts = self.input.track_snapshot();
                            if ts.state == ConfigTrackerState::Stabilizing {
                                self.note(S5State::Pending, "old_stopped_waiting_latest_stable_input");
                            } else if ts.state == ConfigTrackerState::ObserveError {
                                self.note(S5State::Pending, "old_stopped_file_observe_error_waiting");
                            }
                            if self.wait_for_change().await == WaitResult::Cancelled {
                                return VersionOutcome::Shutdown;
                            }
                            continue;
                        }
                    }
                }
                if current_digest == self.baseline.file_digest {
                    self.input.set_inflight(None);
                    self.input.reset_abort_if_running(&self.shutdown);
                    return match self.run_rollback(app, &current_digest).await {
                        RollbackOutcome::Recovered => VersionOutcome::Committed,
                        RollbackOutcome::Retryable { .. } | RollbackOutcome::InterruptedByNewInput => VersionOutcome::ContinueDetached,
                        RollbackOutcome::Exhausted => VersionOutcome::Exhausted,
                        RollbackOutcome::Shutdown => VersionOutcome::Shutdown,
                        RollbackOutcome::HaltedUnconfirmed => VersionOutcome::HaltedUnconfirmed,
                    };
                }
                if prepared.is_none() {
                    let Some(request) = self.resolve_request() else {
                        if self.wait_for_change().await == WaitResult::Cancelled {
                            return VersionOutcome::Shutdown;
                        }
                        continue;
                    };
                    if request.version != current_digest {
                        continue;
                    }
                    self.status.candidate_digest = Some(current_digest.clone());
                    self.status.candidate_kind = request.kind.as_str();
                    self.status.failed_version_quarantined = false;
                    self.emit(S5State::Preparing, "preparing_latest_candidate_after_old_stopped");
                    let seq = self.seq;
                    self.seq = self.seq.wrapping_add(1);
                    let prep = Self::prepare_candidate_from_bytes(app, &request, seq, Some(&self.baseline)).await;
                    if self.shutdown_requested() {
                        return VersionOutcome::Shutdown;
                    }
                    match prep {
                        PrepareResult::Ready(p) => prepared = Some(p),
                        PrepareResult::Permanent(code) => {
                            self.input.mark_permanent_rejected(&current_digest, code);
                            self.versions.entry(current_digest.clone()).or_default().terminal = Some(TerminalKind::PermanentRejected);
                            self.status.attempts = 0;
                            self.emit(S5State::Blocked, code);
                            self.input.set_inflight(None);
                            self.input.reset_abort_if_running(&self.shutdown);
                            return match self.run_rollback(app, &current_digest).await {
                                RollbackOutcome::Recovered => VersionOutcome::Committed,
                                RollbackOutcome::Retryable { .. } | RollbackOutcome::InterruptedByNewInput => VersionOutcome::ContinueDetached,
                                RollbackOutcome::Exhausted => VersionOutcome::Exhausted,
                                RollbackOutcome::Shutdown => VersionOutcome::Shutdown,
                                RollbackOutcome::HaltedUnconfirmed => VersionOutcome::HaltedUnconfirmed,
                            };
                        }
                        PrepareResult::Transient(code) => {
                            tracing::warn!(event = "s5_candidate_prepare_failed_after_old_stopped", stage = "S5", candidate_digest = %current_digest, reason = code, "latest candidate could not be prepared after old stop; initial candidate is not retried post-stop, rollback follows");
                            self.versions.entry(current_digest.clone()).or_default().attempts = 1;
                            return match self.run_rollback(app, &current_digest).await {
                                RollbackOutcome::Recovered => VersionOutcome::Committed,
                                RollbackOutcome::Retryable { .. } | RollbackOutcome::InterruptedByNewInput => VersionOutcome::ContinueDetached,
                                RollbackOutcome::Exhausted => VersionOutcome::Exhausted,
                                RollbackOutcome::Shutdown => VersionOutcome::Shutdown,
                                RollbackOutcome::HaltedUnconfirmed => VersionOutcome::HaltedUnconfirmed,
                            };
                        }
                    }
                }
                let prep = match prepared.take() {
                    Some(p) => p,
                    None => continue,
                };
                match prep.kind {
                    CandidateKind::File => self.input.set_inflight(Some(current_digest.clone())),
                    CandidateKind::Node => self.input.set_inflight_node(Some((current_digest.clone(), prep.raw_file_digest.clone()))),
                }
                if self.shutdown_requested() {
                    self.abort.store(true, Ordering::SeqCst);
                    self.input.set_inflight(None);
                    return VersionOutcome::Shutdown;
                }
                let outcome = self.candidate_attempt(app, &current_digest, prep).await;
                self.input.set_inflight(None);
                match outcome {
                    CandidateOutcome::Committed => return VersionOutcome::Committed,
                    CandidateOutcome::SupersededClosed => {
                        self.status.candidate_pid = None;
                        self.note(S5State::Pending, "superseded_candidate_safely_closed_processing_latest");
                        continue;
                    }
                    CandidateOutcome::ShutdownClosed => return VersionOutcome::Shutdown,
                    CandidateOutcome::HaltedUnconfirmed => return VersionOutcome::HaltedUnconfirmed,
                    CandidateOutcome::FailedClosed { code } => {
                        self.status.rollback_attempts = 0;
                        self.input.reset_abort_if_running(&self.shutdown);
                        match self.run_rollback(app, &current_digest).await {
                            RollbackOutcome::Recovered => return VersionOutcome::Committed,
                            RollbackOutcome::Retryable { code: rc } => {
                                let _ = (code, rc);
                                return VersionOutcome::ContinueDetached;
                            }
                            RollbackOutcome::InterruptedByNewInput => {
                                self.note(S5State::Pending, "new_input_interrupts_rollback_backoff");
                                prepared = None;
                                if self.latest_desired().is_none() {
                                    if self.wait_for_change().await == WaitResult::Cancelled {
                                        return VersionOutcome::Shutdown;
                                    }
                                }
                                continue;
                            }
                            RollbackOutcome::Exhausted => return VersionOutcome::Exhausted,
                            RollbackOutcome::Shutdown => return VersionOutcome::Shutdown,
                            RollbackOutcome::HaltedUnconfirmed => return VersionOutcome::HaltedUnconfirmed,
                        }
                    }
                    CandidateOutcome::RollbackRequired { code } => {
                        tracing::warn!(event = "s5_candidate_failure_requires_rollback", stage = "S5", candidate_digest = %current_digest, reason = code, "candidate could not proceed; rollback to immutable last-good is required");
                        self.status.rollback_attempts = 0;
                        self.input.reset_abort_if_running(&self.shutdown);
                        match self.run_rollback(app, &current_digest).await {
                            RollbackOutcome::Recovered => return VersionOutcome::Committed,
                            RollbackOutcome::Retryable { .. } | RollbackOutcome::InterruptedByNewInput => {
                                prepared = None;
                                continue;
                            }
                            RollbackOutcome::Exhausted => return VersionOutcome::Exhausted,
                            RollbackOutcome::Shutdown => return VersionOutcome::Shutdown,
                            RollbackOutcome::HaltedUnconfirmed => return VersionOutcome::HaltedUnconfirmed,
                        }
                    }
                }
            }
        }

        async fn rollback_failed(
            &mut self,
            _app: &Arc<App>,
            failed_digest: &str,
            used: u32,
            class: FailureClass,
            code: &'static str,
        ) -> RollbackOutcome {
            self.status.rollback_attempts = used;
            if class == FailureClass::Deterministic {
                self.versions.entry(failed_digest.to_string()).or_default().terminal = Some(TerminalKind::DeterministicRollbackFailed);
                self.status.manual_required = true;
                self.status.next_retry_ms = None;
                self.emit(S5State::Exhausted, code);
                tracing::warn!(event = "s5_rollback_stopped_deterministic", stage = "S5", failed_digest = %failed_digest, rollback_attempts = used, reason = code, "deterministic rollback failure; no hot retry loop, manual intervention required");
                return RollbackOutcome::Exhausted;
            }
            if used >= S5_MAX_ROLLBACK_ATTEMPTS {
                self.versions.entry(failed_digest.to_string()).or_default().terminal = Some(TerminalKind::ExhaustedRollback);
                self.status.manual_required = true;
                self.status.next_retry_ms = None;
                self.emit(S5State::Exhausted, code);
                tracing::warn!(event = "s5_rollback_exhausted", stage = "S5", failed_digest = %failed_digest, rollback_attempts = used, max_rollback_attempts = S5_MAX_ROLLBACK_ATTEMPTS, reason = code, "all independent rollback attempts failed transiently/unknown; automatic attempts stop and manual intervention is visible");
                return RollbackOutcome::Exhausted;
            }
            self.emit(S5State::BackingOff, code);
            match self.wait_backoff(used).await {
                WaitResult::Expired => {
                    if self.shutdown_requested() {
                        RollbackOutcome::Shutdown
                    } else if self.resolve_request().map(|r| r.version).as_deref() != Some(failed_digest) {
                        self.versions.entry(failed_digest.to_string()).or_default().terminal = Some(TerminalKind::QuarantinedAfterRollback);
                        RollbackOutcome::InterruptedByNewInput
                    } else {
                        RollbackOutcome::Retryable { code }
                    }
                }
                WaitResult::Cancelled => RollbackOutcome::Shutdown,
                WaitResult::Input => {
                    if self.shutdown_requested() {
                        RollbackOutcome::Shutdown
                    } else if self.resolve_request().map(|r| r.version).as_deref() != Some(failed_digest) {
                        self.versions.entry(failed_digest.to_string()).or_default().terminal = Some(TerminalKind::QuarantinedAfterRollback);
                        RollbackOutcome::InterruptedByNewInput
                    } else {
                        // Same-content samples do not cancel the remaining backoff.
                        if matches!(self.wait_backoff(used).await, WaitResult::Cancelled) {
                            RollbackOutcome::Shutdown
                        } else {
                            RollbackOutcome::Retryable { code }
                        }
                    }
                }
            }
        }

        async fn run_rollback(&mut self, app: &Arc<App>, failed_digest: &str) -> RollbackOutcome {
            let baseline = self.baseline.clone();
            let failed = failed_digest.to_string();
            loop {
                if self.shutdown_requested() {
                    return RollbackOutcome::Shutdown;
                }
                let used = {
                    let rec = self.versions.entry(failed.clone()).or_default();
                    rec.rollback_attempts = rec.rollback_attempts.saturating_add(1);
                    rec.rollback_attempts
                };
                self.status.rollback_attempts = used;
                self.emit(S5State::Rollback, "starting_independent_last_good_generation");
                if let Some(tx) = self.tx.as_mut() {
                    tx.set_ready_budget(self.timings.t_rollback);
                    tx.set_cancel_flag(self.abort.clone());
                }
                let reserve = match self.tx.as_mut() {
                    Some(tx) => tx.reserve_next_generation().await,
                    None => return RollbackOutcome::HaltedUnconfirmed,
                };
                let generation = match reserve {
                    S4ReserveReport::Reserved { generation } => generation,
                    S4ReserveReport::Rejected { reason } => {
                        let class = classify_reserve_reason(reason);
                        match self.rollback_failed(app, &failed, used, class, reason).await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                    S4ReserveReport::Indeterminate { attempted_generation, rollback_succeeded, .. } => {
                        tracing::warn!(event = "s5_rollback_reserve_indeterminate", stage = "S5", failed_digest = %failed, attempted_generation = %attempted_generation, rollback_succeeded = rollback_succeeded, rollback_attempts = used, reason = "rollback_reserve_persistence_indeterminate", "rollback reservation persistence indeterminate");
                        match self.rollback_failed(app, &failed, used, FailureClass::Unknown, "rollback_reserve_persistence_indeterminate").await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                };
                self.status.generation = Some(generation.clone());
                self.status.candidate_pid = None;
                tracing::info!(event = "s5_rollback_generation_reserved", stage = "S5", failed_digest = %failed, generation = %generation, rollback_attempts = used, "fresh independent random S3 generation reserved for rollback attempt");
                let mut probes = baseline.probes();
                if self.shutdown_requested() {
                    let cleanup = match self.tx.as_mut() {
                        Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::SpawnFailed, &failed).await,
                        None => return RollbackOutcome::Shutdown,
                    };
                    if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                        let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                    }
                    return RollbackOutcome::Shutdown;
                }
                let config: Value = serde_json::from_slice(&baseline.xray_bytes).unwrap_or(Value::Null);
                // P1-12: rollback reuses the immutable last-good Xray config bytes rather than
                // rebuilding them. If that recorded effective config explicitly disabled the
                // official access log, surface the same fixed degradation WARN for every rollback
                // attempt instead of letting the recovered generation silently lose access-driven
                // device limits, online stats/reports and audit rules.
                if let Some(level) = config.pointer("/log/loglevel").and_then(Value::as_str) {
                    crate::config::warn_if_access_log_disabled(level, "s5_rollback_last_good");
                }
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                let work_dir = app.config_dir.join(".xrayr-reload").join(format!("rollback-{}-{}", std::process::id(), seq));
                if std::fs::create_dir_all(work_dir.join("runtime")).is_err() {
                    match self.rollback_failed(app, &failed, used, FailureClass::Unknown, "rollback_staging_dir_failed").await {
                        RollbackOutcome::Retryable { .. } => continue,
                        other => return other,
                    }
                }
                let mut spec = S4CandidateSpec {
                    xray_bin: app.xray_bin.clone(),
                    work_dir,
                    api_port: app.api_port,
                    access_log: baseline.access_log.clone(),
                    config,
                    expected_tcp_ports: Vec::new(),
                };
                #[cfg(any(test, feature = "test-utils"))]
                if let Some(hooks) = self.current_hooks() {
                    let remaining = hooks.corrupt_rollback_remaining.load(Ordering::SeqCst);
                    if remaining > 0 {
                        let _ = hooks.corrupt_rollback_remaining.compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst);
                        if let Some(arr) = spec.config.get_mut("inbounds").and_then(Value::as_array_mut) {
                            for ib in arr {
                                if ib.get("tag").and_then(Value::as_str) != Some("api") {
                                    ib["protocol"] = Value::String("definitely_invalid_protocol_s5_rollback_test".into());
                                }
                            }
                        }
                    }
                }
                self.emit(S5State::Rollback, "rollback_spawning_official_last_good_instance");
                let spawn = match self.tx.as_mut() {
                    Some(tx) => tx.spawn_with_token(spec).await,
                    None => return RollbackOutcome::HaltedUnconfirmed,
                };
                match spawn {
                    S4SpawnReport::Spawned { pid, generation: gen2, candidate_kind } => {
                        self.status.candidate_pid = Some(pid);
                        self.status.generation = Some(gen2.clone());
                        tracing::info!(event = "s5_rollback_spawned", stage = "S5", failed_digest = %failed, generation = %gen2, pid = pid, candidate_kind = candidate_kind, rollback_attempts = used, "rollback official instance spawned from immutable last-good bytes under a distinct generation");
                    }
                    S4SpawnReport::Failed { code } => {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::SpawnFailed, &failed).await,
                            None => return RollbackOutcome::HaltedUnconfirmed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                            return RollbackOutcome::HaltedUnconfirmed;
                        }
                        if self.shutdown_requested() {
                            return RollbackOutcome::Shutdown;
                        }
                        match self.rollback_failed(app, &failed, used, FailureClass::Unknown, code).await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                    _ => {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::SpawnFailed, &failed).await,
                            None => return RollbackOutcome::HaltedUnconfirmed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                            return RollbackOutcome::HaltedUnconfirmed;
                        }
                        match self.rollback_failed(app, &failed, used, FailureClass::Unknown, "rollback_spawn_refused").await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                }
                if self.shutdown_requested() {
                    let cleanup = match self.tx.as_mut() {
                        Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, &failed).await,
                        None => return RollbackOutcome::Shutdown,
                    };
                    if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                        let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                    }
                    return RollbackOutcome::Shutdown;
                }
                self.emit(S5State::Rollback, "rollback_waiting_api_readability_before_activation");
                let activate = match self.tx.as_mut() {
                    Some(tx) => tx.activate_if_readable().await,
                    None => return RollbackOutcome::HaltedUnconfirmed,
                };
                let activated = match activate {
                    S4ActivateReport::Activated { generation: gen3, pid } => {
                        self.status.candidate_pid = Some(pid);
                        self.status.generation = Some(gen3.clone());
                        tracing::info!(event = "s5_rollback_activated", stage = "S5", failed_digest = %failed, generation = %gen3, pid = pid, rollback_attempts = used, "rollback instance bound by S3; reinstalling users before recovered report");
                        true
                    }
                    other => {
                        let code: &'static str = match &other {
                            S4ActivateReport::Rejected { reason } => reason,
                            S4ActivateReport::Indeterminate { .. } => "rollback_activation_persistence_indeterminate",
                            S4ActivateReport::NotReadable { code } => code,
                            S4ActivateReport::Activated { .. } => "unreachable",
                        };
                        let tr = match &other {
                            S4ActivateReport::NotReadable { code } if code.starts_with("candidate_exited") => TerminateReason::EarlyExit,
                            S4ActivateReport::NotReadable { code } if code.starts_with("cancelled") => TerminateReason::OperatorAbort,
                            _ => TerminateReason::ApiUnreadable,
                        };
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, tr, &failed).await,
                            None => return RollbackOutcome::HaltedUnconfirmed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                            return RollbackOutcome::HaltedUnconfirmed;
                        }
                        if self.shutdown_requested() {
                            return RollbackOutcome::Shutdown;
                        }
                        let class = if matches!(other, S4ActivateReport::Rejected { .. }) { FailureClass::Deterministic } else { FailureClass::Unknown };
                        match self.rollback_failed(app, &failed, used, class, code).await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                };
                if !activated {
                    continue;
                }
                self.emit(S5State::Rollback, "rollback_reinstalling_users_confirming_narrow_readiness");
                let ready = match self.tx.as_mut() {
                    Some(tx) => tx.confirm_users_and_readiness(&mut probes).await,
                    None => return RollbackOutcome::HaltedUnconfirmed,
                };
                match ready {
                    S4ReadyReport::Ready { generation: gens, pid, stable_ms, users, tcp_rpc_valid } => {
                        let desired_sum: u32 = users.iter().map(|u| u.desired).sum();
                        let applied_sum: u32 = users.iter().map(|u| u.applied).sum();
                        let pending_sum: u32 = users.iter().map(|u| u.pending).sum();
                        tracing::info!(event = "s5_rollback_ready", stage = "S5", failed_digest = %failed, generation = %gens, pid = pid, stable_ms = stable_ms, desired = desired_sum, applied = applied_sum, pending = pending_sum, tcp_rpc_valid = tcp_rpc_valid, rollback_attempts = used, "rollback instance passed narrow readiness with fresh P0-1 confirmations");
                        self.emit(S5State::Rollback, "rollback_ready_checking_final_linearization");
                        if self.shutdown_requested() {
                            let cleanup = match self.tx.as_mut() {
                                Some(tx) => Self::close_candidate(tx, &probes, TerminateReason::OperatorAbort, &failed).await,
                                None => return RollbackOutcome::Shutdown,
                            };
                            if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                                let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                                return RollbackOutcome::HaltedUnconfirmed;
                            }
                            return RollbackOutcome::Shutdown;
                        }
                        let recheck = match self.tx.as_mut() {
                            Some(tx) => tx.recheck_ready_for_commit(&probes).await,
                            None => Err("no_transaction_for_rollback_recheck"),
                        };
                        if let Err(code) = recheck {
                            let cleanup = match self.tx.as_mut() {
                                Some(tx) => Self::close_candidate(tx, &probes, terminate_reason_for_not_ready(code), &failed).await,
                                None => return RollbackOutcome::HaltedUnconfirmed,
                            };
                            if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                                let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                                return RollbackOutcome::HaltedUnconfirmed;
                            }
                            if self.shutdown_requested() {
                                return RollbackOutcome::Shutdown;
                            }
                            match self.rollback_failed(app, &failed, used, FailureClass::Unknown, code).await {
                                RollbackOutcome::Retryable { .. } => continue,
                                other => return other,
                            }
                        }
                        let (facade, client, tx_generation) = match self.tx.as_ref() {
                            Some(tx) => match (tx.active_facade(), tx.active_client()) {
                                (Some(f), Some(c)) => (f, c, tx.current_generation().to_string()),
                                _ => {
                                    match self.rollback_failed(app, &failed, used, FailureClass::Unknown, "rollback_active_handles_unavailable").await {
                                        RollbackOutcome::Retryable { .. } => continue,
                                        other => return other,
                                    }
                                }
                            },
                            None => return RollbackOutcome::HaltedUnconfirmed,
                        };
                        if tx_generation != gens {
                            match self.rollback_failed(app, &failed, used, FailureClass::Unknown, "rollback_generation_changed_before_adopt").await {
                                RollbackOutcome::Retryable { .. } => continue,
                                other => return other,
                            }
                        }
                        let adopted = match self.tx.as_mut() {
                            Some(tx) => tx.adopt_committed_into_owner().await,
                            None => Err("no_transaction_for_rollback_adopt"),
                        };
                        let adopted = match adopted {
                            Ok(a) => a,
                            Err(code) => {
                                match self.rollback_failed(app, &failed, used, FailureClass::Unknown, code).await {
                                    RollbackOutcome::Retryable { .. } => continue,
                                    other => return other,
                                }
                            }
                        };
                        let controllers: Vec<Arc<Controller>> = probes.iter().map(S4UserProbe::controller_arc).collect();
                        let templates: Vec<ControllerTemplate> = controllers.iter().map(|c| ControllerTemplate::capture(c)).collect();
                        let controller_views = templates
                            .iter()
                            .map(|t| EffectiveControllerView { node: t.node.clone(), tag: t.tag.clone(), users: t.users.clone() })
                            .collect();
                        let rules_active = baseline.rules();
                        let limiter_active = baseline.limiter.build();
                        let plane = ActivePlane {
                            generation: adopted.generation.clone(),
                            traffic: facade,
                            xray_client: client,
                            pid: Some(adopted.pid),
                            api_port: app.api_port,
                            access_log: baseline.access_log.clone(),
                            applied_digest: adopted.digest.clone(),
                            controllers,
                            controller_views,
                            rules: rules_active,
                            limiter: limiter_active,
                        };
                        app.publish_active_plane(plane);
                        app.s5_frozen.store(false, Ordering::SeqCst);
                        self.frozen = false;
                        self.input.mark_node_committed(&templates);
                        let recovered_node_fp = templates.first().map(|t| node_only_fingerprint(&t.node));
                        self.baseline = BaselineRuntime {
                            file_digest: baseline.file_digest.clone(),
                            raw_file_bytes: baseline.raw_file_bytes.clone(),
                            xray_bytes: adopted.bytes,
                            access_log: baseline.access_log.clone(),
                            controllers: templates,
                            limiter: baseline.limiter.clone(),
                            rule_lists: baseline.rule_lists.clone(),
                            fallback_rules: baseline.fallback_rules.clone(),
                        };
                        self.versions.entry(failed.clone()).or_default().terminal = Some(TerminalKind::QuarantinedAfterRollback);
                        self.versions.entry(failed.clone()).or_default().rollback_attempts = used;
                        self.status.applied_file_digest = Some(baseline.file_digest.clone());
                        self.status.applied_config_digest = Some(adopted.digest.clone());
                        self.status.applied_node_fingerprint = recovered_node_fp;
                        self.status.generation = Some(adopted.generation.clone());
                        self.status.candidate_pid = Some(adopted.pid);
                        self.status.rollback_attempts = used;
                        self.status.manual_required = false;
                        self.status.failed_version_quarantined = true;
                        self.status.next_retry_ms = None;
                        self.status.unconfirmed = false;
                        self.status.p0_2_unresolved = false;
                        self.status.sealed_fact = false;
                        self.input.mark_applied(&baseline.file_digest);
                        self.tx = None;
                        self.emit(S5State::RecoveredLastGood, "last_good_generation_recovered_new_instance");
                        tracing::warn!(event = "s5_rollback_recovered", stage = "S5", failed_digest = %failed, recovered_generation = %adopted.generation, recovered_pid = adopted.pid, recovered_applied_file_digest = %baseline.file_digest, rollback_attempts = used, "last-good recovered as a new independent generation; failed version is quarantined and will not automatically retake ports");
                        // Rollback recovery is a real new current-control generation too. Continue
                        // any old Sealed/Terminated pending or approved-resend obligations (including
                        // the old G0 final delta left Pending by the failed replacement) through this
                        // recovered G2 facade, under their original identities, exactly once. This
                        // happens after the recovered plane is visible/RecoveredLastGood and never
                        // blocks or rolls back the already committed recovery on a reporting error.
                        Self::dispatch_retired_once(app, &baseline.file_digest).await;
                        return RollbackOutcome::Recovered;
                    }
                    S4ReadyReport::NotReady { code, users: _ } => {
                        let cleanup = match self.tx.as_mut() {
                            Some(tx) => Self::close_candidate(tx, &probes, terminate_reason_for_not_ready(code), &failed).await,
                            None => return RollbackOutcome::HaltedUnconfirmed,
                        };
                        if !(cleanup.cleanup_confirmed && cleanup.p0_2_closed) {
                            let _ = self.finish_unconfirmed_cleanup(app, &cleanup, S5State::UnconfirmedDegraded);
                            return RollbackOutcome::HaltedUnconfirmed;
                        }
                        if self.shutdown_requested() {
                            return RollbackOutcome::Shutdown;
                        }
                        match self.rollback_failed(app, &failed, used, FailureClass::Unknown, code).await {
                            RollbackOutcome::Retryable { .. } => continue,
                            other => return other,
                        }
                    }
                }
            }
        }

        async fn final_shutdown(&mut self) {
            if let Some(tx) = self.tx.as_mut() {
                if tx.unresolved_owned_candidate() {
                    tracing::warn!(event = "s5_shutdown_closing_owned_candidate", stage = "S5", "normal shutdown closes only the actual owned candidate still held by the executor transaction");
                    let cleanup = Self::close_candidate(tx, &[], TerminateReason::OperatorAbort, "shutdown").await;
                    let closed = cleanup.cleanup_confirmed && cleanup.p0_2_closed;
                    if matches!(cleanup.final_seal, Some(S4SealReport::Sealed { .. })) {
                        self.status.sealed_fact = true;
                    }
                    if matches!(cleanup.final_seal, Some(S4SealReport::Sealed { .. })) {
                        self.status.last_seal_generation = Some(cleanup.generation.clone());
                    }
                    self.status.p0_2_unresolved = !cleanup.p0_2_closed;
                    if closed {
                        self.status.unconfirmed = false;
                        self.halted_unconfirmed = false;
                    } else {
                        self.status.unconfirmed = true;
                        self.status.manual_required = true;
                        self.status.reason_code = cleanup.code;
                        tracing::warn!(event = "s5_shutdown_cleanup_unconfirmed", stage = "S5", code = cleanup.code, pid_exit_confirmed = cleanup.pid_exit_confirmed, ports_released = cleanup.ports_released, p0_2_closed = cleanup.p0_2_closed, "normal shutdown could not confirm candidate/P0-2 closure; warning retained and exit must not claim clean recovery");
                    }
                }
                self.tx = None;
            }
            if !self.status.unconfirmed && !self.status.p0_2_unresolved {
                let prior = self.status.state;
                if !matches!(prior, S5State::Exhausted | S5State::Manual | S5State::Blocked) {
                    self.status.state = S5State::Stopped;
                    self.status.reason_code = "normal_shutdown_no_owned_candidate_left";
                    self.status.next_retry_ms = None;
                }
            }
            self.input.set_status(&self.status);
            tracing::info!(event = "s5_executor_stopped", stage = "S5", state = self.status.state.as_str(), reason = self.status.reason_code, unconfirmed = self.status.unconfirmed, p0_2_unresolved = self.status.p0_2_unresolved, manual_required = self.status.manual_required, "S5 executor stopped after observing normal shutdown; no new candidate, rollback or retry was spawned");
        }
    }
}

pub use s5_impl::{S5State, S5Status};

/// S5 test construction surface. Present only for cfg(test) or the explicit test-utils feature;
/// the default production binary exposes no arbitrary start or injected controls.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod s5 {
    pub use super::s5_impl::{S5TestHooks, S5TestOptions, S5Timings};
    pub use super::s4_impl::{ManualClock, S4Timings};
    pub fn node_only_fingerprint_for_test(node: &crate::api::NodeInfo) -> String {
        super::s5_impl::node_only_fingerprint(node)
    }
}

pub(crate) use s5_impl::S5Handle;

pub(crate) fn start_s5_engine(app: &Arc<crate::runtime::App>, initial_bytes: &[u8], config_path: &Path, runtime: s5_impl::S5RuntimeConfig) -> Arc<S5Handle> {
    let abort = Arc::new(AtomicBool::new(false));
    let tracker = ConfigReloadTracker::new(initial_bytes, config_path);
    let raw_digest = s5_impl::initial_raw_digest(initial_bytes);
    let applied_nodes = s5_impl::initial_applied_nodes(app);
    let input = s5_impl::S5Input::new(tracker, abort.clone(), raw_digest, applied_nodes);
    let handle = Arc::new(S5Handle { input: input.clone(), abort: abort.clone(), task: std::sync::Mutex::new(None) });
    let weak = Arc::downgrade(app);
    let reload = app.reload.clone();
    let shutdown = app.shutdown_tx.subscribe();
    let initial_raw_bytes = initial_bytes.to_vec();
    let input_for_task = input.clone();
    let task = tokio::spawn(async move {
        let Some(app) = weak.upgrade() else { return };
        let engine = s5_impl::S5Engine::new(&app, reload, input_for_task, abort, shutdown, runtime, initial_raw_bytes).await;
        drop(app);
        engine.run().await;
    });
    handle.install_task(task);
    handle
}

/// Public test-utils facade of the S4 primitives; default production exports only the crate-private
/// module above for the sole ReloadExecutor/S5 bridge.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod s4 {
    pub use super::s4_impl::*;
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

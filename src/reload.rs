//! S1 narrow ownership boundary for the managed Xray process.
//!
//! This is deliberately not a scheduler, actor, event bus, or general state machine. It owns
//! the one `XrayInstance` after `App::start` performs the single initial launch, and is the only
//! module holding the private lifecycle capability accepted by the low-level process methods.
//! S1 enables no replacement cutover: file/node changes are observable `Deferred` reports and
//! normal shutdown is the only later lifecycle action.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tokio::sync::Mutex;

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
    file_deferred: AtomicU64,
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
            stage = "S1",
            pid = ?instance.pid(),
            "initial xray launched once; reload lifecycle ownership transferred to the sole executor"
        );
        Ok(Arc::new(Self {
            inner: Mutex::new(OwnedRuntime {
                instance: Some(instance),
                lifecycle: ReloadLifecycle::Serving,
                last_shutdown: None,
            }),
            file_deferred: AtomicU64::new(0),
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

    /// Report a main-loop file observation. S1 intentionally does not read or parse the new file.
    pub fn defer_file_change(&self, path: &Path, modified: Option<SystemTime>) -> IntentReport {
        self.file_deferred.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            event = "reload_deferred",
            stage = "S1",
            intent = "file",
            reason = "automatic_reload_unavailable_in_S1",
            path = %path.display(),
            modified = ?modified,
            "config file change observed; S1 only defers it, effective config and running xray stay unchanged"
        );
        IntentReport {
            disposition: IntentDisposition::Deferred,
            reason: "automatic_reload_unavailable_in_S1",
        }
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
            file_deferred_reports: self.file_deferred.load(Ordering::Relaxed),
            node_deferred_reports: self.node_deferred.load(Ordering::Relaxed),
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

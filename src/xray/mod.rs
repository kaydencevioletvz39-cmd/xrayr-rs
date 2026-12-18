//! Xray-core process holder and the narrow capability-gated lifecycle primitives.
//!
//! Production launch/stop methods are crate-private and require `reload::LifecycleToken`, whose
//! constructor is private to the reload executor. Other production modules cannot restart or stop
//! the managed process. The only public lifecycle facade is compiled for `test-utils` and is used
//! by the existing real-Xray protocol tests.

pub mod config_gen;
pub mod grpc;
pub mod inbound;
pub mod outbound;
pub mod proto;
pub mod user;

use crate::reload::{LifecycleToken, ShutdownReport};

pub use config_gen::{build_config, dokodemo_tag, NodeSpec};
pub use grpc::XrayClient;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};

pub struct XrayInstance {
    bin: PathBuf,
    config_path: PathBuf,
    work_dir: PathBuf,
    api_port: u16,
    access_log: String,
    client: XrayClient,
    child: Option<Child>,
    stop_attempts: u32,
}

impl XrayInstance {
    pub(crate) fn new_with_token(
        _token: &LifecycleToken,
        bin: PathBuf,
        work_dir: PathBuf,
        api_port: u16,
        access_log: String,
    ) -> Result<Self, String> {
        let config_path = work_dir.join("config.json");
        let client = XrayClient::new(api_port, Duration::from_secs(10))?;
        Ok(Self {
            bin,
            config_path,
            work_dir,
            api_port,
            access_log,
            client,
            child: None,
            stop_attempts: 0,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(Child::id)
    }

    pub fn api_port(&self) -> u16 {
        self.api_port
    }

    pub fn access_log(&self) -> &str {
        &self.access_log
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn client(&self) -> XrayClient {
        self.client.clone()
    }

    /// The one initial launch. This never stops/replaces an existing child: if this holder already
    /// owns one, it refuses. Subsequent lifecycle authority belongs to the reload executor.
    pub(crate) async fn launch_initial(&mut self, token: &LifecycleToken, config: &serde_json::Value) -> Result<(), String> {
        self.spawn_managed(token, config)?;

        // Wait for the gRPC API to become reachable on the one initial launch.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    self.child = None;
                    return Err(format!(
                        "xray exited early with {} (check {} and error log)",
                        status,
                        self.config_path.display()
                    ));
                }
            }
            if self.client.is_ready().await {
                tracing::info!("xray API is ready on 127.0.0.1:{}", self.api_port);
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                // No implicit kill-on-drop: explicitly make the one cleanup attempt and report its
                // result truthfully. The original initial-start error is still returned.
                let cleanup = self.stop_once(token, Duration::from_secs(5)).await;
                if !cleanup.confirmed_exit {
                    tracing::warn!(
                        event = "xray_initial_cleanup_unconfirmed",
                        pid = ?cleanup.pid,
                        detail = %cleanup.detail,
                        "initial launch timed out and cleanup exit could not be confirmed"
                    );
                }
                return Err(format!(
                    "timed out waiting for xray API on 127.0.0.1:{} (config: {})",
                    self.api_port,
                    self.config_path.display()
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Write this holder's own config and spawn once. It never stops an existing child. Shared by
    /// the one production initial launch and the cfg(test/test-utils) S4 candidate primitive only.
    fn spawn_managed(&mut self, _token: &LifecycleToken, config: &serde_json::Value) -> Result<u32, String> {
        if self.child.is_some() {
            return Err("xray holder already owns a child; initial launch may run only once".into());
        }
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create dir {} failed: {}", parent.display(), e))?;
        }
        let text = serde_json::to_string_pretty(config).map_err(|e| format!("serialize xray config failed: {}", e))?;
        std::fs::write(&self.config_path, text)
            .map_err(|e| format!("write {} failed: {}", self.config_path.display(), e))?;

        tracing::info!("Starting xray: {} run -c {}", self.bin.display(), self.config_path.display());
        let child = Command::new(&self.bin)
            .arg("run")
            .arg("-c")
            .arg(&self.config_path)
            .env("XRAY_LOCATION_ASSET", &self.work_dir)
            .env("XRAY_LOCATION_CONFIG", &self.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            // Deliberately no kill_on_drop: the owner below is explicit and every stop reports
            // whether exit was actually confirmed. There is no implicit second stop on drop.
            .spawn()
            .map_err(|e| {
                format!(
                    "failed to spawn xray binary '{}': {} (set --xray <path> or XRAY_BIN)",
                    self.bin.display(),
                    e
                )
            })?;
        let pid = child.id().ok_or_else(|| "spawned xray has no process id".to_string())?;
        self.child = Some(child);
        Ok(pid)
    }

    /// S4 only: spawn a fresh token-owned candidate without the legacy API wait. Readiness,
    /// activation, P0-1 and cleanup are performed explicitly by the S4 transaction primitives.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn s4_spawn_with_token(&mut self, token: &LifecycleToken, config: &serde_json::Value) -> Result<u32, String> {
        self.spawn_managed(token, config)
    }

    /// S4 read-only exit observation: never signals/kills or reaps into a new action.
    /// `Ok(None)` means still running; `Ok(Some(code))` means already exited; Err is unknown.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn s4_poll_exit(&mut self) -> Result<Option<Option<i32>>, ()> {
        let Some(child) = self.child.as_mut() else {
            return Ok(Some(None));
        };
        match child.try_wait() {
            Ok(None) => Ok(None),
            Ok(Some(status)) => Ok(Some(status.code())),
            Err(_) => Err(()),
        }
    }

    /// Single capability-gated stop attempt. Returns `confirmed_exit=false` on timeout/wait error
    /// and keeps the child handle; there is no Drop implementation that retries or hides the result.
    pub(crate) async fn stop_once(&mut self, _token: &LifecycleToken, timeout: Duration) -> ShutdownReport {
        self.stop_attempts = self.stop_attempts.saturating_add(1);
        let attempts = self.stop_attempts;
        let Some(mut child) = self.child.take() else {
            return ShutdownReport {
                pid: None,
                confirmed_exit: true,
                exit_code: None,
                exit_success: None,
                signal_sent: false,
                stop_attempts: attempts,
                already_requested: false,
                detail: "no owned child to stop".into(),
            };
        };
        let pid = child.id();
        if let Ok(Some(status)) = child.try_wait() {
            return ShutdownReport {
                pid,
                confirmed_exit: true,
                exit_code: status.code(),
                exit_success: Some(status.success()),
                signal_sent: false,
                stop_attempts: attempts,
                already_requested: false,
                detail: "child had already exited; exit confirmed without a new signal".into(),
            };
        }
        let mut signal_detail = String::new();
        let signal_sent = match child.start_kill() {
            Ok(()) => true,
            Err(e) => {
                signal_detail = format!("start_kill error: {e}; ");
                false
            }
        };
        match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => ShutdownReport {
                pid,
                confirmed_exit: true,
                exit_code: status.code(),
                exit_success: Some(status.success()),
                signal_sent,
                stop_attempts: attempts,
                already_requested: false,
                detail: format!("{signal_detail}exit confirmed by wait"),
            },
            Ok(Err(e)) => {
                self.child = Some(child);
                ShutdownReport {
                    pid,
                    confirmed_exit: false,
                    exit_code: None,
                    exit_success: None,
                    signal_sent,
                    stop_attempts: attempts,
                    already_requested: false,
                    detail: format!("{signal_detail}wait error: {e}"),
                }
            }
            Err(_) => {
                self.child = Some(child);
                ShutdownReport {
                    pid,
                    confirmed_exit: false,
                    exit_code: None,
                    exit_success: None,
                    signal_sent,
                    stop_attempts: attempts,
                    already_requested: false,
                    detail: format!("{signal_detail}exit not confirmed within {timeout:?}"),
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn stop_attempts_for_test(&self) -> u32 {
        self.stop_attempts
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = self.child.as_mut() {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }
}

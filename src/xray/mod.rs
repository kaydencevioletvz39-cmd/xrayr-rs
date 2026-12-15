//! Xray-core process supervision and gRPC client holder.

pub mod config_gen;
pub mod grpc;
pub mod inbound;
pub mod outbound;
pub mod proto;
pub mod user;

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
}

impl XrayInstance {
    pub fn new(bin: PathBuf, work_dir: PathBuf, api_port: u16, access_log: String) -> Result<Self, String> {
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
        })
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

    /// Write `config.json` and (re)start the xray process, waiting until its gRPC API answers.
    pub async fn start(&mut self, config: &serde_json::Value) -> Result<(), String> {
        self.stop().await;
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
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                format!(
                    "failed to spawn xray binary '{}': {} (set --xray <path> or XRAY_BIN)",
                    self.bin.display(),
                    e
                )
            })?;
        self.child = Some(child);

        // Wait for the gRPC API to become ready.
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
                return Err(format!(
                    "timed out waiting for xray API on 127.0.0.1:{} (config: {})",
                    self.api_port,
                    self.config_path.display()
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        }
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = self.child.as_mut() {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }
}

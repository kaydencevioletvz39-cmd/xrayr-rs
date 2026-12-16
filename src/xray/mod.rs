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

/// Data-plane kernel family behind the external binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelKind {
    /// Official Xray-core: gRPC HandlerService/StatsService/LoggerService, dynamic users.
    Xray,
    /// X-Rust (<https://github.com/kaydencevioletvz39-cmd/X-Rust>): Xray-style JSON config,
    /// since v0.1.1 it also serves the Xray gRPC API (dynamic users, stats, log restart) and
    /// writes an Xray-compatible access log when `api`/`stats`/`log.access` are configured.
    /// Unlike Xray-core it still requires at least one client per inbound at startup, so the
    /// initial user list is baked into `config.json` as well.
    Xrust,
}

impl KernelKind {
    /// Detect the kernel from the binary name (`x-rust`, `x_rust`, `xrust` -> X-Rust).
    /// `XRAYR_KERNEL=xray|xrust` overrides the detection.
    pub fn detect(bin: &Path) -> Self {
        if let Ok(v) = std::env::var("XRAYR_KERNEL") {
            match v.trim().to_ascii_lowercase().as_str() {
                "xrust" | "x-rust" | "x_rust" => return KernelKind::Xrust,
                "xray" | "xray-core" => return KernelKind::Xray,
                _ => {}
            }
        }
        let stem = bin
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .replace('_', "-");
        if stem.contains("x-rust") || stem.contains("xrust") {
            KernelKind::Xrust
        } else {
            KernelKind::Xray
        }
    }

    /// Whether the kernel exposes the Xray gRPC API (dynamic users, traffic stats, log restart).
    /// Both kernels do, as long as the generated config contains the `api`/`stats` sections.
    pub fn has_grpc(self) -> bool {
        true
    }

    /// Whether the initial user list must be written into `config.json` (X-Rust rejects
    /// VLESS/VMess/Trojan inbounds without a single client). Users are still added/removed
    /// live over gRPC afterwards.
    pub fn bakes_users(self) -> bool {
        matches!(self, KernelKind::Xrust)
    }

    pub fn name(self) -> &'static str {
        match self {
            KernelKind::Xray => "xray-core",
            KernelKind::Xrust => "X-Rust",
        }
    }
}

pub struct XrayInstance {
    bin: PathBuf,
    kind: KernelKind,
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
        let kind = KernelKind::detect(&bin);
        let client = XrayClient::new(api_port, Duration::from_secs(10))?;
        Ok(Self {
            bin,
            kind,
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

    pub fn kind(&self) -> KernelKind {
        self.kind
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

        if self.kind == KernelKind::Xrust {
            return self.start_xrust().await;
        }

        tracing::info!("Starting xray: {} run -c {}", self.bin.display(), self.config_path.display());
        let child = self.spawn_child()?;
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

    fn spawn_child(&self) -> Result<Child, String> {
        Command::new(&self.bin)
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
                    "failed to spawn {} binary '{}': {} (set --xray <path> or XRAY_BIN)",
                    self.kind.name(),
                    self.bin.display(),
                    e
                )
            })
    }

    /// X-Rust: validate the generated config with `check` first, then start it and wait for the
    /// gRPC API (the `api` inbound) to answer.
    async fn start_xrust(&mut self) -> Result<(), String> {
        tracing::info!("Checking X-Rust config: {} check -c {}", self.bin.display(), self.config_path.display());
        let output = Command::new(&self.bin)
            .arg("check")
            .arg("-c")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|e| format!("failed to run X-Rust '{}': {}", self.bin.display(), e))?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "X-Rust rejected {} ({}): {}{}",
                self.config_path.display(),
                output.status,
                stdout.trim(),
                stderr.trim()
            ));
        }

        tracing::info!("Starting X-Rust: {} run -c {}", self.bin.display(), self.config_path.display());
        let child = self.spawn_child()?;
        self.child = Some(child);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    self.child = None;
                    return Err(format!(
                        "X-Rust exited early with {} (config: {})",
                        status,
                        self.config_path.display()
                    ));
                }
            }
            if self.client.is_ready().await {
                tracing::info!("X-Rust API is ready on 127.0.0.1:{}", self.api_port);
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for the X-Rust API on 127.0.0.1:{} (config: {}); \
                     X-Rust v0.1.1 or newer is required for the gRPC API",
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

#[cfg(test)]
mod tests {
    use super::KernelKind;
    use std::path::Path;

    #[test]
    fn kernel_kind_from_binary_name() {
        assert_eq!(KernelKind::detect(Path::new("/usr/local/bin/xray")), KernelKind::Xray);
        assert_eq!(KernelKind::detect(Path::new("C:/XrayR/xray.exe")), KernelKind::Xray);
        assert_eq!(KernelKind::detect(Path::new("target/debug/fake-xray")), KernelKind::Xray);
        assert_eq!(KernelKind::detect(Path::new("/usr/local/bin/x-rust")), KernelKind::Xrust);
        assert_eq!(KernelKind::detect(Path::new("/usr/local/bin/x_rust")), KernelKind::Xrust);
        assert!(KernelKind::Xrust.has_grpc());
        assert!(KernelKind::Xray.has_grpc());
        assert!(KernelKind::Xrust.bakes_users());
        assert!(!KernelKind::Xray.bakes_users());
    }
}

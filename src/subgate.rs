//! SubGate access-monitoring module.
//!
//! NOTE: the upstream `subgate` Go package is referenced by `cmd/root.go` but is NOT part of the
//! source archive (`subgate/` directory is missing from the 0.9.4 zip), so this is a compatible
//! re-implementation of the behaviour described by `panel/config.go`, `cmd/root.go` and
//! `release/config/config.yml.example`:
//!
//! - `Start()` performs machine authorization with `Token` (fatal on failure) and binds the
//!   authorization to a persisted state file (`DataPath`).
//! - `Hook()` receives `(sourceIP, destHost, email)` for every accepted connection.
//! - Each user's full access log is appended as JSON lines under `UserLogPath/<user>.log`.
//! - Destinations are matched against a blacklist; per-user hit statistics are persisted to
//!   `DataPath` (`subgate.json`).
//!
//! Blacklist patterns come from the state file (`"blacklist": ["regex", ...]`) or the
//! `SUBSCRIBE_BLACKLIST` environment variable (comma separated regexes).

use crate::config::SubGateConfig;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubGateHit {
    pub count: u64,
    pub last_ts: u64,
    pub last_dest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubGateState {
    #[serde(default)]
    pub token_hash: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub authorized: bool,
    #[serde(default)]
    pub blacklist: Vec<String>,
    #[serde(default)]
    pub hits: BTreeMap<String, SubGateHit>,
    #[serde(default)]
    pub total_events: u64,
}

#[derive(Debug, Clone)]
pub struct SubGateEvent {
    pub ts: u64,
    pub src_ip: String,
    pub dest: String,
    pub email: String,
    pub blacklisted: bool,
}

fn now_ts() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn machine_id() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string());
    let raw = format!("{}-{}-{}", host, std::env::consts::OS, std::env::consts::ARCH);
    sha256_hex(&raw)[..16].to_string()
}

fn sanitize_user(email: &str) -> String {
    let s: String = email
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '-' | '_') { c } else { '_' })
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

fn resolve(base_dir: &Path, p: &str, default_name: &str) -> PathBuf {
    if p.is_empty() {
        return base_dir.join(default_name);
    }
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

pub struct SubGate {
    data_path: PathBuf,
    user_log_path: PathBuf,
    state: Mutex<SubGateState>,
    blacklist: Vec<Regex>,
    tx: mpsc::UnboundedSender<SubGateEvent>,
    worker: Mutex<Option<tokio::task::JoinHandle<()>>>,
    stop_tx: watch::Sender<bool>,
    dirty: Arc<AtomicBool>,
}

impl SubGate {
    /// Validate the token, bind it to the persisted state and start the background worker.
    pub fn start(cfg: &SubGateConfig, config_dir: &Path) -> Result<Arc<Self>, String> {
        let token = cfg.token.as_deref().unwrap_or("").trim().to_string();
        if token.is_empty() {
            return Err("SubGate startup failed: authorization token is empty".into());
        }
        if token.len() < 8 {
            return Err("SubGate startup failed: authorization token is too short (min 8 characters)".into());
        }
        let token_hash = sha256_hex(&token);
        let machine = machine_id();
        let data_path = resolve(config_dir, cfg.datapath.as_deref().unwrap_or(""), "subgate.json");
        let user_log_path = resolve(config_dir, cfg.userlogpath.as_deref().unwrap_or(""), "subgate");

        let mut state = if data_path.exists() {
            let text = std::fs::read_to_string(&data_path).map_err(|e| format!("SubGate startup failed: read {}: {}", data_path.display(), e))?;
            serde_json::from_str::<SubGateState>(&text).map_err(|e| format!("SubGate startup failed: parse {}: {}", data_path.display(), e))?
        } else {
            SubGateState::default()
        };
        if !state.token_hash.is_empty() && state.token_hash != token_hash {
            return Err("SubGate startup failed: authorization token does not match the persisted state".into());
        }
        if !state.machine_id.is_empty() && state.machine_id != machine {
            return Err("SubGate startup failed: state file belongs to another machine".into());
        }

        // Blacklist from state file, otherwise from SUBSCRIBE_BLACKLIST env.
        if state.blacklist.is_empty() {
            if let Ok(env_list) = std::env::var("SUBSCRIBE_BLACKLIST") {
                state.blacklist = env_list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        let mut blacklist = Vec::new();
        for pat in &state.blacklist {
            match Regex::new(pat) {
                Ok(r) => blacklist.push(r),
                Err(e) => tracing::warn!("SubGate: invalid blacklist regex '{}': {}", pat, e),
            }
        }
        state.token_hash = token_hash;
        state.machine_id = machine;
        state.authorized = true;

        if let Some(parent) = data_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("SubGate startup failed: create {}: {}", parent.display(), e))?;
        }
        std::fs::create_dir_all(&user_log_path).map_err(|e| format!("SubGate startup failed: create {}: {}", user_log_path.display(), e))?;

        let (tx, mut rx) = mpsc::unbounded_channel::<SubGateEvent>();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let dirty = Arc::new(AtomicBool::new(false));

        let sg = Arc::new(Self {
            data_path: data_path.clone(),
            user_log_path: user_log_path.clone(),
            state: Mutex::new(state),
            blacklist,
            tx,
            worker: Mutex::new(None),
            stop_tx,
            dirty: dirty.clone(),
        });

        let worker_state = sg.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    maybe = rx.recv() => {
                        match maybe {
                            Some(ev) => worker_state.handle_event(ev).await,
                            None => break,
                        }
                    }
                    _ = ticker.tick() => {
                        if worker_state.dirty.swap(false, Ordering::Relaxed) {
                            if let Err(e) = worker_state.flush() {
                                tracing::error!("SubGate flush failed: {}", e);
                            }
                        }
                    }
                }
            }
            let _ = worker_state.flush();
        });
        *sg.worker.lock().unwrap() = Some(handle);

        if let Err(e) = sg.flush() {
            tracing::error!("SubGate initial flush failed: {}", e);
        }
        tracing::info!(
            "SubGate authorized (machine={}, state={}, user logs={}, blacklist rules={})",
            sg.state.lock().unwrap().machine_id,
            data_path.display(),
            user_log_path.display(),
            sg.blacklist.len()
        );
        Ok(sg)
    }

    fn is_blacklisted(&self, dest: &str) -> bool {
        self.blacklist.iter().any(|r| r.is_match(dest))
    }

    async fn handle_event(&self, ev: SubGateEvent) {
        let line = serde_json::json!({
            "ts": ev.ts,
            "src_ip": ev.src_ip,
            "dest": ev.dest,
            "email": ev.email,
            "blacklisted": ev.blacklisted,
        });
        let file = self.user_log_path.join(format!("{}.log", sanitize_user(&ev.email)));
        use tokio::io::AsyncWriteExt;
        match tokio::fs::OpenOptions::new().create(true).append(true).open(&file).await {
            Ok(mut f) => {
                let _ = f.write_all(format!("{}\n", line).as_bytes()).await;
            }
            Err(e) => tracing::warn!("SubGate: write user log {} failed: {}", file.display(), e),
        }
        {
            let mut state = self.state.lock().unwrap();
            state.total_events += 1;
            if ev.blacklisted {
                let hit = state.hits.entry(ev.email.clone()).or_default();
                hit.count += 1;
                hit.last_ts = ev.ts;
                hit.last_dest = ev.dest.clone();
                self.dirty.store(true, Ordering::Relaxed);
                tracing::warn!("SubGate blacklist hit: user={} dest={} src={}", ev.email, ev.dest, ev.src_ip);
            }
        }
    }

    /// Same as the hook closure, callable directly with `&self`.
    pub fn emit(&self, src_ip: &str, dest: &str, email: &str) {
        if email.is_empty() {
            return;
        }
        let blacklisted = self.is_blacklisted(dest);
        let _ = self.tx.send(SubGateEvent {
            ts: now_ts(),
            src_ip: src_ip.to_string(),
            dest: dest.to_string(),
            email: email.to_string(),
            blacklisted,
        });
    }

    /// The in-process hook registered for every accepted connection.
    pub fn hook(&self) -> impl Fn(&str, &str, &str) + Send + Sync {
        let tx = self.tx.clone();
        let blacklist: Vec<Regex> = self.blacklist.clone();
        move |src_ip: &str, dest: &str, email: &str| {
            if email.is_empty() {
                return;
            }
            let blacklisted = blacklist.iter().any(|r| r.is_match(dest));
            let _ = tx.send(SubGateEvent {
                ts: now_ts(),
                src_ip: src_ip.to_string(),
                dest: dest.to_string(),
                email: email.to_string(),
                blacklisted,
            });
        }
    }

    pub fn snapshot(&self) -> SubGateState {
        self.state.lock().unwrap().clone()
    }

    fn flush(&self) -> Result<(), String> {
        let state = self.state.lock().unwrap().clone();
        let text = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
        std::fs::write(&self.data_path, text).map_err(|e| format!("write {} failed: {}", self.data_path.display(), e))
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        let handle = self.worker.lock().unwrap().take();
        if let Some(h) = handle {
            h.abort();
        }
        let _ = self.flush();
    }
}

impl Drop for SubGate {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xrayr-subgate-test-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn start_requires_valid_token() {
        let dir = temp_dir("token");
        let mut cfg = SubGateConfig {
            enable: true,
            datapath: None,
            userlogpath: None,
            token: Some("".into()),
        };
        assert!(SubGate::start(&cfg, &dir).is_err());
        cfg.token = Some("short".into());
        assert!(SubGate::start(&cfg, &dir).is_err());
    }

    #[tokio::test]
    async fn hook_writes_user_logs_and_blacklist_hits() {
        let dir = temp_dir("hook");
        let cfg = SubGateConfig {
            enable: true,
            datapath: Some("subgate.json".into()),
            userlogpath: Some("subgate".into()),
            token: Some("test-token-123456".into()),
        };
        // Set blacklist via env before start.
        std::env::set_var("SUBSCRIBE_BLACKLIST", r"(?i)torrent");
        let sg = SubGate::start(&cfg, &dir).unwrap();
        let hook = sg.hook();
        hook("1.2.3.4", "example.com", "tag|u@x.com|1");
        hook("1.2.3.4", "tracker.torrent.org", "tag|u@x.com|1");
        // Wait for the worker to process events.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let log_file = dir.join("subgate").join("tag_u@x.com_1.log");
        let text = std::fs::read_to_string(&log_file).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("tracker.torrent.org"));
        let snap = sg.snapshot();
        assert_eq!(snap.total_events, 2);
        assert_eq!(snap.hits.get("tag|u@x.com|1").unwrap().count, 1);
        sg.stop();
        std::env::remove_var("SUBSCRIBE_BLACKLIST");
        // State file persisted with hits.
        let persisted = std::fs::read_to_string(dir.join("subgate.json")).unwrap();
        assert!(persisted.contains("\"count\": 1"));
        // Restarting with a different token is rejected (bound to persisted state).
        let mut cfg2 = cfg.clone();
        cfg2.token = Some("another-token-999".into());
        assert!(SubGate::start(&cfg2, &dir).is_err());
    }
}

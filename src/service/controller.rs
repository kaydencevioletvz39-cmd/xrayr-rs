//! Per-node controller: node info / user sync, traffic collection, reporting and certificate
//! renewal. Port of `service/controller/controller.go`.

use crate::api::{Api, ClientInfo, NodeInfo, NodeStatus, UserInfo, UserTraffic};
use crate::common::serverstatus;
use crate::config::ControllerConfig;
use crate::runtime::App;
use crate::xray::user::{build_user_tag, build_users};
use crate::xray::XrayClient;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct LimitInfo {
    pub end: i64,
    pub current_speed_limit: i64,
    pub origin_speed_limit: u64,
}

#[derive(Default)]
pub struct AutoLimitState {
    pub limited_users: HashMap<UserInfo, LimitInfo>,
    pub warned_users: HashMap<UserInfo, i64>,
}

pub struct Controller {
    pub panel_type: String,
    pub api: Arc<dyn Api>,
    pub config: ControllerConfig,
    pub client_info: ClientInfo,
    pub node_info: RwLock<NodeInfo>,
    pub tag: RwLock<String>,
    pub users: RwLock<Vec<UserInfo>>,
    pub started_at: Instant,
    pub auto_limit: Mutex<AutoLimitState>,
    pub last_cert_check: Mutex<Instant>,
}

pub fn node_tag(node: &NodeInfo, config: &ControllerConfig) -> String {
    format!("{}_{}_{}", node.node_type, config.listen_ip, node.port)
}

/// Whether a node needs a TLS certificate (i.e. TLS is active and REALITY is not overriding it).
pub fn node_needs_cert(config: &ControllerConfig, node: &NodeInfo) -> bool {
    if !node.enable_tls {
        return false;
    }
    let is_reality = if config.disable_local_reality_config {
        node.reality_config.is_some() && node.enable_reality
    } else {
        config.enable_reality && config.reality_configs.is_some()
    };
    !is_reality && config.cert_config.cert_mode != "none"
}

impl Controller {
    pub fn new(panel_type: String, api: Arc<dyn Api>, config: ControllerConfig) -> Arc<Self> {
        let client_info = api.describe();
        Arc::new(Self {
            panel_type,
            api,
            config,
            client_info,
            node_info: RwLock::new(NodeInfo::default()),
            tag: RwLock::new(String::new()),
            users: RwLock::new(Vec::new()),
            started_at: Instant::now(),
            auto_limit: Mutex::new(AutoLimitState::default()),
            last_cert_check: Mutex::new(Instant::now()),
        })
    }

    pub fn node(&self) -> NodeInfo {
        self.node_info.read().unwrap().clone()
    }

    pub fn current_tag(&self) -> String {
        self.tag.read().unwrap().clone()
    }

    pub fn current_users(&self) -> Vec<UserInfo> {
        self.users.read().unwrap().clone()
    }

    /// Initial node info + user list fetch. Fatal when the panel is unreachable.
    pub async fn initialize(&self) -> Result<(), String> {
        let node = self
            .api
            .get_node_info()
            .await
            .map_err(|e| format!("node {} get node info failed: {}", self.client_info.node_id, e))?;
        if node.port == 0 {
            return Err("server port must > 0".into());
        }
        let tag = node_tag(&node, &self.config);
        let users = self
            .api
            .get_user_list()
            .await
            .map_err(|e| format!("node {} get user list failed: {}", self.client_info.node_id, e))?;
        tracing::info!(
            "Node initialized: host={} type={} id={} tag={} users={}",
            self.client_info.api_host,
            node.node_type,
            self.client_info.node_id,
            tag,
            users.len()
        );
        *self.node_info.write().unwrap() = node;
        *self.tag.write().unwrap() = tag;
        *self.users.write().unwrap() = users;
        Ok(())
    }

    /// Add all current users to this controller's inbound through the xray gRPC API.
    pub async fn add_all_users(&self, client: &XrayClient) -> Result<usize, String> {
        let tag = self.current_tag();
        let node = self.node();
        let users = self.current_users();
        let built = build_users(&self.panel_type, &node, &users, &tag)?;
        let mut added = 0usize;
        for u in built {
            let email = u.email.clone();
            match client.add_user(&tag, u).await {
                Ok(()) => added += 1,
                Err(e) => tracing::warn!("AddUser {} to {} failed: {}", email, tag, e),
            }
        }
        Ok(added)
    }

    /// Run one periodic monitor cycle (node monitor + user monitor + cert monitor).
    pub async fn monitor(self: &Arc<Self>, app: &Arc<App>) {
        if self.started_at.elapsed().as_secs() < self.config.update_periodic {
            return;
        }
        self.node_monitor(app).await;
        self.user_monitor(app).await;
        self.cert_monitor(app).await;
    }

    async fn node_monitor(self: &Arc<Self>, app: &Arc<App>) {
        let _guard = app.op_lock.lock().await;

        // 1. Node info
        let mut node_changed = true;
        let old_node = self.node();
        let new_node = match self.api.get_node_info().await {
            Ok(n) => n,
            Err(e) if e.is_not_modified() => {
                node_changed = false;
                old_node.clone()
            }
            Err(e) => {
                tracing::warn!("node {} get node info failed: {}", self.client_info.node_id, e);
                return;
            }
        };
        if new_node.port == 0 {
            tracing::error!("node {} server port must > 0", self.client_info.node_id);
            return;
        }

        // 2. User list
        let mut users_changed = true;
        let old_users = self.current_users();
        let new_users = match self.api.get_user_list().await {
            Ok(u) => u,
            Err(e) if e.is_not_modified() => {
                users_changed = false;
                old_users.clone()
            }
            Err(e) => {
                tracing::warn!("node {} get user list failed: {}", self.client_info.node_id, e);
                return;
            }
        };

        // 3. Node changed -> rebuild whole xray config & restart (also re-adds all users).
        if node_changed {
            if old_node != new_node {
                tracing::info!(
                    "node {} info changed (port {} -> {}), reloading xray config",
                    self.client_info.node_id,
                    old_node.port,
                    new_node.port
                );
                if let Err(e) = app.reload_with_node_change(self, new_node.clone(), new_users.clone()).await {
                    tracing::error!("reload xray with changed node failed: {}", e);
                    return;
                }
                self.sync_rules(app).await;
                return;
            }
            node_changed = false;
        }

        // 4. Rules (every cycle)
        self.sync_rules(app).await;

        // 5. Incremental user sync
        if node_changed {
            return;
        }
        let tag = self.current_tag();
        if users_changed {
            if !app.kernel.has_grpc() {
                // Kernel without gRPC user API (X-Rust): users live in config.json, so a user
                // change requires regenerating the config and restarting the kernel.
                let node = self.node();
                if let Err(e) = app.reload_with_node_change(self, node, new_users.clone()).await {
                    tracing::error!("reload kernel with changed users failed: {}", e);
                }
                return;
            }
            let (deleted, added) = compare_user_list(&old_users, &new_users);
            let client = app.xray_client();
            for u in &deleted {
                let email = build_user_tag(&tag, u);
                if let Err(e) = client.remove_user(&tag, &email).await {
                    tracing::warn!("RemoveUser {} from {} failed: {}", email, tag, e);
                }
            }
            if !added.is_empty() {
                let node = self.node();
                match build_users(&self.panel_type, &node, &added, &tag) {
                    Ok(built) => {
                        for u in built {
                            let email = u.email.clone();
                            if let Err(e) = client.add_user(&tag, u).await {
                                tracing::warn!("AddUser {} to {} failed: {}", email, tag, e);
                            }
                        }
                    }
                    Err(e) => tracing::warn!("build users failed: {}", e),
                }
                if let Err(e) = app.limiter.update_inbound_limiter(&tag, &added) {
                    tracing::warn!("update limiter failed: {}", e);
                }
            }
            tracing::info!("node {}: {} user deleted, {} user added", self.client_info.node_id, deleted.len(), added.len());
        }
        *self.users.write().unwrap() = new_users;
    }

    async fn sync_rules(&self, app: &Arc<App>) {
        if self.config.disable_get_rule {
            return;
        }
        match self.api.get_node_rule().await {
            Ok(list) if !list.is_empty() => app.rules.update_rule(&self.current_tag(), list),
            Ok(_) => {}
            Err(e) if e.is_not_modified() => {}
            Err(e) => tracing::warn!("Get rule list failed: {}", e),
        }
    }

    async fn user_monitor(self: &Arc<Self>, app: &Arc<App>) {
        let tag = self.current_tag();
        let client = app.xray_client();

        // 1. Report node status
        let sys = serverstatus::get_system_info();
        if let Err(e) = self
            .api
            .report_node_status(&NodeStatus {
                cpu: sys.cpu,
                mem: sys.mem,
                disk: sys.disk,
                uptime: sys.uptime,
            })
            .await
        {
            tracing::warn!("ReportNodeStatus failed: {}", e);
        }

        // 2. Release expired auto-speed-limit users
        let auto_cfg = self.config.auto_speed_limit;
        if auto_cfg.limit > 0 {
            let now = unix_now();
            let mut release: Vec<UserInfo> = Vec::new();
            {
                let mut state = self.auto_limit.lock().unwrap();
                if !state.limited_users.is_empty() {
                    tracing::info!("Limited users:");
                    let keys: Vec<UserInfo> = state.limited_users.keys().cloned().collect();
                    for key in keys {
                        let info = state.limited_users.get(&key).cloned().unwrap();
                        if now > info.end {
                            let mut user = key.clone();
                            user.speed_limit = info.origin_speed_limit;
                            tracing::info!("User: {} Speed: {} End: nil (Unlimit)", build_user_tag(&tag, &user), user.speed_limit);
                            release.push(user.clone());
                            state.limited_users.remove(&key);
                        } else {
                            tracing::info!(
                                "User: {} Speed: {} End: {}",
                                build_user_tag(&tag, &key),
                                info.current_speed_limit,
                                format_ts(info.end)
                            );
                        }
                    }
                }
            }
            if !release.is_empty() {
                if let Err(e) = app.limiter.update_inbound_limiter(&tag, &release) {
                    tracing::warn!("update limiter (release) failed: {}", e);
                }
            }
        }

        // 3. Collect traffic counters (gRPC StatsService; unavailable on kernels without gRPC)
        if app.kernel.has_grpc() {
        let users = self.current_users();
        let mut traffic: Vec<UserTraffic> = Vec::new();
        let mut reset_tags: Vec<String> = Vec::new();
        let mut limit_updates: Vec<UserInfo> = Vec::new();
        let auto_limit = auto_cfg.limit;
        let periodic = self.config.update_periodic as i64;

        for user in &users {
            let user_tag = build_user_tag(&tag, user);
            let up_name = format!("user>>>{}>>>traffic>>>uplink", user_tag);
            let down_name = format!("user>>>{}>>>traffic>>>downlink", user_tag);
            let up = client.get_stat(&up_name, false).await.unwrap_or(0);
            let down = client.get_stat(&down_name, false).await.unwrap_or(0);
            if up > 0 || down > 0 {
                if auto_limit > 0 {
                    let threshold = auto_limit * 1_000_000 * periodic / 8;
                    let over = down > threshold || up > threshold;
                    let mut state = self.auto_limit.lock().unwrap();
                    if over {
                        if !state.limited_users.contains_key(user) {
                            if auto_cfg.warn_times == 0 {
                                drop(state);
                                self.limit_user(user, &mut limit_updates);
                            } else {
                                let warned = state.warned_users.entry(user.clone()).or_insert(0);
                                *warned += 1;
                                if *warned > auto_cfg.warn_times {
                                    state.warned_users.remove(user);
                                    drop(state);
                                    self.limit_user(user, &mut limit_updates);
                                }
                            }
                        }
                    } else {
                        state.warned_users.remove(user);
                    }
                }
                traffic.push(UserTraffic {
                    uid: user.uid,
                    email: user.email.clone(),
                    upload: up,
                    download: down,
                });
                reset_tags.push(user_tag);
            } else {
                self.auto_limit.lock().unwrap().warned_users.remove(user);
            }
        }

        if !limit_updates.is_empty() {
            if let Err(e) = app.limiter.update_inbound_limiter(&tag, &limit_updates) {
                tracing::warn!("update limiter (auto speed limit) failed: {}", e);
            }
        }

        if !traffic.is_empty() {
            let mut report_ok = true;
            if !self.config.disable_upload_traffic {
                if let Err(e) = self.api.report_user_traffic(&traffic).await {
                    tracing::warn!("ReportUserTraffic failed: {}", e);
                    report_ok = false;
                }
            }
            if report_ok {
                // Reset counters only after a successful report (mirrors Go behaviour).
                for user_tag in &reset_tags {
                    let up_name = format!("user>>>{}>>>traffic>>>uplink", user_tag);
                    let down_name = format!("user>>>{}>>>traffic>>>downlink", user_tag);
                    let _ = client.get_stat(&up_name, true).await;
                    let _ = client.get_stat(&down_name, true).await;
                }
            }
        }
        } else {
            tracing::debug!(
                "kernel {} has no StatsService; skipping traffic statistics",
                app.kernel.name()
            );
        }

        // 4. Online devices
        match app.limiter.get_online_device(&tag) {
            Ok(online) if !online.is_empty() => match self.api.report_node_online_users(&online).await {
                Ok(()) => tracing::info!("Report {} online users", online.len()),
                Err(e) => tracing::warn!("ReportNodeOnlineUsers failed: {}", e),
            },
            Ok(_) => {}
            Err(e) => tracing::warn!("{}", e),
        }

        // 5. Illegal behaviors
        let results = app.rules.get_detect_result(&tag);
        if !results.is_empty() {
            match self.api.report_illegal(&results).await {
                Ok(()) => tracing::info!("Report {} illegal behaviors", results.len()),
                Err(e) => tracing::warn!("ReportIllegal failed: {}", e),
            }
        }
    }

    fn limit_user(&self, user: &UserInfo, silent_users: &mut Vec<UserInfo>) {
        let auto_cfg = self.config.auto_speed_limit;
        let end = unix_now() + auto_cfg.limit_duration * 60;
        let tag = self.current_tag();
        {
            let mut state = self.auto_limit.lock().unwrap();
            state.limited_users.insert(
                user.clone(),
                LimitInfo {
                    end,
                    current_speed_limit: auto_cfg.limit_speed,
                    origin_speed_limit: user.speed_limit,
                },
            );
        }
        tracing::info!(
            "Limit User: {} Speed: {} End: {}",
            build_user_tag(&tag, user),
            auto_cfg.limit_speed,
            format_ts(end)
        );
        let mut limited = user.clone();
        limited.speed_limit = ((auto_cfg.limit_speed * 1000000) / 8) as u64;
        silent_users.push(limited);
    }

    async fn cert_monitor(self: &Arc<Self>, app: &Arc<App>) {
        let node = self.node();
        // Mirrors Go: only when TLS is enabled and global REALITY is disabled.
        if !node.enable_tls || self.config.enable_reality {
            return;
        }
        let mode = self.config.cert_config.cert_mode.as_str();
        if !matches!(mode, "dns" | "http" | "tls") {
            return;
        }
        {
            let mut last = self.last_cert_check.lock().unwrap();
            if last.elapsed().as_secs() < self.config.update_periodic.saturating_mul(60).max(60) {
                return;
            }
            *last = Instant::now();
        }
        match app.cert_manager.renew_cert(&self.config.cert_config).await {
            Ok((cert, _key, renewed)) => {
                if renewed {
                    tracing::info!("Certificate renewed for {} ({}); xray will hot-reload it", self.config.cert_config.cert_domain, cert);
                }
            }
            Err(e) => tracing::warn!("cert renew failed: {}", e),
        }
    }
}

/// Compute (deleted, added) between two user lists (set difference, order preserving).
pub fn compare_user_list(old: &[UserInfo], new: &[UserInfo]) -> (Vec<UserInfo>, Vec<UserInfo>) {
    let old_set: std::collections::HashSet<&UserInfo> = old.iter().collect();
    let new_set: std::collections::HashSet<&UserInfo> = new.iter().collect();
    let deleted = old.iter().filter(|u| !new_set.contains(u)).cloned().collect();
    let added = new.iter().filter(|u| !old_set.contains(u)).cloned().collect();
    (deleted, added)
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Format a unix timestamp as "MM-DD HH:MM:SS" (UTC) without external date crates.
pub fn format_ts(ts: i64) -> String {
    let secs = ts.rem_euclid(86400);
    let days = ts.div_euclid(86400);
    let (y, m, d) = crate::cert::dns::civil_from_days_pub(days);
    let _ = y;
    format!("{:02}-{:02} {:02}:{:02}:{:02}", m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(uid: i64, speed: u64) -> UserInfo {
        UserInfo {
            uid,
            email: "e".into(),
            uuid: "x".into(),
            speed_limit: speed,
            ..Default::default()
        }
    }

    #[test]
    fn compare_user_list_detects_changes() {
        let old = vec![u(1, 0), u(2, 0), u(3, 0)];
        let new = vec![u(2, 0), u(3, 0), u(4, 0)];
        let (deleted, added) = compare_user_list(&old, &new);
        assert_eq!(deleted, vec![u(1, 0)]);
        assert_eq!(added, vec![u(4, 0)]);
        // A speed-limit change is treated as delete+add, like Go's struct comparison.
        let old2 = vec![u(1, 0)];
        let new2 = vec![u(1, 100)];
        let (deleted, added) = compare_user_list(&old2, &new2);
        assert_eq!(deleted, vec![u(1, 0)]);
        assert_eq!(added, vec![u(1, 100)]);
        assert!(compare_user_list(&old, &old).0.is_empty());
    }

    #[test]
    fn node_tag_format() {
        let mut n = NodeInfo::default();
        n.node_type = "V2ray".into();
        n.port = 443;
        let cfg = ControllerConfig::default();
        assert_eq!(node_tag(&n, &cfg), "V2ray_0.0.0.0_443");
    }

    #[test]
    fn needs_cert_logic() {
        let mut n = NodeInfo::default();
        n.enable_tls = true;
        let mut cfg = ControllerConfig::default();
        cfg.cert_config.cert_mode = "file".into();
        assert!(node_needs_cert(&cfg, &n));
        cfg.cert_config.cert_mode = "none".into();
        assert!(!node_needs_cert(&cfg, &n));
        cfg.cert_config.cert_mode = "file".into();
        cfg.enable_reality = true;
        cfg.reality_configs = Some(Default::default());
        assert!(!node_needs_cert(&cfg, &n));
    }

    #[test]
    fn timestamp_formatting() {
        // 2026-12-15 07:00:00 UTC
        let s = format_ts(1_797_000_000);
        assert_eq!(s.len(), 14);
        assert_eq!(&s[2..3], "-");
    }
}

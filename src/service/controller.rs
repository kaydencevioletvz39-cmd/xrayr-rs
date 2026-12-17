//! Per-node controller: node info / user sync, traffic collection, reporting and certificate
//! renewal. Port of `service/controller/controller.go`.

use crate::api::{Api, ClientInfo, NodeInfo, NodeStatus, UserInfo, UserSyncHealth, UserTraffic};
use crate::common::serverstatus;
use crate::config::ControllerConfig;
use crate::runtime::App;
use crate::service::user_sync::{
    build_health, classify_add_error, classify_remove_result, redact_secrets, retry_backoff_secs,
    user_secret_fragments, PendingAction, PendingOp, RemoveOutcome, UserSyncState,
};
use crate::xray::user::{build_user_tag, build_users_checked, UserBuildOutcome};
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

/// Staged node/tag/desired-user change. The applied ledger is not touched until
/// the new config has been accepted by the kernel process.
#[derive(Debug, Clone)]
pub struct StagedNode {
    pub old_node: NodeInfo,
    pub old_tag: String,
    pub old_desired: Vec<UserInfo>,
    pub old_applied: Vec<UserInfo>,
    pub old_pending: std::collections::BTreeMap<String, PendingOp>,
    pub new_node: NodeInfo,
    pub new_users: Vec<UserInfo>,
    pub new_tag: String,
}

/// What one reconcile pass actually confirmed with the kernel.
#[derive(Debug, Default)]
pub struct ReconcileReport {
    /// Users whose AddUser was confirmed in this pass (new or replacement).
    pub applied_records: Vec<UserInfo>,
    /// Users whose RemoveUser was confirmed (or reported already absent).
    pub removed_records: Vec<UserInfo>,
    /// Operations that failed and remain pending: (uid, action, error kind).
    pub failed: Vec<(i64, PendingAction, &'static str)>,
}

pub struct Controller {
    pub panel_type: String,
    pub api: Arc<dyn Api>,
    pub config: ControllerConfig,
    pub client_info: ClientInfo,
    pub node_info: RwLock<NodeInfo>,
    pub tag: RwLock<String>,
    /// Users the kernel has confirmed are live (the applied ledger). Only user
    /// sync mutates this; traffic accounting and limiters read it so a failed
    /// AddUser is never billed/limited as if it worked and a failed RemoveUser
    /// keeps being billed while its old credential can still connect.
    pub users: RwLock<Vec<UserInfo>>,
    /// Latest user list successfully fetched from the panel.
    desired_users: RwLock<Vec<UserInfo>>,
    sync_state: Mutex<UserSyncState>,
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
            desired_users: RwLock::new(Vec::new()),
            sync_state: Mutex::new(UserSyncState::default()),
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
        // Nothing has reached the kernel yet: the panel list is only desired.
        *self.desired_users.write().unwrap() = users;
        *self.users.write().unwrap() = Vec::new();
        self.sync_state.lock().unwrap().pending.clear();
        Ok(())
    }

    /// Desired users as last fetched from the panel (what config baking must use).
    pub fn desired_users(&self) -> Vec<UserInfo> {
        self.desired_users.read().unwrap().clone()
    }

    /// Current user-sync health snapshot.
    pub fn sync_health(&self) -> UserSyncHealth {
        self.sync_health_at(unix_now())
    }

    pub fn sync_health_at(&self, now: i64) -> UserSyncHealth {
        let applied = self.current_users();
        let desired = self.desired_users();
        let state = self.sync_state.lock().unwrap();
        build_health(&applied, &desired, &state.pending, 32, now)
    }

    pub fn has_pending_user_ops(&self) -> bool {
        !self.sync_state.lock().unwrap().pending.is_empty()
    }

    /// Path of the local, machine-readable user-sync health snapshot.
    pub fn health_file_path(config_dir: &std::path::Path) -> std::path::PathBuf {
        config_dir.join("user-sync-status.json")
    }

    /// Persist the health snapshot for external monitoring / panels that lack
    /// a typed sync channel. Contains only counts, uids and error classes.
    pub fn write_health_file(&self, config_dir: &std::path::Path) {
        let health = self.sync_health();
        let path = Self::health_file_path(config_dir);
        let body = serde_json::json!({
            "node_id": self.client_info.node_id,
            "inbound": self.current_tag(),
            "user_sync": health,
        });
        match serde_json::to_string_pretty(&body)
            .map_err(|e| e.to_string())
            .and_then(|text| std::fs::write(&path, text).map_err(|e| e.to_string()))
        {
            Ok(()) => {}
            Err(e) => tracing::warn!("write user-sync status {} failed: {}", path.display(), e),
        }
    }

    /// The configured users of a single-user-only inbound (legacy stream
    /// cipher, `none`, or SS2022 chacha single-user) were baked into the
    /// kernel config, so they are live as soon as the kernel started.
    pub fn seed_applied_from_baked(&self) {
        let desired = self.desired_users();
        *self.users.write().unwrap() = desired.clone();
        let mut state = self.sync_state.lock().unwrap();
        let stale: Vec<String> = state
            .pending
            .iter()
            .filter(|(_, op)| !desired.iter().any(|u| op.desired.as_ref() == Some(u)))
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            state.pending.remove(&key);
        }
        for u in &desired {
            let email = build_user_tag(&self.current_tag(), u);
            state.pending.remove(&email);
        }
    }

    /// Reset the ledger because the kernel process was (re)started with a new
    /// config: nothing is applied until the caller seeds or reconciles it.
    pub fn reset_applied(&self) {
        *self.users.write().unwrap() = Vec::new();
        self.sync_state.lock().unwrap().pending.clear();
    }

    /// Publish a newly fetched panel user list as the desired state. The
    /// applied snapshot is untouched until the kernel confirms each change.
    pub fn set_desired_users(&self, users: Vec<UserInfo>) {
        *self.desired_users.write().unwrap() = users;
    }

    /// Structural convergence: staging a reload of the node (node info, tag,
    /// desired users) without touching the live applied snapshot. The runtime
    /// commits only after the kernel accepted the rebuilt config.
    pub fn stage_node_reload(
        &self,
        new_node: NodeInfo,
        new_users: Vec<UserInfo>,
    ) -> StagedNode {
        StagedNode {
            old_node: self.node(),
            old_tag: self.current_tag(),
            old_desired: self.desired_users(),
            old_applied: self.current_users(),
            old_pending: self.sync_state.lock().unwrap().pending.clone(),
            new_node,
            new_users,
            new_tag: String::new(),
        }
    }

    pub fn apply_staged_node(&self, staged: StagedNode) -> String {
        let tag = node_tag(&staged.new_node, &self.config);
        *self.node_info.write().unwrap() = staged.new_node;
        *self.tag.write().unwrap() = tag.clone();
        *self.desired_users.write().unwrap() = staged.new_users;
        self.reset_applied();
        tag
    }

    /// Add all desired users to this controller's inbound through the gRPC API.
    /// Returns the number of users confirmed by the kernel; failures stay in
    /// the pending table and are retried by later monitor cycles.
    pub async fn add_all_users(&self, client: &XrayClient) -> Result<usize, String> {
        let report = self.reconcile_users(client, unix_now()).await?;
        let added = report
            .applied_records
            .len();
        Ok(added)
    }

    /// Bring the kernel's live user table in line with `desired_users`.
    ///
    /// Every path (startup `add_all_users`, node reload, each monitor cycle)
    /// funnels through here. Failures are never returned as success: the
    /// operation is recorded as pending with its error class, logged at ERROR
    /// level, retried with backoff on later cycles (independent of whether the
    /// panel list changed) and exposed via [`Self::sync_health`]. A transport
    /// failure aborts the remaining RPCs of this pass so a dead kernel does
    /// not multiply timeouts.
    ///
    /// Invariants:
    /// * the applied ledger changes only after a definite kernel result;
    /// * new credentials are built before any RPC, so a bad key never removes
    ///   a working credential first;
    /// * the desired list is never overwritten by the applied list or vice versa.
    pub async fn reconcile_users(
        &self,
        client: &XrayClient,
        now: i64,
    ) -> Result<ReconcileReport, String> {
        let tag = self.current_tag();
        let node = self.node();
        let desired = self.desired_users();
        let applied_snapshot = self.current_users();
        let base_period = self.config.update_periodic.max(1);
        let mut report = ReconcileReport::default();
        // Forget retry metadata whose target no longer differs from the
        // applied ledger (e.g. the panel re-enabled a user whose RemoveUser
        // was failing, or dropped a user whose AddUser was failing).
        self.prune_pending();

        // Desired records not yet applied byte-for-byte must be (re)built.
        let mut to_build: Vec<UserInfo> = Vec::new();
        for u in &desired {
            if !applied_snapshot.contains(u) && !to_build.contains(u) {
                to_build.push(u.clone());
            }
        }
        let mut built: HashMap<String, Result<crate::xray::proto::User, String>> = HashMap::new();
        match build_users_checked(&self.panel_type, &node, &to_build, &tag) {
            Ok(outcomes) => {
                for outcome in outcomes {
                    match outcome {
                        UserBuildOutcome::Built(user) => {
                            built.insert(user.email.clone(), Ok(user));
                        }
                        UserBuildOutcome::Rejected { user, reason } => {
                            built.insert(build_user_tag(&tag, &user), Err(reason));
                        }
                    }
                }
            }
            Err(e) => {
                // Node-wide construction failure: every needed record is blocked.
                for u in &to_build {
                    built.insert(build_user_tag(&tag, u), Err(e.clone()));
                }
            }
        }

        // ---- 1. Users that are applied but no longer desired: RemoveUser. --
        // A desired record that reuses an applied email (credential/speed
        // change) is an update: it is handled by step 2, which only removes
        // the old record after the replacement was built successfully.
        let mut transport_down = false;
        for old in &applied_snapshot {
            if desired.contains(old) || desired.iter().any(|d| same_panel_identity(d, old)) {
                continue;
            }
            let key = build_user_tag(&tag, old);
            if self.not_due(&key, now) {
                continue;
            }
            if transport_down {
                continue;
            }
            match client.remove_user_checked(&tag, &key).await {
                Ok(()) => {
                    self.commit_removed(&key, old, now, &mut report);
                }
                Err(e) => match classify_remove_result(&Err(e.clone())) {
                    RemoveOutcome::AlreadyAbsent => {
                        self.commit_removed(&key, old, now, &mut report);
                    }
                    RemoveOutcome::Uncertain => {
                        transport_down = true;
                        let kind = "transport";
                        self.record_failure(
                            &key, PendingAction::Remove, None, Some(old.clone()), kind,
                            e.to_string(), old, &tag, now, base_period, false, false,
                        );
                        report.failed.push((old.uid, PendingAction::Remove, kind));
                    }
                    RemoveOutcome::Removed | RemoveOutcome::Rejected => {
                        // Rejected: explicit kernel refusal, retried with capped
                        // backoff. (`Removed` is unreachable here.)
                        let kind = e.kind();
                        if e.transport {
                            transport_down = true;
                        }
                        self.record_failure(
                            &key, PendingAction::Remove, None, Some(old.clone()), kind,
                            e.to_string(), old, &tag, now, base_period, true, false,
                        );
                        report.failed.push((old.uid, PendingAction::Remove, kind));
                    }
                },
            }
        }

        // ---- 2. Desired records that are not applied: Add or replace. ------
        for want in &desired {
            if transport_down {
                break;
            }
            if self.current_users().contains(want) {
                continue;
            }
            let key = build_user_tag(&tag, want);
            let old_same_email = self
                .current_users()
                .into_iter()
                .find(|a| same_panel_identity(a, want) && !desired.contains(a));
            let action = if old_same_email.is_some() {
                PendingAction::Update
            } else {
                PendingAction::Add
            };
            let old = old_same_email.clone();
            // Build failure: visible and permanent, old record untouched.
            let built_user = match built.get(&key) {
                Some(Ok(u)) => u.clone(),
                Some(Err(reason)) => {
                    if !self.not_due(&key, now) {
                        self.record_failure(
                            &key, action, Some(want.clone()), old, "invalid_user", reason.clone(),
                            want, &tag, now, base_period, true, false,
                        );
                        report.failed.push((want.uid, action, "invalid_user"));
                    }
                    continue;
                }
                None => continue,
            };
            if self.not_due(&key, now) {
                continue;
            }
            // Update: the replacement was built and is valid; now remove the
            // old credential. If that fails, the old record stays applied and
            // the replacement is not attempted (pending Update with backoff).
            if let Some(old) = &old_same_email {
                if self.current_users().contains(old) {
                    let old_key = build_user_tag(&tag, old);
                    match client.remove_user_checked(&tag, &old_key).await {
                        Ok(()) => {
                            self.commit_removed(&old_key, old, now, &mut report);
                        }
                        Err(e) => match classify_remove_result(&Err(e.clone())) {
                            RemoveOutcome::Removed | RemoveOutcome::AlreadyAbsent => {
                                self.commit_removed(&old_key, old, now, &mut report);
                            }
                            RemoveOutcome::Uncertain | RemoveOutcome::Rejected => {
                                let kind = if e.transport { "transport" } else { e.kind() };
                                if e.transport {
                                    transport_down = true;
                                }
                                self.record_failure(
                                    &key, action, Some(want.clone()), Some(old.clone()), kind,
                                    e.to_string(), want, &tag, now, base_period, !e.transport, false,
                                );
                                report.failed.push((want.uid, action, kind));
                                continue;
                            }
                        },
                    }
                }
            }
            // A previous Add with unknown outcome (timeout, dropped reply) or
            // "already exists" may have left a credential in the kernel (or a
            // duplicate on Xray-core Shadowsocks, which appends blindly).
            // Compensate with RemoveUser before retrying the Add.
            let meta = self.pending_meta(&key);
            let needs_cleanup = meta.as_ref().map_or(false, |m| m.add_uncertain);
            if needs_cleanup {
                match client.remove_user_checked(&tag, &key).await {
                    Ok(()) => {}
                    Err(e) => match classify_remove_result(&Err(e.clone())) {
                        RemoveOutcome::Removed | RemoveOutcome::AlreadyAbsent => {}
                        RemoveOutcome::Uncertain => {
                            transport_down = true;
                            self.record_failure(
                                &key, action, Some(want.clone()), old, "transport", e.to_string(),
                                want, &tag, now, base_period, false, true,
                            );
                            report.failed.push((want.uid, action, "transport"));
                            continue;
                        }
                        RemoveOutcome::Rejected => {
                            let kind = e.kind();
                            if e.transport {
                                transport_down = true;
                            }
                            self.record_failure(
                                &key, action, Some(want.clone()), old, kind, e.to_string(),
                                want, &tag, now, base_period, true, true,
                            );
                            report.failed.push((want.uid, action, kind));
                            continue;
                        }
                    },
                }
            }
            match client.add_user_checked(&tag, built_user).await {
                Ok(()) => self.commit_added(&key, want, action, now, &mut report),
                Err(e) => {
                    let kind = classify_add_error(&e);
                    let uncertain = e.transport || kind == "already_exists";
                    if e.transport {
                        transport_down = true;
                    }
                    self.record_failure(
                        &key, action, Some(want.clone()), old, kind, e.to_string(), want, &tag,
                        now, base_period, !uncertain, uncertain,
                    );
                    report.failed.push((want.uid, action, kind));
                }
            }
        }

        // Any remaining desired-vs-applied gap that is not yet represented in
        // `pending` (e.g. skipped behind a transport failure in this pass)
        // becomes visible immediately with zero attempts.
        {
            let applied = self.current_users();
            let mut state = self.sync_state.lock().unwrap();
            for want in &desired {
                if applied.contains(want) {
                    continue;
                }
                let key = build_user_tag(&tag, want);
                let old_key_pending = state.pending.keys().any(|k| {
                    state
                        .pending
                        .get(k)
                        .map_or(false, |op| op.old.as_ref().map_or(false, |o| same_panel_identity(o, want)))
                });
                if state.pending.contains_key(&key) || old_key_pending {
                    continue;
                }
                let mut op = PendingOp::fresh(PendingAction::Add, Some(want.clone()), None);
                op.first_failed_at = now;
                op.next_retry_at = now;
                op.last_error_kind = "deferred".into();
                op.last_error = "not attempted yet: waiting for an earlier kernel failure to clear".into();
                state.pending.insert(key, op);
            }
        }

        let health = self.sync_health_at(now);
        if !report.failed.is_empty() && !health.ok {
            tracing::error!(
                node = self.client_info.node_id,
                inbound = %tag,
                desired = health.desired,
                applied = health.applied,
                pending = health.pending,
                pending_adds = health.pending_adds,
                pending_updates = health.pending_updates,
                pending_removes = health.pending_removes,
                permanent_failures = health.permanent_failures,
                "user sync DEGRADED: desired={} applied={} pending={} (adds={} updates={} removes={} permanent={}); will retry",
                health.desired,
                health.applied,
                health.pending,
                health.pending_adds,
                health.pending_updates,
                health.pending_removes,
                health.permanent_failures
            );
        }
        Ok(report)
    }

    fn prune_pending(&self) {
        let desired = self.desired_users();
        let applied = self.current_users();
        let mut state = self.sync_state.lock().unwrap();
        state.pending.retain(|_, op| match op.action {
            PendingAction::Add | PendingAction::Update => op
                .desired
                .as_ref()
                .map_or(false, |d| desired.contains(d) && !applied.contains(d)),
            PendingAction::Remove => op
                .old
                .as_ref()
                .map_or(false, |o| {
                    applied.contains(o) && !desired.iter().any(|d| same_panel_identity(d, o))
                }),
        });
    }

    fn pending_meta(&self, key: &str) -> Option<PendingOp> {
        self.sync_state.lock().unwrap().pending.get(key).cloned()
    }

    fn not_due(&self, key: &str, now: i64) -> bool {
        self.sync_state
            .lock()
            .unwrap()
            .pending
            .get(key)
            .map_or(false, |op| op.next_retry_at > now)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_failure(
        &self,
        key: &str,
        action: PendingAction,
        desired: Option<UserInfo>,
        old: Option<UserInfo>,
        kind: &str,
        raw_error: String,
        subject: &UserInfo,
        tag: &str,
        now: i64,
        base_period: u64,
        permanent: bool,
        add_uncertain: bool,
    ) {
        let (attempts, next_retry_at, last_error) = {
            let mut state = self.sync_state.lock().unwrap();
            let op = state
                .pending
                .entry(key.to_string())
                .or_insert_with(|| PendingOp::fresh(action, desired.clone(), old.clone()));
            // The desired target may have changed since the previous failure.
            if !op.matches(action, desired.as_ref(), old.as_ref()) {
                let mut fresh = PendingOp::fresh(action, desired.clone(), old.clone());
                fresh.first_failed_at = op.first_failed_at;
                fresh.add_uncertain = op.add_uncertain;
                *op = fresh;
            }
            op.attempts = op.attempts.saturating_add(1);
            if op.first_failed_at == 0 {
                op.first_failed_at = now;
            }
            op.last_attempt_at = now;
            op.permanent = permanent;
            op.add_uncertain = add_uncertain || op.add_uncertain;
            op.next_retry_at = now + retry_backoff_secs(base_period, op.attempts);
            op.last_error_kind = kind.to_string();
            let mut secrets = user_secret_fragments(subject, tag, &[]);
            if let Some(o) = &old {
                secrets.extend(user_secret_fragments(o, tag, &[]));
            }
            op.last_error = redact_secrets(&raw_error, &secrets);
            (op.attempts, op.next_retry_at, op.last_error.clone())
        };
        tracing::error!(
            op = action.as_str(),
            uid = subject.uid,
            inbound = %tag,
            error_kind = kind,
            permanent,
            uncertain = add_uncertain,
            attempts,
            next_retry_at,
            error = %last_error,
            "user sync: kernel operation FAILED; kept pending for retry"
        );
    }

    fn commit_added(
        &self,
        key: &str,
        user: &UserInfo,
        _action: PendingAction,
        now: i64,
        report: &mut ReconcileReport,
    ) {
        // Any pending operation for this email is superseded by the confirmed
        // new record (e.g. Update's Remove old + Add new both now resolved).
        let recovered = {
            let mut applied = self.users.write().unwrap();
            applied.retain(|u| u != user);
            if !applied.contains(user) {
                applied.push(user.clone());
            }
            let mut guard = self.sync_state.lock().unwrap();
            let state = &mut *guard;
            let same_email: Vec<String> = state
                .pending
                .iter()
                .filter(|(_, op)| {
                    op.desired.as_ref().map_or(false, |d| same_panel_identity(d, user))
                        || op.old.as_ref().map_or(false, |o| same_panel_identity(o, user))
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut recovered = state.pending.remove(key).map(|op| (op.attempts, op.first_failed_at));
            for k in same_email {
                if let Some(op) = state.pending.remove(&k) {
                    if recovered.is_none() {
                        recovered = Some((op.attempts, op.first_failed_at));
                    }
                }
            }
            recovered
        };
        let _ = _action;
        if let Some((attempts, since)) = recovered {
            tracing::info!(
                op = "add_or_update",
                uid = user.uid,
                attempts = attempts,
                recovered_after_secs = if since > 0 { now.saturating_sub(since) } else { 0 },
                "user sync: kernel operation succeeded after earlier failure"
            );
        }
        report.applied_records.push(user.clone());
    }

    fn commit_removed(
        &self,
        key: &str,
        user: &UserInfo,
        now: i64,
        report: &mut ReconcileReport,
    ) {
        let recovered = {
            let mut applied = self.users.write().unwrap();
            applied.retain(|u| u != user);
            let mut state = self.sync_state.lock().unwrap();
            state.pending.remove(key).map(|op| (op.attempts, op.first_failed_at))
        };
        if let Some((attempts, since)) = recovered {
            tracing::info!(
                op = "remove",
                uid = user.uid,
                attempts,
                recovered_after_secs = if since > 0 { now.saturating_sub(since) } else { 0 },
                "user sync: RemoveUser succeeded after earlier failure"
            );
        }
        report.removed_records.push(user.clone());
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

        // 2. User list. A fetch failure must not stop pending kernel
        // operations from being retried, so keep the previous desired list.
        let old_users = self.desired_users();
        let (users_changed, new_users) = match self.api.get_user_list().await {
            Ok(u) => (true, u),
            Err(e) if e.is_not_modified() => (false, old_users.clone()),
            Err(e) => {
                tracing::warn!("node {} get user list failed: {}", self.client_info.node_id, e);
                (false, old_users.clone())
            }
        };

        // 3. Node changed -> rebuild whole xray config & restart. The new
        // node/tag/users are staged and committed by the runtime only after
        // the kernel accepted the rebuilt config.
        if node_changed && old_node != new_node {
            tracing::info!(
                "node {} info changed (port {} -> {}), reloading xray config",
                self.client_info.node_id,
                old_node.port,
                new_node.port
            );
            if let Err(e) = app.reload_with_node_change(self, new_node.clone(), new_users.clone()).await {
                tracing::error!("reload xray with changed node failed: {}", e);
                // Still reconcile against the unchanged current node below.
            } else {
                self.sync_rules(app).await;
                return;
            }
        }

        // 4. Publish the desired list, then make the kernel match it.
        if users_changed {
            let (deleted, added) = compare_user_list(&old_users, &new_users);
            tracing::info!(
                node = self.client_info.node_id,
                desired_changed = deleted.len() + added.len(),
                "panel user list updated: {} removed, {} added in desired state",
                deleted.len(),
                added.len()
            );
            self.set_desired_users(new_users);
        }
        let client = app.xray_client();
        self.reconcile_and_update_limiter(&client, app, unix_now()).await;

        // 5. Rules (every cycle)
        self.sync_rules(app).await;
    }

    /// Reconcile with the kernel and mirror confirmed changes into the limiter.
    /// Both confirmed removals and confirmed additions are applied here; a
    /// failed operation never updates limiter bookkeeping.
    pub async fn reconcile_and_update_limiter(
        &self,
        client: &XrayClient,
        app: &Arc<App>,
        now: i64,
    ) -> ReconcileReport {
        let tag = self.current_tag();
        match self.reconcile_users(client, now).await {
            Ok(report) => {
                if !report.removed_records.is_empty() {
                    app.limiter
                        .remove_inbound_limiter_users(&tag, &report.removed_records);
                }
                if !report.applied_records.is_empty() {
                    if let Err(e) = app
                        .limiter
                        .update_inbound_limiter(&tag, &report.applied_records)
                    {
                        tracing::warn!("update limiter after kernel-confirmed add failed: {}", e);
                    }
                }
                report
            }
            Err(e) => {
                tracing::error!(
                    node = self.client_info.node_id,
                    "user sync pass could not be planned: {e}"
                );
                ReconcileReport::default()
            }
        }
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

        // 0. Retry pending user operations every cycle, regardless of whether
        // the node/user fetch succeeded or returned 304. This is the only path
        // that may change the applied ledger during normal operation.
        {
            let _guard = app.op_lock.lock().await;
            self.reconcile_and_update_limiter(&client, app, unix_now()).await;
        }

        // 1. Report node status together with user-sync health.
        let sys = serverstatus::get_system_info();
        let sync_health = self.sync_health();
        if !sync_health.ok {
            tracing::error!(
                node = self.client_info.node_id,
                desired = sync_health.desired,
                applied = sync_health.applied,
                pending = sync_health.pending,
                pending_adds = sync_health.pending_adds,
                pending_updates = sync_health.pending_updates,
                pending_removes = sync_health.pending_removes,
                permanent_failures = sync_health.permanent_failures,
                oldest_failure_at = sync_health.oldest_failure_at,
                "node user table is DEGRADED: {} of {} desired users pending kernel sync",
                sync_health.pending,
                sync_health.desired
            );
        }
        let status = NodeStatus {
            cpu: sys.cpu,
            mem: sys.mem,
            disk: sys.disk,
            uptime: sys.uptime,
            mem_total: sys.mem_total,
            mem_used: sys.mem_used,
            swap_total: sys.swap_total,
            swap_used: sys.swap_used,
            disk_total: sys.disk_total,
            disk_used: sys.disk_used,
            user_sync: None,
        };
        // The local snapshot is authoritative for external monitoring and
        // must be refreshed even when the panel request itself fails.
        self.write_health_file(&app.config_dir);
        if let Err(e) = self
            .api
            .report_node_status_with_sync(&status, &sync_health)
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

/// Whether two panel users denote the same account for replacement purposes.
/// V2board/Xboard carry a stable email; SSpanel users have an empty email, so
/// identity falls back to the panel uid (never treat all empty-email users as one).
fn same_panel_identity(a: &UserInfo, b: &UserInfo) -> bool {
    a.email == b.email && (!a.email.is_empty() || a.uid == b.uid)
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

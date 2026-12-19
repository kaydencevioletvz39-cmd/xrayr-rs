//! Per-node controller: node info / user sync, traffic collection, reporting and certificate
//! renewal. Port of `service/controller/controller.go`.

use crate::api::{Api, ClientInfo, NodeInfo, NodeStatus, UserInfo};
use crate::common::serverstatus;
use crate::config::ControllerConfig;
use crate::runtime::App;
use crate::xray::user::{bind_kernel_aliases, build_user_tag, build_users, validate_kernel_alias_key};
use crate::xray::XrayClient;
use std::collections::{BTreeMap, HashMap, HashSet};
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

/// One user identity/action that has not yet reached the kernel-confirmed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUser {
    pub uid: i64,
    /// Kernel identity (`tag|email|uid`), never a password or key.
    pub identity: String,
    /// `add`, `remove` or `replace` (old config must be removed before the new one is added).
    pub action: String,
    /// Failed RPC attempts recorded for the outstanding operation(s).
    pub attempts: u32,
    pub last_failure: Option<String>,
}

/// A failed user add/remove operation in the current reconciliation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSyncFailure {
    pub uid: i64,
    pub identity: String,
    pub action: String,
    pub failure: String,
    pub attempts: u32,
}

/// Visible reconciliation result. `converged` is only true when every desired user is confirmed in the
/// kernel and no obsolete/old-config user remains there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserSyncReport {
    pub desired: usize,
    pub applied: usize,
    pub pending: usize,
    pub added: usize,
    pub removed: usize,
    /// Users whose new/updated config was confirmed by the kernel during this pass.
    pub newly_applied: Vec<UserInfo>,
    pub pending_items: Vec<PendingUser>,
    /// Failures observed during this pass (empty for a read-only snapshot).
    pub failures: Vec<UserSyncFailure>,
    pub converged: bool,
}

impl UserSyncReport {
    pub fn summary(&self) -> String {
        let pending = self
            .pending_items
            .iter()
            .map(|p| format!("uid={} action={} attempts={} failure={}", p.uid, p.action, p.attempts, p.last_failure.as_deref().unwrap_or("-")))
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "desired={} applied={} pending={} added={} removed={} converged={} pending[{}]",
            self.desired, self.applied, self.pending, self.added, self.removed, self.converged, pending
        )
    }
}

/// Desired users live in `Controller::users`; this state only records what the xray kernel has explicitly
/// confirmed (or not yet confirmed), plus retry bookkeeping. Nothing here is persisted.
#[derive(Default)]
struct UserSyncState {
    /// kernel email -> config confirmed present. A changed UserInfo keeps the old entry until RemoveUser
    /// is explicitly confirmed, then the new config is added and only then replaces the entry.
    applied: HashMap<String, UserInfo>,
    /// Identities whose AddUser outcome was ambiguous (timeout/disconnect/unknown). Before adding again we
    /// first remove any copy the lost RPC may have created, otherwise credentials could remain stale.
    uncertain_adds: HashSet<String>,
    /// "<operation>:<kernel email>" -> failed attempts since the last confirmed success.
    attempts: HashMap<String, u32>,
    /// "<operation>:<kernel email>" -> safe failure category (never raw server/account text).
    last_failures: HashMap<String, String>,
}

pub struct Controller {
    pub panel_type: String,
    pub api: Arc<dyn Api>,
    pub config: ControllerConfig,
    pub client_info: ClientInfo,
    pub node_info: RwLock<NodeInfo>,
    pub tag: RwLock<String>,
    pub users: RwLock<Vec<UserInfo>>,
    user_sync: Mutex<UserSyncState>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddOutcome {
    AlreadyExists,
    Definite,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoveOutcome {
    AlreadyAbsent,
    Definite,
    Ambiguous,
}

/// Normalise an `XrayClient` error (which carries the gRPC status message) for conservative classification.
fn normalized_rpc_error(err: &str) -> String {
    err.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn looks_definite(msg: &str) -> bool {
    [
        "invalid argument",
        "invalid user",
        "invalid email",
        "invalid uuid",
        "invalid account",
        "unsupported",
        "malformed",
        "failed to parse",
        "parse failed",
        "unknown user type",
        "missing user",
        "nil user",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

/// AddUser answers. Anything not positively recognised as an idempotent success or a definite rejection is
/// treated as ambiguous so the next attempt compensates instead of assuming the user is absent.
fn classify_add_error(err: &str) -> AddOutcome {
    let msg = normalized_rpc_error(err);
    if msg.contains("already exist") || msg.contains("already present") || msg.contains("duplicate user") {
        return AddOutcome::AlreadyExists;
    }
    if looks_definite(&msg) {
        return AddOutcome::Definite;
    }
    AddOutcome::Ambiguous
}

/// Whether an error says that this *user* is absent. A missing inbound/handler (also often reported as
/// "not found") means the RPC targeted the wrong place, not that the credential was removed.
fn is_user_absent_message(msg: &str) -> bool {
    if msg.contains("no such user") || msg.contains("already absent") {
        return true;
    }
    let words: Vec<&str> = msg.split_whitespace().collect();
    for (idx, word) in words.iter().enumerate() {
        if *word != "user" && *word != "users" {
            continue;
        }
        let rest = &words[idx + 1..];
        for at in 0..rest.len() {
            let absent = match rest[at] {
                "missing" => true,
                "not" => matches!(rest.get(at + 1), Some(&"found") | Some(&"present") | Some(&"exists")),
                "does" => matches!(rest.get(at + 1), Some(&"not")) && matches!(rest.get(at + 2), Some(&"exist")),
                "doesn" => matches!(rest.get(at + 1), Some(&"t")) && matches!(rest.get(at + 2), Some(&"exist")),
                _ => false,
            };
            if absent {
                let subject = &rest[..at];
                // "user handler not found", "failed to get user handler: not found" and
                // "user inbound not found" describe missing infrastructure, not an absent account.
                if matches!(subject.first(), Some(&"handler") | Some(&"inbound") | Some(&"inbounds")) {
                    break;
                }
                return true;
            }
        }
    }
    msg.contains("missing user")
}

/// RemoveUser answers. Only an explicit answer that the user is absent is the protocol's idempotent
/// success. Unknown inbound/handler and transport errors keep the applied entry until confirmed.
fn classify_remove_error(err: &str) -> RemoveOutcome {
    let msg = normalized_rpc_error(err);
    if is_user_absent_message(&msg) {
        return RemoveOutcome::AlreadyAbsent;
    }
    if looks_definite(&msg) {
        return RemoveOutcome::Definite;
    }
    RemoveOutcome::Ambiguous
}

fn op_key(action: &str, identity: &str) -> String {
    format!("{}:{}", action, identity)
}

fn clear_op_attempts(state: &mut UserSyncState, action: &str, identity: &str) -> u32 {
    let key = op_key(action, identity);
    state.last_failures.remove(&key);
    state.attempts.remove(&key).unwrap_or(0)
}

fn record_sync_failure(
    node_id: i64,
    state: &mut UserSyncState,
    report: &mut UserSyncReport,
    uid: i64,
    action: &str,
    identity: &str,
    failure: &str,
) {
    let key = op_key(action, identity);
    let attempts = {
        let entry = state.attempts.entry(key.clone()).or_insert(0);
        *entry += 1;
        *entry
    };
    state.last_failures.insert(key, failure.to_string());
    report.failures.push(UserSyncFailure {
        uid,
        identity: identity.to_string(),
        action: action.to_string(),
        failure: failure.to_string(),
        attempts,
    });
    // Deliberately do not log the raw server error or any account material: the error string can come from an
    // external binary and is not guaranteed to be free of credentials. Identity is the kernel email only.
    tracing::warn!(
        node_id = node_id,
        uid = uid,
        action = action,
        failure_type = failure,
        attempts = attempts,
        identity = identity,
        "user kernel reconciliation action failed"
    );
}

fn log_sync_recovered(node_id: i64, uid: i64, action: &str, identity: &str, attempts: u32, outcome: &str) {
    if attempts > 1 || outcome == "already_absent" || outcome == "already_exists" {
        tracing::info!(
            node_id = node_id,
            uid = uid,
            action = action,
            failure_type = outcome,
            attempts = attempts,
            identity = identity,
            "user kernel reconciliation action succeeded"
        );
    }
}

fn desired_user_map(tag: &str, users: &[UserInfo]) -> Result<BTreeMap<String, UserInfo>, String> {
    let mut desired = BTreeMap::new();
    for user in users {
        let identity = build_user_tag(tag, user).map_err(|e| format!("uid {}: {}", user.uid, e))?;
        desired.insert(identity, user.clone());
    }
    Ok(desired)
}

/// Safe representation for human-facing logs only. Kernel operations never use this fallback.
fn loggable_user_tag(tag: &str, user: &UserInfo) -> String {
    build_user_tag(tag, user).unwrap_or_else(|_| format!("<unbound uid={}>", user.uid))
}

fn last_failure(state: &UserSyncState, action: &str, identity: &str) -> Option<String> {
    state.last_failures.get(&op_key(action, identity)).cloned()
}

fn attempts_of(state: &UserSyncState, action: &str, identity: &str) -> u32 {
    state.attempts.get(&op_key(action, identity)).copied().unwrap_or(0)
}

fn uid_from_identity(identity: &str) -> i64 {
    identity.rsplit_once('|').and_then(|(_, uid)| uid.parse::<i64>().ok()).unwrap_or(0)
}

/// Pending explanation for an identity whose kernel presence is unknown. The most recent operation may be
/// a failed Add/AlreadyExists, an ambiguous Remove, or a failed compensating Remove.
fn uncertain_pending_reason(state: &UserSyncState, identity: &str) -> (u32, Option<String>) {
    for action in ["compensate_remove", "add", "remove"] {
        let attempts = attempts_of(state, action, identity);
        if attempts > 0 {
            return (attempts, last_failure(state, action, identity));
        }
    }
    (0, None)
}

fn pending_items_for(desired: &BTreeMap<String, UserInfo>, state: &UserSyncState) -> Vec<PendingUser> {
    let mut pending = Vec::new();
    // Obsolete entries and old configs still present in the kernel.
    for (identity, old) in &state.applied {
        match desired.get(identity) {
            Some(new_user) if new_user == old => {}
            Some(new_user) => pending.push(PendingUser {
                uid: new_user.uid,
                identity: identity.clone(),
                action: "replace".to_string(),
                attempts: attempts_of(state, "remove", identity),
                last_failure: last_failure(state, "remove", identity),
            }),
            None => match desired.values().find(|new_user| new_user.uid == old.uid) {
                // Credential-derived kernel identities can change for the same panel user. The old identity
                // must be confirmed absent before the new identity may be applied.
                Some(new_user) => pending.push(PendingUser {
                    uid: new_user.uid,
                    identity: identity.clone(),
                    action: "replace".to_string(),
                    attempts: attempts_of(state, "remove", identity),
                    last_failure: last_failure(state, "remove", identity),
                }),
                None => pending.push(PendingUser {
                    uid: old.uid,
                    identity: identity.clone(),
                    action: "remove".to_string(),
                    attempts: attempts_of(state, "remove", identity),
                    last_failure: last_failure(state, "remove", identity),
                }),
            },
        }
    }
    // Unknown-presence identities are not allowed to disappear from pending when the desired list drops them:
    // an earlier Add may have landed, or an ambiguous Remove may have left the credential behind.
    for identity in &state.uncertain_adds {
        if desired.contains_key(identity) {
            continue;
        }
        let uid = uid_from_identity(identity);
        let (attempts, failure) = uncertain_pending_reason(state, identity);
        match desired.values().find(|new_user| new_user.uid == uid) {
            Some(new_user) => pending.push(PendingUser {
                uid: new_user.uid,
                identity: identity.clone(),
                action: "replace".to_string(),
                attempts,
                last_failure: failure,
            }),
            None => pending.push(PendingUser {
                uid,
                identity: identity.clone(),
                action: "remove".to_string(),
                attempts,
                last_failure: failure,
            }),
        }
    }
    // Desired entries not confirmed in the kernel with exactly the desired config.
    for (identity, user) in desired {
        if state.applied.get(identity) == Some(user) {
            continue;
        }
        if state.applied.contains_key(identity) || state.applied.values().any(|old| old.uid == user.uid) {
            // Already represented as "replace" against the old confirmed identity above.
            continue;
        }
        if state.uncertain_adds.contains(identity) {
            let (attempts, failure) = uncertain_pending_reason(state, identity);
            pending.push(PendingUser {
                uid: user.uid,
                identity: identity.clone(),
                action: "add".to_string(),
                attempts,
                last_failure: failure,
            });
            continue;
        }
        if state.uncertain_adds.iter().any(|other| other != identity && uid_from_identity(other) == user.uid) {
            // Represented as "replace" against the uncertain old identity above. No new credential may be
            // added until that identity has been explicitly removed.
            continue;
        }
        pending.push(PendingUser {
            uid: user.uid,
            identity: identity.clone(),
            action: "add".to_string(),
            attempts: attempts_of(state, "add", identity),
            last_failure: last_failure(state, "add", identity),
        });
    }
    pending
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
            user_sync: Mutex::new(UserSyncState::default()),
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

    /// P1-15 authoritative alias binding for one fresh panel user list. Uses only the existing node
    /// panel key, built-in panel type, configured node id and numeric uid. Any failure rejects the
    /// whole observation; there is no raw-email fallback and no partial binding.
    fn bind_observed_users(&self, mut users: Vec<UserInfo>) -> Result<Vec<UserInfo>, String> {
        bind_kernel_aliases(&self.panel_type, self.client_info.node_id, &self.client_info.key, &mut users)
            .map_err(|e| format!("kernel alias binding rejected: {}", e))?;
        Ok(users)
    }

    /// Initial node info + user list fetch. Fatal when the panel is unreachable.
    pub async fn initialize(&self) -> Result<(), String> {
        // Hard key gate runs before any panel request or kernel mutation. Unsafe/empty/example keys
        // cannot silently produce an enumerable alias or fall back to the raw panel email.
        validate_kernel_alias_key(&self.client_info.key).map_err(|e| format!("node {} {}", self.client_info.node_id, e))?;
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
        let users = self.bind_observed_users(users).map_err(|e| format!("node {} {}", self.client_info.node_id, e))?;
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

    /// Legacy convenience wrapper: succeeds only when every desired user is kernel-confirmed.
    pub async fn add_all_users(&self, client: &XrayClient) -> Result<usize, String> {
        let report = self.reconcile_users(client).await;
        if report.converged {
            Ok(report.added)
        } else {
            Err(report.summary())
        }
    }

    /// The xray process was restarted (or is about to be treated as empty): no user is applied in the new kernel
    /// until a fresh AddUser is confirmed. Desired users are intentionally kept.
    pub fn mark_kernel_reset(&self) {
        let mut st = self.user_sync.lock().unwrap();
        st.applied.clear();
        st.uncertain_adds.clear();
        st.attempts.clear();
        st.last_failures.clear();
    }

    /// Read-only view of desired vs kernel-confirmed applied users and every outstanding operation.
    pub fn user_sync_snapshot(&self) -> UserSyncReport {
        let tag = self.current_tag();
        let users = self.current_users();
        let desired = match desired_user_map(&tag, &users) {
            Ok(desired) => desired,
            Err(e) => {
                // An unbound/malformed internal identity is never turned into a raw label or an empty
                // desired set (which could delete healthy kernel users). Report non-convergence.
                tracing::error!(node_id = self.client_info.node_id, reason = %e, "user sync snapshot refused: kernel identities unavailable");
                return UserSyncReport { desired: users.len(), converged: false, ..Default::default() };
            }
        };
        let st = self.user_sync.lock().unwrap();
        let pending_items = pending_items_for(&desired, &st);
        let converged = pending_items.is_empty();
        UserSyncReport {
            desired: desired.len(),
            applied: st.applied.len(),
            pending: pending_items.len(),
            pending_items,
            converged,
            ..Default::default()
        }
    }

    /// Reconcile the panel-desired user set with the kernel-confirmed applied set.
    ///
    /// Only an explicit AddUser/RemoveUser success (or a protocol idempotency result such as already-exists /
    /// not-found) changes `applied`. Definite rejections and ambiguous outcomes (timeout, disconnect, unknown
    /// error) leave the operation pending; every later monitor cycle retries it regardless of panel 304s or an
    /// unchanged list. Each user is handled independently so one failure never blocks the others.
    pub async fn reconcile_users(&self, client: &XrayClient) -> UserSyncReport {
        let tag = self.current_tag();
        let node = self.node();
        let users = self.current_users();
        let desired = match desired_user_map(&tag, &users) {
            Ok(desired) => desired,
            Err(e) => {
                tracing::error!(node_id = self.client_info.node_id, reason = %e, "user reconciliation refused: kernel identities unavailable");
                return UserSyncReport { desired: users.len(), converged: false, ..Default::default() };
            }
        };
        let node_id = self.client_info.node_id;
        let (applied_snapshot, uncertain_snapshot): (Vec<(String, UserInfo)>, Vec<String>) = {
            let st = self.user_sync.lock().unwrap();
            (
                st.applied.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                st.uncertain_adds.iter().cloned().collect(),
            )
        };
        let mut report = UserSyncReport { desired: desired.len(), applied: applied_snapshot.len(), ..Default::default() };

        // Phase 1: remove users that are no longer desired, and old configs that must be replaced. The applied
        // entry changes only after the kernel explicitly confirms absence (including idempotent not-found).
        for (identity, old) in &applied_snapshot {
            let obsolete = match desired.get(identity) {
                Some(new_user) => new_user != old,
                None => true,
            };
            if !obsolete {
                continue;
            }
            match client.remove_user(&tag, identity).await {
                Ok(()) => {
                    let prev = {
                        let mut st = self.user_sync.lock().unwrap();
                        st.applied.remove(identity);
                        st.uncertain_adds.remove(identity);
                        clear_op_attempts(&mut st, "remove", identity)
                    };
                    report.removed += 1;
                    log_sync_recovered(node_id, old.uid, "remove", identity, prev + 1, "confirmed");
                }
                Err(e) => match classify_remove_error(&e) {
                    RemoveOutcome::AlreadyAbsent => {
                        let prev = {
                            let mut st = self.user_sync.lock().unwrap();
                            st.applied.remove(identity);
                            st.uncertain_adds.remove(identity);
                            clear_op_attempts(&mut st, "remove", identity)
                        };
                        report.removed += 1;
                        log_sync_recovered(node_id, old.uid, "remove", identity, prev + 1, "already_absent");
                    }
                    RemoveOutcome::Definite => {
                        let mut st = self.user_sync.lock().unwrap();
                        record_sync_failure(node_id, &mut st, &mut report, old.uid, "remove", identity, "definite");
                    }
                    RemoveOutcome::Ambiguous => {
                        let mut st = self.user_sync.lock().unwrap();
                        // The credential may or may not still be present. Do not keep it in the confirmed applied
                        // ledger: park the identity in the unknown-presence set so a later cycle must explicitly
                        // remove it before this identity (or a different identity of the same uid) can converge.
                        st.applied.remove(identity);
                        st.uncertain_adds.insert(identity.clone());
                        record_sync_failure(node_id, &mut st, &mut report, old.uid, "remove", identity, "ambiguous");
                    }
                },
            }
        }

        // Phase 1.5: identities whose earlier Add/Remove outcome was unknown are not owned by `desired`.
        // Even when the panel has since dropped the user (or never listed it), their possible kernel
        // credential must be explicitly removed. This also covers identities parked here during Phase 1
        // in an earlier cycle. RPCs are only issued for identities already parked at the start of the pass.
        for identity in &uncertain_snapshot {
            if desired.contains_key(identity) {
                continue;
            }
            let uid = uid_from_identity(identity);
            match client.remove_user(&tag, identity).await {
                Ok(()) => {
                    let prev = {
                        let mut st = self.user_sync.lock().unwrap();
                        st.uncertain_adds.remove(identity);
                        clear_op_attempts(&mut st, "add", identity);
                        clear_op_attempts(&mut st, "remove", identity);
                        clear_op_attempts(&mut st, "compensate_remove", identity)
                    };
                    log_sync_recovered(node_id, uid, "compensate_remove", identity, prev + 1, "confirmed");
                }
                Err(e) => match classify_remove_error(&e) {
                    RemoveOutcome::AlreadyAbsent => {
                        let prev = {
                            let mut st = self.user_sync.lock().unwrap();
                            st.uncertain_adds.remove(identity);
                            clear_op_attempts(&mut st, "add", identity);
                            clear_op_attempts(&mut st, "remove", identity);
                            clear_op_attempts(&mut st, "compensate_remove", identity)
                        };
                        log_sync_recovered(node_id, uid, "compensate_remove", identity, prev + 1, "already_absent");
                    }
                    RemoveOutcome::Definite => {
                        let mut st = self.user_sync.lock().unwrap();
                        record_sync_failure(node_id, &mut st, &mut report, uid, "compensate_remove", identity, "definite");
                    }
                    RemoveOutcome::Ambiguous => {
                        let mut st = self.user_sync.lock().unwrap();
                        record_sync_failure(node_id, &mut st, &mut report, uid, "compensate_remove", identity, "ambiguous");
                    }
                },
            }
        }

        // Phase 2: add every desired user that is not kernel-confirmed with exactly this config.
        for (identity, user) in &desired {
            {
                let st = self.user_sync.lock().unwrap();
                // Either already applied with this config, or an obsolete applied entry (possibly under a
                // credential-derived identity for the same uid) could not be removed yet.
                if st.applied.contains_key(identity) || st.applied.values().any(|old| old.uid == user.uid) {
                    continue;
                }
            }
            let uncertain_prior_add = self.user_sync.lock().unwrap().uncertain_adds.contains(identity);
            if uncertain_prior_add {
                // The previous Add may have reached the kernel even though its response was lost. Confirm absence
                // before adding the current desired config, otherwise an old credential could survive behind an
                // "already exists" answer to the next Add.
                match client.remove_user(&tag, identity).await {
                    Ok(()) => {
                        let prev = {
                            let mut st = self.user_sync.lock().unwrap();
                            st.uncertain_adds.remove(identity);
                            clear_op_attempts(&mut st, "compensate_remove", identity)
                        };
                        log_sync_recovered(node_id, user.uid, "compensate_remove", identity, prev + 1, "confirmed");
                    }
                    Err(e) => match classify_remove_error(&e) {
                        RemoveOutcome::AlreadyAbsent => {
                            let prev = {
                                let mut st = self.user_sync.lock().unwrap();
                                st.uncertain_adds.remove(identity);
                                clear_op_attempts(&mut st, "compensate_remove", identity)
                            };
                            log_sync_recovered(node_id, user.uid, "compensate_remove", identity, prev + 1, "already_absent");
                        }
                        RemoveOutcome::Definite => {
                            let mut st = self.user_sync.lock().unwrap();
                            record_sync_failure(node_id, &mut st, &mut report, user.uid, "compensate_remove", identity, "definite");
                            continue;
                        }
                        RemoveOutcome::Ambiguous => {
                            let mut st = self.user_sync.lock().unwrap();
                            record_sync_failure(node_id, &mut st, &mut report, user.uid, "compensate_remove", identity, "ambiguous");
                            continue;
                        }
                    },
                }
            }
            {
                let st = self.user_sync.lock().unwrap();
                // Another unknown-presence identity for this same panel user could not be cleared yet.
                // Adding the replacement now would leave the old credential usable alongside the new one.
                if st.uncertain_adds.iter().any(|other| other != identity && uid_from_identity(other) == user.uid) {
                    continue;
                }
            }

            let built = match build_users(&self.panel_type, &node, std::slice::from_ref(user), &tag) {
                Ok(mut one) if one.len() == 1 => one.remove(0),
                _ => {
                    // Incomplete/invalid account data is a definite local failure; never an RPC success.
                    let mut st = self.user_sync.lock().unwrap();
                    record_sync_failure(node_id, &mut st, &mut report, user.uid, "add", identity, "invalid_user");
                    continue;
                }
            };

            let add_result = client.add_user(&tag, built).await;
            let succeeded = match &add_result {
                Ok(()) => true,
                Err(e) => match classify_add_error(e) {
                    AddOutcome::AlreadyExists => {
                        // "Already exists" proves only that some credential is registered under this identity,
                        // not that it is the desired config. An earlier attempt may have stored an old password
                        // (or one arrived outside this ledger). Treat it like a possibly-landed Add: compensate
                        // with an explicitly confirmed RemoveUser before adding the desired account again.
                        let mut st = self.user_sync.lock().unwrap();
                        st.uncertain_adds.insert(identity.clone());
                        record_sync_failure(node_id, &mut st, &mut report, user.uid, "add", identity, "already_exists");
                        false
                    }
                    AddOutcome::Definite => {
                        let mut st = self.user_sync.lock().unwrap();
                        record_sync_failure(node_id, &mut st, &mut report, user.uid, "add", identity, "definite");
                        false
                    }
                    AddOutcome::Ambiguous => {
                        let mut st = self.user_sync.lock().unwrap();
                        st.uncertain_adds.insert(identity.clone());
                        record_sync_failure(node_id, &mut st, &mut report, user.uid, "add", identity, "ambiguous");
                        false
                    }
                },
            };
            if succeeded {
                let prev = {
                    let mut st = self.user_sync.lock().unwrap();
                    st.applied.insert(identity.clone(), user.clone());
                    st.uncertain_adds.remove(identity);
                    clear_op_attempts(&mut st, "compensate_remove", identity);
                    clear_op_attempts(&mut st, "remove", identity);
                    clear_op_attempts(&mut st, "add", identity)
                };
                report.added += 1;
                report.newly_applied.push(user.clone());
                let total = prev + 1;
                if total > 1 {
                    tracing::info!(
                        node_id = node_id,
                        uid = user.uid,
                        action = "add",
                        failure_type = "confirmed",
                        attempts = total,
                        "user kernel reconciliation action succeeded"
                    );
                }
            }
        }

        {
            let st = self.user_sync.lock().unwrap();
            report.applied = st.applied.len();
            report.pending_items = pending_items_for(&desired, &st);
            report.pending = report.pending_items.len();
            report.converged = report.pending == 0;
        }
        report
    }

    /// Run one periodic monitor cycle (node monitor + user monitor + cert monitor).
    pub async fn monitor(self: &Arc<Self>, app: &Arc<App>) {
        if self.started_at.elapsed().as_secs() < self.config.update_periodic {
            return;
        }
        if app.s5_frozen.load(std::sync::atomic::Ordering::SeqCst) {
            // Planned maintenance has stopped old sampling. Keep only the pure panel expectation
            // observation alive so newer node/user desires can supersede an in-flight candidate.
            self.observe_node_only(app).await;
            return;
        }
        let Ok(_reload_gate) = app.reload_gate.try_read() else {
            // Writer-held maintenance window: no sampling/effective mutation; pure observation
            // only. This is how A->B->A or newer users can safely supersede an in-flight B.
            self.observe_node_only(app).await;
            return;
        };
        if app.s5_frozen.load(std::sync::atomic::Ordering::SeqCst) {
            self.observe_node_only(app).await;
            return;
        }
        let plane = app.current_plane();
        if !plane.captures(self) {
            return; // stale controller task from a retired generation
        }
        if !self.node_monitor(app).await {
            self.user_monitor(app).await;
        }
        self.cert_monitor(app).await;
    }

    /// Pure expectation observation allowed while the maintenance writer holds the gate or old
    /// service has been frozen. It never mutates controller node/tag/users/limiter/rules, never
    /// reconciles against any kernel and never stops/starts a process. It only submits a fully
    /// validated panel node/user snapshot to the sole executor's serial input boundary.
    async fn observe_node_only(self: &Arc<Self>, app: &Arc<App>) {
        let effective_node = self.node();
        let effective_users = self.current_users();
        let (observed_node, node_ok) = match self.api.get_node_info().await {
            Ok(n) if n.port == 0 => (effective_node.clone(), false),
            Ok(n) => (n, true),
            Err(e) if e.is_not_modified() => (effective_node.clone(), false),
            Err(_) => (effective_node.clone(), false),
        };
        let (observed_users, users_known) = match self.api.get_user_list().await {
            Ok(u) => match self.bind_observed_users(u) {
                Ok(u) => (u, true),
                Err(e) => {
                    tracing::warn!(node_id = self.client_info.node_id, reason = %e, "observed user list rejected during maintenance; effective users retained");
                    (effective_users.clone(), false)
                }
            },
            Err(e) if e.is_not_modified() => (effective_users.clone(), true),
            Err(_) => (effective_users.clone(), false),
        };
        if node_ok && users_known {
            let key = crate::service::traffic::target_key(&self.panel_type, &self.client_info.api_host, self.client_info.node_id);
            if app.submit_node_desire(&key, &observed_node, &observed_users) {
                tracing::info!(
                    event = "s6_node_desire_submitted",
                    stage = "S6",
                    node_id = self.client_info.node_id,
                    old_port = effective_node.port,
                    desired_port = observed_node.port,
                    desired_type = %observed_node.node_type,
                    users = observed_users.len(),
                    observation_only = true,
                    "validated panel node/user expectation submitted during maintenance without touching effective state"
                );
            }
        }
    }

    /// Returns true when a validated node-field change is pending in the sole executor. In that
    /// case the current cycle must skip old-kernel user sampling/reconciliation: the old final
    /// delta is settled only by S5's sealed-generation final read and retired after commit.
    async fn node_monitor(self: &Arc<Self>, app: &Arc<App>) -> bool {
        let _guard = app.op_lock.lock().await;
        let plane = app.current_plane();
        if !plane.captures(self) {
            return false;
        }
        let effective_node = self.node();
        let effective_users = self.current_users();

        // 1. Node info. Only a complete, validated Ok response is a new observation. A zero port,
        // 304, transport error or bad envelope never fabricates a node desire. 2. User list: only
        // validated Ok replaces desired users; 304 keeps the known desired set; any error leaves
        // the known set intact for this observation (no deletion/fabrication).
        let (observed_node, node_ok) = match self.api.get_node_info().await {
            Ok(n) if n.port == 0 => {
                tracing::error!("node {} server port must > 0", self.client_info.node_id);
                (effective_node.clone(), false)
            }
            Ok(n) => (n, true),
            Err(e) if e.is_not_modified() => (effective_node.clone(), false),
            Err(e) => {
                tracing::warn!("node {} get node info failed: {}", self.client_info.node_id, e);
                (effective_node.clone(), false)
            }
        };
        let (observed_users, users_known) = match self.api.get_user_list().await {
            Ok(u) => match self.bind_observed_users(u) {
                Ok(u) => (u, true),
                Err(e) => {
                    tracing::warn!(node_id = self.client_info.node_id, reason = %e, "observed user list rejected; known desired users retained");
                    (effective_users.clone(), false)
                }
            },
            Err(e) if e.is_not_modified() => (effective_users.clone(), true),
            Err(e) => {
                tracing::warn!("node {} get user list failed: {}", self.client_info.node_id, e);
                (effective_users.clone(), false)
            }
        };

        // S6: controller only SUBMITS a validated expectation to the sole executor. It never
        // writes effective node/tag/users, limiter, rules or process state here. If the node
        // fields equal the effective node, ordinary P0-1 user reconciliation below is unchanged.
        // If they differ, submission is possible only when users are known (Ok or 304); network
        // error/bad user envelope neither fabricates nor deletes an expectation.
        let mut submitted = false;
        if node_ok && users_known {
            let key = crate::service::traffic::target_key(&self.panel_type, &self.client_info.api_host, self.client_info.node_id);
            if app.submit_node_desire(&key, &observed_node, &observed_users) {
                submitted = true;
                tracing::info!(
                    event = "s6_node_desire_submitted",
                    stage = "S6",
                    node_id = self.client_info.node_id,
                    old_port = effective_node.port,
                    desired_port = observed_node.port,
                    desired_type = %observed_node.node_type,
                    users = observed_users.len(),
                    "validated panel node/user expectation submitted to the sole reload executor; effective state unchanged until atomic commit"
                );
            }
        }
        let node_differs = node_ok && effective_node != observed_node;
        if node_differs {
            // New node fields are pending in the executor. Keep old effective node/tag/users and
            // normal old service monitoring; do not partially apply users or restart directly.
            if submitted {
                // This first valid observation is being handed to the executor now. Skip only this
                // cycle's old user sampling so S5's sealed-generation final read is the one that
                // settles the old delta (it must not be pre-ACKed by the old control).
                return true;
            }
            // The same desire is already pending and was NOT newly submitted: it is cooling,
            // backing off, or isolated after failure/rollback. Only that version is isolated;
            // the current effective official authority remains fully live and must continue its
            // own P0-1 reconciliation, rules/limiter and P0-2 sampling/reporting. Never apply the
            // rejected/observed node's users to the current plane.
            tracing::info!(
                event = "s6_node_desire_not_applied_current_service_continues",
                stage = "S6",
                node_id = self.client_info.node_id,
                effective_port = effective_node.port,
                pending_port = observed_node.port,
                reason = "pending_desire_not_newly_submitted_isolated_or_waiting",
                "repeated pending/failed node desire is isolated from the healthy current authority; current service sampling/P0-1/P0-2 continue"
            );
        }

        // Only a fully validated Ok list may replace the ordinary same-node desired user set.
        // When the panel node differs (but is isolated/waiting), never overwrite current effective
        // users with the failed desire's user list.
        if users_known && !node_differs {
            *self.users.write().unwrap_or_else(|p| p.into_inner()) = observed_users.clone();
        }

        // 4. Rules (every cycle)
        self.sync_rules(app).await;

        // 5. Ordinary P0-1 reconciliation for the unchanged effective node.
        let tag = self.current_tag();
        let report = self.reconcile_users(&plane.xray_client).await;
        if !report.newly_applied.is_empty() {
            if let Err(e) = plane.limiter.update_inbound_limiter(&tag, &report.newly_applied) {
                tracing::warn!("update limiter failed: {}", e);
            }
        }
        if report.converged {
            if users_known || report.added > 0 || report.removed > 0 {
                tracing::info!(node_id = self.client_info.node_id, "user sync: {}", report.summary());
            }
        } else {
            tracing::warn!(
                node_id = self.client_info.node_id,
                desired = report.desired,
                applied = report.applied,
                pending = report.pending,
                "user sync NOT converged; pending operations stay queued for the next cycle: {}",
                report.summary()
            );
        }
        false
    }
    async fn sync_rules(&self, app: &Arc<App>) {
        if self.config.disable_get_rule {
            return;
        }
        let plane = app.current_plane();
        match self.api.get_node_rule().await {
            Ok(list) if !list.is_empty() => plane.rules.update_rule(&self.current_tag(), list),
            Ok(_) => {}
            Err(e) if e.is_not_modified() => {}
            Err(e) => tracing::warn!("Get rule list failed: {}", e),
        }
    }

    async fn user_monitor(self: &Arc<Self>, app: &Arc<App>) {
        let plane = app.current_plane();
        if !plane.captures(self) {
            return;
        }
        let tag = self.current_tag();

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
                            tracing::info!("User: {} Speed: {} End: nil (Unlimit)", loggable_user_tag(&tag, &user), user.speed_limit);
                            release.push(user.clone());
                            state.limited_users.remove(&key);
                        } else {
                            tracing::info!(
                                "User: {} Speed: {} End: {}",
                                loggable_user_tag(&tag, &key),
                                info.current_speed_limit,
                                format_ts(info.end)
                            );
                        }
                    }
                }
            }
            if !release.is_empty() {
                if let Err(e) = plane.limiter.update_inbound_limiter(&tag, &release) {
                    tracing::warn!("update limiter (release) failed: {}", e);
                }
            }
        }

        // 3. Traffic: non-destructive reads, one atomic durable sample frame, then at most one
        // one-shot report for whitelisted panel clients. There is no reset/clear path here.
        let users = self.current_users();
        let traffic_target = crate::service::traffic::target_key(&self.panel_type, &self.client_info.api_host, self.client_info.node_id);
        // Memory-only readable labels for the derived status view; never persisted to the ledger and
        // does not affect sending semantics.
        plane.traffic.register_target_label(
            &traffic_target,
            crate::service::traffic::TrafficTargetLabel {
                panel_type: self.panel_type.clone(),
                node_id: self.client_info.node_id,
                node_type: self.client_info.node_type.clone(),
                config_tag: if tag.is_empty() { None } else { Some(tag.clone()) },
            },
        );
        let traffic_cycle = plane
            .traffic
            .collect_and_report(
                &plane.xray_client,
                &self.api,
                &traffic_target,
                &self.panel_type,
                &tag,
                &users,
                self.config.disable_upload_traffic,
            )
            .await;
        let mut limit_updates: Vec<UserInfo> = Vec::new();
        let auto_limit = auto_cfg.limit;
        let periodic = self.config.update_periodic as i64;
        // Auto speed limit may only consume the interval increments that were both non-error /
        // non-negative in both directions and durably committed by this sample. Never cumulative
        // read values, partial/ambiguous directions or disabled-period backfill.
        let deltas_by_uid: HashMap<i64, &crate::service::traffic::IntervalDelta> =
            traffic_cycle.sample.interval_deltas.iter().map(|d| (d.uid, d)).collect();
        if auto_limit > 0 {
            let threshold = auto_limit * 1_000_000 * periodic / 8;
            for user in &users {
                if let Some(delta) = deltas_by_uid.get(&user.uid) {
                    let over = delta.download > threshold || delta.upload > threshold;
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
                } else {
                    // Read error / transport ambiguity / anomaly / frozen counter: the interval is
                    // unknown, not zero. Preserve existing warning counts and limit state untouched.
                    continue;
                }
            }
        }
        if !limit_updates.is_empty() {
            if let Err(e) = plane.limiter.update_inbound_limiter(&tag, &limit_updates) {
                tracing::warn!("update limiter (auto speed limit) failed: {}", e);
            }
        }
        if let Some(skip) = &traffic_cycle.dispatch.skipped {
            match skip.as_str() {
                "local_only" => {
                    let pending = plane
                        .traffic
                        .snapshot()
                        .records
                        .iter()
                        .filter(|r| r.target == traffic_target && r.state == crate::service::traffic::RecordState::Pending)
                        .count();
                    if pending > 0 {
                        tracing::info!(
                            node_id = self.client_info.node_id,
                            panel_type = %self.panel_type,
                            pending_records = pending,
                            "traffic accounting is local-only for this panel type: pending obligations persisted, no automatic report sent"
                        );
                    }
                }
                "target_paused" => {
                    tracing::warn!(
                        node_id = self.client_info.node_id,
                        panel_type = %self.panel_type,
                        "traffic target is quarantined after an ambiguous report: automatic reporting paused, local obligations still recorded"
                    );
                }
                "upload_disabled" => {
                    tracing::debug!(
                        node_id = self.client_info.node_id,
                        "traffic upload disabled: no external report; non-destructive watermarks still advanced"
                    );
                }
                "ledger_error" | "auto_send_halted" => {
                    if let Some(err) = &traffic_cycle.dispatch.error {
                        tracing::error!(node_id = self.client_info.node_id, "traffic dispatch fail-closed ({}): {}", skip, err);
                    }
                }
                _ => {}
            }
        }
        if let Some(err) = &traffic_cycle.sample.ledger_error {
            tracing::error!(node_id = self.client_info.node_id, "traffic sample not committed; reporting fails closed: {}", err);
        }
        if !traffic_cycle.dispatch.ambiguous_ids.is_empty() {
            tracing::warn!(
                node_id = self.client_info.node_id,
                records = traffic_cycle.dispatch.ambiguous_ids.len(),
                "traffic records are ambiguous/quarantined; no automatic retry will be attempted"
            );
        }

        // 4. Online devices
        match plane.limiter.get_online_device(&tag) {
            Ok(online) if !online.is_empty() => match self.api.report_node_online_users(&online).await {
                Ok(()) => tracing::info!("Report {} online users", online.len()),
                Err(e) => tracing::warn!("ReportNodeOnlineUsers failed: {}", e),
            },
            Ok(_) => {}
            Err(e) => tracing::warn!("{}", e),
        }

        // 5. Illegal behaviors
        let results = plane.rules.get_detect_result(&tag);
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
            loggable_user_tag(&tag, user),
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

    #[test]
    fn absent_user_is_not_confused_with_missing_inbound_or_ambiguous_rpc() {
        // Protocol/user-absent answers, including the fake kernel's code_name form.
        for msg in [
            "AlterInbound(tag) failed: User tag|a@b|1 not found.",
            "AlterInbound(tag) failed: user \"tag|a@b|1\" not found in inbound \"tag\"",
            "AlterInbound(tag) failed: User V2ray_0.0.0.0_443|handler@example.com|9 not found.",
            "user_not_found",
            "no such user",
        ] {
            assert_eq!(classify_remove_error(msg), RemoveOutcome::AlreadyAbsent, "{msg}");
        }
        // A missing destination is not proof the credential is gone; it must remain applied/pending.
        for msg in [
            "AlterInbound(tag) failed: inbound \"tag\" not found",
            "AlterInbound(tag) failed: failed to get handler: tag",
            "AlterInbound(tag) failed: handler not found",
            "failed to get user handler: not found",
            "failed to remove user: handler not found",
            "user inbound handler not found",
            "AlterInbound(tag) failed: request timed out",
            "AlterInbound(tag) failed: permission denied",
            "AlterInbound(tag) failed: failed to remove user: transport reset",
        ] {
            assert_ne!(classify_remove_error(msg), RemoveOutcome::AlreadyAbsent, "{msg}");
        }
        assert_eq!(classify_remove_error("AlterInbound(tag) failed: invalid argument"), RemoveOutcome::Definite);
        assert_eq!(classify_remove_error("AlterInbound(tag) failed: failed to get handler: tag"), RemoveOutcome::Ambiguous);
    }

    #[test]
    fn add_error_classification_is_conservative() {
        assert_eq!(classify_add_error("user_already_exists"), AddOutcome::AlreadyExists);
        assert_eq!(classify_add_error("AlterInbound(tag) failed: invalid user uuid"), AddOutcome::Definite);
        // Generic server wrappers/transport errors do not prove the kernel rejected the mutation.
        for msg in [
            "AlterInbound(tag) failed: failed to add user: internal I/O error",
            "AlterInbound(tag) failed: transport reset",
            "AlterInbound(tag) failed: permission denied while writing state",
            "simulated_timeout: response_lost",
        ] {
            assert_ne!(classify_add_error(msg), AddOutcome::Definite, "{msg}");
        }
    }
}

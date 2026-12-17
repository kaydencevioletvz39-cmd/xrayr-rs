//! User-sync bookkeeping types and pure classification helpers.
//!
//! The kernel is the source of truth for which credentials can connect, but it
//! has no "list users" RPC. XrayR-rs therefore keeps an *applied* ledger: a
//! user enters it only after the kernel confirmed the AddUser, and leaves it
//! only after the kernel confirmed RemoveUser (or reported that the user is
//! already absent). Anything between the panel's desired list and that ledger
//! is an explicit pending operation with retry/backoff metadata.

use crate::api::{PendingUserHealth, UserInfo, UserSyncHealth};
use crate::xray::grpc::KernelOpError;
use crate::xray::user::build_user_tag;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAction {
    Add,
    Update,
    Remove,
}

impl PendingAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PendingAction::Add => "add",
            PendingAction::Update => "update",
            PendingAction::Remove => "remove",
        }
    }
}

/// Metadata for one user that has not converged yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOp {
    pub action: PendingAction,
    /// Desired record for Add/Update, `None` for Remove.
    pub desired: Option<UserInfo>,
    /// Applied record that must be removed first for Update/Remove.
    pub old: Option<UserInfo>,
    pub attempts: u32,
    pub first_failed_at: i64,
    pub last_attempt_at: i64,
    pub next_retry_at: i64,
    /// The kernel or the account builder explicitly rejected the operation.
    /// The entry is still kept and retried with capped backoff.
    pub permanent: bool,
    /// A previous AddUser had an unknown outcome (timeout/disconnect) or hit
    /// an existing record; retry must compensate with RemoveUser first. This
    /// also protects Xray-core's Shadowsocks validator, whose Add appends
    /// without de-duplicating by email.
    pub add_uncertain: bool,
    pub last_error_kind: String,
    /// Sanitized, truncated diagnostic text for logs/status files. Never sent
    /// to the panel.
    pub last_error: String,
}

impl PendingOp {
    pub fn fresh(action: PendingAction, desired: Option<UserInfo>, old: Option<UserInfo>) -> Self {
        Self {
            action,
            desired,
            old,
            attempts: 0,
            first_failed_at: 0,
            last_attempt_at: 0,
            next_retry_at: 0,
            permanent: false,
            add_uncertain: false,
            last_error_kind: String::new(),
            last_error: String::new(),
        }
    }

    pub fn uid(&self) -> i64 {
        self.desired
            .as_ref()
            .or(self.old.as_ref())
            .map(|u| u.uid)
            .unwrap_or(0)
    }

    pub fn matches(&self, action: PendingAction, desired: Option<&UserInfo>, old: Option<&UserInfo>) -> bool {
        self.action == action && self.desired.as_ref() == desired && self.old.as_ref() == old
    }
}

#[derive(Debug, Default)]
pub struct UserSyncState {
    /// Keyed by the kernel-visible user tag (`{inbound}|{email}|{uid}`).
    pub pending: BTreeMap<String, PendingOp>,
}

/// Retry delay: `base * 2^(attempts-1)`, capped at `max(base, 300)` seconds.
pub fn retry_backoff_secs(base: u64, attempts: u32) -> i64 {
    let base = base.max(1);
    let shift = attempts.saturating_sub(1).min(16);
    base.saturating_mul(1u64 << shift).min(base.max(300)) as i64
}

/// True when the kernel error says this exact user is absent. This is the
/// desired state for RemoveUser. It must not match `inbound "<tag>" not found`
/// or `failed to get handler`, which mean the RPC targeted the wrong inbound.
pub fn is_user_absent(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    if !m.contains("not found") {
        return false;
    }
    // X-Rust: `user "<email>" not found in inbound "<tag>"`.
    if m.contains("user \"") || m.contains("user '") || m.contains("user ") {
        return true;
    }
    false
}

pub fn is_already_exists(message: &str) -> bool {
    message.to_ascii_lowercase().contains("already exists")
}

/// Outcome of a RemoveUser RPC after interpreting explicit kernel replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    AlreadyAbsent,
    /// Transport-level failure: the user may or may not still be present.
    Uncertain,
    /// Explicit rejection (wrong inbound, unsupported, internal error...).
    Rejected,
}

pub fn classify_remove_result(result: &Result<(), KernelOpError>) -> RemoveOutcome {
    match result {
        Ok(()) => RemoveOutcome::Removed,
        Err(e) if e.transport => RemoveOutcome::Uncertain,
        Err(e) if is_user_absent(&e.message) => RemoveOutcome::AlreadyAbsent,
        Err(_) => RemoveOutcome::Rejected,
    }
}

/// Stable error classification for an AddUser failure.
pub fn classify_add_error(e: &KernelOpError) -> &'static str {
    if e.transport {
        return "transport";
    }
    if is_already_exists(&e.message) {
        return "already_exists";
    }
    e.kind()
}

/// Replace credentials/identities in a raw kernel error before it is logged or
/// written to a status file. Emails can embed the panel UUID, and request
/// errors can echo passwords/tags.
pub fn redact_secrets(message: &str, secrets: &[&str]) -> String {
    let mut out = message.to_string();
    for secret in secrets {
        if secret.len() >= 3 {
            out = out.replace(secret, "<redacted>");
        }
    }
    out.chars().take(400).collect()
}

pub fn user_secret_fragments<'a>(user: &'a UserInfo, tag: &'a str, extras: &'a [&'a str]) -> Vec<&'a str> {
    let mut v = vec![
        user.email.as_str(),
        user.uuid.as_str(),
        user.passwd.as_str(),
        tag,
    ];
    v.extend_from_slice(extras);
    v
}

/// Build the health snapshot from the applied snapshot and pending map.
pub fn build_health(
    applied: &[UserInfo],
    desired: &[UserInfo],
    pending: &BTreeMap<String, PendingOp>,
    max_pending_users: usize,
    updated_at: i64,
) -> UserSyncHealth {
    let mut health = UserSyncHealth {
        ok: pending.is_empty() && applied.len() == desired.len(),
        desired: desired.len(),
        applied: applied.len(),
        pending: pending.len(),
        updated_at,
        ..Default::default()
    };
    for op in pending.values() {
        match op.action {
            PendingAction::Add => health.pending_adds += 1,
            PendingAction::Update => health.pending_updates += 1,
            PendingAction::Remove => health.pending_removes += 1,
        }
        if op.permanent {
            health.permanent_failures += 1;
        }
        if op.attempts > 0 {
            health.retrying += 1;
        }
        if op.first_failed_at > 0
            && (health.oldest_failure_at == 0 || op.first_failed_at < health.oldest_failure_at)
        {
            health.oldest_failure_at = op.first_failed_at;
        }
    }
    let mut entries: Vec<&PendingOp> = pending.values().collect();
    entries.sort_by_key(|op| (op.uid(), op.action.as_str()));
    health.pending_users = entries
        .into_iter()
        .take(max_pending_users)
        .map(|op| PendingUserHealth {
            uid: op.uid(),
            action: op.action.as_str().to_string(),
            attempts: op.attempts,
            permanent: op.permanent,
            error_kind: op.last_error_kind.clone(),
            since: op.first_failed_at,
            next_retry_at: op.next_retry_at,
        })
        .collect();
    health
}

#[allow(dead_code)]
pub fn kernel_visible_tag(tag: &str, user: &UserInfo) -> String {
    build_user_tag(tag, user)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(code: Option<tonic::Code>, message: &str, transport: bool) -> KernelOpError {
        KernelOpError {
            code,
            message: message.to_string(),
            transport,
        }
    }

    #[test]
    fn remove_classification_distinguishes_tags_from_users() {
        // X-Rust user absent.
        let e = err(
            Some(tonic::Code::NotFound),
            "AlterInbound(in) failed: user \"in|a@b|1\" not found in inbound \"in\"",
            false,
        );
        assert_eq!(classify_remove_result(&Err(e)), RemoveOutcome::AlreadyAbsent);
        // X-Rust inbound absent: must NOT count as the user being gone.
        let e = err(
            Some(tonic::Code::NotFound),
            "AlterInbound(missing) failed: inbound \"missing\" not found",
            false,
        );
        assert_eq!(classify_remove_result(&Err(e)), RemoveOutcome::Rejected);
        // Xray-core VMess style absence.
        let e = err(None, "AlterInbound(in) failed: User in|a@b|1 not found.", false);
        assert_eq!(classify_remove_result(&Err(e)), RemoveOutcome::AlreadyAbsent);
        // Xray-core missing handler.
        let e = err(None, "AlterInbound(in) failed: failed to get handler: in", false);
        assert_eq!(classify_remove_result(&Err(e)), RemoveOutcome::Rejected);
        // Transport failure is uncertain, not absence.
        let e = err(Some(tonic::Code::Unavailable), "AlterInbound(in) failed: transport error", true);
        assert_eq!(classify_remove_result(&Err(e)), RemoveOutcome::Uncertain);
        assert_eq!(classify_remove_result(&Ok(())), RemoveOutcome::Removed);
    }

    #[test]
    fn add_error_kinds() {
        assert_eq!(classify_add_error(&err(None, "x", true)), "transport");
        let e = err(
            Some(tonic::Code::Internal),
            "AlterInbound(ss) failed: Shadowsocks user \"x\" already exists",
            false,
        );
        assert_eq!(classify_add_error(&e), "already_exists");
        let e = err(Some(tonic::Code::InvalidArgument), "bad flow", false);
        assert_eq!(classify_add_error(&e), "invalid_argument");
        let e = err(Some(tonic::Code::Unimplemented), "not a manager", false);
        assert_eq!(classify_add_error(&e), "unimplemented");
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(retry_backoff_secs(60, 1), 60);
        assert_eq!(retry_backoff_secs(60, 2), 120);
        assert_eq!(retry_backoff_secs(60, 3), 240);
        assert_eq!(retry_backoff_secs(60, 4), 300);
        assert_eq!(retry_backoff_secs(60, 20), 300);
        assert_eq!(retry_backoff_secs(1, 1), 1);
        assert_eq!(retry_backoff_secs(1, 3), 4);
        assert_eq!(retry_backoff_secs(1, 20), 300);
    }

    #[test]
    fn redacts_identities_and_credentials() {
        let raw = "AlterInbound(tag) failed: user \"tag|alice@x|7\" password=secret already exists";
        let out = redact_secrets(raw, &["tag|alice@x|7", "alice@x", "secret"]);
        assert!(!out.contains("alice"));
        assert!(!out.contains("secret"));
        assert!(out.contains("already exists"));
    }

    fn user(uid: i64, email: &str) -> UserInfo {
        UserInfo { uid, email: email.into(), ..Default::default() }
    }

    #[test]
    fn health_counts_pending_actions() {
        let applied = vec![user(1, "a"), user(2, "b")];
        let desired = vec![user(1, "a"), user(3, "c"), user(4, "d")];
        let mut pending = BTreeMap::new();
        let mut add = PendingOp::fresh(PendingAction::Add, Some(user(3, "c")), None);
        add.attempts = 2;
        add.first_failed_at = 100;
        add.next_retry_at = 130;
        add.last_error_kind = "transport".into();
        pending.insert("k3".into(), add);
        let mut rem = PendingOp::fresh(PendingAction::Remove, None, Some(user(2, "b")));
        rem.attempts = 1;
        rem.first_failed_at = 110;
        rem.permanent = true;
        rem.last_error_kind = "invalid_argument".into();
        pending.insert("k2".into(), rem);
        let h = build_health(&applied, &desired, &pending, 32, 200);
        assert!(!h.ok);
        assert_eq!(h.desired, 3);
        assert_eq!(h.applied, 2);
        assert_eq!(h.pending, 2);
        assert_eq!(h.pending_adds, 1);
        assert_eq!(h.pending_removes, 1);
        assert_eq!(h.pending_updates, 0);
        assert_eq!(h.permanent_failures, 1);
        assert_eq!(h.retrying, 2);
        assert_eq!(h.oldest_failure_at, 100);
        assert_eq!(h.pending_users.len(), 2);
        assert_eq!(h.pending_users[0].uid, 2);
        assert_eq!(h.pending_users[0].action, "remove");
        assert_eq!(h.pending_users[1].uid, 3);
        let clean = build_health(&applied, &applied, &BTreeMap::new(), 32, 200);
        assert!(clean.ok);
        assert_eq!(clean.pending, 0);
    }
}

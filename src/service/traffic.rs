//! P0-2 slice 1: non-destructive traffic accounting with a minimal durable obligation ledger.
//!
//! This module is deliberately small and self-contained (no new dependencies, no background tasks,
//! no config surface, no management CLI). It implements the approved default "Plan A":
//!
//! * Xray counters are read through [`XrayClient::read_stat`] only (`reset=false`, never cleared).
//! * Each sample durably commits the new obligations **and** the advanced counter watermarks in the
//!   same checksummed ledger frame (`write_all` + `sync_all` on `config_dir/traffic-ledger.jsonl`).
//! * Before the first socket write of an automatic report, an `attempt_started` frame is made durable
//!   (`in_flight`). A protocol acknowledgement is followed by a durable `acked` frame. Any error, or a
//!   failure to persist the terminal frame, leaves the records `ambiguous`, pauses further automatic
//!   reporting for that target, and never puts them back to `pending`.
//! * Only SSpanel, PMpanel and Proxypanel (the clients with verified strict success envelopes) are
//!   auto-sent. Everything else stays durable-local `pending` in this slice.
//! * `disable_upload_traffic=true` only stops reporting: no reset, no deletion, no new obligations;
//!   watermarks still advance so re-enabling reports only later increments.
//!
//! The ledger never stores e-mail addresses, UUIDs, tokens or raw counter names: counters are keyed by
//! a SHA-256 of their full name, and obligations only carry the numeric panel uid plus integer bytes.

use crate::api::{Api, UserInfo, UserTraffic};
use crate::xray::grpc::StatRead;
use crate::xray::user::build_user_tag;
use crate::xray::XrayClient;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(any(test, feature = "test-utils"))]
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fixed ledger filename inside the resolved config directory. No configuration knob is added.
pub const TRAFFIC_LEDGER_FILE: &str = "traffic-ledger.jsonl";
/// Derived, read-only status view written atomically by the live lock-owning manager. Never read
/// back for recovery and never written by a contender or by the read-only CLI.
pub const TRAFFIC_STATUS_FILE: &str = "traffic-status.json";
/// Stable schema identifier for `traffic-status.json` and `xrayr traffic-status` stdout.
pub const TRAFFIC_STATUS_SCHEMA: &str = "xrayr-traffic-status-v1";
/// G0 only: fixed, conservative soft-warning levels. These are read-only advisory thresholds, not
/// configuration, quotas or blockers. No automatic deletion/compaction/sampling gate uses them.
pub const TRAFFIC_CAPACITY_SOFT_WARN_BYTES: u64 = 16 * 1024 * 1024;
pub const TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS: u64 = 1;
pub const TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED: u64 = 100_000;
pub const TRAFFIC_DISPOSITION_SCHEMA: &str = "xrayr-traffic-disposition-v1";
const LEDGER_VERSION: u32 = 1;
/// Disposition audit frames are explicitly version 2. Existing event frames keep their v1 spelling
/// and checksums so old ledgers/raw fixtures remain byte-for-byte compatible; new readers accept
/// both versions, while old v1-only readers fail closed on a v2 frame without rewriting anything.
const DISPOSITION_EVENT_VERSION: u32 = 2;
const MAX_OPERATION_ID_CHARS: usize = 128;
const MAX_OPERATOR_CHARS: usize = 128;
const MAX_REASON_CHARS: usize = 512;
const MAX_EVIDENCE_CHARS: usize = 1024;
const MAX_EVIDENCE_SUMMARY_CHARS: usize = 256;

/// Lifecycle of one durable local obligation. `InFlight` on disk after a crash is treated as
/// `Ambiguous` on recovery (see `load_and_open`); it is never auto-sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordState {
    Pending,
    InFlight,
    Acked,
    Ambiguous,
    /// Human approved one more explicit attempt of the original ambiguous batch. Not pending and
    /// never sent automatically more than once per approval.
    ResendApproved,
    /// Human verified with evidence that the ambiguous batch was actually credited upstream.
    CreditedVerified,
    /// Human wrote off the ambiguous batch as a loss. This never fabricates `acked`/credited.
    LossWrittenOff,
}

impl RecordState {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordState::Pending => "pending",
            RecordState::InFlight => "in_flight",
            RecordState::Acked => "acked",
            RecordState::Ambiguous => "ambiguous",
            RecordState::ResendApproved => "resend_approved",
            RecordState::CreditedVerified => "credited_verified",
            RecordState::LossWrittenOff => "loss_written_off",
        }
    }
}

/// A durable obligation: bytes observed in one target/generation sample for one panel user.
/// Both values are non-negative integer bytes. No credentials or counter names are stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationRecord {
    pub id: String,
    pub target: String,
    pub generation: String,
    pub uid: i64,
    pub upload: i64,
    pub download: i64,
    pub state: RecordState,
    pub attempts: u32,
    /// Stable identity of the first durable send batch (derived from target/generation/canonical
    /// original record ids). `None` until the first persisted `attempt_started`.
    pub batch_id: Option<String>,
}

/// Read-only segment of a target's in-memory byte counts; one entry per durable watermark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatermarkView {
    pub target: String,
    pub generation: String,
    /// Lowercase SHA-256 hex of the full counter name (`user>>>...>>>traffic>>>uplink|downlink`).
    pub counter: String,
    pub value: i64,
}

/// A counter frozen by an anomaly (negative value, regression, or Missing after a known watermark).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenCounterView {
    pub target: String,
    pub generation: String,
    pub counter: String,
    pub reason: String,
}

/// Read-only snapshot for logs/tests. This slice has no export/CLI/management surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub generation: String,
    pub ledger_path: PathBuf,
    /// Corruption / unsupported format / unrecoverable rollback failure. When set, the manager is
    /// fail-closed: it never sends and never appends until a successful restart.
    pub ledger_error: Option<String>,
    pub last_error: Option<String>,
    /// Set when an ACK/error terminal state could not be made durable. No further auto-send happens
    /// in this process (records stay in memory as ambiguous; disk still has `attempt_started`).
    pub auto_send_halted: Option<String>,
    pub records: Vec<ObligationRecord>,
    pub watermarks: Vec<WatermarkView>,
    pub frozen: Vec<FrozenCounterView>,
    pub paused_targets: Vec<String>,
    /// Runtime collection gate: active | sealing | sealed | frozen_degraded.
    pub collection_state: String,
    pub degraded_reason_kind: Option<String>,
    pub sealed_generations: Vec<SealedGeneration>,
}

/// In-memory-only readable labels for one opaque target hash. Never persisted to the ledger and
/// never sourced from secrets. Offline status derives the same shape from the local config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTargetLabel {
    pub panel_type: String,
    pub node_id: i64,
    pub node_type: String,
    pub config_tag: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCounts {
    pub pending: u64,
    pub in_flight: u64,
    pub ambiguous: u64,
    pub acked: u64,
    pub resend_approved: u64,
    pub credited_verified: u64,
    pub loss_written_off: u64,
}

/// G0 read-only advisory estimate: logical size of the public `StatusRecord` JSON projection per
/// state. It is not persisted frame bytes and is never added to physical/committed bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEstimatedBytes {
    pub pending: u64,
    pub resend_approved: u64,
    pub in_flight: u64,
    pub ambiguous: u64,
    pub acked: u64,
    pub credited_verified: u64,
    pub loss_written_off: u64,
    pub total: u64,
}

/// G0 per-generation counts over the complete durable replay state (never a view-filtered subset).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationLedgerCounts {
    pub generation: String,
    pub records: u64,
    pub sealed: u64,
    pub reserved: u64,
    pub activated: u64,
    pub terminated_unsealed: u64,
    pub dispositions: u64,
    pub watermarks: u64,
    pub frozen: u64,
}

/// G0 additive, read-only capacity observation. No fields here are recovery inputs or limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerCapacityMetrics {
    /// True only when derived from a successfully replayed ledger (or a known-absent offline ledger).
    pub available: bool,
    /// Exact actual encoded bytes of complete committed frames from the real ledger.
    pub committed_bytes: u64,
    /// Physical file length observed under the same lock/handle at this view's lock point.
    pub physical_file_bytes: u64,
    /// Bytes after the last complete newline, reported separately and never counted twice.
    pub uncommitted_tail_bytes: u64,
    pub committed_frames: u64,
    pub highest_committed_seq: u64,
    pub estimated_state_bytes: StatusEstimatedBytes,
    pub oldest_unsettled_record_id: Option<String>,
    pub oldest_unsettled_record_seq: Option<u64>,
    pub oldest_unsettled_age_frames: Option<u64>,
    pub generations: Vec<GenerationLedgerCounts>,
    /// Derived projection size only; never canonical ledger bytes.
    pub derived_status_file_bytes: Option<u64>,
}

/// Final trusted observation boundary for one counter at generation seal time. Missing-never-
/// established is never fabricated as numeric zero and carries no watermark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealBoundary {
    pub target: String,
    pub generation: String,
    pub counter_hash: String,
    /// `value` or `missing_never_established`.
    pub kind: String,
    pub observed: Option<i64>,
    pub watermark: Option<i64>,
    pub reporting_disabled: bool,
    /// Owning user id and direction (`uplink`/`downlink`) allow replay to bind final records to
    /// observed users/amounts without ever persisting raw user tags or counter names.
    #[serde(default)]
    pub uid: Option<i64>,
    #[serde(default)]
    pub direction: Option<String>,
}

/// Durable sealed-generation fact reconstructed from one atomic v2 `seal` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedGeneration {
    pub generation: String,
    #[serde(default)]
    pub seal_seq: u64,
    pub created_record_ids: Vec<String>,
    pub boundaries: Vec<SealBoundary>,
    pub targets_disabled: Vec<String>,
    /// Set only on the returned receipt: this call was an idempotent already-sealed read.
    #[serde(skip)]
    pub already_sealed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealUser {
    pub uid: i64,
    /// Transient full counter user tag (e.g. build_user_tag output); hashed in boundaries.
    pub user_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealTargetPlan {
    pub target: String,
    pub tag: String,
    pub users: Vec<SealUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SealPlan {
    pub targets: Vec<SealTargetPlan>,
}

/// Outcome of `TrafficManager::seal_generation`. `NotSealedDefinite` guarantees nothing was written;
/// `IndeterminatePersistence` is never success and puts collection into frozen_degraded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealOutcome {
    Sealed(SealedGeneration),
    NotSealedDefinite { reason: &'static str },
    IndeterminatePersistence { reason: &'static str },
}

// ---------------------------------------------------------------------------
// S3 authority lifecycle boundary (frozen v0.3). No runtime wiring in this slice.
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveEvidence {
    pub executor_id: String,
    pub predecessor_generation: String,
    pub predecessor_pid: Option<u32>,
    pub predecessor_cleanup_confirmed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateReadyEvidence {
    pub candidate_pid: u32,
    pub api_ready_asserted: bool,
    pub api_port: Option<u16>,
    pub readiness_evidence_sha256: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupConfirmedEvidence {
    pub executor_id: String,
    pub generation: String,
    pub candidate_pid: Option<u32>,
    pub cleanup_confirmed: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateReason {
    ApiUnreadable,
    EarlyExit,
    SpawnFailed,
    SealIndeterminate,
    OperatorAbort,
    RecoveryCleanup,
}
impl TerminateReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::ApiUnreadable => "api_unreadable",
            Self::EarlyExit => "early_exit",
            Self::SpawnFailed => "spawn_failed",
            Self::SealIndeterminate => "seal_indeterminate",
            Self::OperatorAbort => "operator_abort",
            Self::RecoveryCleanup => "recovery_cleanup",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "api_unreadable" => Some(Self::ApiUnreadable),
            "early_exit" => Some(Self::EarlyExit),
            "spawn_failed" => Some(Self::SpawnFailed),
            "seal_indeterminate" => Some(Self::SealIndeterminate),
            "operator_abort" => Some(Self::OperatorAbort),
            "recovery_cleanup" => Some(Self::RecoveryCleanup),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnknownTailRisk {
    #[serde(rename = "unknown_tail_possible")]
    Possible,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationClosure {
    pub generation: String,
    pub reason_code: String,
    pub risk: UnknownTailRisk,
    pub unknown_tail_possible: bool,
    pub executor_id: String,
    pub candidate_pid: Option<u32>,
    pub cleanup_confirmed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveReject {
    StaleGenerationHandle,
    CurrentNotClosed,
    InvalidEvidence,
    CleanupUnconfirmed,
    PredecessorMismatch,
    RecoveryReviewRequired,
    LedgerFailClosed,
    BindingDegraded,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveAttemptReport {
    pub predecessor_generation: String,
    pub attempted_generation: String,
    pub rollback_succeeded: bool,
}
#[derive(Debug)]
pub enum ReserveOutcome {
    Reserved(GenerationAttempt),
    Rejected { reason: ReserveReject },
    IndeterminatePersistence { reason: &'static str, report: ReserveAttemptReport },
}
pub struct GenerationAttempt {
    core: Arc<AuthorityCore>,
    generation: String,
    executor_id: String,
    reservation_seq: u64,
}
impl GenerationAttempt {
    pub fn generation(&self) -> &str {
        &self.generation
    }
    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }
}
impl std::fmt::Debug for GenerationAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerationAttempt").field("generation", &self.generation).field("executor_id", &self.executor_id).field("reservation_seq", &self.reservation_seq).finish()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivateReject {
    StaleOrForeignAttempt,
    NoCurrentReservation,
    ReservationMismatch,
    AlreadyActivated,
    InvalidEvidence,
    RecoveryReviewRequired,
    LedgerFailClosed,
    BindingDegraded,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivateAttemptReport {
    pub attempted_generation: String,
    pub candidate_pid: u32,
    pub rollback_succeeded: bool,
}
#[derive(Debug)]
pub enum ActivateOutcome {
    Activated(Arc<TrafficManager>),
    Rejected { reason: ActivateReject },
    IndeterminatePersistence { reason: &'static str, report: ActivateAttemptReport },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminateReject {
    StaleGenerationHandle,
    NeverActivated,
    NotReservedOrActivated,
    InvalidEvidence,
    CleanupUnconfirmed,
    PidOrExecutorMismatch,
    AlreadySealed,
    TerminationConflict,
    LedgerFailClosed,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminateOutcome {
    TerminatedUnsealed { receipt: GenerationClosure },
    AlreadyApplied { receipt: GenerationClosure },
    Rejected { reason: TerminateReject },
    IndeterminatePersistence { reason: &'static str },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityHealth {
    Healthy,
    Sealing,
    FrozenDegraded,
    ReserveBindingDegraded,
    ActivationBindingDegraded,
    TerminationDegraded,
    RecoveryReview,
    LedgerFailClosed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveredDisk {
    ReservedUnconfirmed,
    ActivatedUnsealed,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerationState {
    NeverActivated,
    LegacyUnsealed,
    ReservedUnconfirmed { executor_id: String, predecessor_generation: String },
    BoundActive,
    RecoveryReview { recovered_from: RecoveredDisk },
    Sealed(SealedGeneration),
    TerminatedUnsealed { reason_code: String, risk: UnknownTailRisk, unknown_tail_possible: bool },
    AuthorityDegraded,
}

/// Testable async stat reader boundary. Production seal always uses `XrayClient::read_stat`
/// (StatsService reset=false); tests may supply a deterministic loopback/in-memory implementation.
#[async_trait::async_trait]
pub trait SealStatReader: Send + Sync {
    async fn read_stat(&self, counter: &str) -> StatRead;
}

#[async_trait::async_trait]
impl SealStatReader for XrayClient {
    async fn read_stat(&self, counter: &str) -> StatRead {
        XrayClient::read_stat(self, counter).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetStatus {
    pub target: String,
    pub labels_known: bool,
    pub panel_type: Option<String>,
    pub node_id: Option<i64>,
    pub node_type: Option<String>,
    pub config_tag: Option<String>,
    pub auto_send_allowed: bool,
    pub quarantined: bool,
    pub paused: bool,
    pub counts: StatusCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRecord {
    pub id: String,
    pub target: String,
    pub generation: String,
    pub uid: i64,
    pub upload: i64,
    pub download: i64,
    pub state: String,
    pub attempts: u32,
    pub batch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusWatermark {
    pub target: String,
    pub generation: String,
    pub counter_hash: String,
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFrozen {
    pub target: String,
    pub generation: String,
    pub counter_hash: String,
    pub reason_code: String,
}

/// Durable human disposition audit record (also persisted in v2 `disposition` frames). Only the
/// bounded evidence summary/digest is stored; operator/reason/evidence are non-secret human input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionAudit {
    pub operation_id: String,
    /// `verify-credited`, `approve-resend` or `write-off-loss`.
    pub action: String,
    /// For `approve-resend`: `confirmed-not-credited` or `accept-duplicate-risk`; otherwise null.
    pub basis: Option<String>,
    pub target: String,
    pub generation: String,
    pub batch_id: String,
    pub record_ids: Vec<String>,
    pub operator: String,
    pub reason: String,
    pub evidence_sha256: Option<String>,
    pub evidence_summary: Option<String>,
    pub prior_state: String,
    pub prior_attempts: u32,
    pub new_state: String,
    pub resulting_attempts: u32,
    /// Whether this target still had unresolved ambiguous work after the disposition was applied.
    pub target_still_paused: bool,
}

/// Deterministic, secret-free read-only export schema (`xrayr-traffic-status-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStatus {
    pub schema: String,
    pub source: String,
    pub generation_current: Option<String>,
    pub ledger_present: bool,
    pub ledger_healthy: bool,
    pub ledger_error_kind: Option<String>,
    pub live_only_fields_available: bool,
    pub auto_send_halted: bool,
    pub halt_reason_kind: Option<String>,
    pub last_error_kind: Option<String>,
    pub reporting_disabled: bool,
    pub reporting_disabled_known: bool,
    pub uncommitted_tail_bytes: u64,
    pub paused_targets: Vec<String>,
    pub totals: StatusCounts,
    pub targets: Vec<TargetStatus>,
    pub records: Vec<StatusRecord>,
    pub watermarks: Vec<StatusWatermark>,
    pub frozen: Vec<StatusFrozen>,
    /// Append-only human disposition audit history, in ledger order. Additive to the v1 schema.
    pub dispositions: Vec<DispositionAudit>,
    pub collection_state: String,
    pub degraded_reason_kind: Option<String>,
    pub current_generation_sealed: bool,
    pub sealed_generations: Vec<SealedGeneration>,
    /// G0 additive advisory observation. Absent in older derived files => conservative defaults;
    /// never consulted by sampling/reporting/sealing/dispatch/reload.
    #[serde(default)]
    pub ledger_capacity: LedgerCapacityMetrics,
    #[serde(default = "default_capacity_pressure")]
    pub capacity_pressure: String,
    #[serde(default)]
    pub capacity_alert_reasons: Vec<String>,
    #[serde(default = "default_soft_warn_bytes")]
    pub capacity_soft_warn_bytes: u64,
    #[serde(default = "default_soft_warn_ambiguous")]
    pub capacity_soft_warn_ambiguous_records: u64,
    #[serde(default = "default_soft_warn_unsettled")]
    pub capacity_soft_warn_unsettled_records: u64,
}

fn default_capacity_pressure() -> String {
    "none".to_string()
}
fn default_soft_warn_bytes() -> u64 {
    TRAFFIC_CAPACITY_SOFT_WARN_BYTES
}
fn default_soft_warn_ambiguous() -> u64 {
    TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS
}
fn default_soft_warn_unsettled() -> u64 {
    TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED
}

/// Deterministic stdout receipt for `xrayr traffic-disposition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionReceipt {
    pub schema: String,
    pub already_applied: bool,
    pub operation_id: String,
    pub action: String,
    pub basis: Option<String>,
    pub target: String,
    pub generation: String,
    pub batch_id: String,
    pub record_ids: Vec<String>,
    pub prior_state: String,
    pub prior_attempts: u32,
    pub new_state: String,
    pub resulting_attempts: u32,
    pub target_still_paused: bool,
}

/// Input for one offline human disposition. This is a request value, not a persisted type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispositionRequest {
    pub action: String,
    pub basis: Option<String>,
    pub target: String,
    pub generation: String,
    pub batch_id: String,
    pub operation_id: String,
    pub operator: String,
    pub reason: String,
    pub evidence: Option<String>,
}

/// Safe stable disposition CLI error; never embeds raw ledger/HTTP errors or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficDispositionError {
    pub kind: &'static str,
    pub message: String,
}

impl std::fmt::Display for TrafficDispositionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.message, self.kind)
    }
}
impl std::error::Error for TrafficDispositionError {}

/// Safe, stable CLI error. `message` never embeds raw ledger/config/HTTP error text or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficStatusError {
    pub kind: &'static str,
    pub message: String,
}

impl std::fmt::Display for TrafficStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.message, self.kind)
    }
}

impl std::error::Error for TrafficStatusError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntervalDelta {
    pub uid: i64,
    pub upload: i64,
    pub download: i64,
}

/// One user's two non-destructive readings for this cycle. `user_tag` is only used transiently to
/// hash the full counter name and is never written to the ledger.
#[derive(Debug, Clone)]
pub struct SampledUser {
    pub uid: i64,
    pub user_tag: String,
    pub up: StatRead,
    pub down: StatRead,
}

#[derive(Debug, Clone, Default)]
pub struct SampleOutcome {
    /// Newly committed pending records (empty when disabled, when there is no delta, or on failure).
    pub created: Vec<ObligationRecord>,
    /// Per-cycle interval bytes usable by the existing auto-speed-limit logic. Only users whose up
    /// and down readings were both non-error, non-anomalous and non-negative, and whose watermark
    /// advance / obligations were durably committed, appear here. Never raw cumulative values.
    pub interval_deltas: Vec<IntervalDelta>,
    pub warnings: Vec<String>,
    pub ledger_error: Option<String>,
    pub committed_seq: Option<u64>,
    /// Set when collection is refused by the generation gate (sealed/sealing/frozen_degraded).
    pub skipped: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DispatchOutcome {
    /// Record ids whose `attempt_started` frame was durable before the one network call.
    pub attempted_ids: Vec<String>,
    pub acked_ids: Vec<String>,
    pub ambiguous_ids: Vec<String>,
    /// `local_only`, `upload_disabled`, `target_paused`, `ledger_error`, `auto_send_halted`,
    /// `no_pending` or `none`.
    pub skipped: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CycleReport {
    pub sample: SampleOutcome,
    pub dispatch: DispatchOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StoredRecord {
    id: String,
    target: String,
    generation: String,
    uid: i64,
    upload: i64,
    download: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WatermarkFrame {
    target: String,
    generation: String,
    counter: String,
    value: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FrozenFrame {
    target: String,
    generation: String,
    counter: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LedgerEvent {
    Commit {
        generation: String,
        records: Vec<StoredRecord>,
        watermarks: Vec<WatermarkFrame>,
        /// Complete frozen-counter set for this manager, persisted so anomalies survive restart.
        frozen: Vec<FrozenFrame>,
    },
    AttemptStarted {
        attempt_no: u32,
        record_ids: Vec<String>,
    },
    Acked {
        record_ids: Vec<String>,
    },
    Ambiguous {
        record_ids: Vec<String>,
        reason: String,
    },
    /// v2-only human disposition: audit + record terminal/approved state in one atomic frame.
    Disposition {
        operation_id: String,
        action: String,
        basis: Option<String>,
        target: String,
        generation: String,
        batch_id: String,
        record_ids: Vec<String>,
        operator: String,
        reason: String,
        evidence_sha256: Option<String>,
        evidence_summary: Option<String>,
        prior_state: String,
        prior_attempts: u32,
        new_state: String,
        resulting_attempts: u32,
        target_still_paused: bool,
    },
    /// v2-only final generation seal: optional final obligations + advanced watermarks + final
    /// trusted observation boundaries + sealed fact, committed in exactly one frame.
    Seal {
        generation: String,
        records: Vec<StoredRecord>,
        watermarks: Vec<WatermarkFrame>,
        boundaries: Vec<SealBoundary>,
        targets_disabled: Vec<String>,
    },
    GenerationReserved {
        generation: String,
        executor_id: String,
        predecessor_generation: String,
        predecessor_pid: Option<u32>,
        predecessor_cleanup_confirmed: bool,
    },
    GenerationActivated {
        generation: String,
        executor_id: String,
        candidate_pid: u32,
        api_ready_asserted: bool,
        api_port: Option<u16>,
        readiness_evidence_sha256: Option<String>,
    },
    GenerationTerminatedUnsealed {
        generation: String,
        executor_id: String,
        candidate_pid: Option<u32>,
        cleanup_confirmed: bool,
        reason_code: String,
        risk: UnknownTailRisk,
        unknown_tail_possible: bool,
    },
}

fn event_frame_version(event: &LedgerEvent) -> u32 {
    match event {
        LedgerEvent::Disposition { .. }
        | LedgerEvent::Seal { .. }
        | LedgerEvent::GenerationReserved { .. }
        | LedgerEvent::GenerationActivated { .. }
        | LedgerEvent::GenerationTerminatedUnsealed { .. } => DISPOSITION_EVENT_VERSION,
        _ => LEDGER_VERSION,
    }
}

/// Stable batch identity derived only from the original durable send identity. Record ids are
/// canonicalized by sorting; the same records resent later keep the same batch id.
pub fn derive_batch_id(target: &str, generation: &str, record_ids: &[String]) -> String {
    let mut ids: Vec<&str> = record_ids.iter().map(String::as_str).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"xrayr-traffic-batch-v1\0");
    hasher.update(target.as_bytes());
    hasher.update(b"\0");
    hasher.update(generation.as_bytes());
    hasher.update(b"\0");
    for id in ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\0");
    }
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Frame {
    v: u32,
    seq: u64,
    checksum: String,
    event: LedgerEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct WatermarkKey {
    target: String,
    generation: String,
    counter: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReservedFact {
    executor_id: String,
    predecessor_generation: String,
    predecessor_pid: Option<u32>,
    reservation_seq: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct ActivatedFact {
    executor_id: String,
    candidate_pid: u32,
    api_port: Option<u16>,
    readiness_evidence_sha256: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct TerminatedFact {
    executor_id: String,
    candidate_pid: Option<u32>,
    reason_code: String,
}

/// Exactly the three clients whose current success envelope is strict and verified in the contract.
/// The V2Board aliases (V2board/NewV2board/Xboard), V2RaySocks, GoV2Panel and BunPanel stay local-only.
pub fn is_auto_send_panel(panel_type: &str) -> bool {
    matches!(panel_type, "SSpanel" | "PMpanel" | "Proxypanel")
}

/// Normalize an API base URL for fingerprinting without retaining credentials, query strings or
/// fragments: strips userinfo (`user:pass@`), query (`?...`), fragment (`#...`), surrounding
/// whitespace and trailing slashes, then lowercases ASCII for a stable scheme/host/path spelling.
fn normalize_api_host(api_host: &str) -> String {
    let trimmed = api_host.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_fragment.split('?').next().unwrap_or(without_fragment);
    let without_userinfo = match without_query.find("://") {
        Some(pos) => {
            let authority_start = pos + 3;
            let after_scheme = &without_query[authority_start..];
            // Userinfo can only appear in the authority component, never in the path.
            let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
            let (authority, rest) = after_scheme.split_at(authority_end);
            match authority.rfind('@') {
                Some(at) => format!("{}{}{}", &without_query[..authority_start], &authority[at + 1..], rest),
                None => without_query.to_string(),
            }
        }
        None => without_query.to_string(),
    };
    without_userinfo.trim_end_matches('/').to_ascii_lowercase()
}

/// Deterministic, opaque SHA-256 target id (64 lowercase hex chars). It covers panel type,
/// normalized api_host and node id, but the ledger/snapshot only ever see this hash: raw hosts,
/// userinfo, query tokens, internal addresses, e-mails and API keys are never persisted. Logs use
/// the numeric node id separately.
pub fn target_key(panel_type: &str, api_host: &str, node_id: i64) -> String {
    let normalized_host = normalize_api_host(api_host);
    let mut hasher = Sha256::new();
    hasher.update(b"xrayr-traffic-target-v1\0");
    hasher.update(panel_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_host.as_bytes());
    hasher.update(b"\0");
    hasher.update(node_id.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn random_generation() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn valid_executor_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}
fn valid_sha256_hex(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// v0.4 errata C: predecessor_pid is the exact durable predecessor identity, never an optional
/// check switch. Some(0) is always invalid; durable None accepts only None; pure legacy requires
/// a trusted Some(nonzero) assertion. Returns "invalid_pid" or "mismatch".
fn predecessor_pid_rule(activated: Option<&ActivatedFact>, terminated: Option<&TerminatedFact>, supplied: Option<u32>) -> Result<(), &'static str> {
    if supplied == Some(0) {
        return Err("invalid_pid");
    }
    if let Some(act) = activated {
        return if supplied == Some(act.candidate_pid) { Ok(()) } else { Err("mismatch") };
    }
    if let Some(term) = terminated {
        return if supplied == term.candidate_pid { Ok(()) } else { Err("mismatch") };
    }
    // Pure legacy predecessor with no new activated/terminated PID fact.
    if matches!(supplied, Some(pid) if pid != 0) { Ok(()) } else { Err("mismatch") }
}

fn counter_hash(full_counter_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(full_counter_name.as_bytes());
    hex::encode(hasher.finalize())
}

fn frame_checksum(v: u32, seq: u64, event: &LedgerEvent) -> Result<String, String> {
    let event_json = serde_json::to_string(event).map_err(|e| format!("serialize ledger event failed: {}", e))?;
    let mut hasher = Sha256::new();
    hasher.update(format!("v={}|seq={}|event=", v, seq).as_bytes());
    hasher.update(event_json.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Default, Clone)]
struct ReplayState {
    records: BTreeMap<String, ObligationRecord>,
    watermarks: HashMap<WatermarkKey, i64>,
    frozen: HashMap<WatermarkKey, String>,
    paused_targets: HashSet<(String, String)>,
    dispositions: Vec<DispositionAudit>,
    disposition_ops: HashMap<String, usize>,
    sealed: BTreeMap<String, SealedGeneration>,
    reserved: BTreeMap<String, ReservedFact>,
    activated: BTreeMap<String, ActivatedFact>,
    terminated: BTreeMap<String, TerminatedFact>,
    lifecycle_current: Option<String>,
}

impl ReplayState {
    fn recompute_paused(&mut self) {
        self.paused_targets.clear();
        for record in self.records.values() {
            // Raw InFlight is unresolved too: offline disposition/replay must keep the target paused
            // when another batch on the same target has a raw attempt with no terminal event yet.
            // Live dispatch never calls this after AttemptStarted, so its own in-flight resend does
            // not self-pause; healthy restart first persists that raw InFlight as explicit Ambiguous.
            if matches!(record.state, RecordState::Ambiguous | RecordState::InFlight) {
                self.paused_targets.insert((record.generation.clone(), record.target.clone()));
            }
        }
    }

    fn apply(&mut self, event: &LedgerEvent) -> Result<(), String> {
        match event {
            LedgerEvent::Commit {
                generation,
                records,
                watermarks,
                frozen,
            } => {
                if generation.is_empty() {
                    return Err("commit event has empty generation".into());
                }
                if self.sealed.contains_key(generation) {
                    return Err(format!("commit for already sealed generation {}", generation));
                }
                if self.terminated.contains_key(generation) {
                    return Err(format!("commit for terminated generation {}", generation));
                }
                if let Some(current) = &self.lifecycle_current {
                    if generation != current || !self.activated.contains_key(current) {
                        return Err("commit must target the current activated generation".into());
                    }
                } else if self.reserved.contains_key(generation) || self.activated.contains_key(generation) {
                    return Err("commit for non-current generation".into());
                }
                for record in records {
                    if record.id.is_empty()
                        || record.target.is_empty()
                        || record.generation.is_empty()
                        || record.upload < 0
                        || record.download < 0
                        || record.upload == 0 && record.download == 0
                    {
                        return Err(format!("invalid obligation record {}", record.id));
                    }
                    if record.generation != *generation {
                        return Err(format!("record {} generation mismatch", record.id));
                    }
                    if self.records.contains_key(&record.id) {
                        return Err(format!("duplicate record id {}", record.id));
                    }
                    self.records.insert(
                        record.id.clone(),
                        ObligationRecord {
                            id: record.id.clone(),
                            target: record.target.clone(),
                            generation: record.generation.clone(),
                            uid: record.uid,
                            upload: record.upload,
                            download: record.download,
                            state: RecordState::Pending,
                            attempts: 0,
                            batch_id: None,
                        },
                    );
                }
                for mark in watermarks {
                    if mark.target.is_empty() || mark.generation.is_empty() || mark.counter.is_empty() || mark.value < 0 {
                        return Err("invalid watermark entry".into());
                    }
                    if mark.generation != *generation {
                        return Err("watermark generation mismatch".into());
                    }
                    let key = WatermarkKey {
                        target: mark.target.clone(),
                        generation: mark.generation.clone(),
                        counter: mark.counter.clone(),
                    };
                    if let Some(previous) = self.watermarks.get(&key) {
                        if mark.value < *previous {
                            return Err(format!("watermark regression for counter {}", mark.counter));
                        }
                    }
                    self.watermarks.insert(key, mark.value);
                }
                for mark in frozen {
                    if mark.target.is_empty()
                        || mark.generation.is_empty()
                        || mark.counter.is_empty()
                        || mark.reason.is_empty()
                    {
                        return Err("invalid frozen-counter entry".into());
                    }
                    if mark.generation != *generation {
                        return Err("frozen-counter generation mismatch".into());
                    }
                    self.frozen.insert(
                        WatermarkKey {
                            target: mark.target.clone(),
                            generation: mark.generation.clone(),
                            counter: mark.counter.clone(),
                        },
                        mark.reason.clone(),
                    );
                }
                Ok(())
            }
            LedgerEvent::AttemptStarted { attempt_no, record_ids } => {
                if *attempt_no == 0 || record_ids.is_empty() {
                    return Err("invalid attempt_started event".into());
                }
                let unique: HashSet<&String> = record_ids.iter().collect();
                if unique.len() != record_ids.len() {
                    return Err("attempt_started has duplicate record ids".into());
                }
                let first = self.records.get(&record_ids[0]).ok_or_else(|| format!("attempt for unknown record {}", record_ids[0]))?;
                let target = first.target.clone();
                let generation = first.generation.clone();
                let batch_id = derive_batch_id(&target, &generation, record_ids);
                for id in record_ids {
                    let record = self.records.get(id).ok_or_else(|| format!("attempt for unknown record {}", id))?;
                    if record.target != target || record.generation != generation {
                        return Err("attempt batch mixes targets/generations".into());
                    }
                    match record.state {
                        RecordState::Pending => {
                            if *attempt_no != 1 || record.attempts != 0 {
                                return Err(format!("pending record {} must start at attempt 1", id));
                            }
                            if let Some(existing) = &record.batch_id {
                                if existing != &batch_id {
                                    return Err("pending record batch_id mismatch".into());
                                }
                            }
                        }
                        RecordState::ResendApproved => {
                            if record.attempts.checked_add(1) != Some(*attempt_no) {
                                return Err(format!("resend record {} must use next attempt number", id));
                            }
                            if record.batch_id.as_deref() != Some(batch_id.as_str()) {
                                return Err("resend record batch_id does not match canonical original batch".into());
                            }
                        }
                        other => return Err(format!("attempt for record {} in state {}", id, other.as_str())),
                    }
                }
                for id in record_ids {
                    let record = self.records.get_mut(id).expect("validated record exists");
                    record.state = RecordState::InFlight;
                    record.attempts = *attempt_no;
                    record.batch_id = Some(batch_id.clone());
                }
                Ok(())
            }
            LedgerEvent::Acked { record_ids } => {
                if record_ids.is_empty() {
                    return Err("empty acked event".into());
                }
                for id in record_ids {
                    let record = self.records.get_mut(id).ok_or_else(|| format!("ack for unknown record {}", id))?;
                    if record.state != RecordState::InFlight {
                        return Err(format!("ack for record {} in state {}", id, record.state.as_str()));
                    }
                    record.state = RecordState::Acked;
                }
                self.recompute_paused();
                Ok(())
            }
            LedgerEvent::Ambiguous { record_ids, .. } => {
                if record_ids.is_empty() {
                    return Err("empty ambiguous event".into());
                }
                for id in record_ids {
                    let record = self.records.get_mut(id).ok_or_else(|| format!("ambiguous for unknown record {}", id))?;
                    if record.state != RecordState::InFlight {
                        return Err(format!("ambiguous for record {} in state {}", id, record.state.as_str()));
                    }
                    record.state = RecordState::Ambiguous;
                }
                self.recompute_paused();
                Ok(())
            }
            LedgerEvent::Disposition {
                operation_id,
                action,
                basis,
                target,
                generation,
                batch_id,
                record_ids,
                operator,
                reason,
                evidence_sha256,
                evidence_summary,
                prior_state,
                prior_attempts,
                new_state,
                resulting_attempts,
                target_still_paused,
            } => {
                let audit = DispositionAudit {
                    operation_id: operation_id.clone(),
                    action: action.clone(),
                    basis: basis.clone(),
                    target: target.clone(),
                    generation: generation.clone(),
                    batch_id: batch_id.clone(),
                    record_ids: record_ids.clone(),
                    operator: operator.clone(),
                    reason: reason.clone(),
                    evidence_sha256: evidence_sha256.clone(),
                    evidence_summary: evidence_summary.clone(),
                    prior_state: prior_state.clone(),
                    prior_attempts: *prior_attempts,
                    new_state: new_state.clone(),
                    resulting_attempts: *resulting_attempts,
                    target_still_paused: *target_still_paused,
                };
                // operation_id is the idempotency key: an identical replay is a durable no-op, any
                // different payload with the same id is rejected without touching state.
                if let Some(&idx) = self.disposition_ops.get(operation_id) {
                    return if self.dispositions[idx] == audit {
                        Ok(())
                    } else {
                        Err("operation_id_conflict: operation id already used with different payload".into())
                    };
                }
                let expected_new = match (action.as_str(), basis.as_deref()) {
                    ("verify-credited", None) => RecordState::CreditedVerified,
                    ("approve-resend", Some("confirmed-not-credited" | "accept-duplicate-risk")) => RecordState::ResendApproved,
                    ("write-off-loss", None) => RecordState::LossWrittenOff,
                    _ => return Err("invalid disposition action/basis".into()),
                };
                if new_state != expected_new.as_str() || prior_state != "ambiguous" || record_ids.is_empty() {
                    return Err("invalid disposition state fields".into());
                }
                let mut ids = record_ids.clone();
                ids.sort();
                ids.dedup();
                if ids.len() != record_ids.len() || record_ids.windows(2).any(|w| w[0] >= w[1]) {
                    return Err("disposition record_ids must be complete, unique and sorted".into());
                }
                if derive_batch_id(target, generation, record_ids) != *batch_id {
                    return Err("disposition batch_id does not match canonical record ids".into());
                }
                // Whole-batch only: every record in the original durable batch must be present, no
                // subset, no extra ids and no mixing of another batch/target/generation.
                let bound: Vec<String> = self
                    .records
                    .values()
                    .filter(|r| r.batch_id.as_deref() == Some(batch_id.as_str()))
                    .map(|r| r.id.clone())
                    .collect();
                if bound != *record_ids {
                    return Err("disposition must cover the complete original batch exactly".into());
                }
                let mut attempts_seen: Option<u32> = None;
                for id in record_ids {
                    let record = self.records.get(id).ok_or_else(|| format!("disposition for unknown record {}", id))?;
                    if record.target != *target || record.generation != *generation {
                        return Err("disposition target/generation does not match batch".into());
                    }
                    if record.state != RecordState::Ambiguous {
                        return Err(format!("batch_not_ambiguous: record {} is {}", id, record.state.as_str()));
                    }
                    if let Some(a) = attempts_seen {
                        if record.attempts != a {
                            return Err("batch records have inconsistent attempts".into());
                        }
                    } else {
                        attempts_seen = Some(record.attempts);
                    }
                }
                let actual_prior = attempts_seen.unwrap_or(0);
                if *prior_attempts != actual_prior || *resulting_attempts != actual_prior {
                    return Err("disposition attempts fields do not match durable records".into());
                }
                let remaining_same_target = self
                    .records
                    .values()
                    .any(|r| r.target == *target && r.generation == *generation && matches!(r.state, RecordState::Ambiguous | RecordState::InFlight) && !record_ids.contains(&r.id));
                if remaining_same_target != *target_still_paused {
                    return Err("disposition target_still_paused does not match resulting state".into());
                }
                for id in record_ids {
                    let record = self.records.get_mut(id).expect("validated disposition record exists");
                    record.state = expected_new;
                }
                self.recompute_paused();
                let idx = self.dispositions.len();
                self.disposition_ops.insert(operation_id.clone(), idx);
                self.dispositions.push(audit);
                Ok(())
            }
            LedgerEvent::Seal {
                generation,
                records,
                watermarks,
                boundaries,
                targets_disabled,
            } => {
                if generation.is_empty() || boundaries.is_empty() || self.sealed.contains_key(generation) {
                    return Err("invalid or duplicate seal event".into());
                }
                if self.terminated.contains_key(generation) {
                    return Err("seal after termination is forbidden".into());
                }
                if let Some(current) = &self.lifecycle_current {
                    if generation != current || !self.activated.contains_key(current) {
                        return Err("seal must target the current activated generation".into());
                    }
                } else if self.reserved.contains_key(generation) || self.activated.contains_key(generation) {
                    return Err("seal for unactivated reserved generation".into());
                }
                let mut boundary_map: BTreeMap<(String, String), &SealBoundary> = BTreeMap::new();
                let mut target_disabled_policy: BTreeMap<String, bool> = BTreeMap::new();
                let mut expected_obligations: BTreeMap<(String, i64), (i64, i64)> = BTreeMap::new();
                let mut seen_user_directions: HashSet<(String, i64, String)> = HashSet::new();
                for b in boundaries {
                    if b.target.is_empty()
                        || b.generation != *generation
                        || b.counter_hash.len() != 64
                        || !b.counter_hash.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                    {
                        return Err("invalid seal boundary identity".into());
                    }
                    let (Some(uid), Some(direction)) = (b.uid, b.direction.as_deref()) else {
                        return Err("seal boundary missing uid/direction".into());
                    };
                    if !matches!(direction, "uplink" | "downlink") || !seen_user_directions.insert((b.target.clone(), uid, direction.to_string())) {
                        return Err("invalid or duplicate seal boundary user/direction".into());
                    }
                    let key = (b.target.clone(), b.counter_hash.clone());
                    if boundary_map.insert(key.clone(), b).is_some() {
                        return Err("duplicate seal boundary".into());
                    }
                    if let Some(prev) = target_disabled_policy.insert(b.target.clone(), b.reporting_disabled) {
                        if prev != b.reporting_disabled {
                            return Err("inconsistent target reporting policy in seal".into());
                        }
                    }
                    let wk = WatermarkKey { target: b.target.clone(), generation: generation.clone(), counter: b.counter_hash.clone() };
                    if self.frozen.contains_key(&wk) {
                        return Err("seal includes frozen counter".into());
                    }
                    match b.kind.as_str() {
                        "value" => {
                            let (Some(observed), Some(watermark)) = (b.observed, b.watermark) else {
                                return Err("seal value boundary missing observations".into());
                            };
                            if observed < 0 || watermark != observed {
                                return Err("seal value boundary mismatch".into());
                            }
                            if let Some(prev) = self.watermarks.get(&wk) {
                                if watermark < *prev {
                                    return Err("seal watermark regression".into());
                                }
                            }
                        }
                        "missing_never_established" => {
                            if b.observed.is_some() || b.watermark.is_some() || self.watermarks.contains_key(&wk) {
                                return Err("seal missing boundary must never fabricate a value/watermark".into());
                            }
                        }
                        _ => return Err("unknown seal boundary kind".into()),
                    }
                    if b.kind == "value" && !b.reporting_disabled {
                        let prior = self.watermarks.get(&wk).copied().unwrap_or(0);
                        let delta = b.observed.unwrap_or(0).checked_sub(prior).ok_or("seal delta overflow")?;
                        if delta < 0 {
                            return Err("seal negative delta".into());
                        }
                        let entry = expected_obligations.entry((b.target.clone(), uid)).or_insert((0, 0));
                        if direction == "uplink" {
                            entry.0 = entry.0.checked_add(delta).ok_or("seal uplink delta overflow")?;
                        } else {
                            entry.1 = entry.1.checked_add(delta).ok_or("seal downlink delta overflow")?;
                        }
                    }
                }
                let mut expected_disabled: Vec<String> = target_disabled_policy
                    .iter()
                    .filter(|(_, disabled)| **disabled)
                    .map(|(t, _)| t.clone())
                    .collect();
                expected_disabled.sort();
                if *targets_disabled != expected_disabled {
                    return Err("seal targets_disabled does not match boundaries".into());
                }
                for mark in watermarks {
                    if mark.generation != *generation || mark.target.is_empty() || mark.value < 0 {
                        return Err("invalid seal watermark".into());
                    }
                    let wk = WatermarkKey { target: mark.target.clone(), generation: mark.generation.clone(), counter: mark.counter.clone() };
                    let Some(b) = boundary_map.get(&(mark.target.clone(), mark.counter.clone())) else {
                        return Err("seal watermark without boundary".into());
                    };
                    if b.kind != "value" || b.watermark != Some(mark.value) {
                        return Err("seal watermark does not match boundary".into());
                    }
                    if let Some(prev) = self.watermarks.get(&wk) {
                        if mark.value < *prev {
                            return Err("seal watermark regression".into());
                        }
                    }
                    if b.reporting_disabled && mark.value < 0 {
                        return Err("invalid disabled seal watermark".into());
                    }
                }
                for b in boundary_map.values().filter(|b| b.kind == "value") {
                    let wk = WatermarkKey { target: b.target.clone(), generation: generation.clone(), counter: b.counter_hash.clone() };
                    if self.watermarks.get(&wk).copied() != b.watermark && !watermarks.iter().any(|w| w.target == b.target && w.counter == b.counter_hash && w.value == b.watermark.unwrap_or(-1)) {
                        return Err("seal value boundary missing final watermark advance".into());
                    }
                }
                let mut created_ids = Vec::new();
                let mut accounted: BTreeMap<(String, i64), (i64, i64)> = BTreeMap::new();
                for record in records {
                    if record.id.is_empty()
                        || record.target.is_empty()
                        || record.generation != *generation
                        || record.upload < 0
                        || record.download < 0
                        || record.upload == 0 && record.download == 0
                        || self.records.contains_key(&record.id)
                        || created_ids.iter().any(|id: &String| id == &record.id)
                    {
                        return Err(format!("invalid seal obligation record {}", record.id));
                    }
                    if target_disabled_policy.get(&record.target) != Some(&false) {
                        return Err("seal record for disabled/unknown target".into());
                    }
                    let Some(expected) = expected_obligations.get(&(record.target.clone(), record.uid)) else {
                        return Err("seal record for user with no trusted boundary".into());
                    };
                    if *expected != (record.upload, record.download) || accounted.insert((record.target.clone(), record.uid), (record.upload, record.download)).is_some() {
                        return Err("seal record amount does not match boundary delta or duplicates uid".into());
                    }
                    created_ids.push(record.id.clone());
                    self.records.insert(
                        record.id.clone(),
                        ObligationRecord {
                            id: record.id.clone(),
                            target: record.target.clone(),
                            generation: record.generation.clone(),
                            uid: record.uid,
                            upload: record.upload,
                            download: record.download,
                            state: RecordState::Pending,
                            attempts: 0,
                            batch_id: None,
                        },
                    );
                }
                for ((target, uid), (up, down)) in &expected_obligations {
                    if (*up > 0 || *down > 0) && !accounted.contains_key(&(target.clone(), *uid)) {
                        return Err("seal missing obligation for trusted boundary delta".into());
                    }
                }
                for mark in watermarks {
                    self.watermarks.insert(
                        WatermarkKey { target: mark.target.clone(), generation: mark.generation.clone(), counter: mark.counter.clone() },
                        mark.value,
                    );
                }
                let mut sorted = boundaries.clone();
                sorted.sort_by(|a, b| (&a.target, &a.counter_hash).cmp(&(&b.target, &b.counter_hash)));
                created_ids.sort();
                self.sealed.insert(
                    generation.clone(),
                    SealedGeneration {
                        generation: generation.clone(),
                        seal_seq: 0,
                        created_record_ids: created_ids,
                        boundaries: sorted,
                        targets_disabled: targets_disabled.clone(),
                        already_sealed: false,
                    },
                );
                Ok(())
            }
            LedgerEvent::GenerationReserved { generation, executor_id, predecessor_generation, predecessor_pid, predecessor_cleanup_confirmed } => {
                if generation.is_empty() || !valid_executor_id(executor_id) || predecessor_generation.is_empty() || !*predecessor_cleanup_confirmed {
                    return Err("invalid generation_reserved event".into());
                }
                let seen = self.reserved.contains_key(generation)
                    || self.activated.contains_key(generation)
                    || self.terminated.contains_key(generation)
                    || self.sealed.contains_key(generation)
                    || self.records.values().any(|r| r.generation == *generation)
                    || self.watermarks.keys().any(|k| k.generation == *generation)
                    || self.frozen.keys().any(|k| k.generation == *generation);
                if seen {
                    return Err("reservation generation already seen or duplicated".into());
                }
                let closed = if let Some(current) = &self.lifecycle_current {
                    predecessor_generation == current && (self.sealed.contains_key(current) || self.terminated.contains_key(current))
                } else {
                    // Legacy current must already be durably closed.
                    self.sealed.contains_key(predecessor_generation) || self.terminated.contains_key(predecessor_generation)
                };
                if !closed {
                    return Err("reservation predecessor is not authority-current closed".into());
                }
                match predecessor_pid_rule(self.activated.get(predecessor_generation), self.terminated.get(predecessor_generation), *predecessor_pid) {
                    Ok(()) => {}
                    Err("invalid_pid") => return Err("reservation predecessor Some(0) is invalid".into()),
                    Err(_) => return Err("reservation predecessor does not match persisted activated/terminated/legacy pid identity".into()),
                }
                if let Some(act) = self.activated.get(predecessor_generation) {
                    if act.executor_id != *executor_id { return Err("reservation predecessor executor mismatch".into()); }
                }
                if let Some(term) = self.terminated.get(predecessor_generation) {
                    if term.executor_id != *executor_id { return Err("reservation predecessor executor mismatch".into()); }
                }
                self.reserved.insert(generation.clone(), ReservedFact { executor_id: executor_id.clone(), predecessor_generation: predecessor_generation.clone(), predecessor_pid: *predecessor_pid, reservation_seq: 0 });
                self.lifecycle_current = Some(generation.clone());
                Ok(())
            }
            LedgerEvent::GenerationActivated { generation, executor_id, candidate_pid, api_ready_asserted, api_port, readiness_evidence_sha256 } => {
                if !*api_ready_asserted || *candidate_pid == 0 || api_port == &Some(0) || readiness_evidence_sha256.as_ref().map(|h| !valid_sha256_hex(h)).unwrap_or(false) || !valid_executor_id(executor_id) {
                    return Err("invalid generation_activated evidence".into());
                }
                let Some(res) = self.reserved.get(generation) else {
                    return Err("activation without matching reservation".into());
                };
                if self.lifecycle_current.as_deref() != Some(generation.as_str()) || res.executor_id != *executor_id {
                    return Err("activation does not match current reservation executor".into());
                }
                if self.activated.contains_key(generation) || self.sealed.contains_key(generation) || self.terminated.contains_key(generation) {
                    return Err("generation already activated or closed".into());
                }
                self.activated.insert(generation.clone(), ActivatedFact { executor_id: executor_id.clone(), candidate_pid: *candidate_pid, api_port: *api_port, readiness_evidence_sha256: readiness_evidence_sha256.clone() });
                Ok(())
            }
            LedgerEvent::GenerationTerminatedUnsealed { generation, executor_id, candidate_pid, cleanup_confirmed, reason_code, risk, unknown_tail_possible } => {
                if !*cleanup_confirmed || *risk != UnknownTailRisk::Possible || !*unknown_tail_possible || TerminateReason::from_code(reason_code).is_none() || !valid_executor_id(executor_id) || candidate_pid == &Some(0) {
                    return Err("invalid generation_terminated_unsealed event".into());
                }
                if self.sealed.contains_key(generation) {
                    return Err("cannot terminate sealed generation".into());
                }
                if self.terminated.contains_key(generation) {
                    return Err("generation already terminated".into());
                }
                if let Some(current) = &self.lifecycle_current {
                    if current != generation {
                        return Err("terminate stale non-current generation".into());
                    }
                    if let Some(act) = self.activated.get(generation) {
                        if act.executor_id != *executor_id || *candidate_pid != Some(act.candidate_pid) {
                            return Err("terminate evidence does not match activated pid/executor".into());
                        }
                    } else if let Some(res) = self.reserved.get(generation) {
                        if res.executor_id != *executor_id {
                            return Err("terminate executor does not match reservation".into());
                        }
                    } else {
                        return Err("terminate generation is not reserved or activated".into());
                    }
                } else {
                    // Authority-held legacy generation abnormal closure: recorded assertion is the fact.
                }
                self.terminated.insert(generation.clone(), TerminatedFact { executor_id: executor_id.clone(), candidate_pid: *candidate_pid, reason_code: reason_code.clone() });
                self.lifecycle_current = Some(generation.clone());
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CollectionGate {
    Active,
    Sealing,
    Sealed,
    FrozenDegraded,
    Reserved,
    RecoveryReview,
    Terminated,
}

impl CollectionGate {
    fn as_str(self) -> &'static str {
        match self {
            CollectionGate::Active => "active",
            CollectionGate::Sealing => "sealing",
            CollectionGate::Sealed => "sealed",
            CollectionGate::FrozenDegraded => "frozen_degraded",
            CollectionGate::Reserved => "reserved",
            CollectionGate::RecoveryReview => "recovery_review",
            CollectionGate::Terminated => "terminated",
        }
    }
}

struct Inner {
    file: Option<File>,
    state: ReplayState,
    next_seq: u64,
    /// G0 actual encoded length/count of complete frames durably synced through this handle.
    committed_bytes: u64,
    committed_frames: u64,
    /// The in-memory frozen set gained an entry that is not yet part of a committed frame.
    frozen_dirty: bool,
    failed_closed: Option<String>,
    last_error: Option<String>,
    /// Safe, exportable classification of the most recent ledger/sampling/report error. Raw error
    /// strings in `last_error` / `auto_send_halted` are never exported.
    last_error_kind: Option<&'static str>,
    /// Last cycle's `disable_upload_traffic` setting observed by `sample`, for live status only.
    reporting_disabled: Option<bool>,
    /// Readable labels for target hashes in this process (memory-only, never in the ledger).
    target_labels: BTreeMap<String, TrafficTargetLabel>,
    auto_send_halted: BTreeMap<String, String>,
    /// Facade generation that currently holds authority control (may be old G0 while a successor
    /// is reserved and no successor facade has yet been delivered).
    controller_generation: String,
    /// Current authority lifecycle generation (reserved/activated/closed), not necessarily controller.
    current_generation: String,
    reserve_binding_degraded: bool,
    activation_binding_degraded: bool,
    termination_degraded: bool,
    recovery_review: bool,
    termination_degraded_attempt: Option<(TerminateReason, Option<u32>)>,
    collection_gate: CollectionGate,
    degraded_reason_kind: Option<&'static str>,
    /// Last per-target upload-reporting policy observed by this manager's `sample`/collect.
    target_policy: BTreeMap<String, bool>,
    /// Memory-only users taken over by normal sampling for this manager: target -> uid -> transient
    /// user_tag. Used only to validate seal plan coverage and compute counter hashes; never persisted.
    target_users: BTreeMap<String, BTreeMap<i64, String>>,
    #[cfg(any(test, feature = "test-utils"))]
    fail_next_append: Option<(TestEventTag, TestFailure)>,
    #[cfg(any(test, feature = "test-utils"))]
    mint_override: VecDeque<String>,
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestEventTag {
    Commit,
    AttemptStarted,
    Acked,
    Ambiguous,
    Disposition,
    Seal,
    GenerationReserved,
    GenerationActivated,
    GenerationTerminatedUnsealed,
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestFailure {
    PartialWrite,
    SyncFailure,
}

#[cfg(any(test, feature = "test-utils"))]
fn test_event_tag(event: &LedgerEvent) -> TestEventTag {
    match event {
        LedgerEvent::Commit { .. } => TestEventTag::Commit,
        LedgerEvent::AttemptStarted { .. } => TestEventTag::AttemptStarted,
        LedgerEvent::Acked { .. } => TestEventTag::Acked,
        LedgerEvent::Ambiguous { .. } => TestEventTag::Ambiguous,
        LedgerEvent::Disposition { .. } => TestEventTag::Disposition,
        LedgerEvent::Seal { .. } => TestEventTag::Seal,
        LedgerEvent::GenerationReserved { .. } => TestEventTag::GenerationReserved,
        LedgerEvent::GenerationActivated { .. } => TestEventTag::GenerationActivated,
        LedgerEvent::GenerationTerminatedUnsealed { .. } => TestEventTag::GenerationTerminatedUnsealed,
    }
}

impl Inner {
    #[cfg(any(test, feature = "test-utils"))]
    fn take_injected_failure(&mut self, tag: TestEventTag) -> Option<TestFailure> {
        match self.fail_next_append {
            Some((wanted, mode)) if wanted == tag => {
                self.fail_next_append = None;
                Some(mode)
            }
            _ => None,
        }
    }

    /// Append one checksummed frame with a single `write_all` followed by `sync_all`. On any I/O
    /// error the file is truncated back to its previous committed length; if that rollback itself
    /// fails the ledger becomes permanently fail-closed for this process.
    fn append_event(&mut self, event: LedgerEvent) -> Result<u64, String> {
        if let Some(err) = &self.failed_closed {
            return Err(err.clone());
        }
        let seq = self.next_seq;
        let event_json = serde_json::to_string(&event).map_err(|e| format!("serialize ledger event failed: {}", e))?;
        let version = event_frame_version(&event);
        let checksum = frame_checksum(version, seq, &event)?;
        let line = format!(
            "{{\"v\":{},\"seq\":{},\"checksum\":\"{}\",\"event\":{}}}\n",
            version, seq, checksum, event_json
        );
        let bytes = line.as_bytes();
        #[cfg(any(test, feature = "test-utils"))]
        let injected = self.take_injected_failure(test_event_tag(&event));
        let Some(file) = self.file.as_mut() else {
            let msg = "traffic ledger file is not open".to_string();
            self.failed_closed = Some(msg.clone());
            return Err(msg);
        };
        let original_len = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => {
                let msg = format!("traffic ledger metadata failed: {}", e);
                self.failed_closed = Some(msg.clone());
                return Err(msg);
            }
        };
        let result: std::io::Result<()> = (|| {
            file.seek(SeekFrom::Start(original_len))?;
            #[cfg(any(test, feature = "test-utils"))]
            if injected == Some(TestFailure::PartialWrite) {
                let cut = bytes.len() / 2;
                file.write_all(&bytes[..cut])?;
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "injected partial ledger write"));
            }
            #[cfg(any(test, feature = "test-utils"))]
            if std::env::var("XRAYR_TRAFFIC_TEST_KILL_POINT").ok().as_deref() == Some("after_partial_write_before_sync") {
                file.write_all(&bytes[..bytes.len() / 2])?;
                test_disposition_kill_point("after_partial_write_before_sync");
            }
            file.write_all(bytes)?;
            #[cfg(any(test, feature = "test-utils"))]
            test_disposition_kill_point("after_write_before_sync");
            #[cfg(any(test, feature = "test-utils"))]
            if injected == Some(TestFailure::SyncFailure) {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "injected fsync failure"));
            }
            file.sync_all()
        })();
        if let Err(e) = result {
            // Roll back any partially written bytes. The frame was never acknowledged as committed,
            // so the in-memory sequence/watermarks/records stay untouched and the delta can be
            // re-sampled from the still-intact Xray counter on a later cycle.
            let rollback = match self.file.as_mut() {
                Some(f) => f.set_len(original_len).and_then(|_| f.sync_all()),
                None => Err(std::io::Error::new(std::io::ErrorKind::Other, "ledger handle missing")),
            };
            let msg = format!("traffic ledger append failed at seq {}: {}", seq, e);
            self.last_error = Some(msg.clone());
            self.last_error_kind = Some("ledger_append_failed");
            if let Err(rollback_err) = rollback {
                let fatal = format!("{}; rollback also failed: {} (fail-closed)", msg, rollback_err);
                self.failed_closed = Some(fatal.clone());
                self.last_error_kind = Some("ledger_rollback_failed");
                return Err(fatal);
            }
            return Err(msg);
        }
        self.next_seq = seq + 1;
        self.committed_bytes = self.committed_bytes.saturating_add(bytes.len() as u64);
        self.committed_frames = self.committed_frames.saturating_add(1);
        self.last_error = None;
        if let Err(e) = self.state.apply(&event) {
            // A frame we just wrote is not applicable to in-memory state. Fail closed rather than
            // guessing; a restart will replay the durable file through full validation.
            let fatal = format!("traffic ledger committed event could not be applied: {} (fail-closed)", e);
            self.failed_closed = Some(fatal.clone());
            self.last_error_kind = Some("ledger_apply_failed");
            return Err(fatal);
        }
        if let LedgerEvent::Seal { generation, .. } = &event {
            if let Some(fact) = self.state.sealed.get_mut(generation) {
                fact.seal_seq = seq;
            }
        }
        if let LedgerEvent::GenerationReserved { generation, .. } = &event {
            if let Some(fact) = self.state.reserved.get_mut(generation) {
                fact.reservation_seq = seq;
            }
        }
        #[cfg(any(test, feature = "test-utils"))]
        test_disposition_kill_point("after_commit");
        Ok(seq)
    }

    fn mark_ambiguous_in_memory(&mut self, ids: &[String]) {
        for id in ids {
            if let Some(record) = self.state.records.get_mut(id) {
                if record.state != RecordState::Acked {
                    record.state = RecordState::Ambiguous;
                    if record.attempts == 0 {
                        record.attempts = 1;
                    }
                    self.state.paused_targets.insert((record.generation.clone(), record.target.clone()));
                }
            }
        }
    }
}

/// Open (or create) `config_dir/traffic-ledger.jsonl`, acquire a **lifetime exclusive OS lock** on
/// the opened file handle, and only then read/replay/validate/truncate it. The returned `File` is
/// stored in the manager for its whole lifetime, so the lock is held until the manager is dropped.
///
/// A second manager/process opening the same ledger gets a lock failure and returns an error
/// *without reading, truncating, appending or sending anything*; it becomes fail-closed. A trailing
/// fragment without a newline is an uncommitted torn tail and is truncated away only by the lock
/// owner; any complete frame with bad JSON/version/checksum/sequence or an invalid state transition
/// is corruption and leaves the file byte-for-byte untouched (the failed manager also drops its
/// handle/lock).
fn open_ledger_file(path: &Path) -> Result<(File, ParsedLedger), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create traffic ledger directory failed: {}", e))?;
        }
    }
    // Open with read+write+create (never truncate) first. `try_lock` is std's exclusive file lock
    // (`LockFileEx` on Windows, `flock` on Unix), stable since Rust 1.89; no new dependency is used.
    // On any lock error the local handle is dropped immediately and the caller never sees a File.
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(|e| format!("open traffic ledger {} failed: {}", path.display(), e))?;
    if let Err(e) = file.try_lock() {
        return Err(format!("traffic ledger {} is locked by another writer: {}", path.display(), e));
    }
    // Only the lock owner reads the committed bytes; use the locked handle itself (no second
    // unmanaged handle).
    let mut existing = Vec::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut existing))
        .map_err(|e| format!("read traffic ledger {} failed: {}", path.display(), e))?;
    let parsed = parse_ledger_bytes(&existing)?;
    if parsed.torn_len > 0 {
        tracing::warn!(
            path = %path.display(),
            torn_tail_bytes = parsed.torn_len,
            "traffic ledger: discarding uncommitted torn tail (it was never fsynced as a complete frame)"
        );
        file.set_len(parsed.committed_len as u64)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("traffic ledger torn-tail rollback failed: {}", e))?;
    } else {
        let _ = file.sync_all();
    }
    Ok((file, parsed))
}

struct ParsedLedger {
    state: ReplayState,
    next_seq: u64,
    committed_len: usize,
    torn_len: usize,
    committed_frames: u64,
    /// Record ids whose latest durable event is `attempt_started` with no terminal event yet.
    inflight_ids: Vec<String>,
}

/// Shared pure validation/replay of ledger bytes. It never performs I/O. A trailing fragment after
/// the last newline is counted as uncommitted torn tail and ignored; complete frames must form a
/// gapless checksummed sequence or validation fails. Records still `in_flight` with no terminal
/// event are mapped to the effective `ambiguous` view + target pause in memory only (this is also
/// what crash recovery does; it does not append a frame or alter bytes).
fn parse_ledger_bytes(existing: &[u8]) -> Result<ParsedLedger, String> {
    let last_newline = existing.iter().rposition(|b| *b == b'\n');
    let committed_len = match last_newline {
        Some(pos) => pos + 1,
        None => 0,
    };
    let torn_len = existing.len() - committed_len;
    let mut state = ReplayState::default();
    let committed = &existing[..committed_len];
    let mut expected_seq = 1u64;
    let mut committed_frames = 0u64;
    for (idx, raw_line) in committed.split(|b| *b == b'\n').enumerate() {
        if raw_line.is_empty() {
            // Only the final split artefact after the last newline is empty; an embedded empty line
            // is a corrupt/truncated frame in the middle of the ledger.
            if idx == committed.split(|b| *b == b'\n').count() - 1 {
                continue;
            }
            return Err(format!("traffic ledger corruption at line {}: empty frame", idx + 1));
        }
        let line = std::str::from_utf8(raw_line)
            .map_err(|_| format!("traffic ledger corruption at line {}: invalid utf-8", idx + 1))?;
        let frame: Frame = serde_json::from_str(line)
            .map_err(|e| format!("traffic ledger corruption at line {}: invalid frame: {}", idx + 1, e))?;
        if frame.v != LEDGER_VERSION && frame.v != DISPOSITION_EVENT_VERSION {
            return Err(format!(
                "traffic ledger unsupported version {} at seq {} (supported {}/{})",
                frame.v, frame.seq, LEDGER_VERSION, DISPOSITION_EVENT_VERSION
            ));
        }
        if matches!(frame.event, LedgerEvent::Disposition { .. } | LedgerEvent::Seal { .. } | LedgerEvent::GenerationReserved { .. } | LedgerEvent::GenerationActivated { .. } | LedgerEvent::GenerationTerminatedUnsealed { .. }) && frame.v != DISPOSITION_EVENT_VERSION {
            return Err(format!("traffic ledger disposition/seal event requires v2 at seq {}", frame.seq));
        }
        if frame.seq != expected_seq {
            return Err(format!(
                "traffic ledger sequence gap/corruption: got seq {}, expected {}",
                frame.seq, expected_seq
            ));
        }
        let expected_checksum = frame_checksum(frame.v, frame.seq, &frame.event)?;
        if frame.checksum != expected_checksum {
            return Err(format!("traffic ledger checksum mismatch at seq {}", frame.seq));
        }
        state
            .apply(&frame.event)
            .map_err(|e| format!("traffic ledger invalid event at seq {}: {}", frame.seq, e))?;
        if let LedgerEvent::Seal { generation, .. } = &frame.event {
            if let Some(fact) = state.sealed.get_mut(generation) {
                fact.seal_seq = frame.seq;
            }
        }
        if let LedgerEvent::GenerationReserved { generation, .. } = &frame.event {
            if let Some(fact) = state.reserved.get_mut(generation) {
                fact.reservation_seq = frame.seq;
            }
        }
        expected_seq += 1;
        committed_frames += 1;
    }

    // Return the raw replayed state. Callers decide whether to persist the health recovery
    // (normal writer), or only map an in-memory read-only view (status CLI / disposition validation).
    let mut inflight_ids: Vec<String> = state
        .records
        .values()
        .filter(|r| r.state == RecordState::InFlight)
        .map(|r| r.id.clone())
        .collect();
    inflight_ids.sort();
    Ok(ParsedLedger {
        state,
        next_seq: expected_seq,
        committed_len,
        torn_len,
        committed_frames,
        inflight_ids,
    })
}

fn ledger_error_kind_from_raw(raw: &str) -> &'static str {
    if raw.contains("locked by another writer") {
        "ledger_occupied"
    } else if raw.contains("rollback also failed") {
        "ledger_rollback_failed"
    } else if raw.contains("could not be applied") {
        "ledger_apply_failed"
    } else if raw.contains("checksum mismatch") {
        "ledger_checksum_mismatch"
    } else if raw.contains("sequence gap") {
        "ledger_sequence_gap"
    } else if raw.contains("unsupported version") {
        "ledger_unsupported_version"
    } else if raw.contains("torn-tail rollback failed") {
        "ledger_truncate_failed"
    } else if raw.contains("corruption") || raw.contains("invalid event") {
        "ledger_corrupt_frame"
    } else {
        "ledger_error"
    }
}

/// Map the three internal frozen reasons to fixed, secret-free export codes.
fn frozen_reason_code(raw: &str) -> &'static str {
    if raw.contains("negative value") {
        "counter_negative"
    } else if raw.contains("below persisted watermark") {
        "counter_regression"
    } else if raw.contains("missing after persisted watermark") {
        "counter_missing_after_watermark"
    } else {
        "counter_anomaly_unknown"
    }
}

fn target_status_entry<'a>(
    targets: &'a mut BTreeMap<String, TargetStatus>,
    labels: &BTreeMap<String, TrafficTargetLabel>,
    target: &str,
) -> &'a mut TargetStatus {
    targets.entry(target.to_string()).or_insert_with(|| match labels.get(target) {
        Some(label) => TargetStatus {
            target: target.to_string(),
            labels_known: true,
            panel_type: Some(label.panel_type.clone()),
            node_id: Some(label.node_id),
            node_type: Some(label.node_type.clone()),
            config_tag: label.config_tag.clone(),
            auto_send_allowed: is_auto_send_panel(&label.panel_type),
            quarantined: false,
            paused: false,
            counts: StatusCounts::default(),
        },
        None => TargetStatus {
            target: target.to_string(),
            labels_known: false,
            panel_type: None,
            node_id: None,
            node_type: None,
            config_tag: None,
            auto_send_allowed: false,
            quarantined: false,
            paused: false,
            counts: StatusCounts::default(),
        },
    })
}

/// Build the deterministic, secret-free status value from a replayed/effective state plus
/// manager-only facts. All arrays are explicitly sorted; no timestamps, PIDs or map-iteration order
/// are included.
#[allow(clippy::too_many_arguments)]
/// G0 inputs captured at the view's own read-only lock point; never used for recovery or behavior.
#[derive(Debug, Clone, Copy, Default)]
struct CapacityObservation {
    available: bool,
    committed_bytes: u64,
    physical_file_bytes: u64,
    committed_frames: u64,
    highest_committed_seq: u64,
    derived_status_file_bytes: Option<u64>,
}

fn record_created_seq(id: &str) -> Option<u64> {
    id.strip_prefix('r')?.split('-').next()?.parse::<u64>().ok()
}

fn ledger_generation_entry<'a>(map: &'a mut BTreeMap<String, GenerationLedgerCounts>, generation: &str) -> &'a mut GenerationLedgerCounts {
    map.entry(generation.to_string()).or_insert_with(|| GenerationLedgerCounts { generation: generation.to_string(), ..Default::default() })
}

/// Pure G0 advisory classifier. Never called by any behavioral path.
fn capacity_alert_reasons(metrics: &LedgerCapacityMetrics, totals: &StatusCounts) -> Vec<String> {
    let mut reasons = Vec::new();
    if !metrics.available {
        return reasons;
    }
    if metrics.committed_bytes >= TRAFFIC_CAPACITY_SOFT_WARN_BYTES {
        reasons.push("committed_bytes_soft_limit".to_string());
    }
    if totals.ambiguous >= TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS {
        reasons.push("ambiguous_backlog".to_string());
    }
    let unsettled = totals.pending.saturating_add(totals.resend_approved).saturating_add(totals.in_flight).saturating_add(totals.ambiguous);
    if unsettled >= TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED {
        reasons.push("unsettled_backlog".to_string());
    }
    reasons
}

fn observe_capacity(obs: CapacityObservation, state: &ReplayState) -> LedgerCapacityMetrics {
    if !obs.available {
        return LedgerCapacityMetrics::default();
    }
    let mut estimate = StatusEstimatedBytes::default();
    let mut generations: BTreeMap<String, GenerationLedgerCounts> = BTreeMap::new();
    let mut oldest: Option<(u64, String)> = None;
    for record in state.records.values() {
        ledger_generation_entry(&mut generations, &record.generation).records += 1;
        let projected = StatusRecord {
            id: record.id.clone(), target: record.target.clone(), generation: record.generation.clone(),
            uid: record.uid, upload: record.upload, download: record.download,
            state: record.state.as_str().to_string(), attempts: record.attempts, batch_id: record.batch_id.clone(),
        };
        // Advisory logical projection size only (pretty/compact stable serde JSON), never a disk quota.
        let len = serde_json::to_string(&projected).map(|s| s.len() as u64).unwrap_or(0);
        estimate.total = estimate.total.saturating_add(len);
        match record.state {
            RecordState::Pending => estimate.pending = estimate.pending.saturating_add(len),
            RecordState::ResendApproved => estimate.resend_approved = estimate.resend_approved.saturating_add(len),
            RecordState::InFlight => estimate.in_flight = estimate.in_flight.saturating_add(len),
            RecordState::Ambiguous => estimate.ambiguous = estimate.ambiguous.saturating_add(len),
            RecordState::Acked => estimate.acked = estimate.acked.saturating_add(len),
            RecordState::CreditedVerified => estimate.credited_verified = estimate.credited_verified.saturating_add(len),
            RecordState::LossWrittenOff => estimate.loss_written_off = estimate.loss_written_off.saturating_add(len),
        }
        if matches!(record.state, RecordState::Pending | RecordState::ResendApproved | RecordState::InFlight | RecordState::Ambiguous) {
            if let Some(seq) = record_created_seq(&record.id) {
                if oldest.as_ref().map(|(s, id)| (seq, record.id.as_str()) < (*s, id.as_str())).unwrap_or(true) {
                    oldest = Some((seq, record.id.clone()));
                }
            }
        }
    }
    for generation in state.sealed.keys() { ledger_generation_entry(&mut generations, generation).sealed += 1; }
    for generation in state.reserved.keys() { ledger_generation_entry(&mut generations, generation).reserved += 1; }
    for generation in state.activated.keys() { ledger_generation_entry(&mut generations, generation).activated += 1; }
    for generation in state.terminated.keys() { ledger_generation_entry(&mut generations, generation).terminated_unsealed += 1; }
    for disposition in &state.dispositions { ledger_generation_entry(&mut generations, &disposition.generation).dispositions += 1; }
    for key in state.watermarks.keys() { ledger_generation_entry(&mut generations, &key.generation).watermarks += 1; }
    for (key, _) in state.frozen.iter() { ledger_generation_entry(&mut generations, &key.generation).frozen += 1; }
    LedgerCapacityMetrics {
        available: true,
        committed_bytes: obs.committed_bytes,
        physical_file_bytes: obs.physical_file_bytes,
        uncommitted_tail_bytes: obs.physical_file_bytes.saturating_sub(obs.committed_bytes),
        committed_frames: obs.committed_frames,
        highest_committed_seq: obs.highest_committed_seq,
        estimated_state_bytes: estimate,
        oldest_unsettled_record_id: oldest.as_ref().map(|(_, id)| id.clone()),
        oldest_unsettled_record_seq: oldest.as_ref().map(|(seq, _)| *seq),
        oldest_unsettled_age_frames: oldest.as_ref().map(|(seq, _)| obs.highest_committed_seq.saturating_sub(*seq)),
        generations: generations.into_values().collect(),
        derived_status_file_bytes: obs.derived_status_file_bytes,
    }
}

fn status_from_state(
    source: &str,
    generation_current: Option<String>,
    ledger_present: bool,
    ledger_healthy: bool,
    ledger_error_kind: Option<&'static str>,
    live_only_fields_available: bool,
    auto_send_halted: bool,
    halt_reason_kind: Option<&'static str>,
    last_error_kind: Option<&'static str>,
    reporting_disabled: Option<bool>,
    uncommitted_tail_bytes: u64,
    state: &ReplayState,
    labels: &BTreeMap<String, TrafficTargetLabel>,
    runtime_collection_state: Option<&str>,
    runtime_degraded_reason_kind: Option<&str>,
    paused_view_generation: Option<&str>,
    view_generation: Option<&str>,
    capacity_observation: CapacityObservation,
) -> TrafficStatus {
    let mut targets: BTreeMap<String, TargetStatus> = BTreeMap::new();
    if view_generation.is_none() {
        for target in labels.keys() {
            target_status_entry(&mut targets, labels, target);
        }
    }
    let mut totals = StatusCounts::default();
    let mut records: Vec<StatusRecord> = Vec::with_capacity(state.records.len());
    for record in state.records.values() {
        if view_generation.map(|g| record.generation != g).unwrap_or(false) {
            continue;
        }
        let entry = target_status_entry(&mut targets, labels, &record.target);
        match record.state {
            RecordState::Pending => {
                entry.counts.pending += 1;
                totals.pending += 1;
            }
            RecordState::InFlight => {
                entry.counts.in_flight += 1;
                totals.in_flight += 1;
            }
            RecordState::Ambiguous => {
                entry.counts.ambiguous += 1;
                totals.ambiguous += 1;
            }
            RecordState::Acked => {
                entry.counts.acked += 1;
                totals.acked += 1;
            }
            RecordState::ResendApproved => {
                entry.counts.resend_approved += 1;
                totals.resend_approved += 1;
            }
            RecordState::CreditedVerified => {
                entry.counts.credited_verified += 1;
                totals.credited_verified += 1;
            }
            RecordState::LossWrittenOff => {
                entry.counts.loss_written_off += 1;
                totals.loss_written_off += 1;
            }
        }
        records.push(StatusRecord {
            id: record.id.clone(),
            target: record.target.clone(),
            generation: record.generation.clone(),
            uid: record.uid,
            upload: record.upload,
            download: record.download,
            state: record.state.as_str().to_string(),
            attempts: record.attempts,
            batch_id: record.batch_id.clone(),
        });
    }
    records.sort_by(|a, b| a.id.cmp(&b.id));

    let mut watermarks: Vec<StatusWatermark> = state
        .watermarks
        .iter()
        .filter(|(key, _)| view_generation.map(|g| key.generation == g).unwrap_or(true))
        .map(|(key, value)| StatusWatermark {
            target: key.target.clone(),
            generation: key.generation.clone(),
            counter_hash: key.counter.clone(),
            value: *value,
        })
        .collect();
    watermarks.sort_by(|a, b| (&a.target, &a.generation, &a.counter_hash).cmp(&(&b.target, &b.generation, &b.counter_hash)));
    for mark in &watermarks {
        target_status_entry(&mut targets, labels, &mark.target);
    }

    let mut frozen: Vec<StatusFrozen> = state
        .frozen
        .iter()
        .filter(|(key, _)| view_generation.map(|g| key.generation == g).unwrap_or(true))
        .map(|(key, reason)| StatusFrozen {
            target: key.target.clone(),
            generation: key.generation.clone(),
            counter_hash: key.counter.clone(),
            reason_code: frozen_reason_code(reason).to_string(),
        })
        .collect();
    frozen.sort_by(|a, b| (&a.target, &a.generation, &a.counter_hash).cmp(&(&b.target, &b.generation, &b.counter_hash)));
    for mark in &frozen {
        target_status_entry(&mut targets, labels, &mark.target);
    }

    let mut paused_targets: Vec<String> = state
        .paused_targets
        .iter()
        .filter(|(generation, _)| paused_view_generation.map(|g| g == generation).unwrap_or(true))
        .map(|(_, target)| target.clone())
        .collect();
    paused_targets.sort();
    paused_targets.dedup();
    for target in &paused_targets {
        let entry = target_status_entry(&mut targets, labels, target);
        entry.paused = true;
        entry.quarantined = true;
    }

    let mut sealed_generations: Vec<SealedGeneration> = state
        .sealed
        .values()
        .filter(|s| view_generation.map(|g| s.generation == g).unwrap_or(true))
        .cloned()
        .collect();
    sealed_generations.sort_by(|a, b| a.generation.cmp(&b.generation));
    let current_generation_sealed = generation_current.as_ref().map(|g| state.sealed.contains_key(g)).unwrap_or(false);
    let collection_state = runtime_collection_state
        .map(str::to_string)
        .unwrap_or_else(|| if current_generation_sealed { "sealed".to_string() } else { "offline_read_only".to_string() });
    let ledger_capacity = observe_capacity(capacity_observation, state);
    let capacity_alert_reasons = capacity_alert_reasons(&ledger_capacity, &totals);
    let capacity_pressure = if capacity_alert_reasons.is_empty() { "none" } else { "soft" };
    TrafficStatus {
        schema: TRAFFIC_STATUS_SCHEMA.to_string(),
        source: source.to_string(),
        generation_current,
        ledger_present,
        ledger_healthy,
        ledger_error_kind: ledger_error_kind.map(str::to_string),
        live_only_fields_available,
        auto_send_halted,
        halt_reason_kind: halt_reason_kind.map(str::to_string),
        last_error_kind: last_error_kind.map(str::to_string),
        reporting_disabled: reporting_disabled.unwrap_or(false),
        reporting_disabled_known: reporting_disabled.is_some(),
        uncommitted_tail_bytes,
        paused_targets,
        totals,
        targets: targets.into_values().collect(),
        records,
        watermarks,
        frozen,
        dispositions: state
            .dispositions
            .iter()
            .filter(|d| view_generation.map(|g| d.generation == g).unwrap_or(true))
            .cloned()
            .collect(),
        collection_state,
        degraded_reason_kind: runtime_degraded_reason_kind.map(str::to_string),
        current_generation_sealed,
        sealed_generations,
        ledger_capacity,
        capacity_pressure: capacity_pressure.to_string(),
        capacity_alert_reasons,
        capacity_soft_warn_bytes: TRAFFIC_CAPACITY_SOFT_WARN_BYTES,
        capacity_soft_warn_ambiguous_records: TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS,
        capacity_soft_warn_unsettled_records: TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED,
    }
}

fn render_status(status: &TrafficStatus) -> Result<String, TrafficStatusError> {
    let mut text = serde_json::to_string_pretty(status).map_err(|_| TrafficStatusError {
        kind: "status_serialization_failed",
        message: "traffic status could not be serialized".to_string(),
    })?;
    text.push('\n');
    Ok(text)
}

fn write_status_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_file_name(format!("{}.tmp", TRAFFIC_STATUS_FILE));
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        // Never leak a half-written derived temp file. This function is only called while holding
        // the manager's dedicated status-writer lock, so no concurrent writer owns this temp path.
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

struct ReadOnlyLedger {
    state: ReplayState,
    uncommitted_tail_bytes: u64,
    committed_bytes: u64,
    physical_file_bytes: u64,
    committed_frames: u64,
    highest_committed_seq: u64,
}

/// Strictly read-only offline reader. It opens an existing ledger without create/truncate, acquires
/// the same exclusive OS lock as a writer (so a live writer wins and this returns `ledger_occupied`
/// before reading), reads/validates through its handle, and never writes, truncates, syncs or
/// repairs anything. A missing file is `Ok(None)` and is never created.
fn open_ledger_read_only(path: &Path) -> Result<Option<ReadOnlyLedger>, TrafficStatusError> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(TrafficStatusError {
                kind: "ledger_io_error",
                message: "traffic ledger could not be opened for read-only status".to_string(),
            })
        }
    };
    if file.try_lock().is_err() {
        return Err(TrafficStatusError {
            kind: "ledger_occupied",
            message: "traffic ledger is occupied by an active writer".to_string(),
        });
    }
    let mut existing = Vec::new();
    if file.seek(SeekFrom::Start(0)).and_then(|_| file.read_to_end(&mut existing)).is_err() {
        return Err(TrafficStatusError {
            kind: "ledger_io_error",
            message: "traffic ledger could not be read for read-only status".to_string(),
        });
    }
    // Lock is released here by dropping `file`; no writer or sync operation was ever issued.
    match parse_ledger_bytes(&existing) {
        Ok(mut parsed) => {
            // Read-only status view only: raw in-flight (no explicit terminal event) is displayed as
            // effective ambiguous+paused, without appending anything.
            for id in &parsed.inflight_ids {
                if let Some(record) = parsed.state.records.get_mut(id) {
                    record.state = RecordState::Ambiguous;
                }
            }
            parsed.state.recompute_paused();
            let physical_file_bytes = existing.len() as u64;
            Ok(Some(ReadOnlyLedger {
                committed_bytes: parsed.committed_len as u64,
                committed_frames: parsed.committed_frames,
                highest_committed_seq: parsed.next_seq.saturating_sub(1),
                state: parsed.state,
                uncommitted_tail_bytes: parsed.torn_len as u64,
                physical_file_bytes,
            }))
        }
        Err(raw) => {
            let kind = ledger_error_kind_from_raw(&raw);
            Err(TrafficStatusError {
                kind,
                message: "traffic ledger failed validation".to_string(),
            })
        }
    }
}

/// Offline readable labels come from the local config only (panel type, numeric node id, node type).
/// Config parse failure simply yields no labels; it never fails status export and never writes.
fn config_target_labels(config_path: &Path) -> BTreeMap<String, TrafficTargetLabel> {
    let mut labels = BTreeMap::new();
    if let Ok(cfg) = crate::config::PanelConfig::load(config_path) {
        for node in &cfg.nodes {
            let id = target_key(&node.panel_type, &node.api_config.api_host, node.api_config.node_id);
            labels.insert(
                id,
                TrafficTargetLabel {
                    panel_type: node.panel_type.clone(),
                    node_id: node.api_config.node_id,
                    node_type: node.api_config.node_type.clone(),
                    config_tag: None,
                },
            );
        }
    }
    labels
}

fn live_snapshot_unavailable() -> TrafficStatusError {
    TrafficStatusError {
        kind: "live_snapshot_unavailable",
        message: "traffic ledger is occupied by an active writer; live status snapshot is unavailable".to_string(),
    }
}

/// Read-only `xrayr traffic-status` backend. Returns deterministic pretty JSON plus one trailing
/// newline for stdout. Never writes the ledger or the status file.
///
/// * Default: if no writer holds the ledger, read the durable ledger offline under its exclusive
///   lock; if an active writer holds it, return a validated live manager snapshot instead.
/// * `offline=true`: always require the exclusive ledger lock; an active writer is a non-zero error.
pub fn traffic_status_json(config_path: &Path, offline: bool) -> Result<String, TrafficStatusError> {
    let raw_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let config_dir = std::fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
    let ledger_path = config_dir.join(TRAFFIC_LEDGER_FILE);
    match open_ledger_read_only(&ledger_path) {
        Ok(maybe) => {
            let labels = config_target_labels(config_path);
            let derived_status_file_bytes = std::fs::metadata(config_dir.join(TRAFFIC_STATUS_FILE)).ok().map(|m| m.len());
            let (state, tail, present, capacity_observation) = match maybe {
                Some(ro) => {
                    let obs = CapacityObservation {
                        available: true,
                        committed_bytes: ro.committed_bytes,
                        physical_file_bytes: ro.physical_file_bytes,
                        committed_frames: ro.committed_frames,
                        highest_committed_seq: ro.highest_committed_seq,
                        derived_status_file_bytes,
                    };
                    (ro.state, ro.uncommitted_tail_bytes, true, obs)
                }
                None => (ReplayState::default(), 0, false, CapacityObservation {
                    available: true, committed_bytes: 0, physical_file_bytes: 0, committed_frames: 0,
                    highest_committed_seq: 0, derived_status_file_bytes,
                }),
            };
            let status = status_from_state(
                "offline_read_only",
                None,
                present,
                true,
                None,
                false,
                false,
                None,
                None,
                None,
                tail,
                &state,
                &labels,
                None,
                None,
                None,
                None,
                capacity_observation,
            );
            render_status(&status)
        }
        Err(err) if err.kind == "ledger_occupied" => {
            if offline {
                return Err(TrafficStatusError {
                    kind: "ledger_occupied",
                    message: "traffic ledger is occupied by an active writer; offline read-only status is unavailable".to_string(),
                });
            }
            let status_path = config_dir.join(TRAFFIC_STATUS_FILE);
            let text = std::fs::read_to_string(&status_path).map_err(|_| live_snapshot_unavailable())?;
            let status: TrafficStatus = serde_json::from_str(&text).map_err(|_| live_snapshot_unavailable())?;
            if status.schema != TRAFFIC_STATUS_SCHEMA || status.source != "live_manager_snapshot" {
                return Err(live_snapshot_unavailable());
            }
            render_status(&status)
        }
        Err(err) => Err(err),
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn injected_disposition_failure() -> Option<TestFailure> {
    // Test-build-only deterministic fault injection for offline disposition CLI subprocess tests.
    // Never compiled into normal production binaries (no cargo feature test-utils).
    match std::env::var("XRAYR_TRAFFIC_TEST_FAIL_DISPOSITION").ok().as_deref() {
        Some("partial_write") => Some(TestFailure::PartialWrite),
        Some("sync_failure") => Some(TestFailure::SyncFailure),
        _ => None,
    }
}

/// Test-build-only deterministic kill points for real offline-disposition subprocess tests. When
/// `XRAYR_TRAFFIC_TEST_KILL_POINT` matches, write the marker and block indefinitely so the parent can
/// TerminateProcess the child at that exact point. Not compiled into normal production binaries.
#[cfg(any(test, feature = "test-utils"))]
fn test_disposition_kill_point(point: &str) {
    if std::env::var("XRAYR_TRAFFIC_TEST_KILL_POINT").ok().as_deref() != Some(point) {
        return;
    }
    if let Some(marker) = std::env::var_os("XRAYR_TRAFFIC_TEST_KILL_MARKER") {
        let _ = std::fs::write(marker, format!("{}\n", point));
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn injected_seal_failure() -> Option<TestFailure> {
    match std::env::var("XRAYR_TRAFFIC_TEST_FAIL_SEAL").ok().as_deref() {
        Some("partial_write") => Some(TestFailure::PartialWrite),
        Some("sync_failure") => Some(TestFailure::SyncFailure),
        _ => None,
    }
}

/// Cancellation-safe gate guard: any early return/panic/cancelled future restores the previous gate
/// (Active, or FrozenDegraded when retrying) because disarm is only called after a durable result.
struct SealGateGuard<'a> {
    mgr: &'a TrafficManager,
    previous: CollectionGate,
    armed: bool,
}

impl Drop for SealGateGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut inner = self.mgr.core.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.collection_gate == CollectionGate::Sealing {
                inner.collection_gate = self.previous;
            }
        }
    }
}

fn disp_err(kind: &'static str, message: impl Into<String>) -> TrafficDispositionError {
    TrafficDispositionError {
        kind,
        message: message.into(),
    }
}

fn normalize_human_text(
    field: &'static str,
    value: &str,
    max_chars: usize,
    required: bool,
) -> Result<Option<String>, TrafficDispositionError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return if required {
            Err(disp_err("invalid_parameter", format!("{} must be non-empty", field)))
        } else {
            Ok(None)
        };
    }
    if trimmed.chars().count() > max_chars {
        return Err(disp_err("invalid_parameter", format!("{} exceeds {} characters", field, max_chars)));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(disp_err("invalid_parameter", format!("{} must not contain control characters", field)));
    }
    Ok(Some(trimmed.to_string()))
}

fn normalize_id_token(field: &'static str, value: &str) -> Result<String, TrafficDispositionError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 256 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(disp_err("invalid_parameter", format!("{} is not a valid identifier", field)));
    }
    Ok(trimmed.to_string())
}

struct NormalizedDisposition {
    operation_id: String,
    action: String,
    basis: Option<String>,
    target: String,
    generation: String,
    batch_id: String,
    operator: String,
    reason: String,
    evidence_sha256: Option<String>,
    evidence_summary: Option<String>,
    new_state: &'static str,
}

fn normalize_disposition(req: &DispositionRequest) -> Result<NormalizedDisposition, TrafficDispositionError> {
    let action = req.action.trim().to_string();
    let basis = match req.basis.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => Some(b.to_string()),
        None => None,
    };
    let new_state: &'static str = match (action.as_str(), basis.as_deref()) {
        ("verify-credited", None) => "credited_verified",
        ("approve-resend", Some("confirmed-not-credited" | "accept-duplicate-risk")) => "resend_approved",
        ("write-off-loss", None) => "loss_written_off",
        ("approve-resend", _) => {
            return Err(disp_err(
                "invalid_basis",
                "approve-resend requires --basis confirmed-not-credited or accept-duplicate-risk",
            ))
        }
        ("verify-credited" | "write-off-loss", Some(_)) => {
            return Err(disp_err("invalid_basis", "this action does not accept --basis"))
        }
        _ => {
            return Err(disp_err(
                "invalid_action",
                "action must be one of verify-credited, approve-resend, write-off-loss",
            ))
        }
    };
    let operation_id = normalize_id_token("operation-id", &req.operation_id)?;
    if operation_id.chars().count() > MAX_OPERATION_ID_CHARS {
        return Err(disp_err("invalid_parameter", format!("operation-id exceeds {} characters", MAX_OPERATION_ID_CHARS)));
    }
    let target = normalize_id_token("target", &req.target)?;
    let generation = normalize_id_token("generation", &req.generation)?;
    let batch_id = normalize_id_token("batch-id", &req.batch_id)?;
    let operator = normalize_human_text("operator", &req.operator, MAX_OPERATOR_CHARS, true)?.expect("required");
    let reason = normalize_human_text("reason", &req.reason, MAX_REASON_CHARS, true)?.expect("required");
    let evidence = normalize_human_text("evidence", req.evidence.as_deref().unwrap_or(""), MAX_EVIDENCE_CHARS, false)?;
    let evidence_sha256 = evidence.as_ref().map(|e| hex::encode(Sha256::digest(e.as_bytes())));
    let evidence_summary = evidence.as_ref().map(|e| e.chars().take(MAX_EVIDENCE_SUMMARY_CHARS).collect::<String>());
    let evidence_required = action == "verify-credited" || (action == "approve-resend" && basis.as_deref() == Some("confirmed-not-credited"));
    if evidence_required && evidence.is_none() {
        return Err(disp_err("evidence_required", "this action/basis requires non-empty --evidence"));
    }
    Ok(NormalizedDisposition {
        operation_id,
        action,
        basis,
        target,
        generation,
        batch_id,
        operator,
        reason,
        evidence_sha256,
        evidence_summary,
        new_state,
    })
}

fn normalized_matches_audit(norm: &NormalizedDisposition, audit: &DispositionAudit) -> bool {
    norm.operation_id == audit.operation_id
        && norm.action == audit.action
        && norm.basis == audit.basis
        && norm.target == audit.target
        && norm.generation == audit.generation
        && norm.batch_id == audit.batch_id
        && norm.operator == audit.operator
        && norm.reason == audit.reason
        && norm.evidence_sha256 == audit.evidence_sha256
        && norm.evidence_summary == audit.evidence_summary
        && norm.new_state == audit.new_state
}

fn receipt_from_audit(audit: &DispositionAudit, already_applied: bool) -> DispositionReceipt {
    DispositionReceipt {
        schema: TRAFFIC_DISPOSITION_SCHEMA.to_string(),
        already_applied,
        operation_id: audit.operation_id.clone(),
        action: audit.action.clone(),
        basis: audit.basis.clone(),
        target: audit.target.clone(),
        generation: audit.generation.clone(),
        batch_id: audit.batch_id.clone(),
        record_ids: audit.record_ids.clone(),
        prior_state: audit.prior_state.clone(),
        prior_attempts: audit.prior_attempts,
        new_state: audit.new_state.clone(),
        resulting_attempts: audit.resulting_attempts,
        target_still_paused: audit.target_still_paused,
    }
}

fn render_receipt(receipt: &DispositionReceipt) -> Result<String, TrafficDispositionError> {
    let mut text = serde_json::to_string_pretty(receipt)
        .map_err(|_| disp_err("serialization_failed", "disposition receipt could not be serialized"))?;
    text.push('\n');
    Ok(text)
}

/// Offline, exclusive-lock, single-frame human disposition. It opens an existing ledger read+write
/// without create/truncate, acquires the same exclusive OS lock, validates the raw ledger, and
/// appends one v2 `disposition` audit frame (or returns the original receipt for an identical
/// operation-id replay). It performs no network/background work; on any validation or append error
/// the ledger is rolled back to its original length where possible and no success is returned.
pub fn traffic_disposition_json(config_path: &Path, req: &DispositionRequest) -> Result<String, TrafficDispositionError> {
    let norm = normalize_disposition(req)?;
    let raw_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let config_dir = std::fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
    let path = config_dir.join(TRAFFIC_LEDGER_FILE);
    let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(disp_err("ledger_not_found", "traffic ledger does not exist; disposition never creates one"))
        }
        Err(_) => return Err(disp_err("ledger_io_error", "traffic ledger could not be opened for offline disposition")),
    };
    if file.try_lock().is_err() {
        return Err(disp_err(
            "ledger_occupied",
            "traffic ledger is occupied by an active writer; offline disposition is refused without waiting",
        ));
    }
    let mut existing = Vec::new();
    if file.seek(SeekFrom::Start(0)).and_then(|_| file.read_to_end(&mut existing)).is_err() {
        return Err(disp_err("ledger_io_error", "traffic ledger could not be read for offline disposition"));
    }
    let parsed = match parse_ledger_bytes(&existing) {
        Ok(parsed) => parsed,
        Err(raw) => {
            let kind = ledger_error_kind_from_raw(&raw);
            return Err(disp_err(kind, "traffic ledger failed validation; no changes were made"));
        }
    };

    if parsed.torn_len > 0 {
        return Err(disp_err(
            "ledger_torn_tail",
            "traffic ledger has an uncommitted torn tail; run normal TrafficManager recovery before disposition",
        ));
    }

    // Identical operation-id replay is a durable no-op; a different payload is a hard conflict.
    if let Some(&idx) = parsed.state.disposition_ops.get(&norm.operation_id) {
        let audit = parsed.state.dispositions[idx].clone();
        if !normalized_matches_audit(&norm, &audit) {
            return Err(disp_err("operation_id_conflict", "operation-id was already used with a different payload"));
        }
        return render_receipt(&receipt_from_audit(&audit, true));
    }

    let bound: Vec<String> = parsed
        .state
        .records
        .values()
        .filter(|r| r.batch_id.as_deref() == Some(norm.batch_id.as_str()))
        .map(|r| r.id.clone())
        .collect();
    if bound.is_empty() {
        return Err(disp_err("batch_not_found", "no durable send batch matches the supplied batch-id"));
    }
    if bound.iter().any(|id| parsed.inflight_ids.contains(id)) {
        return Err(disp_err(
            "recovery_required",
            "batch only has a raw in-flight attempt without an explicit ambiguous terminal event; run a normal TrafficManager recovery first so it is durably recorded as ambiguous",
        ));
    }
    if bound.iter().any(|id| {
        parsed.state.records.get(id).map(|r| r.target != norm.target || r.generation != norm.generation).unwrap_or(true)
    }) {
        return Err(disp_err("batch_identity_mismatch", "target/generation do not match the durable batch identity"));
    }
    if derive_batch_id(&norm.target, &norm.generation, &bound) != norm.batch_id {
        return Err(disp_err("batch_identity_mismatch", "batch-id does not derive from the complete original record set"));
    }
    let mut prior_attempts: Option<u32> = None;
    for id in &bound {
        let record = parsed.state.records.get(id).expect("bound record exists");
        if record.state != RecordState::Ambiguous {
            return Err(disp_err(
                "batch_not_ambiguous",
                format!("batch is currently {} and cannot be disposed", record.state.as_str()),
            ));
        }
        if let Some(a) = prior_attempts {
            if record.attempts != a {
                return Err(disp_err("ledger_error", "batch records have inconsistent durable attempts"));
            }
        } else {
            prior_attempts = Some(record.attempts);
        }
    }
    let prior_attempts = prior_attempts.unwrap_or(0);
    let target_still_paused = parsed
        .state
        .records
        .values()
        .any(|r| r.target == norm.target && r.generation == norm.generation && matches!(r.state, RecordState::Ambiguous | RecordState::InFlight) && !bound.contains(&r.id));
    let event = LedgerEvent::Disposition {
        operation_id: norm.operation_id.clone(),
        action: norm.action.clone(),
        basis: norm.basis.clone(),
        target: norm.target.clone(),
        generation: norm.generation.clone(),
        batch_id: norm.batch_id.clone(),
        record_ids: bound.clone(),
        operator: norm.operator.clone(),
        reason: norm.reason.clone(),
        evidence_sha256: norm.evidence_sha256.clone(),
        evidence_summary: norm.evidence_summary.clone(),
        prior_state: "ambiguous".to_string(),
        prior_attempts,
        new_state: norm.new_state.to_string(),
        resulting_attempts: prior_attempts,
        target_still_paused,
    };
    // Validate completely on a clone BEFORE writing anything; append_event then re-applies the same
    // deterministic event after the single durable write+sync.
    let mut simulated = parsed.state.clone();
    if simulated.apply(&event).is_err() {
        return Err(disp_err("disposition_rejected", "disposition failed durable ledger invariants; no changes were made"));
    }
    let mut inner = Inner {
        file: Some(file),
        state: parsed.state,
        next_seq: parsed.next_seq,
        committed_bytes: parsed.committed_len as u64,
        committed_frames: parsed.committed_frames,
        frozen_dirty: false,
        failed_closed: None,
        last_error: None,
        last_error_kind: None,
        reporting_disabled: None,
        target_labels: BTreeMap::new(),
        auto_send_halted: BTreeMap::new(),
        controller_generation: String::new(),
        current_generation: String::new(),
        reserve_binding_degraded: false,
        activation_binding_degraded: false,
        termination_degraded: false,
        recovery_review: false,
        termination_degraded_attempt: None,
        collection_gate: CollectionGate::Active,
        degraded_reason_kind: None,
        target_policy: BTreeMap::new(),
        target_users: BTreeMap::new(),
        #[cfg(any(test, feature = "test-utils"))]
        fail_next_append: None,
        #[cfg(any(test, feature = "test-utils"))]
        mint_override: VecDeque::new(),
    };
    #[cfg(any(test, feature = "test-utils"))]
    {
        if let Some(mode) = injected_disposition_failure() {
            inner.fail_next_append = Some((TestEventTag::Disposition, mode));
        }
    }
    #[cfg(any(test, feature = "test-utils"))]
    test_disposition_kill_point("before_commit");
    if inner.append_event(event).is_err() {
        return Err(disp_err(
            "ledger_commit_failed",
            "disposition was not durably committed; no success was acknowledged and the ledger frame was rolled back where possible",
        ));
    }
    let audit = inner
        .state
        .dispositions
        .iter()
        .rev()
        .find(|a| a.operation_id == norm.operation_id)
        .cloned()
        .ok_or_else(|| disp_err("ledger_error", "committed disposition audit could not be reconstructed"))?;
    // `inner` (including the exclusive file lock) is dropped here before returning stdout.
    drop(inner);
    render_receipt(&receipt_from_audit(&audit, false))
}

/// Shared across every generation-bound facade. Owns the one opened ledger file / lifetime lock.
struct AuthorityCore {
    path: PathBuf,
    inner: Mutex<Inner>,
    cycle_lock: tokio::sync::Mutex<()>,
    status_write_lock: Mutex<()>,
    /// G0 advisory edge-trigger memory only (none -> soft warns once per shared Core). Never read
    /// by sampling, dispatch, sealing, lifecycle or reload paths.
    capacity_soft_alerted: AtomicBool,
    capacity_soft_alerts_emitted: AtomicU64,
}
/// Generation-bound facade over a shared AuthorityCore. Clones/facades keep the same Core alive.
pub struct TrafficManager {
    core: Arc<AuthorityCore>,
    generation: String,
}
impl std::fmt::Debug for TrafficManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficManager").field("generation", &self.generation).finish()
    }
}

fn short_counter(counter: &str) -> &str {
    &counter[..counter.len().min(12)]
}

/// A usable per-direction result. `delta` is the increment for obligations/records; `interval_ok`
/// means the direction is an explicit, non-error, non-negative observed counter value (including a
/// legitimate unchanged zero) whose watermark is already durable or is being committed this cycle.
/// Positively `Missing`-and-never-seen is a known zero for obligations but not a durable observed
/// counter value, so it does not feed the auto-speed-limit interval by itself.
struct DirectionDelta {
    delta: i64,
    interval_ok: bool,
}

/// Evaluate one direction against its persisted watermark/frozen state. `None` means a read error,
/// anomaly or frozen counter: this direction must not contribute bytes or an interval this cycle.
fn evaluate_direction(
    key: &WatermarkKey,
    reading: &StatRead,
    state: &mut ReplayState,
    planned: &mut BTreeMap<WatermarkKey, i64>,
    warnings: &mut Vec<String>,
    last_error_kind: &mut Option<&'static str>,
) -> Option<DirectionDelta> {
    if state.frozen.contains_key(key) {
        return None;
    }
    let existing = state.watermarks.get(key).copied();
    let freeze = |frozen: &mut HashMap<WatermarkKey, String>, warnings: &mut Vec<String>, reason: &str| {
        frozen.insert(key.clone(), reason.to_string());
        let msg = format!(
            "traffic counter anomaly target={} generation={} counter={} reason={}; counter frozen (no bytes reported or cleared)",
            key.target,
            key.generation,
            short_counter(&key.counter),
            reason
        );
        tracing::warn!("{}", msg);
        warnings.push(msg);
    };
    match reading {
        StatRead::Value(value) if *value < 0 => {
            *last_error_kind = Some("counter_negative");
            freeze(&mut state.frozen, warnings, "counter_anomaly: negative value");
            None
        }
        StatRead::Value(value) => {
            let base = existing.unwrap_or(0);
            if *value < base {
                *last_error_kind = Some("counter_regression");
                freeze(&mut state.frozen, warnings, "counter_anomaly: value below persisted watermark");
                return None;
            }
            let delta = *value - base;
            if existing.is_none() || *value > base {
                planned.insert(key.clone(), *value);
            }
            Some(DirectionDelta { delta, interval_ok: true })
        }
        StatRead::Missing => {
            if existing.is_some() {
                *last_error_kind = Some("counter_missing_after_watermark");
                freeze(&mut state.frozen, warnings, "counter_anomaly: missing after persisted watermark");
                None
            } else {
                // Positively unregistered and never seen before: a known zero, no watermark entry yet.
                Some(DirectionDelta { delta: 0, interval_ok: false })
            }
        }
        StatRead::TransportAmbiguous(_) => {
            *last_error_kind = Some("stat_read_transport_ambiguous");
            let msg = format!(
                "traffic read transport-ambiguous target={} generation={} counter={}; watermark kept, nothing sent, will retry",
                key.target,
                key.generation,
                short_counter(&key.counter)
            );
            tracing::warn!("{}", msg);
            warnings.push(msg);
            None
        }
        StatRead::OtherError(_) => {
            *last_error_kind = Some("stat_read_other_error");
            let msg = format!(
                "traffic read other-error target={} generation={} counter={}; watermark kept, nothing sent, will retry",
                key.target,
                key.generation,
                short_counter(&key.counter)
            );
            tracing::warn!("{}", msg);
            warnings.push(msg);
            None
        }
    }
}

impl TrafficManager {
    /// App-start entry point: random generation identifier for this managed Xray instance.
    pub fn open(config_dir: &Path) -> Arc<Self> {
        Arc::new(Self::open_with_generation(config_dir, random_generation()))
    }

    /// Deterministic entry point used by tests/recovery harnesses that need a stable generation id.
    /// Normal runtime always uses [`TrafficManager::open`].
    pub fn open_with_generation(config_dir: &Path, generation: String) -> Self {
        let path = config_dir.join(TRAFFIC_LEDGER_FILE);
        let (file, state, next_seq, committed_bytes, committed_frames, startup_error, inflight_ids) = match open_ledger_file(&path) {
            Ok((file, parsed)) => (Some(file), parsed.state, parsed.next_seq, parsed.committed_len as u64, parsed.committed_frames, None, parsed.inflight_ids),
            Err(err) => {
                tracing::error!(path = %path.display(), "traffic ledger unavailable; reporting fails closed: {}", err);
                (None, ReplayState::default(), 1, 0, 0, Some(err), Vec::new())
            }
        };
        // Lifecycle-bearing ledgers always recover to the disk authority-current generation; caller
        // supplied/random legacy generation can never mint a sampling bypass around an unclosed one.
        let lifecycle_gen = state.lifecycle_current.clone();
        let generation = lifecycle_gen.clone().unwrap_or(generation);
        let recovered_unclosed = lifecycle_gen.is_some()
            && !state.sealed.contains_key(&generation)
            && !state.terminated.contains_key(&generation)
            && (state.activated.contains_key(&generation) || state.reserved.contains_key(&generation));
        let initial_gate = if state.sealed.contains_key(&generation) {
            CollectionGate::Sealed
        } else if state.terminated.contains_key(&generation) {
            CollectionGate::Terminated
        } else if recovered_unclosed {
            CollectionGate::RecoveryReview
        } else if state.reserved.contains_key(&generation) && !state.activated.contains_key(&generation) {
            CollectionGate::Reserved
        } else {
            CollectionGate::Active
        };
        let mut inner = Inner {
            file,
            state,
            next_seq,
            committed_bytes,
            committed_frames,
            frozen_dirty: false,
            failed_closed: startup_error.clone(),
            last_error: startup_error,
            last_error_kind: None,
            reporting_disabled: None,
            target_labels: BTreeMap::new(),
            auto_send_halted: BTreeMap::new(),
            controller_generation: generation.clone(),
            current_generation: generation.clone(),
            reserve_binding_degraded: false,
            activation_binding_degraded: false,
            termination_degraded: false,
            recovery_review: recovered_unclosed,
            termination_degraded_attempt: None,
            collection_gate: initial_gate,
            degraded_reason_kind: None,
            target_policy: BTreeMap::new(),
            target_users: BTreeMap::new(),
            #[cfg(any(test, feature = "test-utils"))]
            fail_next_append: None,
            #[cfg(any(test, feature = "test-utils"))]
            mint_override: VecDeque::new(),
        };
        // Healthy writer recovery: a durable attempt_started with no terminal event is persisted as
        // one explicit ambiguous frame while holding the exclusive lock. That makes such a batch
        // visible to manual disposition later without ever auto-resending it.
        if inner.failed_closed.is_none() && !inflight_ids.is_empty() {
            let event = LedgerEvent::Ambiguous {
                record_ids: inflight_ids,
                reason: "recovered_in_flight_after_restart".to_string(),
            };
            if let Err(err) = inner.append_event(event) {
                tracing::error!(path = %path.display(), "traffic ledger in-flight recovery could not be persisted; reporting fails closed: {}", err);
                inner.failed_closed = Some(err.clone());
                inner.last_error = Some(err);
            }
        }
        let core = Arc::new(AuthorityCore {
            path,
            inner: Mutex::new(inner),
            cycle_lock: tokio::sync::Mutex::new(()),
            status_write_lock: Mutex::new(()),
            capacity_soft_alerted: AtomicBool::new(false),
            capacity_soft_alerts_emitted: AtomicU64::new(0),
        });
        let manager = Self { core, generation };
        // Initial derived status view (only possible when we actually own the ledger lock).
        manager.refresh_status();
        manager
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.core.path.clone()
    }

    /// Derived read-only status view path (`config_dir/traffic-status.json`). Never a recovery input.
    pub fn status_path(&self) -> PathBuf {
        self.core.path.with_file_name(TRAFFIC_STATUS_FILE)
    }

    /// G0 advisory filesystem observation only: current derived status file size, if present.
    /// Kept out of the serialized self-portrait to avoid a self-referential size field.
    pub fn capacity_derived_status_bytes(&self) -> Option<u64> {
        std::fs::metadata(self.status_path()).ok().map(|m| m.len())
    }
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_capacity_soft_alerts_emitted(&self) -> u64 {
        self.core.capacity_soft_alerts_emitted.load(Ordering::SeqCst)
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// Deterministic, secret-free live status view for this manager. Pure read: does not write the
    /// ledger, status file, or mutate any record/watermark/error state.
    pub fn status(&self) -> TrafficStatus {
        self.status_for_generation(&self.generation)
    }

    fn status_for_generation(&self, generation: &str) -> TrafficStatus {
        let inner = self.core.inner.lock().unwrap();
        let is_authority_current = generation == inner.current_generation;
        let halted = inner.auto_send_halted.contains_key(generation);
        let health = authority_health_of(&inner);
        let collection_state: &'static str = if is_authority_current {
            match health {
                AuthorityHealth::Healthy => inner.collection_gate.as_str(),
                AuthorityHealth::Sealing => "sealing",
                AuthorityHealth::FrozenDegraded => "frozen_degraded",
                AuthorityHealth::ReserveBindingDegraded => "reserve_binding_degraded",
                AuthorityHealth::ActivationBindingDegraded => "activation_binding_degraded",
                AuthorityHealth::TerminationDegraded => "termination_degraded",
                AuthorityHealth::RecoveryReview => "recovery_review",
                AuthorityHealth::LedgerFailClosed => "ledger_fail_closed",
            }
        } else if inner.state.sealed.contains_key(generation) {
            "sealed"
        } else if inner.state.terminated.contains_key(generation) {
            "terminated"
        } else {
            "legacy_view"
        };
        let degraded = if is_authority_current {
            match health {
                AuthorityHealth::FrozenDegraded => Some("seal_persistence_indeterminate"),
                AuthorityHealth::ReserveBindingDegraded => Some("reserve_persistence_indeterminate"),
                AuthorityHealth::ActivationBindingDegraded => Some("activation_persistence_indeterminate"),
                AuthorityHealth::TerminationDegraded => Some("termination_persistence_indeterminate"),
                AuthorityHealth::RecoveryReview => Some("recovery_review_required"),
                AuthorityHealth::LedgerFailClosed => Some("ledger_fail_closed"),
                _ => None,
            }
        } else {
            None
        };
        let capacity_observation = match inner.file.as_ref().map(|f| f.metadata()) {
            Some(Ok(meta)) => CapacityObservation {
                available: true,
                committed_bytes: inner.committed_bytes,
                physical_file_bytes: meta.len(),
                committed_frames: inner.committed_frames,
                highest_committed_seq: inner.next_seq.saturating_sub(1),
                // A serialized snapshot cannot truthfully embed its own not-yet-written size and
                // stay byte-deterministic. Live callers read `capacity_derived_status_bytes()`.
                derived_status_file_bytes: None,
            },
            _ => CapacityObservation {
                available: false,
                derived_status_file_bytes: None,
                ..Default::default()
            },
        };
        let status = status_from_state(
            "live_manager_snapshot",
            Some(generation.to_string()),
            inner.file.is_some(),
            inner.file.is_some() && inner.failed_closed.is_none(),
            inner.failed_closed.as_deref().map(ledger_error_kind_from_raw),
            true,
            halted,
            if halted { Some("terminal_state_persist_failed") } else { None },
            inner.last_error_kind,
            if is_authority_current { inner.reporting_disabled } else { None },
            capacity_observation.physical_file_bytes.saturating_sub(capacity_observation.committed_bytes),
            &inner.state,
            &inner.target_labels,
            Some(collection_state),
            degraded,
            Some(generation),
            Some(generation),
            capacity_observation,
        );
        drop(inner);
        // Edge-triggered advisory log only; shared across all facades by this Core. It is not part
        // of status return semantics, ledger state, sending or reload decisions.
        let soft = status.capacity_pressure == "soft";
        if self.core.capacity_soft_alerted.swap(soft, Ordering::SeqCst) != soft && soft {
            self.core.capacity_soft_alerts_emitted.fetch_add(1, Ordering::SeqCst);
            tracing::warn!(
                target: "traffic_capacity",
                event = "ledger_capacity_soft",
                capacity_pressure = "soft",
                committed_bytes = status.ledger_capacity.committed_bytes,
                physical_file_bytes = status.ledger_capacity.physical_file_bytes,
                committed_frames = status.ledger_capacity.committed_frames,
                ambiguous_records = status.totals.ambiguous,
                pending_records = status.totals.pending,
                resend_approved_records = status.totals.resend_approved,
                reasons = ?status.capacity_alert_reasons,
                "traffic ledger capacity advisory soft pressure (observation only; no deletion, compaction or blocking)"
            );
        }
        status
    }

    /// Synchronously refresh the derived status file after state changes. Only a manager that
    /// actually owns the ledger lock (`file.is_some()`) may write it; a lock contender is fail-closed
    /// and never touches the status file. Failures are surfaced as a warning only and never alter
    /// ledger/send behaviour.
    ///
    /// Concurrency: a dedicated writer lock serializes the entire sequence
    /// `status() -> render -> write temp -> sync -> rename`. Writers release `inner` before calling
    /// here, so any update is visible to the next refresh that acquires this lock; the last refresh
    /// to finish therefore always publishes a snapshot containing every update that happened before
    /// its `status()` read (updates that happen later have their own refresh queued behind it).
    /// `inner` is never held across status-file I/O.
    fn refresh_status(&self) {
        let _status_writer = self.core.status_write_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let authority_generation = self.core.inner.lock().unwrap_or_else(|p| p.into_inner()).current_generation.clone();
        let status = self.status_for_generation(&authority_generation);
        if !status.ledger_present {
            // Only the manager holding the real ledger handle may publish a derived view.
            return;
        }
        let text = match render_status(&status) {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!("traffic status snapshot could not be rendered (derived view only): {}", e.kind);
                return;
            }
        };
        if let Err(e) = write_status_atomic(&self.status_path(), &text) {
            tracing::warn!(
                error_kind = ?e.kind(),
                "traffic status snapshot write failed (derived view only; ledger and sending are unaffected)"
            );
        }
    }

    /// Register memory-only readable labels for a target hash. Never persisted to the ledger and
    /// never changes sending/quarantine semantics; refreshes the derived live status view.
    pub fn register_target_label(&self, target: &str, label: TrafficTargetLabel) {
        {
            let mut inner = self.core.inner.lock().unwrap();
            inner.target_labels.insert(target.to_string(), label);
        }
        self.refresh_status();
    }

    pub fn is_paused(&self, target: &str) -> bool {
        self.core.inner.lock().unwrap().state.paused_targets.contains(&(self.generation.clone(), target.to_string()))
    }

    pub fn ledger_error(&self) -> Option<String> {
        self.core.inner.lock().unwrap().failed_closed.clone()
    }

    /// Read-only state for logs/tests. Never mutates the ledger or record states.
    pub fn snapshot(&self) -> TrafficSnapshot {
        let inner = self.core.inner.lock().unwrap();
        let mut records: Vec<ObligationRecord> = inner
            .state
            .records
            .values()
            .filter(|r| r.generation == self.generation)
            .cloned()
            .collect();
        records.sort_by(|a, b| a.id.cmp(&b.id));
        let mut watermarks: Vec<WatermarkView> = inner
            .state
            .watermarks
            .iter()
            .filter(|(k, _)| k.generation == self.generation)
            .map(|(k, v)| WatermarkView {
                target: k.target.clone(),
                generation: k.generation.clone(),
                counter: k.counter.clone(),
                value: *v,
            })
            .collect();
        watermarks.sort_by(|a, b| (&a.target, &a.generation, &a.counter).cmp(&(&b.target, &b.generation, &b.counter)));
        let mut frozen: Vec<FrozenCounterView> = inner
            .state
            .frozen
            .iter()
            .filter(|(k, _)| k.generation == self.generation)
            .map(|(k, reason)| FrozenCounterView {
                target: k.target.clone(),
                generation: k.generation.clone(),
                counter: k.counter.clone(),
                reason: reason.clone(),
            })
            .collect();
        frozen.sort_by(|a, b| (&a.target, &a.generation, &a.counter).cmp(&(&b.target, &b.generation, &b.counter)));
        let mut paused_targets: Vec<String> = inner
            .state
            .paused_targets
            .iter()
            .filter(|(generation, _)| generation == &self.generation)
            .map(|(_, target)| target.clone())
            .collect();
        paused_targets.sort();
        paused_targets.dedup();
        let mut sealed_generations: Vec<SealedGeneration> = inner.state.sealed.get(&self.generation).cloned().into_iter().collect();
        sealed_generations.sort_by(|a, b| a.generation.cmp(&b.generation));
        let is_current = self.generation == inner.current_generation;
        let view_state = if is_current {
            inner.collection_gate.as_str().to_string()
        } else if inner.state.sealed.contains_key(&self.generation) {
            "sealed".to_string()
        } else if inner.state.terminated.contains_key(&self.generation) {
            "terminated".to_string()
        } else {
            "legacy_view".to_string()
        };
        TrafficSnapshot {
            generation: self.generation.clone(),
            ledger_path: self.core.path.clone(),
            ledger_error: inner.failed_closed.clone(),
            last_error: inner.last_error.clone(),
            auto_send_halted: inner.auto_send_halted.get(&self.generation).cloned(),
            records,
            watermarks,
            frozen,
            paused_targets,
            collection_state: view_state,
            degraded_reason_kind: if is_current { inner.degraded_reason_kind.map(str::to_string) } else { None },
            sealed_generations,
        }
    }

    /// Consume the non-destructive readings of one cycle. New obligations and all advanced
    /// watermarks are committed together in exactly one checksummed frame. `disabled` (the
    /// `disable_upload_traffic` switch) keeps advancing watermarks but creates no obligations.
    pub fn sample(&self, target: &str, users: &[SampledUser], disabled: bool) -> SampleOutcome {
        let out = self.sample_inner(target, users, disabled);
        // Derived read-only view is refreshed synchronously after every sample attempt that changed
        // state (or recorded a sampling error). It is not part of the ledger transaction.
        self.refresh_status();
        out
    }

    fn sample_inner(&self, target: &str, users: &[SampledUser], disabled: bool) -> SampleOutcome {
        let mut out = SampleOutcome::default();
        let generation = self.generation.clone();
        let mut inner = self.core.inner.lock().unwrap();
        if inner.current_generation != self.generation {
            out.skipped = Some("stale_generation_handle".to_string());
            return out;
        }
        let health = authority_health_of(&inner);
        if health != AuthorityHealth::Healthy {
            if health == AuthorityHealth::LedgerFailClosed {
                out.ledger_error = inner.failed_closed.clone();
                return out;
            }
            out.skipped = Some(
                match health {
                    AuthorityHealth::TerminationDegraded => "termination_degraded",
                    AuthorityHealth::ActivationBindingDegraded => "activation_binding_degraded",
                    AuthorityHealth::ReserveBindingDegraded => "reserve_binding_degraded",
                    AuthorityHealth::RecoveryReview => "recovery_review",
                    AuthorityHealth::Sealing => "sealing",
                    AuthorityHealth::FrozenDegraded => "collection_frozen_degraded",
                    AuthorityHealth::LedgerFailClosed => "ledger_error",
                    AuthorityHealth::Healthy => unreachable!(),
                }
                .to_string(),
            );
            return out;
        }
        if inner.collection_gate != CollectionGate::Active {
            out.skipped = Some(
                match inner.collection_gate {
                    CollectionGate::Sealing => "sealing",
                    CollectionGate::Sealed => "generation_sealed",
                    CollectionGate::FrozenDegraded => "collection_frozen_degraded",
                    CollectionGate::Reserved => "generation_reserved_unactivated",
                    CollectionGate::RecoveryReview => "recovery_review",
                    CollectionGate::Terminated => "generation_terminated_unsealed",
                    CollectionGate::Active => unreachable!(),
                }
                .to_string(),
            );
            return out;
        }
        inner.target_policy.insert(target.to_string(), disabled);
        {
            let taken = inner.target_users.entry(target.to_string()).or_default();
            for user in users {
                taken.insert(user.uid, user.user_tag.clone());
            }
        }
        inner.reporting_disabled = Some(disabled);
        if let Some(err) = inner.failed_closed.clone() {
            out.ledger_error = Some(err);
            return out;
        }
        let mut planned_watermarks: BTreeMap<WatermarkKey, i64> = BTreeMap::new();
        let mut planned_records: Vec<(i64, i64, i64)> = Vec::new();
        let mut interval_candidates: Vec<IntervalDelta> = Vec::new();
        let frozen_before = inner.state.frozen.len();
        let mut read_error_kind: Option<&'static str> = None;

        for user in users {
            let up_name = format!("user>>>{}>>>traffic>>>uplink", user.user_tag);
            let down_name = format!("user>>>{}>>>traffic>>>downlink", user.user_tag);
            let up_key = WatermarkKey {
                target: target.to_string(),
                generation: generation.clone(),
                counter: counter_hash(&up_name),
            };
            let down_key = WatermarkKey {
                target: target.to_string(),
                generation: generation.clone(),
                counter: counter_hash(&down_name),
            };
            let up_delta = evaluate_direction(
                &up_key,
                &user.up,
                &mut inner.state,
                &mut planned_watermarks,
                &mut out.warnings,
                &mut read_error_kind,
            );
            let down_delta = evaluate_direction(
                &down_key,
                &user.down,
                &mut inner.state,
                &mut planned_watermarks,
                &mut out.warnings,
                &mut read_error_kind,
            );
            let record_up = up_delta.as_ref().map(|d| d.delta).unwrap_or(0);
            let record_down = down_delta.as_ref().map(|d| d.delta).unwrap_or(0);
            if !disabled && (record_up > 0 || record_down > 0) {
                planned_records.push((user.uid, record_up, record_down));
            }
            if let (Some(up), Some(down)) = (&up_delta, &down_delta) {
                // Include legitimate known-zero intervals so the controller can clear warning
                // state only for explicit, durably committed zero observations (never for errors).
                if up.interval_ok && down.interval_ok {
                    interval_candidates.push(IntervalDelta {
                        uid: user.uid,
                        upload: up.delta,
                        download: down.delta,
                    });
                }
            }
        }
        let newly_frozen = inner.state.frozen.len() > frozen_before;
        if newly_frozen {
            inner.frozen_dirty = true;
        }
        let frozen_dirty = inner.frozen_dirty;

        if planned_records.is_empty() && planned_watermarks.is_empty() && !frozen_dirty {
            // Known-zero intervals whose watermarks are already durable are still reportable to the
            // auto-speed-limit consumer; no ledger frame is needed because nothing changed.
            inner.last_error_kind = read_error_kind;
            out.interval_deltas = interval_candidates;
            return out;
        }
        let seq = inner.next_seq;
        let stored_records: Vec<StoredRecord> = planned_records
            .iter()
            .enumerate()
            .map(|(idx, (uid, upload, download))| StoredRecord {
                id: format!("r{:012}-{:03}", seq, idx),
                target: target.to_string(),
                generation: generation.clone(),
                uid: *uid,
                upload: *upload,
                download: *download,
            })
            .collect();
        let watermark_frames: Vec<WatermarkFrame> = planned_watermarks
            .iter()
            .map(|(key, value)| WatermarkFrame {
                target: key.target.clone(),
                generation: key.generation.clone(),
                counter: key.counter.clone(),
                value: *value,
            })
            .collect();
        let mut frozen_frames: Vec<FrozenFrame> = inner
            .state
            .frozen
            .iter()
            // Earlier generations' frozen marks were persisted by their own frames; this frame
            // carries the complete frozen set for the current managed generation only.
            .filter(|(key, _)| key.generation == generation)
            .map(|(key, reason)| FrozenFrame {
                target: key.target.clone(),
                generation: key.generation.clone(),
                counter: key.counter.clone(),
                reason: reason.clone(),
            })
            .collect();
        frozen_frames.sort_by(|a, b| (&a.target, &a.generation, &a.counter).cmp(&(&b.target, &b.generation, &b.counter)));
        let event = LedgerEvent::Commit {
            generation: generation.clone(),
            records: stored_records.clone(),
            watermarks: watermark_frames,
            frozen: frozen_frames,
        };
        match inner.append_event(event) {
            Ok(committed_seq) => {
                inner.frozen_dirty = false;
                inner.last_error_kind = read_error_kind;
                out.committed_seq = Some(committed_seq);
                out.created = stored_records
                    .iter()
                    .filter_map(|record| inner.state.records.get(&record.id).cloned())
                    .collect();
                out.interval_deltas = interval_candidates;
            }
            Err(err) => {
                tracing::error!(traffic_target = %target, "traffic sample was not durably committed; no obligation created and nothing will be sent for it: {}", err);
                out.ledger_error = Some(err);
            }
        }
        out
    }

    /// Send at most one automatic report for `target` if the panel type is whitelisted, uploading is
    /// enabled, the target is not quarantined and there are durable pending records. The durable
    /// `attempt_started` frame is written before the single network call; terminal state is appended
    /// afterwards. No retry is ever performed here.
    pub async fn dispatch_pending(
        &self,
        api: &Arc<dyn Api>,
        target: &str,
        panel_type: &str,
        users: &[UserInfo],
        disabled: bool,
    ) -> DispatchOutcome {
        let out = self.dispatch_pending_inner(api, target, panel_type, users, disabled).await;
        // Derived read-only view refresh after terminal/skip changes. Transient in_flight state is
        // refreshed separately immediately after attempt_started becomes durable (before the await).
        self.refresh_status();
        out
    }

    async fn dispatch_pending_inner(
        &self,
        api: &Arc<dyn Api>,
        target: &str,
        panel_type: &str,
        users: &[UserInfo],
        disabled: bool,
    ) -> DispatchOutcome {
        let mut out = DispatchOutcome::default();
        if !is_auto_send_panel(panel_type) {
            out.skipped = Some("local_only".to_string());
            return out;
        }
        if disabled {
            out.skipped = Some("upload_disabled".to_string());
            return out;
        }
        let (ids, batch) = {
            let mut inner = self.core.inner.lock().unwrap();
            if let Some(err) = inner.failed_closed.clone() {
                out.skipped = Some("ledger_error".to_string());
                out.error = Some(err);
                return out;
            }
            if let Some(err) = inner.auto_send_halted.get(&self.generation).cloned() {
                out.skipped = Some("auto_send_halted".to_string());
                out.error = Some(err);
                return out;
            }
            if inner.state.paused_targets.contains(&(self.generation.clone(), target.to_string())) {
                out.skipped = Some("target_paused".to_string());
                return out;
            }
            // Approved resends go first, one ORIGINAL batch at a time (never merged with another
            // batch, so the derived batch_id and original record identities stay intact). Their next
            // attempt number is prior attempts + 1. Only after all approved batches are drained do
            // normal Pending obligations form a fresh attempt-1 batch.
            let mut approved: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for record in inner.state.records.values() {
                if record.target == target && record.generation == self.generation && record.state == RecordState::ResendApproved {
                    let Some(batch_id) = &record.batch_id else {
                        let err = "resend_approved record without durable batch_id".to_string();
                        inner.last_error_kind = Some("ledger_apply_failed");
                        out.skipped = Some("ledger_error".to_string());
                        out.error = Some(err);
                        return out;
                    };
                    approved.entry(batch_id.clone()).or_default().push(record.id.clone());
                }
            }
            let (ids, attempt_no): (Vec<String>, u32) = if let Some((_batch, ids)) = approved.into_iter().next() {
                let Some(first) = ids.first().and_then(|id| inner.state.records.get(id)) else {
                    out.skipped = Some("no_pending".to_string());
                    return out;
                };
                let Some(next_attempt) = first.attempts.checked_add(1) else {
                    let err = "resend attempt counter overflow".to_string();
                    inner.last_error_kind = Some("aggregate_overflow");
                    out.skipped = Some("amount_overflow".to_string());
                    out.error = Some(err);
                    return out;
                };
                (ids, next_attempt)
            } else {
                // The whole durable Pending backlog for this target goes out as one fresh batch.
                // Multiple pending records for the same uid are merged into that uid's single
                // upload/download pair for this report; every record id maps to the same batch and
                // shares its acked/ambiguous terminal event.
                let ids: Vec<String> = inner
                    .state
                    .records
                    .values()
                    .filter(|r| r.target == target && r.generation == self.generation && r.state == RecordState::Pending)
                    .map(|r| r.id.clone())
                    .collect();
                (ids, 1)
            };
            if ids.is_empty() {
                out.skipped = Some("no_pending".to_string());
                return out;
            }
            let mut grouped: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
            for id in &ids {
                let Some(record) = inner.state.records.get(id) else { continue };
                let entry = grouped.entry(record.uid).or_insert((0, 0));
                let (Some(upload), Some(download)) =
                    (entry.0.checked_add(record.upload), entry.1.checked_add(record.download))
                else {
                    let err = format!("aggregate pending traffic for uid {} overflows int64", record.uid);
                    inner.last_error_kind = Some("aggregate_overflow");
                    tracing::error!(traffic_target = %target, "{}; nothing sent", err);
                    out.skipped = Some("amount_overflow".to_string());
                    out.error = Some(err);
                    return out;
                };
                *entry = (upload, download);
            }
            let email_by_uid: HashMap<i64, String> = users.iter().map(|u| (u.uid, u.email.clone())).collect();
            let batch: Vec<UserTraffic> = grouped
                .into_iter()
                .map(|(uid, (upload, download))| UserTraffic {
                    uid,
                    email: email_by_uid.get(&uid).cloned().unwrap_or_default(),
                    upload,
                    download,
                })
                .collect();
            let attempt = LedgerEvent::AttemptStarted {
                attempt_no,
                record_ids: ids.clone(),
            };
            if let Err(err) = inner.append_event(attempt) {
                tracing::error!(traffic_target = %target, "could not persist attempt_started; report is NOT sent: {}", err);
                out.skipped = Some("ledger_error".to_string());
                out.error = Some(err);
                return out;
            }
            out.attempted_ids = ids.clone();
            (ids, batch)
        };

        // attempt_started is durable and records are in_flight; publish that derived view before the
        // single network await so live status can show the transient in-flight state.
        self.refresh_status();
        // Exactly one network call. Never retried here, and the client's report_user_traffic uses
        // Http::send_once so there is no hidden transport retry either.
        let result = api.report_user_traffic(&batch).await;
        let mut inner = self.core.inner.lock().unwrap();
        match result {
            Ok(()) => match inner.append_event(LedgerEvent::Acked { record_ids: ids.clone() }) {
                Ok(_) => {
                    out.acked_ids = ids.clone();
                    tracing::info!(
                        traffic_target = %target,
                        panel_type = panel_type,
                        records = ids.len(),
                        "traffic report acknowledged by panel; acked state durable"
                    );
                }
                Err(err) => {
                    inner.mark_ambiguous_in_memory(&ids);
                    inner.last_error_kind = Some("terminal_state_persist_failed");
                    let halted = format!("panel ACK received but terminal state could not be persisted: {}", err);
                    inner.auto_send_halted.entry(self.generation.clone()).or_insert_with(|| halted.clone());
                    tracing::error!(traffic_target = %target, "{}; records remain ambiguous and automatic sending is halted", halted);
                    out.ambiguous_ids = ids.clone();
                    out.error = Some(halted);
                }
            },
            Err(err) => {
                let ambiguous = LedgerEvent::Ambiguous {
                    record_ids: ids.clone(),
                    reason: format!("report_outcome_unknown at {}", now_unix_secs()),
                };
                match inner.append_event(ambiguous) {
                    Ok(_) => {
                        inner.last_error_kind = Some("report_outcome_ambiguous");
                        tracing::warn!(
                            traffic_target = %target,
                            panel_type = panel_type,
                            records = ids.len(),
                            "traffic report failed; outcome is ambiguous, target paused, no retry: {}",
                            err
                        );
                    }
                    Err(persist_err) => {
                        inner.mark_ambiguous_in_memory(&ids);
                        inner.last_error_kind = Some("terminal_state_persist_failed");
                        let halted = format!("traffic report failed ({}) and ambiguous state could not be persisted ({})", err, persist_err);
                        inner.auto_send_halted.entry(self.generation.clone()).or_insert_with(|| halted.clone());
                        tracing::error!(traffic_target = %target, "{}; records held ambiguous in memory, automatic sending is halted", halted);
                    }
                }
                out.ambiguous_ids = ids.clone();
                out.error = Some(err.to_string());
            }
        }
        out
    }

    /// Full controller cycle: read every user's two counters non-destructively, commit one sample
    /// frame, then attempt at most one automatic report. Serialized by `cycle_lock` so sampling and
    /// ledger appends remain single-writer.
    pub async fn collect_and_report(
        &self,
        client: &XrayClient,
        api: &Arc<dyn Api>,
        target: &str,
        panel_type: &str,
        tag: &str,
        users: &[UserInfo],
        disabled: bool,
    ) -> CycleReport {
        let _cycle = self.core.cycle_lock.lock().await;
        let (gate, current_generation) = {
            let inner = self.core.inner.lock().unwrap();
            (inner.collection_gate, inner.current_generation.clone())
        };
        if gate != CollectionGate::Active || current_generation != self.generation {
            let code = match gate {
                CollectionGate::Sealing => "sealing",
                CollectionGate::Sealed => "generation_sealed",
                CollectionGate::FrozenDegraded => "collection_frozen_degraded",
                CollectionGate::Reserved => "generation_reserved_unactivated",
                CollectionGate::RecoveryReview => "recovery_review",
                CollectionGate::Terminated => "generation_terminated_unsealed",
                CollectionGate::Active => unreachable!(),
            };
            let code = if current_generation != self.generation { "stale_generation_handle" } else { code };
            let sample = SampleOutcome {
                skipped: Some(code.to_string()),
                ..Default::default()
            };
            if current_generation != self.generation && self.status().current_generation_sealed {
                let dispatch = self.dispatch_pending(api, target, panel_type, users, disabled).await;
                return CycleReport { sample, dispatch };
            }
            if gate == CollectionGate::Sealed {
                // Sealed: never read_stat or create new obligations, but old obligations may still be
                // delivered/acked/isolated by the normal single-attempt dispatcher.
                let dispatch = self.dispatch_pending(api, target, panel_type, users, disabled).await;
                return CycleReport { sample, dispatch };
            }
            return CycleReport {
                sample,
                dispatch: DispatchOutcome {
                    skipped: Some(code.to_string()),
                    ..Default::default()
                },
            };
        }
        let mut sampled = Vec::with_capacity(users.len());
        for user in users {
            let user_tag = match build_user_tag(tag, user) {
                Ok(tag) => tag,
                Err(e) => {
                    // Security-only fail-closed hook: never read/hash a raw-email counter name when
                    // the controller did not bind a kernel alias. No watermark/obligation/report.
                    tracing::error!(traffic_target = %target, uid = user.uid, reason = %e, "traffic collection refused: kernel identity unavailable");
                    let code = "kernel_identity_unavailable".to_string();
                    return CycleReport {
                        sample: SampleOutcome { skipped: Some(code.clone()), ..Default::default() },
                        dispatch: DispatchOutcome { skipped: Some(code), ..Default::default() },
                    };
                }
            };
            let up_name = format!("user>>>{}>>>traffic>>>uplink", user_tag);
            let down_name = format!("user>>>{}>>>traffic>>>downlink", user_tag);
            let up = client.read_stat(&up_name).await;
            let down = client.read_stat(&down_name).await;
            sampled.push(SampledUser {
                uid: user.uid,
                user_tag,
                up,
                down,
            });
        }
        let sample = self.sample(target, &sampled, disabled);
        let dispatch = self.dispatch_pending(api, target, panel_type, users, disabled).await;
        CycleReport { sample, dispatch }
    }

    /// Seal the manager's current managed generation via an exclusive final trusted read.
    ///
    /// Serialized by the existing cycle lock. While awaiting the reader the generation is
    /// `sealing`: ordinary sampling refuses without committing, but old-obligation dispatch may
    /// still append terminal events through the single inner writer. Cancellation/read failure
    /// restores the previous gate (normally Active); a failed durable append is never success and
    /// leaves the generation FrozenDegraded, retryable only by seal.
    pub async fn seal_generation<R: SealStatReader + ?Sized>(
        &self,
        reader: &R,
        expected_generation: &str,
        plan: &SealPlan,
    ) -> SealOutcome {
        if expected_generation != self.generation {
            return SealOutcome::NotSealedDefinite { reason: "generation_mismatch" };
        }
        let _cycle = self.core.cycle_lock.lock().await;
        // Validate caller/plan/state and atomically enter Sealing under one short inner lock.
        let (previous_gate, normalized) = {
            let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(fact) = inner.state.sealed.get(&self.generation) {
                let mut receipt = fact.clone();
                receipt.already_sealed = true;
                return SealOutcome::Sealed(receipt);
            }
            if inner.failed_closed.is_some() {
                return SealOutcome::NotSealedDefinite { reason: "ledger_fail_closed" };
            }
            if inner.collection_gate == CollectionGate::Sealing {
                return SealOutcome::NotSealedDefinite { reason: "seal_in_progress" };
            }
            if inner.recovery_review {
                return SealOutcome::NotSealedDefinite { reason: "recovery_review_required" };
            }
            if inner.current_generation != self.generation || inner.reserve_binding_degraded || inner.activation_binding_degraded || inner.termination_degraded {
                return SealOutcome::NotSealedDefinite { reason: "not_current_active_generation" };
            }
            if inner.state.terminated.contains_key(&self.generation) {
                return SealOutcome::NotSealedDefinite { reason: "generation_terminated" };
            }
            let is_activated = inner.state.activated.contains_key(&self.generation);
            let is_legacy = inner.state.lifecycle_current.is_none() && !inner.state.reserved.contains_key(&self.generation) && !is_activated;
            if !is_activated && !is_legacy || inner.collection_gate == CollectionGate::Reserved {
                return SealOutcome::NotSealedDefinite { reason: "not_current_active_generation" };
            }
            let mut tracked: BTreeSet<String> = inner.target_policy.keys().cloned().collect();
            // Only the manager's current generation is being sealed. Old generations in the same
            // ledger remain independent and are neither required nor allowed as extra plan targets.
            tracked.extend(inner.state.records.values().filter(|r| r.generation == self.generation).map(|r| r.target.clone()));
            tracked.extend(inner.state.watermarks.keys().filter(|k| k.generation == self.generation).map(|k| k.target.clone()));
            tracked.extend(inner.state.frozen.keys().filter(|k| k.generation == self.generation).map(|k| k.target.clone()));
            if plan.targets.is_empty() {
                return SealOutcome::NotSealedDefinite { reason: "plan_empty" };
            }
            let mut targets: Vec<SealTargetPlan> = plan.targets.clone();
            targets.sort_by(|a, b| a.target.cmp(&b.target));
            let mut seen_targets: BTreeSet<String> = BTreeSet::new();
            for t in &mut targets {
                if t.target.trim().is_empty() || t.tag.trim().is_empty() || t.users.is_empty() {
                    return SealOutcome::NotSealedDefinite { reason: "plan_invalid" };
                }
                if !tracked.contains(&t.target) {
                    return SealOutcome::NotSealedDefinite { reason: "plan_unknown_target" };
                }
                if !seen_targets.insert(t.target.clone()) {
                    return SealOutcome::NotSealedDefinite { reason: "plan_duplicate_target" };
                }
                if !inner.target_policy.contains_key(&t.target) {
                    return SealOutcome::NotSealedDefinite { reason: "policy_unknown" };
                }
                t.users.sort_by_key(|u| u.uid);
                let mut seen_uids = BTreeSet::new();
                let mut seen_tags = BTreeSet::new();
                for u in &t.users {
                    if u.user_tag.trim().is_empty() || u.user_tag.contains('\0') || !seen_uids.insert(u.uid) || !seen_tags.insert(u.user_tag.clone()) {
                        return SealOutcome::NotSealedDefinite { reason: "plan_invalid_user" };
                    }
                }
                // Coverage: every user taken over by normal sampling for this target must be in the
                // plan with identical uid/user_tag. After restart the memory mapping is empty; if
                // durable history exists we refuse rather than silently omit old users.
                let Some(known_users) = inner.target_users.get(&t.target) else {
                    return SealOutcome::NotSealedDefinite { reason: "plan_coverage_unknown" };
                };
                if known_users.len() != t.users.len()
                    || t.users.iter().any(|u| known_users.get(&u.uid).map(String::as_str) != Some(u.user_tag.as_str()))
                {
                    return SealOutcome::NotSealedDefinite { reason: "plan_user_coverage_mismatch" };
                }
                // Even with a memory mapping, durable current-generation counters/records from any
                // earlier user must be covered by plan users (defends subset re-sampling after restart).
                let mut plan_hashes: HashSet<String> = HashSet::new();
                for u in &t.users {
                    plan_hashes.insert(counter_hash(&format!("user>>>{}>>>traffic>>>uplink", u.user_tag)));
                    plan_hashes.insert(counter_hash(&format!("user>>>{}>>>traffic>>>downlink", u.user_tag)));
                }
                let plan_uids: HashSet<i64> = t.users.iter().map(|u| u.uid).collect();
                let disk_counter_missing = inner.state.watermarks.keys().chain(inner.state.frozen.keys()).any(|k| {
                    k.generation == self.generation && k.target == t.target && !plan_hashes.contains(&k.counter)
                });
                let disk_record_user_missing = inner.state.records.values().any(|r| {
                    r.generation == self.generation && r.target == t.target && !plan_uids.contains(&r.uid)
                });
                if disk_counter_missing || disk_record_user_missing {
                    return SealOutcome::NotSealedDefinite { reason: "plan_user_coverage_mismatch" };
                }
            }
            if tracked.iter().any(|t| !seen_targets.contains(t)) {
                return SealOutcome::NotSealedDefinite { reason: "plan_missing_target" };
            }
            let prev = inner.collection_gate;
            inner.collection_gate = CollectionGate::Sealing;
            (prev, targets)
        };
        let mut guard = SealGateGuard { mgr: self, previous: previous_gate, armed: true };

        // Await the complete trusted final read with NO std inner lock held. Any cancellation drops
        // the guard immediately, restoring the previous gate.
        let mut readings: Vec<Vec<(StatRead, StatRead)>> = Vec::with_capacity(normalized.len());
        for t in &normalized {
            let mut per_user = Vec::with_capacity(t.users.len());
            for u in &t.users {
                let up_name = format!("user>>>{}>>>traffic>>>uplink", u.user_tag);
                let down_name = format!("user>>>{}>>>traffic>>>downlink", u.user_tag);
                let up = reader.read_stat(&up_name).await;
                let down = reader.read_stat(&down_name).await;
                per_user.push((up, down));
            }
            readings.push(per_user);
        }

        let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.collection_gate != CollectionGate::Sealing {
            guard.armed = false;
            return SealOutcome::NotSealedDefinite { reason: "seal_interrupted" };
        }
        let generation = self.generation.clone();
        let mut watermark_updates: BTreeMap<WatermarkKey, i64> = BTreeMap::new();
        let mut boundaries: Vec<SealBoundary> = Vec::new();
        let mut planned_records: Vec<StoredRecord> = Vec::new();
        let mut targets_disabled: Vec<String> = Vec::new();
        let seq = inner.next_seq;
        let mut incomplete: Option<&'static str> = None;
        'targets: for (ti, t) in normalized.iter().enumerate() {
            let disabled = *inner.target_policy.get(&t.target).unwrap_or(&true);
            if disabled {
                targets_disabled.push(t.target.clone());
            }
            for (ui, u) in t.users.iter().enumerate() {
                let (up, down) = &readings[ti][ui];
                let mut deltas = [0i64; 2];
                for (dir, (suffix, reading)) in [("uplink", up), ("downlink", down)].into_iter().enumerate() {
                    let full_name = format!("user>>>{}>>>traffic>>>{}", u.user_tag, suffix);
                    let key = WatermarkKey { target: t.target.clone(), generation: generation.clone(), counter: counter_hash(&full_name) };
                    if inner.state.frozen.contains_key(&key) {
                        incomplete = Some("existing_frozen");
                        break 'targets;
                    }
                    let existing = inner.state.watermarks.get(&key).copied();
                    let (kind, observed, watermark, delta) = match reading {
                        StatRead::Value(v) if *v < 0 => {
                            incomplete = Some("counter_negative");
                            break 'targets;
                        }
                        StatRead::Value(v) => {
                            let base = existing.unwrap_or(0);
                            if *v < base {
                                incomplete = Some("counter_regression");
                                break 'targets;
                            }
                            if existing.is_none() || *v > base {
                                watermark_updates.insert(key.clone(), *v);
                            }
                            ("value", Some(*v), Some(*v), *v - base)
                        }
                        StatRead::Missing => {
                            if existing.is_some() {
                                incomplete = Some("counter_missing_after_watermark");
                                break 'targets;
                            }
                            ("missing_never_established", None, None, 0)
                        }
                        StatRead::TransportAmbiguous(_) => {
                            incomplete = Some("stat_read_transport_ambiguous");
                            break 'targets;
                        }
                        StatRead::OtherError(_) => {
                            incomplete = Some("stat_read_other_error");
                            break 'targets;
                        }
                    };
                    deltas[dir] = delta;
                    boundaries.push(SealBoundary {
                        target: t.target.clone(),
                        generation: generation.clone(),
                        counter_hash: key.counter,
                        kind: kind.to_string(),
                        observed,
                        watermark,
                        reporting_disabled: disabled,
                        uid: Some(u.uid),
                        direction: Some(suffix.to_string()),
                    });
                }
                if !disabled && (deltas[0] > 0 || deltas[1] > 0) {
                    planned_records.push(StoredRecord {
                        id: format!("r{:012}-{:03}", seq, planned_records.len()),
                        target: t.target.clone(),
                        generation: generation.clone(),
                        uid: u.uid,
                        upload: deltas[0],
                        download: deltas[1],
                    });
                }
            }
        }
        if let Some(reason) = incomplete {
            // Definite pre-write failure: actual state/bytes untouched. Guard restores prior gate
            // (Active normally, or FrozenDegraded when retrying a degraded seal).
            tracing::warn!(traffic_generation = %generation, reason = reason, "generation seal final read incomplete; nothing written, collection gate restored");
            return SealOutcome::NotSealedDefinite { reason };
        }
        boundaries.sort_by(|a, b| (&a.target, &a.counter_hash).cmp(&(&b.target, &b.counter_hash)));
        targets_disabled.sort();
        let watermark_frames: Vec<WatermarkFrame> = watermark_updates
            .iter()
            .map(|(k, v)| WatermarkFrame { target: k.target.clone(), generation: k.generation.clone(), counter: k.counter.clone(), value: *v })
            .collect();
        let created_record_ids: Vec<String> = planned_records.iter().map(|r| r.id.clone()).collect();
        let event = LedgerEvent::Seal {
            generation: generation.clone(),
            records: planned_records,
            watermarks: watermark_frames,
            boundaries,
            targets_disabled,
        };
        // Pure prewrite validation on a clone. A failure here is definite and writes nothing.
        if inner.state.clone().apply(&event).is_err() {
            return SealOutcome::NotSealedDefinite { reason: "seal_invariant_failed" };
        }
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(mode) = injected_seal_failure() {
            inner.fail_next_append = Some((TestEventTag::Seal, mode));
        }
        let outcome = match inner.append_event(event) {
            Ok(committed_seq) => {
                inner.collection_gate = CollectionGate::Sealed;
                inner.degraded_reason_kind = None;
                inner.last_error_kind = None;
                guard.armed = false;
                let mut fact = inner.state.sealed.get(&generation).cloned().expect("seal fact applied");
                fact.seal_seq = committed_seq;
                fact.already_sealed = false;
                debug_assert_eq!(fact.created_record_ids, created_record_ids);
                tracing::info!(traffic_generation = %generation, seal_seq = committed_seq, created = fact.created_record_ids.len(), "traffic generation sealed durably");
                SealOutcome::Sealed(fact)
            }
            Err(err) => {
                let reason = if inner.failed_closed.is_some() { "ledger_rollback_failed" } else { "seal_persistence_indeterminate" };
                inner.collection_gate = CollectionGate::FrozenDegraded;
                inner.degraded_reason_kind = Some(reason);
                guard.armed = false;
                tracing::error!(traffic_generation = %generation, reason = reason, "generation seal persistence indeterminate; collection frozen degraded, never success: {}", err);
                SealOutcome::IndeterminatePersistence { reason }
            }
        };
        // Publish the new durable gate/result to the derived live status file before returning.
        // The std inner lock is released first (refresh_status takes it briefly to snapshot); a
        // derived-view I/O failure is warning-only and never changes a committed/indeterminate result.
        drop(inner);
        self.refresh_status();
        outcome
    }

    #[cfg(test)]
    fn inject_failure(&self, tag: TestEventTag, mode: TestFailure) {
        self.core.inner.lock().unwrap().fail_next_append = Some((tag, mode));
    }

    /// Test-only, `test-utils`-feature-gated fault injection hook for independent harnesses.
    /// Injects one failure into the next ledger append of the given event kind. It is not compiled
    /// into normal production builds.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub fn test_inject_next_append_failure(&self, tag: TestEventTag, mode: TestFailure) -> bool {
        let mut inner = self.core.inner.lock().unwrap();
        if inner.fail_next_append.is_some() {
            return false;
        }
        inner.fail_next_append = Some((tag, mode));
        true
    }

    /// Test-only deterministic mint queue. Collisions with any seen generation are skipped.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub fn test_push_generation_mints(&self, ids: &[&str]) -> bool {
        let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        for id in ids {
            inner.mint_override.push_back((*id).to_string());
        }
        true
    }

    /// Test-only: read committed raw ledger bytes through the lock-owning handle (Windows cannot
    /// open a second raw reader while the exclusive lock is held). Never writes/truncates/seeks end.
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub fn test_read_ledger_bytes(&self) -> std::io::Result<Vec<u8>> {
        let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(file) = inner.file.as_mut() else {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ledger not open"));
        };
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

impl TrafficManager {
    pub fn recover_authority(config_dir: &Path) -> Arc<TrafficManager> {
        TrafficManager::open(config_dir)
    }

    pub fn authority_health(&self) -> AuthorityHealth {
        let inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        authority_health_of(&inner)
    }

    pub fn generation_state(&self, generation: &str) -> GenerationState {
        let inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        let health = if inner.failed_closed.is_some() {
            AuthorityHealth::LedgerFailClosed
        } else if inner.termination_degraded {
            AuthorityHealth::TerminationDegraded
        } else if inner.activation_binding_degraded {
            AuthorityHealth::ActivationBindingDegraded
        } else if inner.reserve_binding_degraded {
            AuthorityHealth::ReserveBindingDegraded
        } else if inner.collection_gate == CollectionGate::Sealing {
            AuthorityHealth::Sealing
        } else if inner.collection_gate == CollectionGate::FrozenDegraded {
            AuthorityHealth::FrozenDegraded
        } else if inner.recovery_review {
            AuthorityHealth::RecoveryReview
        } else {
            AuthorityHealth::Healthy
        };
        if let Some(f) = inner.state.sealed.get(generation) {
            return GenerationState::Sealed(f.clone());
        }
        if let Some(t) = inner.state.terminated.get(generation) {
            return GenerationState::TerminatedUnsealed {
                reason_code: t.reason_code.clone(),
                risk: UnknownTailRisk::Possible,
                unknown_tail_possible: true,
            };
        }
        if health == AuthorityHealth::RecoveryReview && generation == inner.current_generation {
            if inner.state.activated.contains_key(generation) {
                return GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ActivatedUnsealed };
            }
            if inner.state.reserved.contains_key(generation) {
                return GenerationState::RecoveryReview { recovered_from: RecoveredDisk::ReservedUnconfirmed };
            }
        }
        if inner.state.activated.contains_key(generation) && generation == inner.current_generation {
            return GenerationState::BoundActive;
        }
        if let Some(r) = inner.state.reserved.get(generation) {
            if !inner.state.activated.contains_key(generation) && generation == inner.current_generation {
                return GenerationState::ReservedUnconfirmed { executor_id: r.executor_id.clone(), predecessor_generation: r.predecessor_generation.clone() };
            }
        }
        let legacy = inner.state.lifecycle_current.is_none()
            && (generation == inner.current_generation
                || inner.state.records.values().any(|r| r.generation == generation)
                || inner.state.watermarks.keys().any(|k| k.generation == generation)
                || inner.state.frozen.keys().any(|k| k.generation == generation));
        if health == AuthorityHealth::Healthy {
            if legacy {
                return GenerationState::LegacyUnsealed;
            }
            return GenerationState::NeverActivated;
        }
        if legacy {
            return GenerationState::LegacyUnsealed;
        }
        GenerationState::AuthorityDegraded
    }

    pub async fn reserve_generation_attempt(&self, evidence: &ReserveEvidence) -> ReserveOutcome {
        let _cycle = self.core.cycle_lock.lock().await;
        let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.failed_closed.is_some() {
            return ReserveOutcome::Rejected { reason: ReserveReject::LedgerFailClosed };
        }
        if inner.reserve_binding_degraded || inner.activation_binding_degraded || inner.termination_degraded {
            return ReserveOutcome::Rejected { reason: ReserveReject::BindingDegraded };
        }
        if inner.recovery_review {
            return ReserveOutcome::Rejected { reason: ReserveReject::RecoveryReviewRequired };
        }
        if inner.controller_generation != self.generation {
            return ReserveOutcome::Rejected { reason: ReserveReject::StaleGenerationHandle };
        }
        if !valid_executor_id(&evidence.executor_id) || evidence.predecessor_generation.is_empty() || evidence.predecessor_pid == Some(0) {
            return ReserveOutcome::Rejected { reason: ReserveReject::InvalidEvidence };
        }
        if !evidence.predecessor_cleanup_confirmed {
            return ReserveOutcome::Rejected { reason: ReserveReject::CleanupUnconfirmed };
        }
        let current = inner.current_generation.clone();
        if evidence.predecessor_generation != current {
            return ReserveOutcome::Rejected { reason: ReserveReject::PredecessorMismatch };
        }
        let closed = inner.state.sealed.contains_key(&current) || inner.state.terminated.contains_key(&current);
        if !closed || inner.collection_gate == CollectionGate::Sealing {
            return ReserveOutcome::Rejected { reason: ReserveReject::CurrentNotClosed };
        }
        let act = inner.state.activated.get(&current);
        let term = inner.state.terminated.get(&current);
        match predecessor_pid_rule(act, term, evidence.predecessor_pid) {
            Ok(()) => {}
            Err("invalid_pid") => return ReserveOutcome::Rejected { reason: ReserveReject::InvalidEvidence },
            Err(_) => return ReserveOutcome::Rejected { reason: ReserveReject::PredecessorMismatch },
        }
        if let Some(act) = act {
            if act.executor_id != evidence.executor_id { return ReserveOutcome::Rejected { reason: ReserveReject::PredecessorMismatch }; }
        }
        if let Some(term) = term {
            if term.executor_id != evidence.executor_id { return ReserveOutcome::Rejected { reason: ReserveReject::PredecessorMismatch }; }
        }
        #[cfg(any(test, feature = "test-utils"))]
        let mut minted = inner.mint_override.pop_front().unwrap_or_else(random_generation);
        #[cfg(not(any(test, feature = "test-utils")))]
        let mut minted = random_generation();
        let mut tries = 0;
        while inner.state.reserved.contains_key(&minted)
            || inner.state.activated.contains_key(&minted)
            || inner.state.terminated.contains_key(&minted)
            || inner.state.sealed.contains_key(&minted)
            || inner.state.records.values().any(|r| r.generation == minted)
            || inner.state.watermarks.keys().any(|k| k.generation == minted)
        {
            #[cfg(any(test, feature = "test-utils"))]
            {
                minted = inner.mint_override.pop_front().unwrap_or_else(random_generation);
            }
            #[cfg(not(any(test, feature = "test-utils")))]
            {
                minted = random_generation();
            }
            tries += 1;
            if tries > 8 {
                return ReserveOutcome::Rejected { reason: ReserveReject::InvalidEvidence };
            }
        }
        let event = LedgerEvent::GenerationReserved {
            generation: minted.clone(),
            executor_id: evidence.executor_id.clone(),
            predecessor_generation: evidence.predecessor_generation.clone(),
            predecessor_pid: evidence.predecessor_pid,
            predecessor_cleanup_confirmed: true,
        };
        if inner.state.clone().apply(&event).is_err() {
            return ReserveOutcome::Rejected { reason: ReserveReject::InvalidEvidence };
        }
        let seq = inner.next_seq;
        #[cfg(any(test, feature = "test-utils"))]
        test_disposition_kill_point("s3_reserve_before_commit");
        match inner.append_event(event) {
            Ok(committed_seq) => {
                inner.current_generation = minted.clone();
                inner.collection_gate = CollectionGate::Reserved;
                inner.target_policy.clear();
                inner.target_users.clear();
                inner.reporting_disabled = None;
                inner.degraded_reason_kind = None;
                #[cfg(any(test, feature = "test-utils"))]
                test_disposition_kill_point("s3_reserve_after_commit");
                drop(inner);
                self.refresh_status();
                ReserveOutcome::Reserved(GenerationAttempt {
                    core: self.core.clone(),
                    generation: minted,
                    executor_id: evidence.executor_id.clone(),
                    reservation_seq: if committed_seq == seq { seq } else { committed_seq },
                })
            }
            Err(_) => {
                let rollback_succeeded = inner.failed_closed.is_none();
                if rollback_succeeded {
                    inner.reserve_binding_degraded = true;
                }
                drop(inner);
                self.refresh_status();
                ReserveOutcome::IndeterminatePersistence {
                    reason: "reserve_persistence_indeterminate",
                    report: ReserveAttemptReport { predecessor_generation: evidence.predecessor_generation.clone(), attempted_generation: minted, rollback_succeeded },
                }
            }
        }
    }

    pub async fn activate_reserved_generation(attempt: &GenerationAttempt, evidence: &CandidateReadyEvidence) -> ActivateOutcome {
        let core = attempt.core.clone();
        let _cycle = core.cycle_lock.lock().await;
        let mut inner = core.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.failed_closed.is_some() {
            return ActivateOutcome::Rejected { reason: ActivateReject::LedgerFailClosed };
        }
        if inner.recovery_review {
            return ActivateOutcome::Rejected { reason: ActivateReject::RecoveryReviewRequired };
        }
        if inner.current_generation == attempt.generation && inner.state.activated.contains_key(&attempt.generation) {
            return ActivateOutcome::Rejected { reason: ActivateReject::AlreadyActivated };
        }
        if inner.reserve_binding_degraded || inner.termination_degraded {
            return ActivateOutcome::Rejected { reason: ActivateReject::BindingDegraded };
        }
        if inner.current_generation != attempt.generation {
            return ActivateOutcome::Rejected { reason: ActivateReject::StaleOrForeignAttempt };
        }
        let Some(res) = inner.state.reserved.get(&attempt.generation).cloned() else {
            return ActivateOutcome::Rejected { reason: ActivateReject::NoCurrentReservation };
        };
        if res.executor_id != attempt.executor_id || res.reservation_seq != attempt.reservation_seq || inner.state.activated.contains_key(&attempt.generation) {
            return ActivateOutcome::Rejected { reason: ActivateReject::ReservationMismatch };
        }
        if evidence.candidate_pid == 0
            || !evidence.api_ready_asserted
            || evidence.api_port == Some(0)
            || evidence.readiness_evidence_sha256.as_ref().map(|h| !valid_sha256_hex(h)).unwrap_or(false)
        {
            return ActivateOutcome::Rejected { reason: ActivateReject::InvalidEvidence };
        }
        let event = LedgerEvent::GenerationActivated {
            generation: attempt.generation.clone(),
            executor_id: attempt.executor_id.clone(),
            candidate_pid: evidence.candidate_pid,
            api_ready_asserted: true,
            api_port: evidence.api_port,
            readiness_evidence_sha256: evidence.readiness_evidence_sha256.clone(),
        };
        if inner.state.clone().apply(&event).is_err() {
            return ActivateOutcome::Rejected { reason: ActivateReject::InvalidEvidence };
        }
        #[cfg(any(test, feature = "test-utils"))]
        test_disposition_kill_point("s3_activate_before_commit");
        match inner.append_event(event) {
            Ok(_) => {
                inner.controller_generation = attempt.generation.clone();
                inner.collection_gate = CollectionGate::Active;
                inner.activation_binding_degraded = false;
                inner.reserve_binding_degraded = false;
                inner.termination_degraded = false;
                inner.termination_degraded_attempt = None;
                inner.recovery_review = false;
                inner.degraded_reason_kind = None;
                inner.target_policy.clear();
                inner.target_users.clear();
                inner.reporting_disabled = None;
                #[cfg(any(test, feature = "test-utils"))]
                test_disposition_kill_point("s3_activate_after_commit");
                drop(inner);
                let facade = Arc::new(TrafficManager { core: core.clone(), generation: attempt.generation.clone() });
                facade.refresh_status();
                ActivateOutcome::Activated(facade)
            }
            Err(_) => {
                let rollback_succeeded = inner.failed_closed.is_none();
                if rollback_succeeded {
                    inner.activation_binding_degraded = true;
                }
                // Persistent live view is refreshed through a temporary facade on the same Core.
                drop(inner);
                let facade = Arc::new(TrafficManager { core: core.clone(), generation: attempt.generation.clone() });
                facade.refresh_status();
                ActivateOutcome::IndeterminatePersistence {
                    reason: "activation_persistence_indeterminate",
                    report: ActivateAttemptReport { attempted_generation: attempt.generation.clone(), candidate_pid: evidence.candidate_pid, rollback_succeeded },
                }
            }
        }
    }

    pub async fn terminate_unsealed(&self, cleanup: &CleanupConfirmedEvidence, reason: TerminateReason) -> TerminateOutcome {
        let _cycle = self.core.cycle_lock.lock().await;
        let mut inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.failed_closed.is_some() {
            return TerminateOutcome::Rejected { reason: TerminateReject::LedgerFailClosed };
        }
        if !valid_executor_id(&cleanup.executor_id) || cleanup.generation.is_empty() {
            return TerminateOutcome::Rejected { reason: TerminateReject::InvalidEvidence };
        }
        if !cleanup.cleanup_confirmed {
            return TerminateOutcome::Rejected { reason: TerminateReject::CleanupUnconfirmed };
        }
        if cleanup.candidate_pid == Some(0) {
            return TerminateOutcome::Rejected { reason: TerminateReject::InvalidEvidence };
        }
        if inner.controller_generation != self.generation {
            return TerminateOutcome::Rejected { reason: TerminateReject::StaleGenerationHandle };
        }
        let current = inner.current_generation.clone();
        if cleanup.generation != current {
            let known = inner.state.reserved.contains_key(&cleanup.generation)
                || inner.state.activated.contains_key(&cleanup.generation)
                || inner.state.sealed.contains_key(&cleanup.generation)
                || inner.state.terminated.contains_key(&cleanup.generation)
                || inner.state.records.values().any(|r| r.generation == cleanup.generation);
            return TerminateOutcome::Rejected { reason: if known { TerminateReject::StaleGenerationHandle } else { TerminateReject::NeverActivated } };
        }
        if inner.state.sealed.contains_key(&current) || inner.collection_gate == CollectionGate::Sealed {
            return TerminateOutcome::Rejected { reason: TerminateReject::AlreadySealed };
        }
        if let Some(t) = inner.state.terminated.get(&current).cloned() {
            if t.executor_id == cleanup.executor_id && t.candidate_pid == cleanup.candidate_pid && t.reason_code == reason.code() {
                return TerminateOutcome::AlreadyApplied { receipt: closure_receipt(&current, &t) };
            }
            return TerminateOutcome::Rejected { reason: TerminateReject::TerminationConflict };
        }
        if inner.reserve_binding_degraded {
            return TerminateOutcome::Rejected { reason: TerminateReject::NotReservedOrActivated };
        }
        if inner.termination_degraded {
            if inner.termination_degraded_attempt != Some((reason, cleanup.candidate_pid)) {
                return TerminateOutcome::Rejected { reason: TerminateReject::TerminationConflict };
            }
        }
        let activated = inner.state.activated.get(&current).cloned();
        let reserved = inner.state.reserved.get(&current).cloned();
        let legacy = inner.state.lifecycle_current.is_none() && activated.is_none() && reserved.is_none();
        if let Some(act) = &activated {
            if act.executor_id != cleanup.executor_id || cleanup.candidate_pid != Some(act.candidate_pid) {
                return TerminateOutcome::Rejected { reason: TerminateReject::PidOrExecutorMismatch };
            }
        } else if let Some(res) = &reserved {
            if res.executor_id != cleanup.executor_id {
                return TerminateOutcome::Rejected { reason: TerminateReject::PidOrExecutorMismatch };
            }
        } else if legacy {
            if cleanup.candidate_pid.is_none() {
                return TerminateOutcome::Rejected { reason: TerminateReject::PidOrExecutorMismatch };
            }
        } else {
            return TerminateOutcome::Rejected { reason: TerminateReject::NotReservedOrActivated };
        }
        let event = LedgerEvent::GenerationTerminatedUnsealed {
            generation: current.clone(),
            executor_id: cleanup.executor_id.clone(),
            candidate_pid: cleanup.candidate_pid,
            cleanup_confirmed: true,
            reason_code: reason.code().to_string(),
            risk: UnknownTailRisk::Possible,
            unknown_tail_possible: true,
        };
        if inner.state.clone().apply(&event).is_err() {
            return TerminateOutcome::Rejected { reason: TerminateReject::InvalidEvidence };
        }
        #[cfg(any(test, feature = "test-utils"))]
        test_disposition_kill_point("s3_terminate_before_commit");
        match inner.append_event(event) {
            Ok(_) => {
                inner.collection_gate = CollectionGate::Terminated;
                inner.termination_degraded = false;
                inner.activation_binding_degraded = false;
                inner.reserve_binding_degraded = false;
                inner.recovery_review = false;
                inner.degraded_reason_kind = None;
                inner.termination_degraded_attempt = None;
                let fact = inner.state.terminated.get(&current).cloned().expect("terminated fact applied");
                let receipt = closure_receipt(&current, &fact);
                #[cfg(any(test, feature = "test-utils"))]
                test_disposition_kill_point("s3_terminate_after_commit");
                drop(inner);
                self.refresh_status();
                TerminateOutcome::TerminatedUnsealed { receipt }
            }
            Err(_) => {
                let rollback_succeeded = inner.failed_closed.is_none();
                if rollback_succeeded {
                    inner.termination_degraded = true;
                    inner.termination_degraded_attempt = Some((reason, cleanup.candidate_pid));
                }
                drop(inner);
                self.refresh_status();
                TerminateOutcome::IndeterminatePersistence { reason: "termination_persistence_indeterminate" }
            }
        }
    }
    /// Deliver at most one eligible original batch from retired (Sealed/TerminatedUnsealed)
    /// generations. Callable on the current-control Arc, including G0 while a successor is reserved.
    pub async fn dispatch_retired_pending(
        &self,
        api: &Arc<dyn Api>,
        target: &str,
        panel_type: &str,
        users: &[UserInfo],
        disabled: bool,
    ) -> DispatchOutcome {
        if disabled {
            return DispatchOutcome { skipped: Some("upload_disabled".to_string()), ..Default::default() };
        }
        if !is_auto_send_panel(panel_type) {
            return DispatchOutcome { skipped: Some("local_only".to_string()), ..Default::default() };
        }
        let selected = {
            let inner = self.core.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.controller_generation != self.generation {
                return DispatchOutcome { skipped: Some("stale_generation_handle".to_string()), ..Default::default() };
            }
            if inner.failed_closed.is_some() {
                return DispatchOutcome { skipped: Some("ledger_error".to_string()), error: inner.failed_closed.clone(), ..Default::default() };
            }
            let mut choices: BTreeSet<String> = BTreeSet::new();
            for record in inner.state.records.values() {
                if record.target == target
                    && matches!(record.state, RecordState::Pending | RecordState::ResendApproved)
                    && record.generation != inner.current_generation
                    && (inner.state.sealed.contains_key(&record.generation) || inner.state.terminated.contains_key(&record.generation))
                {
                    choices.insert(record.generation.clone());
                }
            }
            choices.into_iter().find(|generation| {
                !inner.state.paused_targets.contains(&(generation.clone(), target.to_string()))
                    && !inner.auto_send_halted.contains_key(generation)
            })
        };
        let Some(generation) = selected else {
            return DispatchOutcome { skipped: Some("no_pending".to_string()), ..Default::default() };
        };
        let facade = Arc::new(TrafficManager { core: self.core.clone(), generation });
        facade.dispatch_pending(api, target, panel_type, users, false).await
    }
}

fn closure_receipt(generation: &str, fact: &TerminatedFact) -> GenerationClosure {
    GenerationClosure {
        generation: generation.to_string(),
        reason_code: fact.reason_code.clone(),
        risk: UnknownTailRisk::Possible,
        unknown_tail_possible: true,
        executor_id: fact.executor_id.clone(),
        candidate_pid: fact.candidate_pid,
        cleanup_confirmed: true,
    }
}

fn authority_health_of(inner: &Inner) -> AuthorityHealth {
    if inner.failed_closed.is_some() {
        return AuthorityHealth::LedgerFailClosed;
    }
    if inner.termination_degraded {
        return AuthorityHealth::TerminationDegraded;
    }
    if inner.activation_binding_degraded {
        return AuthorityHealth::ActivationBindingDegraded;
    }
    if inner.reserve_binding_degraded {
        return AuthorityHealth::ReserveBindingDegraded;
    }
    if inner.collection_gate == CollectionGate::Sealing {
        return AuthorityHealth::Sealing;
    }
    if inner.collection_gate == CollectionGate::FrozenDegraded {
        return AuthorityHealth::FrozenDegraded;
    }
    if inner.recovery_review {
        return AuthorityHealth::RecoveryReview;
    }
    AuthorityHealth::Healthy
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ApiError, ApiResult, ClientInfo, DetectResult, NodeInfo, NodeStatus, OnlineUser};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, ChildStdout, Stdio};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Weak;

    #[derive(Clone, Debug)]
    enum FakeMode {
        Ok,
        Err(String),
    }

    type ReportHook = Box<dyn Fn(&[UserTraffic]) + Send + Sync>;

    struct FakeApi {
        calls: AtomicUsize,
        batches: Mutex<Vec<Vec<UserTraffic>>>,
        mode: Mutex<FakeMode>,
        hook: Mutex<Option<ReportHook>>,
    }

    impl FakeApi {
        fn ok() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                batches: Mutex::new(Vec::new()),
                mode: Mutex::new(FakeMode::Ok),
                hook: Mutex::new(None),
            })
        }
        fn failing(message: &str) -> Arc<Self> {
            let api = Self::ok();
            api.set_mode(FakeMode::Err(message.to_string()));
            api
        }
        fn set_mode(&self, mode: FakeMode) {
            *self.mode.lock().unwrap() = mode;
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
        fn batches(&self) -> Vec<Vec<UserTraffic>> {
            self.batches.lock().unwrap().clone()
        }
        fn set_hook(&self, hook: ReportHook) {
            *self.hook.lock().unwrap() = Some(hook);
        }
    }

    #[async_trait::async_trait]
    impl Api for FakeApi {
        async fn get_node_info(&self) -> ApiResult<NodeInfo> {
            Err(ApiError::other("fake api: get_node_info not used"))
        }
        async fn get_user_list(&self) -> ApiResult<Vec<UserInfo>> {
            Err(ApiError::other("fake api: get_user_list not used"))
        }
        async fn report_node_status(&self, _status: &NodeStatus) -> ApiResult<()> {
            Ok(())
        }
        async fn report_node_online_users(&self, _online: &[OnlineUser]) -> ApiResult<()> {
            Ok(())
        }
        async fn report_user_traffic(&self, traffic: &[UserTraffic]) -> ApiResult<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.batches.lock().unwrap().push(traffic.to_vec());
            if let Some(hook) = self.hook.lock().unwrap().as_ref() {
                hook(traffic);
            }
            match self.mode.lock().unwrap().clone() {
                FakeMode::Ok => Ok(()),
                FakeMode::Err(message) => Err(ApiError::other(message)),
            }
        }
        fn describe(&self) -> ClientInfo {
            ClientInfo::default()
        }
        async fn get_node_rule(&self) -> ApiResult<Vec<crate::api::DetectRule>> {
            Ok(Vec::new())
        }
        async fn report_illegal(&self, _results: &[DetectResult]) -> ApiResult<()> {
            Ok(())
        }
        fn debug(&self) {}
    }

    fn test_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let leaf = format!("xrayr-traffic-unit-{}-{}-{}", name, std::process::id(), id);
        let preferred = std::env::var_os("XRAYR_TRAFFIC_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut candidates = vec![preferred.join(&leaf)];
        candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("traffic-unit-tmp").join(&leaf));
        if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
            candidates.push(PathBuf::from(target_dir).join("traffic-unit-tmp").join(&leaf));
        }
        let mut errors = Vec::new();
        for dir in candidates {
            let _ = std::fs::remove_dir_all(&dir);
            match std::fs::create_dir_all(&dir) {
                Ok(()) => return dir,
                Err(e) => errors.push(format!("{}: {}", dir.display(), e)),
            }
        }
        panic!("could not create a test temp directory: {}", errors.join("; "));
    }

    fn s(uid: i64, user_tag: &str, up: StatRead, down: StatRead) -> SampledUser {
        SampledUser {
            uid,
            user_tag: user_tag.to_string(),
            up,
            down,
        }
    }

    fn vals(uid: i64, tag: &str, up: i64, down: i64) -> SampledUser {
        s(uid, tag, StatRead::Value(up), StatRead::Value(down))
    }

    fn ui(uid: i64, email: &str) -> UserInfo {
        UserInfo {
            uid,
            email: email.to_string(),
            ..Default::default()
        }
    }

    fn kinds_from_text(text: &str) -> Vec<&'static str> {
        text.lines()
            .map(|line| {
                let frame: Frame = serde_json::from_str(line).unwrap();
                match frame.event {
                    LedgerEvent::Commit { .. } => "commit",
                    LedgerEvent::AttemptStarted { .. } => "attempt_started",
                    LedgerEvent::Acked { .. } => "acked",
                    LedgerEvent::Ambiguous { .. } => "ambiguous",
                    LedgerEvent::Disposition { .. } => "disposition",
                    LedgerEvent::Seal { .. } => "seal",
                    LedgerEvent::GenerationReserved { .. } => "generation_reserved",
                    LedgerEvent::GenerationActivated { .. } => "generation_activated",
                    LedgerEvent::GenerationTerminatedUnsealed { .. } => "generation_terminated_unsealed",
                }
            })
            .collect()
    }

    /// The owner holds an exclusive OS lock (mandatory on Windows), so tests inspect the durable
    /// bytes through the manager's own locked handle. Seeking is harmless: append_event always
    /// seeks back to the committed length before writing.
    fn live_bytes(mgr: &TrafficManager) -> Vec<u8> {
        let mut inner = mgr.core.inner.lock().unwrap();
        let file = inner.file.as_mut().expect("manager owns an open locked ledger handle");
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        buf
    }

    fn live_text(mgr: &TrafficManager) -> String {
        String::from_utf8(live_bytes(mgr)).unwrap()
    }

    fn live_len(mgr: &TrafficManager) -> u64 {
        live_bytes(mgr).len() as u64
    }

    fn live_event_kinds(mgr: &TrafficManager) -> Vec<&'static str> {
        kinds_from_text(&live_text(mgr))
    }

    fn records_for(snapshot: &TrafficSnapshot, target: &str, state: RecordState) -> Vec<ObligationRecord> {
        snapshot
            .records
            .iter()
            .filter(|r| r.target == target && r.state == state)
            .cloned()
            .collect()
    }

    fn wm_values(snapshot: &TrafficSnapshot) -> Vec<i64> {
        let mut values: Vec<i64> = snapshot.watermarks.iter().map(|w| w.value).collect();
        values.sort_unstable();
        values
    }

    const TAG: &str = "SSpanel_127.0.0.1_443|u@example.test|1";
    // Opaque SHA-256-shaped test target ids. Production target ids come from `target_key`, which
    // never embeds a host, userinfo, query token or other plaintext identifier.
    const TARGET_A: &str = "7756b2f26670c823e5279c771a926254bf4e5f6a515f731b8896af481b658ea2";
    const TARGET_B: &str = "2799cb4fa7b280bd97ef49873d5f4fa23b774500e5191fd91c9d87919d8581c7";

    #[test]
    fn new_generation_first_full_then_reopen_no_duplicate_then_only_diff() {
        let dir = test_dir("gen");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-1".to_string());
        let steady = [vals(1, TAG, 600, 1400)];
        let first = mgr.sample(TARGET_A, &steady, false);
        assert!(first.ledger_error.is_none());
        assert_eq!(first.committed_seq, Some(1));
        assert_eq!(first.created.len(), 1);
        assert_eq!((first.created[0].upload, first.created[0].download), (600, 1400));
        assert_eq!(first.created[0].state, RecordState::Pending);
        assert_eq!(first.created[0].attempts, 0);
        assert_eq!(first.interval_deltas, vec![IntervalDelta { uid: 1, upload: 600, download: 1400 }]);
        let snap = mgr.snapshot();
        assert_eq!(snap.generation, "gen-1");
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.watermarks.len(), 2);
        assert!(snap.watermarks.iter().all(|w| w.generation == "gen-1"));
        assert_eq!(snap.paused_targets, Vec::<String>::new());
        // Counter names, e-mail addresses and other credentials never reach the durable file.
        let raw = live_text(&mgr);
        assert!(!raw.contains("u@example.test"), "ledger leaked an e-mail address");
        assert!(!raw.contains("user>>>"), "ledger leaked a raw counter name");
        assert!(!raw.contains("uuid"));
        assert_eq!(live_event_kinds(&mgr), vec!["commit"]);
        let ledger_len = live_len(&mgr);
        drop(mgr);

        // Reopen the SAME managed generation/kernel counters: no duplicate obligation for the same
        // cumulative value, no new frame, watermark unchanged.
        let reopened = TrafficManager::open_with_generation(&dir, "gen-1".to_string());
        let again = reopened.sample(TARGET_A, &steady, false);
        assert!(again.ledger_error.is_none());
        assert!(again.created.is_empty());
        assert_eq!(again.committed_seq, None);
        // Same durable watermark, explicit Value readings: a known, durably observed zero interval.
        assert_eq!(again.interval_deltas, vec![IntervalDelta { uid: 1, upload: 0, download: 0 }]);
        assert_eq!(reopened.snapshot().records.len(), 1);
        assert_eq!(live_len(&reopened), ledger_len);

        // Later traffic only becomes the difference against the durable watermark.
        let later = reopened.sample(TARGET_A, &[vals(1, TAG, 750, 2000)], false);
        assert_eq!(later.committed_seq, Some(2));
        assert_eq!(later.created.len(), 1);
        assert_eq!((later.created[0].upload, later.created[0].download), (150, 600));
        assert_eq!(later.interval_deltas, vec![IntervalDelta { uid: 1, upload: 150, download: 600 }]);
        let snap2 = reopened.snapshot();
        assert_eq!(snap2.records.len(), 2);
        assert_eq!(wm_values(&snap2), vec![750, 2000]);
        // Only one live owner per ledger: release this generation's lifetime lock before another
        // manager opens the same file for the next generation.
        drop(reopened);

        // A new managed generation starts again from a zero baseline: its first read is the full
        // amount for that generation, while the older generation's obligations stay untouched.
        let new_gen = TrafficManager::open_with_generation(&dir, "gen-2".to_string());
        let fresh = new_gen.sample(TARGET_A, &[vals(1, TAG, 50, 70)], false);
        assert_eq!(fresh.committed_seq, Some(3));
        assert_eq!((fresh.created[0].upload, fresh.created[0].download), (50, 70));
        let snap3 = new_gen.snapshot();
        // S3 generation-bound facade view: current gen-2 sees only its own records/watermarks.
        assert_eq!(snap3.records.len(), 1);
        assert_eq!(snap3.watermarks.len(), 2);
        assert_eq!(snap3.watermarks.iter().filter(|w| w.generation == "gen-1").count(), 0);
        assert_eq!(snap3.watermarks.iter().filter(|w| w.generation == "gen-2").count(), 2);
        assert!(snap3.records.iter().all(|r| r.generation == "gen-2") && snap3.records.iter().any(|r| r.upload == 50));
        drop(new_gen);
        // Older generation's obligations/watermarks remain durable and visible through its own facade.
        let old_view = TrafficManager::open_with_generation(&dir, "gen-1".to_string());
        let old_snap = old_view.snapshot();
        assert_eq!(old_snap.records.len(), 2);
        assert_eq!(old_snap.watermarks.len(), 2);
        assert!(old_snap.watermarks.iter().all(|w| w.generation == "gen-1"));
        assert!(old_snap.records.iter().any(|r| r.generation == "gen-1" && r.upload == 600));
        drop(old_view);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fsync_or_partial_write_failure_does_not_advance_send_or_create_and_can_resample() {
        for (mode_name, mode) in [("fsync", TestFailure::SyncFailure), ("partial", TestFailure::PartialWrite)] {
            let dir = test_dir(&format!("iofail-{}", mode_name));
            let mgr = TrafficManager::open_with_generation(&dir, format!("gen-{}", mode_name));
            let fake = FakeApi::ok();
            let api: Arc<dyn Api> = fake.clone();
            let users = [ui(1, "u@example.test")];
            mgr.inject_failure(TestEventTag::Commit, mode);
            let failed = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
            assert!(failed.ledger_error.is_some(), "{}: expected visible ledger error", mode_name);
            assert!(failed.created.is_empty());
            assert!(failed.interval_deltas.is_empty(), "failed commit must not feed auto-limit");
            assert_eq!(failed.committed_seq, None);
            let snap = mgr.snapshot();
            assert!(snap.records.is_empty());
            assert!(snap.watermarks.is_empty());
            assert!(snap.ledger_error.is_none(), "rollback succeeded, process may retry the source read");
            assert!(snap.last_error.is_some());
            assert_eq!(live_len(&mgr), 0, "partial bytes must be rolled back");
            let skipped = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
            assert!(skipped.attempted_ids.is_empty());
            assert_eq!(skipped.skipped.as_deref(), Some("no_pending"));
            assert_eq!(fake.calls(), 0);

            // The Xray counter was never cleared, so the same read now commits the full amount.
            let retried = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
            assert!(retried.ledger_error.is_none());
            assert_eq!(retried.committed_seq, Some(1), "failed frame must not consume a sequence number");
            assert_eq!(retried.created.len(), 1);
            assert_eq!((retried.created[0].upload, retried.created[0].download), (100, 200));
            assert_eq!(retried.interval_deltas, vec![IntervalDelta { uid: 1, upload: 100, download: 200 }]);
            assert_eq!(live_event_kinds(&mgr), vec!["commit"]);
            let sent = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
            assert_eq!(sent.acked_ids.len(), 1);
            assert_eq!(fake.calls(), 1);
            drop(mgr);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn torn_tail_is_discarded_but_bad_complete_frames_fail_closed_preserving_file() {
        // A) Uncommitted partial trailing bytes are discarded; earlier committed state survives.
        let dir = test_dir("torn");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-torn".to_string());
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.committed_seq, Some(1));
        let committed_len = live_len(&mgr);
        drop(mgr);
        {
            use std::io::Write as _;
            let mut f = OpenOptions::new().append(true).open(dir.join(TRAFFIC_LEDGER_FILE)).unwrap();
            f.write_all(b"{\"v\":1,\"seq\":2,\"checksum\":\"deadbeef").unwrap();
        }
        assert!(std::fs::metadata(dir.join(TRAFFIC_LEDGER_FILE)).unwrap().len() > committed_len);
        let reopened = TrafficManager::open_with_generation(&dir, "gen-torn".to_string());
        let snap = reopened.snapshot();
        assert!(snap.ledger_error.is_none(), "torn tail is not corruption: {:?}", snap.ledger_error);
        assert_eq!(snap.records.len(), 1);
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Pending).len(), 1);
        assert_eq!(live_len(&reopened), committed_len, "tail must be truncated");
        let same = reopened.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert!(same.created.is_empty());
        let next = reopened.sample(TARGET_A, &[vals(1, TAG, 110, 230)], false);
        assert_eq!(next.committed_seq, Some(2), "sequence resumes after the last committed frame");
        assert_eq!((next.created[0].upload, next.created[0].download), (10, 30));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);

        // B) One complete frame corrupted in the middle of several: fail-closed, no skipping,
        // no truncation, no overwrite, no send.
        let dir = test_dir("corrupt");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-corrupt".to_string());
        assert_eq!(mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false).committed_seq, Some(1));
        assert_eq!(mgr.sample(TARGET_A, &[vals(1, TAG, 130, 250)], false).committed_seq, Some(2));
        assert_eq!(mgr.sample(TARGET_A, &[vals(1, TAG, 170, 300)], false).committed_seq, Some(3));
        drop(mgr);
        let path = dir.join(TRAFFIC_LEDGER_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        let marker = b"\"checksum\":\"";
        let pos = bytes.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
        bytes[pos] = if bytes[pos] == b'0' { b'1' } else { b'0' };
        std::fs::write(&path, &bytes).unwrap();
        let corrupted = std::fs::read(&path).unwrap();
        let broken = TrafficManager::open_with_generation(&dir, "gen-corrupt".to_string());
        let snap = broken.snapshot();
        assert!(snap.ledger_error.as_deref().unwrap_or("").contains("checksum mismatch"), "{:?}", snap.ledger_error);
        assert!(snap.records.is_empty(), "must not replay a partial prefix as if it were the ledger");
        assert_eq!(std::fs::read(&path).unwrap(), corrupted, "corrupt file must be preserved byte-for-byte");
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        let sample = broken.sample(TARGET_A, &[vals(1, TAG, 500, 900)], false);
        assert!(sample.ledger_error.is_some());
        assert!(sample.created.is_empty());
        let dispatch = broken.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(dispatch.skipped.as_deref(), Some("ledger_error"));
        assert_eq!(fake.calls(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), corrupted, "fail-closed must not append or rewrite");
        drop(broken);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn attempt_started_is_durable_before_network_and_ack_closes_after_reopen() {
        let dir = test_dir("attempt-ack");
        let mgr = Arc::new(TrafficManager::open_with_generation(&dir, "gen-ack".to_string()));
        let fake = FakeApi::ok();
        let weak: Weak<TrafficManager> = Arc::downgrade(&mgr);
        let observed: Arc<Mutex<Option<(Vec<ObligationRecord>, Vec<&'static str>)>>> = Arc::new(Mutex::new(None));
        let observed_hook = observed.clone();
        fake.set_hook(Box::new(move |_traffic| {
            let manager = weak.upgrade().expect("manager alive during report");
            let records = manager.snapshot().records;
            let kinds = live_event_kinds(&manager);
            *observed_hook.lock().unwrap() = Some((records, kinds));
        }));
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        let sampled = mgr.sample(TARGET_A, &[vals(1, TAG, 600, 1400)], false);
        let id = sampled.created[0].id.clone();
        let out = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(out.attempted_ids, vec![id.clone()]);
        assert_eq!(out.acked_ids, vec![id.clone()]);
        assert!(out.ambiguous_ids.is_empty());
        assert!(out.error.is_none());
        assert_eq!(fake.calls(), 1);
        let batches = fake.batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].uid, 1);
        assert_eq!(batches[0][0].email, "u@example.test");
        assert_eq!((batches[0][0].upload, batches[0][0].download), (600, 1400));
        {
            let seen = observed.lock().unwrap().clone().expect("hook ran inside network call");
            assert_eq!(seen.0.len(), 1);
            assert_eq!(seen.0[0].state, RecordState::InFlight, "network was called before durable in_flight intent");
            assert_eq!(seen.0[0].attempts, 1);
            assert_eq!(seen.1, vec!["commit", "attempt_started"], "attempt_started must be durable before the report; acked only afterwards");
        }
        let snap = mgr.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Acked);
        assert_eq!(snap.records[0].attempts, 1);
        assert!(snap.paused_targets.is_empty());
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "attempt_started", "acked"]);
        drop(mgr);

        // Reopen after a clean ACK: no pending/in-flight work is re-sent, and the same cumulative
        // read does not create a duplicate obligation.
        let reopened = Arc::new(TrafficManager::open_with_generation(&dir, "gen-ack".to_string()));
        let snap = reopened.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Acked);
        assert!(snap.paused_targets.is_empty());
        let no_new = reopened.sample(TARGET_A, &[vals(1, TAG, 600, 1400)], false);
        assert!(no_new.created.is_empty());
        let out2 = reopened.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(out2.skipped.as_deref(), Some("no_pending"));
        assert_eq!(fake.calls(), 1, "acked obligation was sent again after reopen");
        assert_eq!(live_event_kinds(&reopened), vec!["commit", "attempt_started", "acked"]);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn attempt_started_write_failure_does_not_call_network_and_pending_can_be_sent_later() {
        let dir = test_dir("attempt-fail");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-attempt-fail".to_string());
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        let sampled = mgr.sample(TARGET_A, &[vals(1, TAG, 10, 20)], false);
        let id = sampled.created[0].id.clone();
        mgr.inject_failure(TestEventTag::AttemptStarted, TestFailure::SyncFailure);
        let out = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(fake.calls(), 0, "report was sent even though durable attempt intent failed");
        assert!(out.attempted_ids.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("ledger_error"));
        assert!(out.error.as_deref().unwrap_or("").contains("fsync"));
        let snap = mgr.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Pending, "never-attempted record stays pending after failed intent write");
        assert_eq!(snap.records[0].attempts, 0);
        assert!(snap.auto_send_halted.is_none());
        assert_eq!(live_event_kinds(&mgr), vec!["commit"], "rolled-back attempt frame must not remain");
        let out2 = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(out2.attempted_ids, vec![id.clone()]);
        assert_eq!(out2.acked_ids, vec![id]);
        assert_eq!(fake.calls(), 1);
        assert_eq!(mgr.snapshot().records[0].state, RecordState::Acked);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ambiguous_error_is_attempted_once_persists_pause_and_other_target_is_independent() {
        let dir = test_dir("ambiguous");
        let mgr = Arc::new(TrafficManager::open_with_generation(&dir, "gen-amb".to_string()));
        let fake = FakeApi::failing("simulated timeout after request may have been applied");
        let api: Arc<dyn Api> = fake.clone();
        let users_a = [ui(1, "ua@example.test")];
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        let id1 = first.created[0].id.clone();
        let out = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(fake.calls(), 1, "ambiguous report must be tried exactly once");
        assert_eq!(out.attempted_ids, vec![id1.clone()]);
        assert!(out.acked_ids.is_empty());
        assert_eq!(out.ambiguous_ids, vec![id1.clone()]);
        let snap = mgr.snapshot();
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.records[0].state, RecordState::Ambiguous);
        assert_eq!(snap.records[0].attempts, 1);
        assert_eq!(snap.paused_targets, vec![TARGET_A.to_string()]);
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "attempt_started", "ambiguous"]);

        // New traffic for the quarantined target is still sampled and persisted as new pending work,
        // but no further automatic report is attempted for that target.
        let second = mgr.sample(TARGET_A, &[vals(1, TAG, 150, 260)], false);
        let id2 = second.created[0].id.clone();
        assert_eq!((second.created[0].upload, second.created[0].download), (50, 60));
        let blocked = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(blocked.skipped.as_deref(), Some("target_paused"));
        assert!(blocked.attempted_ids.is_empty());
        assert_eq!(fake.calls(), 1);
        let snap = mgr.snapshot();
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Pending).len(), 1);
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Pending)[0].id, id2);
        drop(mgr);

        // Restart: the original ambiguous record stays ambiguous/paused (never pending); the new
        // pending record is durable but the target gate still blocks automatic sends.
        let reopened = TrafficManager::open_with_generation(&dir, "gen-amb".to_string());
        let snap = reopened.snapshot();
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Ambiguous).len(), 1);
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Pending).len(), 1);
        assert_eq!(snap.paused_targets, vec![TARGET_A.to_string()]);
        let blocked_after_restart = reopened.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(blocked_after_restart.skipped.as_deref(), Some("target_paused"));
        assert_eq!(fake.calls(), 1);

        // A different target is independent and can still be sent once after the panel recovers.
        fake.set_mode(FakeMode::Ok);
        let users_b = [ui(2, "ub@example.test")];
        let b = reopened.sample(TARGET_B, &[vals(2, "SSpanel_127.0.0.1_443|ub@example.test|2", 300, 400)], false);
        let id_b = b.created[0].id.clone();
        let ok_b = reopened.dispatch_pending(&api, TARGET_B, "SSpanel", &users_b, false).await;
        assert_eq!(ok_b.acked_ids, vec![id_b]);
        assert_eq!(fake.calls(), 2);
        let snap = reopened.snapshot();
        assert_eq!(records_for(&snap, TARGET_B, RecordState::Acked).len(), 1);
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Ambiguous).len(), 1);
        assert_eq!(records_for(&snap, TARGET_A, RecordState::Pending).len(), 1);
        assert_eq!(snap.paused_targets, vec![TARGET_A.to_string()]);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn terminal_state_write_failure_keeps_records_ambiguous_never_pending_and_halts() {
        // A) Panel ACK received, but durable `acked` append fails.
        let dir = test_dir("ack-write-fail");
        let mgr = Arc::new(TrafficManager::open_with_generation(&dir, "gen-terminal".to_string()));
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users_a = [ui(1, "u@example.test")];
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        let id = first.created[0].id.clone();
        mgr.inject_failure(TestEventTag::Acked, TestFailure::SyncFailure);
        let out = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(fake.calls(), 1);
        assert_eq!(out.attempted_ids, vec![id.clone()]);
        assert!(out.acked_ids.is_empty(), "ACK was received but terminal state was not durable");
        assert_eq!(out.ambiguous_ids, vec![id.clone()]);
        assert!(out.error.as_deref().unwrap_or("").contains("could not be persisted"), "{:?}", out.error);
        let snap = mgr.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Ambiguous, "must not revert to pending or pretend acked");
        assert_eq!(snap.records[0].attempts, 1);
        assert_eq!(snap.paused_targets, vec![TARGET_A.to_string()]);
        assert!(snap.auto_send_halted.is_some());
        assert!(snap.ledger_error.is_none(), "rolled back frame leaves a valid ledger; auto-send is halted in memory");
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "attempt_started"], "acked frame was rolled back");
        let again = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(again.skipped.as_deref(), Some("auto_send_halted"));
        assert_eq!(fake.calls(), 1);
        assert_eq!(mgr.snapshot().records[0].state, RecordState::Ambiguous);
        drop(mgr);

        // Restart replays durable attempt_started without a terminal state as ambiguous + paused.
        let reopened = Arc::new(TrafficManager::open_with_generation(&dir, "gen-terminal".to_string()));
        let snap = reopened.snapshot();
        assert!(snap.ledger_error.is_none());
        assert_eq!(snap.records[0].state, RecordState::Ambiguous);
        assert_eq!(snap.records[0].attempts, 1);
        assert_eq!(snap.paused_targets, vec![TARGET_A.to_string()]);
        let refused = reopened.dispatch_pending(&api, TARGET_A, "SSpanel", &users_a, false).await;
        assert_eq!(refused.skipped.as_deref(), Some("target_paused"));
        assert_eq!(fake.calls(), 1, "in_flight/ACK-lost record was automatically resent after restart");
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);

        // B) Panel error AND ambiguous-terminal append failure: memory still ambiguous + paused.
        let dir = test_dir("ambiguous-write-fail");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-amb-fail".to_string());
        let bad = FakeApi::failing("simulated connection reset after send");
        let bad_api: Arc<dyn Api> = bad.clone();
        let first = mgr.sample(TARGET_B, &[vals(2, "tag|ub@example.test|2", 7, 9)], false);
        let id = first.created[0].id.clone();
        mgr.inject_failure(TestEventTag::Ambiguous, TestFailure::PartialWrite);
        let out = mgr.dispatch_pending(&bad_api, TARGET_B, "SSpanel", &[ui(2, "ub@example.test")], false).await;
        assert_eq!(bad.calls(), 1);
        assert_eq!(out.ambiguous_ids, vec![id]);
        let snap = mgr.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Ambiguous);
        assert_eq!(snap.paused_targets, vec![TARGET_B.to_string()]);
        assert!(snap.auto_send_halted.is_some());
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "attempt_started"]);
        drop(mgr);
        let reopened = TrafficManager::open_with_generation(&dir, "gen-amb-fail".to_string());
        let snap = reopened.snapshot();
        assert_eq!(snap.records[0].state, RecordState::Ambiguous);
        assert_eq!(snap.paused_targets, vec![TARGET_B.to_string()]);
        let refused = reopened.dispatch_pending(&bad_api, TARGET_B, "SSpanel", &[ui(2, "ub@example.test")], false).await;
        assert_eq!(refused.skipped.as_deref(), Some("target_paused"));
        assert_eq!(bad.calls(), 1);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disabled_is_stop_report_only_advances_watermark_creates_no_obligation_and_never_backfills() {
        // A) Disabled from the first sample: watermark advances, no record exists, nothing is sent.
        let dir = test_dir("disabled");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-disabled".to_string());
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        let d1 = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], true);
        assert!(d1.ledger_error.is_none());
        assert_eq!(d1.committed_seq, Some(1), "watermark-only frame is still committed");
        assert!(d1.created.is_empty(), "disabled must not create obligations");
        let snap = mgr.snapshot();
        assert!(snap.records.is_empty());
        assert_eq!(wm_values(&snap), vec![100, 200]);
        // Disabled still feeds auto-limit only from this durably committed interval, never raw totals.
        assert_eq!(d1.interval_deltas, vec![IntervalDelta { uid: 1, upload: 100, download: 200 }]);
        let off = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, true).await;
        assert_eq!(off.skipped.as_deref(), Some("upload_disabled"));
        assert!(off.attempted_ids.is_empty());
        assert_eq!(fake.calls(), 0, "disabled must not send even for a whitelisted panel");

        // Re-enable with the same counters: no backfill of disabled-period bytes.
        let same = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert!(same.created.is_empty());
        assert_eq!(same.committed_seq, None);
        let none = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(none.skipped.as_deref(), Some("no_pending"));
        assert_eq!(fake.calls(), 0);

        // Only increments observed after re-enabling become obligations.
        let after = mgr.sample(TARGET_A, &[vals(1, TAG, 150, 260)], false);
        assert_eq!(after.created.len(), 1);
        assert_eq!((after.created[0].upload, after.created[0].download), (50, 60));
        assert_eq!(after.interval_deltas, vec![IntervalDelta { uid: 1, upload: 50, download: 60 }]);
        let sent = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(sent.acked_ids.len(), 1);
        assert_eq!(fake.calls(), 1);
        let batches = fake.batches();
        assert_eq!((batches[0][0].upload, batches[0][0].download), (50, 60), "disabled-period 100/200 must never be reported");
        drop(mgr);

        // Reopen same ledger: no extra obligation for old or disabled-period traffic.
        let reopened = TrafficManager::open_with_generation(&dir, "gen-disabled".to_string());
        let snap = reopened.snapshot();
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.records[0].state, RecordState::Acked);
        assert_eq!((snap.records[0].upload, snap.records[0].download), (50, 60));
        assert_eq!(wm_values(&snap), vec![150, 260]);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);

        // B) Existing pre-disable pending records are retained intact; disabled-period samples add
        // no obligations/records but still advance the watermark.
        let dir = test_dir("disabled-existing");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-disabled-existing".to_string());
        let first = mgr.sample(TARGET_B, &[vals(1, TAG, 10, 20)], false);
        let old_id = first.created[0].id.clone();
        let during = mgr.sample(TARGET_B, &[vals(1, TAG, 30, 40)], true);
        assert!(during.created.is_empty());
        assert_eq!(during.interval_deltas, vec![IntervalDelta { uid: 1, upload: 20, download: 20 }]);
        let snap = mgr.snapshot();
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.records[0].id, old_id);
        assert_eq!(snap.records[0].state, RecordState::Pending);
        assert_eq!((snap.records[0].upload, snap.records[0].download), (10, 20));
        assert_eq!(wm_values(&snap), vec![30, 40]);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn only_sspanel_pmpanel_proxypanel_are_auto_sent_all_other_panels_stay_local_pending() {
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        let local_only = ["V2board", "NewV2board", "Xboard", "V2RaySocks", "GoV2Panel", "BunPanel"];
        for (idx, panel) in local_only.iter().enumerate() {
            let dir = test_dir(&format!("local-{}", idx));
            let mgr = TrafficManager::open_with_generation(&dir, format!("gen-local-{}", idx));
            let target = target_key(panel, "http://local.invalid", 41);
            let sampled = mgr.sample(&target, &[vals(1, TAG, 11, 22)], false);
            assert_eq!(sampled.created.len(), 1);
            let out = mgr.dispatch_pending(&api, &target, panel, &users, false).await;
            assert_eq!(out.skipped.as_deref(), Some("local_only"), "{panel}");
            assert!(out.attempted_ids.is_empty(), "{panel}");
            assert_eq!(fake.calls(), 0, "{panel} was auto-sent in this slice");
            let snap = mgr.snapshot();
            assert_eq!(snap.records.len(), 1, "{panel}");
            assert_eq!(snap.records[0].state, RecordState::Pending, "{panel}: local-only stays durable pending");
            assert_eq!(snap.records[0].attempts, 0, "{panel}");
            assert_eq!(live_event_kinds(&mgr), vec!["commit"], "{panel}: no attempt frame for local-only");
            assert!(!is_auto_send_panel(panel));
            drop(mgr);
            let _ = std::fs::remove_dir_all(&dir);
        }
        for (idx, panel) in ["SSpanel", "PMpanel", "Proxypanel"].iter().enumerate() {
            let dir = test_dir(&format!("whitelist-{}", idx));
            let mgr = TrafficManager::open_with_generation(&dir, format!("gen-white-{}", idx));
            let target = target_key(panel, "http://panel.invalid", 41);
            let sampled = mgr.sample(&target, &[vals(1, TAG, 11, 22)], false);
            let id = sampled.created[0].id.clone();
            let before = fake.calls();
            let out = mgr.dispatch_pending(&api, &target, panel, &users, false).await;
            assert_eq!(out.acked_ids, vec![id], "{panel}");
            assert_eq!(fake.calls(), before + 1, "{panel}");
            assert_eq!(mgr.snapshot().records[0].state, RecordState::Acked, "{panel}");
            assert!(is_auto_send_panel(panel));
            drop(mgr);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn read_errors_keep_watermark_and_anomalies_freeze_only_the_affected_counter() {
        let dir = test_dir("anomaly");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-anomaly".to_string());
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.created.len(), 1);

        // Transport-ambiguous / other errors: old watermarks stay, nothing is created or frozen.
        let errored = mgr.sample(
            TARGET_A,
            &[s(1, TAG, StatRead::TransportAmbiguous("unavailable".into()), StatRead::OtherError("internal".into()))],
            false,
        );
        assert!(errored.created.is_empty());
        assert_eq!(errored.committed_seq, None);
        assert!(errored.interval_deltas.is_empty(), "errors must never feed auto-limit");
        assert_eq!(errored.warnings.len(), 2);
        let snap = mgr.snapshot();
        assert!(snap.frozen.is_empty(), "transient read errors must not permanently freeze");
        assert_eq!(wm_values(&snap), vec![100, 200]);
        // Recovery re-reads the full cumulative and reports only the difference from the kept watermark.
        let recovered = mgr.sample(TARGET_A, &[vals(1, TAG, 115, 225)], false);
        assert_eq!((recovered.created[0].upload, recovered.created[0].download), (15, 25));
        assert_eq!(recovered.interval_deltas, vec![IntervalDelta { uid: 1, upload: 15, download: 25 }]);

        // Negative value: that direction is frozen; the valid opposite direction still commits alone.
        let negative = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::Value(-1), StatRead::Value(260))], false);
        assert_eq!(negative.created.len(), 1);
        assert_eq!((negative.created[0].upload, negative.created[0].download), (0, 35));
        assert!(negative.interval_deltas.is_empty(), "both directions must be valid for auto-limit");
        assert!(negative.warnings.iter().any(|w| w.contains("negative")));
        let snap = mgr.snapshot();
        assert_eq!(snap.frozen.len(), 1);
        assert!(snap.frozen[0].reason.contains("negative"));
        assert_eq!(wm_values(&snap), vec![115, 260], "frozen up watermark unchanged");

        // The frozen counter is never read into bytes again, even when its value would look larger.
        let still_frozen = mgr.sample(TARGET_A, &[vals(1, TAG, 999, 270)], false);
        assert_eq!((still_frozen.created[0].upload, still_frozen.created[0].download), (0, 10));
        assert_eq!(mgr.snapshot().frozen.len(), 1);
        assert!(mgr.snapshot().records.iter().all(|r| r.upload >= 0 && r.download >= 0));

        // Regression below the persisted watermark freezes that counter too.
        let regressed = mgr.sample(TARGET_A, &[vals(1, TAG, 999, 250)], false);
        assert!(regressed.created.is_empty(), "both directions invalid -> no bytes fabricated");
        let snap = mgr.snapshot();
        assert_eq!(snap.frozen.len(), 2);
        assert!(snap.frozen.iter().any(|f| f.reason.contains("below persisted watermark")));
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);

        // Missing before any watermark = known unregistered zero, no record and no watermark; once it
        // appears later its full value is the first obligation. Missing after a watermark freezes.
        let dir = test_dir("missing");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-missing".to_string());
        let never = mgr.sample(TARGET_B, &[s(1, TAG, StatRead::Missing, StatRead::Missing)], false);
        assert!(never.created.is_empty());
        assert_eq!(never.committed_seq, None);
        assert!(never.interval_deltas.is_empty());
        assert!(mgr.snapshot().watermarks.is_empty());
        assert!(mgr.snapshot().frozen.is_empty());
        let appeared = mgr.sample(TARGET_B, &[s(1, TAG, StatRead::Value(30), StatRead::Missing)], false);
        assert_eq!(appeared.created.len(), 1);
        assert_eq!((appeared.created[0].upload, appeared.created[0].download), (30, 0));
        // down=Missing-without-watermark is a known zero for obligations but not a durable observed
        // counter value, so the up-only observation does not feed the auto-limit interval.
        assert!(appeared.interval_deltas.is_empty());
        let disappeared = mgr.sample(TARGET_B, &[s(1, TAG, StatRead::Missing, StatRead::Value(40))], false);
        assert_eq!(disappeared.created.len(), 1);
        assert_eq!((disappeared.created[0].upload, disappeared.created[0].download), (0, 40));
        assert!(disappeared.interval_deltas.is_empty());
        let snap = mgr.snapshot();
        assert_eq!(snap.frozen.len(), 1);
        assert!(snap.frozen[0].reason.contains("missing after persisted watermark"));
        assert_eq!(snap.watermarks.len(), 2);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_key_is_deterministic_opaque_sha256_and_never_embeds_host_or_credentials() {
        let raw = "https://alice:s3cr3t@Internal.Panel.Example:8443/base/?token=TOP_SECRET#frag";
        let id = target_key("SSpanel", raw, 41);
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "not lowercase sha256 hex: {}", id);
        for forbidden in ["alice", "s3cr3t", "internal", "panel", "example", "8443", "base", "token", "top_secret", "sspanel"] {
            assert!(!id.to_ascii_lowercase().contains(forbidden), "target id leaked {:?}: {}", forbidden, id);
        }
        // Credentials, query and fragment do not affect the fingerprint; spelling/case/trailing
        // slashes/whitespace are normalized deterministically.
        let variant = "  HTTPS://bob:other@INTERNAL.PANEL.EXAMPLE:8443/base///?x=1#y  ";
        assert_eq!(target_key("SSpanel", variant, 41), id);
        assert_eq!(target_key("SSpanel", raw, 41), id);
        assert_ne!(target_key("PMpanel", raw, 41), id);
        assert_ne!(target_key("SSpanel", raw, 42), id);
        assert_ne!(target_key("SSpanel", "https://internal.panel.example:8443/other", 41), id);
        // Only the opaque hash is written: no host, userinfo, path, secret query or node id text.
        let dir = test_dir("opaque-target");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-opaque".to_string());
        let created = mgr.sample(&id, &[vals(1, TAG, 1, 2)], false);
        assert_eq!(created.created[0].target, id);
        let raw_ledger = live_text(&mgr);
        assert!(raw_ledger.contains(&id));
        for forbidden in ["alice", "s3cr3t", "internal.panel", "token", "top_secret", "8443", "u@example.test", "user>>>"] {
            assert!(!raw_ledger.to_ascii_lowercase().contains(forbidden), "ledger leaked {:?}: {}", forbidden, raw_ledger);
        }
        let snap = mgr.snapshot();
        assert!(snap.records.iter().all(|r| r.target == id));
        assert!(snap.watermarks.iter().all(|w| w.target == id));
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn frozen_anomalies_persist_across_restart_and_never_resume_reporting() {
        let dir = test_dir("frozen-reopen");
        let generation = "gen-frozen".to_string();
        let mgr = TrafficManager::open_with_generation(&dir, generation.clone());
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.committed_seq, Some(1));

        // Negative value freezes only the up counter; the valid down increment is still accounted.
        let negative = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::Value(-5), StatRead::Value(220))], false);
        assert_eq!(negative.committed_seq, Some(2));
        assert_eq!(negative.created.len(), 1);
        assert_eq!((negative.created[0].upload, negative.created[0].download), (0, 20));
        assert!(negative.interval_deltas.is_empty());
        let snap = mgr.snapshot();
        assert_eq!(snap.frozen.len(), 1);
        assert!(snap.frozen[0].reason.contains("negative"));
        assert_eq!(wm_values(&snap), vec![100, 220]);

        // Regression freezes the down counter too. No records/watermarks change, yet the anomaly-only
        // state is still a durable Commit frame.
        let regression = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::Value(-5), StatRead::Value(210))], false);
        assert!(regression.created.is_empty());
        assert!(regression.interval_deltas.is_empty());
        assert_eq!(regression.committed_seq, Some(3), "anomaly-only freeze must still be persisted");
        let snap = mgr.snapshot();
        assert_eq!(snap.frozen.len(), 2);
        assert!(snap.frozen.iter().any(|f| f.reason.contains("negative")));
        assert!(snap.frozen.iter().any(|f| f.reason.contains("below persisted watermark")));
        assert_eq!(wm_values(&snap), vec![100, 220]);
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "commit", "commit"]);
        let ledger_len = live_len(&mgr);
        drop(mgr);

        // Restart the same generation: both frozen marks are restored from the ledger.
        let reopened = TrafficManager::open_with_generation(&dir, generation);
        let snap = reopened.snapshot();
        assert!(snap.ledger_error.is_none(), "{:?}", snap.ledger_error);
        assert_eq!(snap.frozen.len(), 2);
        assert!(snap.frozen.iter().any(|f| f.target == TARGET_A && f.reason.contains("negative")));
        assert!(snap.frozen.iter().any(|f| f.target == TARGET_A && f.reason.contains("below persisted watermark")));
        assert_eq!(wm_values(&snap), vec![100, 220]);

        // Values that would look like large valid increments after restart stay completely frozen:
        // no obligation, no interval, no watermark movement, no new frame.
        let later = reopened.sample(TARGET_A, &[vals(1, TAG, 500, 900)], false);
        assert!(later.created.is_empty());
        assert!(later.committed_seq.is_none());
        assert!(later.interval_deltas.is_empty(), "frozen counters must never feed auto-limit after restart");
        assert!(later.warnings.is_empty(), "already-frozen counters are skipped without fabricating bytes");
        let snap = reopened.snapshot();
        assert_eq!(snap.frozen.len(), 2);
        assert_eq!(wm_values(&snap), vec![100, 220]);
        assert_eq!(live_len(&reopened), ledger_len);
        assert_eq!(snap.records.len(), 2, "only the two pre-anomaly positive obligations exist");
        drop(reopened);

        // A later managed generation appends normally; it carries only its own frozen marks while the
        // old generation's frozen state stays visible/retained in the replayed state.
        let next_gen = TrafficManager::open_with_generation(&dir, "gen-frozen-next".to_string());
        let next = next_gen.sample(TARGET_B, &[vals(2, "tag|u2@example.test|2", 7, 8)], false);
        assert!(next.ledger_error.is_none(), "{:?}", next.ledger_error);
        assert_eq!(next.committed_seq, Some(4));
        assert_eq!(next.created.len(), 1);
        let snap = next_gen.snapshot();
        // New generation facade carries only its own runtime/ledger view: old frozen marks and
        // obligations stay durable in the shared ledger but are not shown as next-gen state.
        assert_eq!(snap.frozen.len(), 0);
        assert_eq!(snap.records.len(), 1);
        assert!(snap.records.iter().all(|r| r.generation == "gen-frozen-next"));
        drop(next_gen);
        let old_view = TrafficManager::open_with_generation(&dir, "gen-frozen".to_string());
        let old_snap = old_view.snapshot();
        assert_eq!(old_snap.frozen.len(), 2, "old generation frozen marks remain visible on old facade");
        assert_eq!(old_snap.records.len(), 2);
        drop(old_view);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interval_zero_is_reported_only_for_explicit_durable_known_zero_never_for_unknown_reads() {
        let dir = test_dir("interval-zero");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-interval".to_string());
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.interval_deltas, vec![IntervalDelta { uid: 1, upload: 100, download: 200 }]);

        // Both directions explicit Value, unchanged durable watermark: known-zero interval, no frame.
        let known_zero = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert!(known_zero.created.is_empty());
        assert_eq!(known_zero.committed_seq, None);
        assert_eq!(
            known_zero.interval_deltas,
            vec![IntervalDelta { uid: 1, upload: 0, download: 0 }],
            "explicit unchanged counters are a durable observed zero interval"
        );

        // Read errors are unknown, not zero: neither direction may contribute an interval value.
        let up_unknown = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::TransportAmbiguous("timeout".into()), StatRead::Value(200))], false);
        assert!(up_unknown.interval_deltas.is_empty(), "transport-ambiguous up must not be treated as zero");
        assert!(up_unknown.created.is_empty());
        let down_unknown = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::Value(100), StatRead::OtherError("internal".into()))], false);
        assert!(down_unknown.interval_deltas.is_empty(), "other-error down must not be treated as zero");
        assert!(down_unknown.created.is_empty());

        // Anomalies are unknown too (and freeze the affected counter); the opposite valid direction
        // may still create its own obligation but the user has no auto-limit interval this cycle.
        let anomaly = mgr.sample(TARGET_A, &[s(1, TAG, StatRead::Value(-1), StatRead::Value(230))], false);
        assert!(anomaly.interval_deltas.is_empty());
        assert_eq!(anomaly.created.len(), 1);
        assert_eq!((anomaly.created[0].upload, anomaly.created[0].download), (0, 30));
        let after_freeze = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 250)], false);
        assert!(after_freeze.interval_deltas.is_empty(), "frozen up makes the two-direction interval unknown");
        assert_eq!(after_freeze.created.len(), 1);
        assert_eq!((after_freeze.created[0].upload, after_freeze.created[0].download), (0, 20));
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);

        // A first explicit Value(0)/Value(0) commits durable zero watermarks and reports zero interval;
        // a first Missing/Missing is only an unregistered known zero for obligations and reports none.
        let dir = test_dir("interval-zero-first");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-interval-first".to_string());
        let explicit_zero = mgr.sample(TARGET_A, &[vals(1, TAG, 0, 0)], false);
        assert!(explicit_zero.created.is_empty());
        assert_eq!(explicit_zero.committed_seq, Some(1), "observed zero counters establish durable watermarks");
        assert_eq!(explicit_zero.interval_deltas, vec![IntervalDelta { uid: 1, upload: 0, download: 0 }]);
        let missing = mgr.sample(TARGET_B, &[s(2, "other-tag|u2@example.test|2", StatRead::Missing, StatRead::Missing)], false);
        assert!(missing.interval_deltas.is_empty());
        assert!(missing.created.is_empty());
        assert_eq!(missing.committed_seq, None);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn whole_pending_backlog_is_one_batch_with_uid_amounts_merged_and_all_ids_mapped() {
        let dir = test_dir("backlog-batch");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-backlog".to_string());
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u1@example.test"), ui(2, "u2@example.test")];
        let tag1 = "SSpanel_127.0.0.1_443|u1@example.test|1";
        let tag2 = "SSpanel_127.0.0.1_443|u2@example.test|2";

        // Two samples without a dispatch leave a backlog: uid1 has two pending records, uid2 one.
        let s1 = mgr.sample(
            TARGET_A,
            &[vals(1, tag1, 10, 20), vals(2, tag2, 30, 40)],
            false,
        );
        assert_eq!(s1.created.len(), 2);
        let s2 = mgr.sample(
            TARGET_A,
            &[vals(1, tag1, 15, 26), vals(2, tag2, 30, 40)],
            false,
        );
        assert_eq!(s2.created.len(), 1, "only uid1's later difference is a new obligation");
        let pending: Vec<ObligationRecord> = records_for(&mgr.snapshot(), TARGET_A, RecordState::Pending);
        assert_eq!(pending.len(), 3);
        let all_ids: Vec<String> = pending.iter().map(|r| r.id.clone()).collect();

        let out = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(fake.calls(), 1, "the whole backlog must go out in one request");
        assert_eq!(out.attempted_ids, all_ids);
        assert_eq!(out.acked_ids, all_ids, "every record id is mapped to the same acknowledged batch");
        assert!(out.ambiguous_ids.is_empty());
        let batches = fake.batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2, "same-uid records are merged into one entry per uid");
        let uid1 = batches[0].iter().find(|t| t.uid == 1).unwrap();
        let uid2 = batches[0].iter().find(|t| t.uid == 2).unwrap();
        assert_eq!((uid1.upload, uid1.download), (15, 26), "10/20 + 5/6 merged");
        assert_eq!(uid1.email, "u1@example.test");
        assert_eq!((uid2.upload, uid2.download), (30, 40));
        assert_eq!(uid2.email, "u2@example.test");
        let snap = mgr.snapshot();
        assert!(snap.records.iter().all(|r| r.target == TARGET_A && r.state == RecordState::Acked));
        assert_eq!(live_event_kinds(&mgr), vec!["commit", "commit", "attempt_started", "acked"]);
        assert_eq!(mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await.skipped.as_deref(), Some("no_pending"));
        assert_eq!(fake.calls(), 1);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);

        // Error path: the same whole batch/all ids become ambiguous together, never partially acked.
        let dir = test_dir("backlog-batch-ambiguous");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-backlog-amb".to_string());
        let bad = FakeApi::failing("simulated connection reset after whole backlog sent");
        let bad_api: Arc<dyn Api> = bad.clone();
        mgr.sample(TARGET_B, &[vals(1, tag1, 10, 20)], false);
        mgr.sample(TARGET_B, &[vals(1, tag1, 17, 29)], false);
        let pending: Vec<String> = records_for(&mgr.snapshot(), TARGET_B, RecordState::Pending).into_iter().map(|r| r.id).collect();
        assert_eq!(pending.len(), 2);
        let out = mgr.dispatch_pending(&bad_api, TARGET_B, "SSpanel", &[ui(1, "u1@example.test")], false).await;
        assert_eq!(bad.calls(), 1);
        assert_eq!(bad.batches()[0].len(), 1);
        assert_eq!((bad.batches()[0][0].upload, bad.batches()[0][0].download), (17, 29));
        assert!(out.acked_ids.is_empty());
        assert_eq!(out.ambiguous_ids, pending);
        let snap = mgr.snapshot();
        assert_eq!(records_for(&snap, TARGET_B, RecordState::Ambiguous).len(), 2);
        assert!(records_for(&snap, TARGET_B, RecordState::Pending).is_empty());
        assert_eq!(snap.paused_targets, vec![TARGET_B.to_string()]);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn seqs_from_text(raw: &str) -> Vec<u64> {
        raw.lines()
            .map(|line| {
                let frame: Frame = serde_json::from_str(line).unwrap();
                assert_eq!(frame.checksum, frame_checksum(frame.v, frame.seq, &frame.event).unwrap());
                frame.seq
            })
            .collect()
    }

    fn live_ledger_seqs(mgr: &TrafficManager) -> Vec<u64> {
        seqs_from_text(&live_text(mgr))
    }

    #[test]
    fn second_manager_same_dir_different_generation_is_fail_closed_and_cannot_write_truncate_or_send() {
        let dir = test_dir("exclusive-lock-same-process");
        let path = dir.join(TRAFFIC_LEDGER_FILE);
        let owner = TrafficManager::open_with_generation(&dir, "gen-owner".to_string());
        let first = owner.sample(TARGET_A, &[vals(1, TAG, 10, 20)], false);
        assert_eq!(first.committed_seq, Some(1));
        assert!(first.ledger_error.is_none());
        let bytes_after_owner = live_bytes(&owner);
        assert_eq!(live_ledger_seqs(&owner), vec![1]);

        // A second manager for the same config_dir with a different generation must lose the OS
        // lock, before it reads/truncates/appends anything.
        let contender = TrafficManager::open_with_generation(&dir, "gen-contender".to_string());
        let contender_snapshot = contender.snapshot();
        assert!(
            contender_snapshot.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"),
            "second manager must fail closed on the ledger lock: {:?}",
            contender_snapshot.ledger_error
        );
        assert!(contender_snapshot.records.is_empty(), "locked-out manager must not have replayed/written state");
        assert!(contender_snapshot.watermarks.is_empty());
        assert!(contender.ledger_error().is_some());

        // It cannot create obligations, advance watermarks, truncate a torn tail or send.
        let rejected = contender.sample(TARGET_B, &[vals(2, "tag|u2@example.test|2", 999, 888)], false);
        assert!(rejected.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"), "{:?}", rejected.ledger_error);
        assert!(rejected.created.is_empty());
        assert!(rejected.committed_seq.is_none());
        assert!(rejected.interval_deltas.is_empty(), "locked-out manager must not feed auto-limit");
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dispatch = runtime.block_on(contender.dispatch_pending(&api, TARGET_B, "SSpanel", &[ui(2, "u2@example.test")], false));
        assert_eq!(dispatch.skipped.as_deref(), Some("ledger_error"));
        assert_eq!(fake.calls(), 0, "locked-out manager must never send");
        assert_eq!(live_bytes(&owner), bytes_after_owner, "locked-out manager touched the ledger bytes");
        assert_eq!(live_ledger_seqs(&owner), vec![1], "contender must not have appended a competing seq 1");
        assert!(contender.snapshot().ledger_error.is_some());

        // The owner is unaffected and keeps committing a strictly continuous sequence on top of its
        // own durable state; the contender never released or stole the lock.
        let second = owner.sample(TARGET_A, &[vals(1, TAG, 25, 40)], false);
        assert!(second.ledger_error.is_none(), "{:?}", second.ledger_error);
        assert_eq!(second.committed_seq, Some(2));
        assert_eq!(second.created.len(), 1);
        assert_eq!((second.created[0].upload, second.created[0].download), (15, 20));
        assert_eq!(live_ledger_seqs(&owner), vec![1, 2]);
        let owner_snapshot = owner.snapshot();
        assert!(owner_snapshot.ledger_error.is_none());
        assert_eq!(owner_snapshot.records.len(), 2);
        assert!(owner_snapshot.records.iter().all(|r| r.target == TARGET_A));
        drop(contender);
        drop(owner);

        // Dropping the owner releases the lifetime OS lock; a new manager can then acquire it and
        // continue the same durable sequence (seq 3), not restart at 1.
        let successor = TrafficManager::open_with_generation(&dir, "gen-successor".to_string());
        assert!(successor.ledger_error().is_none(), "{:?}", successor.ledger_error());
        // gen-successor is a new facade: old gen-owner records remain durable but not in its view.
        assert!(successor.snapshot().records.is_empty());
        assert!(successor.snapshot().watermarks.is_empty());
        let third = successor.sample(TARGET_A, &[vals(1, TAG, 50, 70)], false);
        assert!(third.ledger_error.is_none());
        assert_eq!(third.committed_seq, Some(3));
        assert_eq!(live_ledger_seqs(&successor), vec![1, 2, 3]);
        assert_eq!(successor.snapshot().records.len(), 1);
        assert!(successor.snapshot().records.iter().all(|r| r.generation == "gen-successor"));
        // Windows locks are mandatory; Unix locks are advisory, so only assert the read block there.
        #[cfg(windows)]
        assert!(std::fs::read(&path).is_err(), "exclusive OS lock should block an independent unlocked reader on Windows");
        drop(successor);
        assert_eq!(seqs_from_text(&std::fs::read_to_string(&path).unwrap()), vec![1, 2, 3]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "helper process spawned by p02_cross_process_lock_owner_keeps_exclusive_ledger_lock"]
    fn p02_ledger_lock_contender_child() {
        let Some(dir) = std::env::var_os("XRAYR_LOCK_PROBE_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let contender = TrafficManager::open_with_generation(&dir, "gen-child-contender".to_string());
        let snap = contender.snapshot();
        assert!(
            snap.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"),
            "child process acquired a ledger already locked by parent: {:?}",
            snap.ledger_error
        );
        assert!(snap.records.is_empty());
        assert!(snap.watermarks.is_empty());
        let attempt = contender.sample(TARGET_B, &[vals(7, "child|child@example.test|7", 123, 456)], false);
        assert!(attempt.ledger_error.is_some());
        assert!(attempt.created.is_empty());
        assert!(attempt.committed_seq.is_none());
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dispatch = runtime.block_on(contender.dispatch_pending(&api, TARGET_B, "SSpanel", &[ui(7, "child@example.test")], false));
        assert_eq!(dispatch.skipped.as_deref(), Some("ledger_error"));
        assert_eq!(fake.calls(), 0);
        println!("LOCK_CONTENDER_CHILD_OK");
    }

    fn live_digest(mgr: &TrafficManager) -> (String, u64) {
        let bytes = live_bytes(mgr);
        (hex::encode(Sha256::digest(&bytes)), bytes.len() as u64)
    }

    fn spawn_holder_helper(dir: &Path, mode: &str) -> (Child, BufReader<ChildStdout>) {
        let exe = std::env::current_exe().expect("current unit-test executable");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "service::traffic::tests::p02_ledger_lock_holder_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("XRAYR_LOCK_PROBE_DIR", dir)
            .env("XRAYR_LOCK_HELPER_MODE", mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn lock holder helper process");
        let stdout = child.stdout.take().expect("helper stdout pipe");
        (child, BufReader::new(stdout))
    }

    /// Blocking explicit pipe handshake: read lines until one starts with `marker` (ignoring the
    /// Rust test harness banner lines). No sleeps or timing assumptions are used.
    fn read_helper_marker(reader: &mut BufReader<ChildStdout>, marker: &str) -> String {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read helper stdout");
            if n == 0 {
                panic!("helper stdout closed before marker {}", marker);
            }
            let trimmed = line.trim();
            if trimmed.starts_with(marker) {
                return trimmed.to_string();
            }
        }
    }

    fn send_helper_command(child: &mut Child, command: &str) {
        let stdin = child.stdin.as_mut().expect("helper stdin pipe");
        stdin.write_all(format!("{}\n", command).as_bytes()).expect("write helper command");
        stdin.flush().expect("flush helper command");
    }

    fn parse_digest_line(line: &str, marker: &str) -> (String, u64) {
        let rest = line.strip_prefix(marker).unwrap_or("").trim();
        let mut parts = rest.split_whitespace();
        let hash = parts.next().expect("digest marker missing hash").to_string();
        let len: u64 = parts.next().expect("digest marker missing length").parse().expect("digest length");
        assert_eq!(hash.len(), 64, "expected sha256 hex in marker line: {}", line);
        (hash, len)
    }

    /// Long-lived helper for F-01 cross-process tests. Modes:
    /// * `sleeper`  – never opens/touches the ledger; waits on stdin for `bye`.
    /// * `hold`     – acquires the ledger lock, commits seq 1, prints `LOCK_HELD <sha256> <len>`,
    ///                then serves `state` / `release` commands over stdin/stdout.
    /// * `hold_torn`– same, then appends an uncommitted partial control line through its locked
    ///                handle and prints `LOCK_HELD` with the torn-tail digest.
    #[test]
    #[ignore = "helper process spawned by F-01 cross-process lock tests"]
    fn p02_ledger_lock_holder_helper() {
        let Some(dir) = std::env::var_os("XRAYR_LOCK_PROBE_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let mode = std::env::var("XRAYR_LOCK_HELPER_MODE").unwrap_or_else(|_| "sleeper".to_string());
        let stdout = std::io::stdout();
        if mode == "sleeper" {
            println!("HELPER_READY sleeper");
            stdout.lock().flush().unwrap();
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                if line.trim() == "bye" {
                    println!("HELPER_EXIT sleeper");
                    stdout.lock().flush().unwrap();
                    return;
                }
            }
            return;
        }
        assert!(mode == "hold" || mode == "hold_torn", "unknown helper mode {}", mode);
        let owner = TrafficManager::open_with_generation(&dir, "gen-child-holder".to_string());
        assert!(owner.ledger_error().is_none(), "child holder could not acquire lock: {:?}", owner.ledger_error());
        let first = owner.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert!(first.ledger_error.is_none(), "{:?}", first.ledger_error);
        assert_eq!(first.committed_seq, Some(1));
        if mode == "hold_torn" {
            // Simulate an uncommitted torn tail written through the owner's locked handle: no
            // newline, not a valid frame, never acknowledged as a commit.
            let mut inner = owner.core.inner.lock().unwrap();
            let file = inner.file.as_mut().expect("child owns locked handle");
            file.seek(SeekFrom::End(0)).unwrap();
            file.write_all(b"{\"v\":1,\"seq\":2,\"partial\":").unwrap();
            file.flush().unwrap();
            file.sync_all().unwrap();
        }
        let (hash, len) = live_digest(&owner);
        println!("LOCK_HELD {} {}", hash, len);
        stdout.lock().flush().unwrap();
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            match line.trim() {
                "state" => {
                    let (hash, len) = live_digest(&owner);
                    println!("BYTES {} {}", hash, len);
                    stdout.lock().flush().unwrap();
                }
                "release" => {
                    // Normal release: drop the owner (closing the handle and releasing the OS lock)
                    // BEFORE telling the parent that it may take over.
                    drop(owner);
                    println!("RELEASED");
                    stdout.lock().flush().unwrap();
                    return;
                }
                _ => {}
            }
        }
        drop(owner);
    }

    #[test]
    fn p02_cross_process_lock_owner_keeps_exclusive_ledger_lock() {
        let dir = test_dir("exclusive-lock-cross-process");
        let owner = TrafficManager::open_with_generation(&dir, "gen-parent-owner".to_string());
        assert!(owner.ledger_error().is_none(), "{:?}", owner.ledger_error());
        let first = owner.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.committed_seq, Some(1));
        let bytes_before = live_bytes(&owner);

        let exe = std::env::current_exe().expect("current unit-test executable");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "service::traffic::tests::p02_ledger_lock_contender_child",
                "--ignored",
                "--nocapture",
            ])
            .env("XRAYR_LOCK_PROBE_DIR", &dir)
            .output()
            .expect("spawn lock contender helper process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("LOCK_CONTENDER_CHILD_OK"),
            "child contender failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout,
            stderr
        );
        assert!(!stderr.contains("panicked"), "child panicked: {}", stderr);

        // The external process neither truncated nor appended anything; the parent owner still holds
        // the lock and commits the next continuous frame.
        assert_eq!(live_bytes(&owner), bytes_before, "child process modified the locked ledger");
        assert_eq!(live_ledger_seqs(&owner), vec![1]);
        let second = owner.sample(TARGET_A, &[vals(1, TAG, 130, 260)], false);
        assert!(second.ledger_error.is_none(), "{:?}", second.ledger_error);
        assert_eq!(second.committed_seq, Some(2));
        assert_eq!(second.created.len(), 1);
        assert_eq!((second.created[0].upload, second.created[0].download), (30, 60));
        assert_eq!(live_ledger_seqs(&owner), vec![1, 2]);
        assert!(owner.snapshot().ledger_error.is_none());
        drop(owner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p02_child_holds_lock_parent_refused_until_kill_then_new_owner_recovers_torn_tail() {
        let dir = test_dir("exclusive-lock-child-hold-torn-kill");
        let (mut child, mut stdout) = spawn_holder_helper(&dir, "hold_torn");
        // Explicit pipe handshake: the independent child process has acquired the lock, committed
        // seq 1, appended an uncommitted torn tail and only then printed LOCK_HELD.
        let held_line = read_helper_marker(&mut stdout, "LOCK_HELD ");
        let (held_hash, held_len) = parse_digest_line(&held_line, "LOCK_HELD ");
        assert!(held_len > 100, "expected seq-1 frame plus torn bytes, got {} bytes", held_len);

        // Contender in the parent process must be refused, with zero successful sample, zero send,
        // and it must not truncate the held child's torn tail.
        let contender = TrafficManager::open_with_generation(&dir, "gen-parent-contender".to_string());
        let snap = contender.snapshot();
        assert!(
            snap.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"),
            "parent contender must be refused while child holds lock: {:?}",
            snap.ledger_error
        );
        assert!(snap.records.is_empty());
        let rejected = contender.sample(TARGET_B, &[vals(9, "parent|u9@example.test|9", 999, 888)], false);
        assert!(rejected.ledger_error.as_deref().unwrap_or("").contains("locked by another writer"));
        assert!(rejected.created.is_empty());
        assert!(rejected.committed_seq.is_none());
        assert!(rejected.interval_deltas.is_empty());
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dispatch = runtime.block_on(contender.dispatch_pending(&api, TARGET_B, "SSpanel", &[ui(9, "u9@example.test")], false));
        assert_eq!(dispatch.skipped.as_deref(), Some("ledger_error"));
        assert_eq!(fake.calls(), 0, "refused parent contender must not send");
        send_helper_command(&mut child, "state");
        let state_line = read_helper_marker(&mut stdout, "BYTES ");
        assert_eq!(parse_digest_line(&state_line, "BYTES "), (held_hash.clone(), held_len), "parent contender changed/truncated held ledger+torn tail");
        assert!(child.try_wait().unwrap().is_none(), "holder child should still be alive before kill");
        drop(contender);

        // Hard-kill the lock-holding child and reap it; no lock file is deleted and no manual tail
        // cleanup is performed. The OS closes the child's handles and releases the lock.
        child.kill().expect("kill holder child");
        let status = child.wait().expect("reap killed holder child");
        assert!(!status.success(), "killed helper should not report a clean exit: {:?}", status);

        // A new sole writer in the parent acquires the lock, automatically discards only the
        // uncommitted torn tail, keeps seq-1 committed state, and continues the sequence at seq 2.
        let recovered = TrafficManager::open_with_generation(&dir, "gen-child-holder".to_string());
        let snap = recovered.snapshot();
        assert!(snap.ledger_error.is_none(), "new single writer must acquire lock and recover torn tail: {:?}", snap.ledger_error);
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.records[0].state, RecordState::Pending);
        assert_eq!(wm_values(&snap), vec![100, 200]);
        assert_eq!(live_ledger_seqs(&recovered), vec![1], "torn control line must not become a committed frame");
        let recovered_text = live_text(&recovered);
        assert!(recovered_text.ends_with('\n'));
        assert!(!recovered_text.contains("partial"), "torn tail was not truncated by the new lock owner");
        let next = recovered.sample(TARGET_A, &[vals(1, TAG, 150, 260)], false);
        assert!(next.ledger_error.is_none(), "{:?}", next.ledger_error);
        assert_eq!(next.committed_seq, Some(2), "sequence resumes at 2 after recovering seq 1 + torn tail");
        assert_eq!(next.created.len(), 1);
        assert_eq!((next.created[0].upload, next.created[0].download), (50, 60));
        assert_eq!(live_ledger_seqs(&recovered), vec![1, 2]);
        drop(recovered);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p02_child_normal_release_then_new_owner_opens_and_continues_sequence() {
        let dir = test_dir("exclusive-lock-child-hold-normal-release");
        let (mut child, mut stdout) = spawn_holder_helper(&dir, "hold");
        let held_line = read_helper_marker(&mut stdout, "LOCK_HELD ");
        let held = parse_digest_line(&held_line, "LOCK_HELD ");
        let contender = TrafficManager::open_with_generation(&dir, "gen-parent-refused".to_string());
        assert!(contender.ledger_error().as_deref().unwrap_or("").contains("locked by another writer"));
        assert!(contender.sample(TARGET_B, &[vals(8, "refused|u8@example.test|8", 5, 6)], false).created.is_empty());
        send_helper_command(&mut child, "state");
        let state_line = read_helper_marker(&mut stdout, "BYTES ");
        assert_eq!(parse_digest_line(&state_line, "BYTES "), held, "refused parent changed child's ledger");
        drop(contender);

        // Normal cooperative release through the stdin pipe: the child drops its owner handle and
        // only then emits RELEASED and exits successfully.
        send_helper_command(&mut child, "release");
        let released = read_helper_marker(&mut stdout, "RELEASED");
        assert_eq!(released, "RELEASED");
        let status = child.wait().expect("reap normally released helper");
        assert!(status.success(), "helper should exit cleanly after normal release: {:?}", status);

        let successor = TrafficManager::open_with_generation(&dir, "gen-child-holder".to_string());
        assert!(successor.ledger_error().is_none(), "lock should be free after normal child release: {:?}", successor.ledger_error());
        let snap = successor.snapshot();
        assert_eq!(snap.records.len(), 1);
        assert_eq!(wm_values(&snap), vec![100, 200]);
        assert_eq!(live_ledger_seqs(&successor), vec![1]);
        let next = successor.sample(TARGET_A, &[vals(1, TAG, 180, 300)], false);
        assert!(next.ledger_error.is_none());
        assert_eq!(next.committed_seq, Some(2));
        assert_eq!(next.created.len(), 1);
        assert_eq!((next.created[0].upload, next.created[0].download), (80, 100));
        assert_eq!(live_ledger_seqs(&successor), vec![1, 2]);
        drop(successor);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p02_lock_handle_is_not_inherited_by_unrelated_long_lived_child() {
        let dir = test_dir("exclusive-lock-no-inherit");
        let owner = TrafficManager::open_with_generation(&dir, "gen-parent-inherit".to_string());
        assert!(owner.ledger_error().is_none(), "{:?}", owner.ledger_error());
        assert_eq!(owner.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false).committed_seq, Some(1));
        let before = live_digest(&owner);

        // Spawn a long-lived, unrelated helper AFTER the parent owns the locked handle. It never
        // opens the ledger; it only performs an explicit stdout/stdin handshake and stays alive.
        let (mut helper, mut stdout) = spawn_holder_helper(&dir, "sleeper");
        let ready = read_helper_marker(&mut stdout, "HELPER_READY");
        assert!(ready.contains("sleeper"));
        assert!(helper.try_wait().unwrap().is_none(), "helper must be alive and holding inherited handles, if any");

        // Drop the parent's manager/handle/lock while the helper is still alive. Rust std opens
        // non-inheritable handles (and O_CLOEXEC on Unix), so the helper must NOT keep the ledger
        // locked; a new manager acquires it immediately without waiting for the helper to exit.
        drop(owner);
        let successor = TrafficManager::open_with_generation(&dir, "gen-parent-inherit".to_string());
        assert!(
            successor.ledger_error().is_none(),
            "a long-lived child spawned while parent held the lock must not inherit/retain it: {:?}",
            successor.ledger_error()
        );
        assert!(helper.try_wait().unwrap().is_none(), "helper must still be alive when successor acquires the lock");
        assert_eq!(successor.snapshot().records.len(), 1);
        let next = successor.sample(TARGET_A, &[vals(1, TAG, 140, 280)], false);
        assert!(next.ledger_error.is_none());
        assert_eq!(next.committed_seq, Some(2));
        assert_eq!(next.created.len(), 1);
        assert_eq!((next.created[0].upload, next.created[0].download), (40, 80));
        assert_eq!(live_ledger_seqs(&successor), vec![1, 2]);
        let after = live_digest(&successor);
        assert_ne!(after, before);

        // Finish the unrelated helper cleanly.
        send_helper_command(&mut helper, "bye");
        let exit_line = read_helper_marker(&mut stdout, "HELPER_EXIT");
        assert!(exit_line.contains("sleeper"));
        let status = helper.wait().expect("reap sleeper helper");
        assert!(status.success(), "sleeper helper should exit cleanly: {:?}", status);
        drop(successor);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn live_mtime(mgr: &TrafficManager) -> std::time::SystemTime {
        let inner = mgr.core.inner.lock().unwrap();
        inner.file.as_ref().unwrap().metadata().unwrap().modified().unwrap()
    }

    #[tokio::test]
    async fn live_status_file_is_deterministic_secret_free_and_export_is_strictly_read_only() {
        let dir = test_dir("status-readonly");
        let mgr = Arc::new(TrafficManager::open_with_generation(&dir, "gen-status".to_string()));
        let initial = mgr.status();
        assert_eq!(initial.schema, TRAFFIC_STATUS_SCHEMA);
        assert_eq!(initial.source, "live_manager_snapshot");
        assert!(initial.ledger_present && initial.ledger_healthy && initial.live_only_fields_available);
        assert_eq!(initial.generation_current.as_deref(), Some("gen-status"));
        assert!(!initial.reporting_disabled_known);
        assert!(mgr.status_path().exists(), "lock owner must publish initial derived status");

        mgr.register_target_label(
            TARGET_A,
            TrafficTargetLabel {
                panel_type: "SSpanel".to_string(),
                node_id: 41,
                node_type: "V2ray".to_string(),
                config_tag: Some("safe-inbound-tag".to_string()),
            },
        );
        let fake = FakeApi::ok();
        let api: Arc<dyn Api> = fake.clone();
        let first = mgr.sample(TARGET_A, &[vals(1, TAG, 100, 200)], false);
        assert_eq!(first.created.len(), 1);
        let acked = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &[ui(1, "u@example.test")], false).await;
        assert_eq!(acked.acked_ids.len(), 1);
        // Negative anomaly is persisted together with a valid down obligation; it is a pending record
        // and a frozen up counter in the derived status.
        let negative_tag = "SSpanel_127.0.0.1_443|u2@example.test|2";
        let second = mgr.sample(TARGET_A, &[vals(2, negative_tag, -5, 10)], false);
        assert_eq!(second.created.len(), 1);
        assert_eq!(second.created[0].state, RecordState::Pending);

        mgr.register_target_label(
            TARGET_B,
            TrafficTargetLabel {
                panel_type: "PMpanel".to_string(),
                node_id: 42,
                node_type: "Trojan".to_string(),
                config_tag: Some("safe-pm-tag".to_string()),
            },
        );
        let bad = FakeApi::failing("RAW_SECRET_REQWEST_ERROR https://alice:RAW_SECRET_PASS@internal.example?token=RAW_SECRET_TOKEN");
        let bad_api: Arc<dyn Api> = bad.clone();
        let amb_tag = "PMpanel_127.0.0.1_443|u3@example.test|3";
        assert_eq!(mgr.sample(TARGET_B, &[vals(3, amb_tag, 300, 400)], false).created.len(), 1);
        let amb = mgr.dispatch_pending(&bad_api, TARGET_B, "PMpanel", &[ui(3, "u3@example.test")], false).await;
        assert_eq!(amb.ambiguous_ids.len(), 1);

        let before = mgr.status();
        assert_eq!(before.totals.pending, 1);
        assert_eq!(before.totals.in_flight, 0);
        assert_eq!(before.totals.ambiguous, 1);
        assert_eq!(before.totals.acked, 1);
        assert_eq!(before.paused_targets, vec![TARGET_B.to_string()]);
        assert_eq!(before.frozen.len(), 1);
        assert_eq!(before.frozen[0].reason_code, "counter_negative");
        assert_eq!(before.last_error_kind.as_deref(), Some("report_outcome_ambiguous"));
        assert!(!before.auto_send_halted);
        assert!(before.halt_reason_kind.is_none());
        assert!(before.reporting_disabled_known && !before.reporting_disabled);
        let target_a = before.targets.iter().find(|t| t.target == TARGET_A).unwrap();
        assert!(target_a.labels_known && target_a.auto_send_allowed);
        assert_eq!(target_a.panel_type.as_deref(), Some("SSpanel"));
        assert_eq!(target_a.node_id, Some(41));
        assert_eq!(target_a.config_tag.as_deref(), Some("safe-inbound-tag"));
        assert_eq!(target_a.counts.acked, 1);
        assert_eq!(target_a.counts.pending, 1);
        let target_b = before.targets.iter().find(|t| t.target == TARGET_B).unwrap();
        assert!(target_b.paused && target_b.quarantined && target_b.auto_send_allowed);
        assert_eq!(target_b.counts.ambiguous, 1);

        let ledger_before = live_bytes(&mgr);
        let ledger_hash_before = hex::encode(Sha256::digest(&ledger_before));
        let ledger_mtime_before = live_mtime(&mgr);
        let status_before = std::fs::read(mgr.status_path()).unwrap();
        let snapshot_before = mgr.snapshot();
        let calls_before = fake.calls() + bad.calls();
        let config_path = dir.join("config.yml"); // live default must not need to parse config

        let out1 = traffic_status_json(&config_path, false).expect("live default status");
        let out2 = traffic_status_json(&config_path, false).expect("live default status again");
        assert_eq!(out1.as_bytes(), out2.as_bytes(), "repeated live export must be byte-identical");
        assert!(out1.ends_with('\n'));
        let parsed: TrafficStatus = serde_json::from_str(&out1).unwrap();
        assert_eq!(parsed, before);
        assert_eq!(parsed.source, "live_manager_snapshot");

        // --offline while the manager holds the writer lock: fail closed at try_lock, no mutation.
        let offline_err = traffic_status_json(&config_path, true).expect_err("offline must be refused while writer holds lock");
        assert_eq!(offline_err.kind, "ledger_occupied");
        assert!(offline_err.to_string().contains("occupied by an active writer"));

        // Library export never touched the ledger, status file, manager state or panel API.
        assert_eq!(live_bytes(&mgr), ledger_before, "ledger bytes changed by read-only export");
        assert_eq!(hex::encode(Sha256::digest(live_bytes(&mgr))), ledger_hash_before);
        assert_eq!(live_mtime(&mgr), ledger_mtime_before, "ledger mtime changed by read-only export");
        assert_eq!(std::fs::read(mgr.status_path()).unwrap(), status_before, "export modified derived status file");
        assert_eq!(mgr.snapshot(), snapshot_before);
        assert_eq!(mgr.status(), before);
        assert_eq!(fake.calls() + bad.calls(), calls_before, "status export called the panel API");

        // No raw host/userinfo/query token, API key, e-mail, counter name or raw error text leaks.
        let raw_status_file = String::from_utf8(status_before.clone()).unwrap();
        for text in [&out1, &raw_status_file] {
            for forbidden in [
                "u@example.test",
                "u2@example.test",
                "u3@example.test",
                "user>>>",
                "RAW_SECRET",
                "internal.example",
                "alice:",
                "token=",
                "panel-a.invalid",
                "panel-b.invalid",
            ] {
                assert!(!text.contains(forbidden), "status leaked {:?}", forbidden);
            }
        }
        assert!(out1.contains("safe-inbound-tag"));
        assert!(out1.contains("report_outcome_ambiguous"));
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn live_status_shows_durable_in_flight_before_network_and_global_halt_after_terminal_failure() {
        let dir = test_dir("status-inflight-halt");
        let mgr = Arc::new(TrafficManager::open_with_generation(&dir, "gen-halt".to_string()));
        let fake = FakeApi::ok();
        let weak = Arc::downgrade(&mgr);
        let observed: Arc<Mutex<Vec<TrafficStatus>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = observed.clone();
        fake.set_hook(Box::new(move |_traffic| {
            let manager = weak.upgrade().unwrap();
            let text = std::fs::read_to_string(manager.status_path()).expect("status published before network await");
            let status: TrafficStatus = serde_json::from_str(&text).unwrap();
            assert_eq!(status.source, "live_manager_snapshot");
            assert_eq!(status.records.len(), 1);
            assert_eq!(status.records[0].state, "in_flight");
            assert_eq!(status.totals.in_flight, 1);
            assert_eq!(status.totals.pending, 0);
            sink.lock().unwrap().push(status);
        }));
        let api: Arc<dyn Api> = fake.clone();
        let users = [ui(1, "u@example.test")];
        mgr.sample(TARGET_A, &[vals(1, TAG, 10, 20)], false);
        let ok = mgr.dispatch_pending(&api, TARGET_A, "SSpanel", &users, false).await;
        assert_eq!(ok.acked_ids.len(), 1);
        assert_eq!(observed.lock().unwrap().len(), 1, "hook should have observed the in-flight status");
        let after_ack: TrafficStatus = serde_json::from_str(&std::fs::read_to_string(mgr.status_path()).unwrap()).unwrap();
        assert_eq!(after_ack.totals.in_flight, 0);
        assert_eq!(after_ack.totals.acked, 1);
        assert_eq!(after_ack.records[0].state, "acked");

        // Second target: panel ACK received but terminal acked frame cannot be persisted.
        let tag2 = "SSpanel_127.0.0.1_443|u2@example.test|2";
        mgr.sample(TARGET_B, &[vals(2, tag2, 30, 40)], false);
        let fake2 = FakeApi::ok();
        let api2: Arc<dyn Api> = fake2.clone();
        mgr.inject_failure(TestEventTag::Acked, TestFailure::SyncFailure);
        let halted = mgr.dispatch_pending(&api2, TARGET_B, "SSpanel", &[ui(2, "u2@example.test")], false).await;
        assert_eq!(halted.ambiguous_ids.len(), 1);
        assert_eq!(fake2.calls(), 1);
        let status = mgr.status();
        assert!(status.auto_send_halted);
        assert_eq!(status.halt_reason_kind.as_deref(), Some("terminal_state_persist_failed"));
        assert_eq!(status.last_error_kind.as_deref(), Some("terminal_state_persist_failed"));
        assert_eq!(status.totals.ambiguous, 1);
        assert_eq!(status.totals.acked, 1);
        assert_eq!(status.paused_targets, vec![TARGET_B.to_string()]);
        let target_b = status.targets.iter().find(|t| t.target == TARGET_B).unwrap();
        assert!(target_b.paused && target_b.quarantined);
        let parsed: TrafficStatus = serde_json::from_str(&std::fs::read_to_string(mgr.status_path()).unwrap()).unwrap();
        assert_eq!(parsed, status);
        // Raw internal halt text is never exported.
        let raw_status = std::fs::read_to_string(mgr.status_path()).unwrap();
        assert!(!raw_status.contains("could not be persisted"), "raw halt error leaked: {}", raw_status);
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_last_error_kind_uses_only_safe_codes_and_clears_on_healthy_sample() {
        let dir = test_dir("status-error-kinds");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-errors".to_string());
        let tag1 = "tag|u1@example.test|1";
        let tag2 = "tag|u2@example.test|2";
        let tag3 = "tag|u3@example.test|3";
        let tag4 = "tag|u4@example.test|4";
        assert!(mgr.status().last_error_kind.is_none());

        mgr.sample(TARGET_A, &[s(1, tag1, StatRead::TransportAmbiguous("RAW_TRANSPORT_SECRET".into()), StatRead::Value(0))], false);
        assert_eq!(mgr.status().last_error_kind.as_deref(), Some("stat_read_transport_ambiguous"));
        // Next fully healthy sample clears the transient last-error code.
        mgr.sample(TARGET_A, &[vals(1, tag1, 0, 0)], false);
        assert!(mgr.status().last_error_kind.is_none());
        mgr.sample(TARGET_A, &[s(1, tag1, StatRead::Value(0), StatRead::OtherError("RAW_OTHER_SECRET".into()))], false);
        assert_eq!(mgr.status().last_error_kind.as_deref(), Some("stat_read_other_error"));
        let raw = serde_json::to_string_pretty(&mgr.status()).unwrap();
        assert!(!raw.contains("RAW_TRANSPORT_SECRET") && !raw.contains("RAW_OTHER_SECRET"));
        mgr.sample(TARGET_A, &[vals(1, tag1, 0, 0)], false);
        assert!(mgr.status().last_error_kind.is_none());

        mgr.sample(TARGET_A, &[vals(2, tag2, 50, 60)], false);
        assert!(mgr.status().last_error_kind.is_none());
        mgr.sample(TARGET_A, &[s(2, tag2, StatRead::Value(-9), StatRead::Value(60))], false);
        let st = mgr.status();
        assert_eq!(st.last_error_kind.as_deref(), Some("counter_negative"));
        assert_eq!(st.frozen.iter().find(|f| f.target == TARGET_A).unwrap().reason_code, "counter_negative");

        mgr.sample(TARGET_A, &[vals(3, tag3, 70, 80)], false);
        assert!(mgr.status().last_error_kind.is_none());
        mgr.sample(TARGET_A, &[vals(3, tag3, 69, 80)], false);
        let st = mgr.status();
        assert_eq!(st.last_error_kind.as_deref(), Some("counter_regression"));
        assert!(st.frozen.iter().any(|f| f.reason_code == "counter_regression"));

        mgr.sample(TARGET_A, &[vals(4, tag4, 90, 100)], false);
        assert!(mgr.status().last_error_kind.is_none());
        mgr.sample(TARGET_A, &[s(4, tag4, StatRead::Missing, StatRead::Value(100))], false);
        let st = mgr.status();
        assert_eq!(st.last_error_kind.as_deref(), Some("counter_missing_after_watermark"));
        assert!(st.frozen.iter().any(|f| f.reason_code == "counter_missing_after_watermark"));
        // All exported frozen reasons are fixed safe codes, never internal text.
        for item in &st.frozen {
            assert!(["counter_negative", "counter_regression", "counter_missing_after_watermark"].contains(&item.reason_code.as_str()));
        }
        // A healthy explicit observation of another counter clears the most-recent error code while
        // the frozen marks themselves remain durable and visible.
        mgr.sample(TARGET_B, &[vals(5, "tag|u5@example.test|5", 1, 2)], false);
        let st = mgr.status();
        assert!(st.last_error_kind.is_none());
        assert!(st.frozen.len() >= 3);
        let text = std::fs::read_to_string(mgr.status_path()).unwrap();
        assert!(!text.contains("RAW_"));
        assert!(!text.contains("counter_anomaly:"));
        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_label_registration_and_samples_publish_one_complete_latest_status() {
        use std::sync::Barrier;
        const THREADS: usize = 16;
        const PER_THREAD: usize = 5;
        const TOTAL: usize = THREADS * PER_THREAD; // 80 targets
        // Repeat fresh rounds to make loss/corruption races practically certain to surface.
        for round in 0..3 {
            let dir = test_dir(&format!("status-concurrent-{}", round));
            let mgr = Arc::new(TrafficManager::open_with_generation(&dir, format!("gen-concurrent-{}", round)));
            let barrier = Arc::new(Barrier::new(THREADS));
            let mut handles = Vec::with_capacity(THREADS);
            for tid in 0..THREADS {
                let mgr = Arc::clone(&mgr);
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    for j in 0..PER_THREAD {
                        let idx = tid * PER_THREAD + j;
                        let target = format!("{:064x}", idx + 1);
                        let uid = (idx + 1) as i64;
                        mgr.register_target_label(
                            &target,
                            TrafficTargetLabel {
                                panel_type: "SSpanel".to_string(),
                                node_id: 100 + uid,
                                node_type: "V2ray".to_string(),
                                config_tag: Some(format!("safe-concurrent-tag-{}", idx)),
                            },
                        );
                        let user_tag = format!("tag|u{}@example.test|{}", idx, uid);
                        let out = mgr.sample(&target, &[vals(uid, &user_tag, 100 + uid, 200 + uid)], false);
                        assert!(out.ledger_error.is_none(), "{:?}", out.ledger_error);
                        assert_eq!(out.created.len(), 1);
                    }
                }));
            }
            for handle in handles {
                handle.join().expect("concurrent status updater thread panicked");
            }

            // The derived file must be exactly ONE complete parseable JSON document (never two
            // concatenated/interleaved writers), and it must equal the latest live state.
            let raw = std::fs::read(mgr.status_path()).expect("status file exists");
            let text = String::from_utf8(raw.clone()).expect("status file is valid UTF-8");
            assert!(text.ends_with('\n'));
            let parsed: TrafficStatus = serde_json::from_str(&text).unwrap_or_else(|e| panic!("corrupt/trailing status file in round {}: {}\n{}", round, e, text));
            let latest = mgr.status();
            assert_eq!(parsed, latest, "published derived status is stale or lost labels/state in round {}", round);
            assert_eq!(parsed.generation_current.as_deref(), Some(format!("gen-concurrent-{}", round).as_str()));
            assert_eq!(parsed.targets.len(), TOTAL, "not all concurrently registered labels reached the published status");
            assert_eq!(parsed.records.len(), TOTAL);
            assert_eq!(parsed.watermarks.len(), TOTAL * 2);
            assert_eq!(parsed.totals.pending, TOTAL as u64);
            assert_eq!(parsed.totals.in_flight + parsed.totals.ambiguous + parsed.totals.acked, 0);
            assert!(parsed.paused_targets.is_empty() && parsed.frozen.is_empty());
            assert!(parsed.ledger_present && parsed.ledger_healthy && !parsed.auto_send_halted);
            assert!(parsed.reporting_disabled_known && !parsed.reporting_disabled);
            // Every target is present once, with its own label and exactly one pending obligation.
            let mut seen = std::collections::HashSet::new();
            for target in &parsed.targets {
                assert!(seen.insert(target.target.clone()), "duplicate target in derived status");
                let idx = usize::from_str_radix(&target.target, 16).expect("opaque hex target") - 1;
                let uid = (idx + 1) as i64;
                assert!(target.labels_known && target.auto_send_allowed, "lost label for target {}", idx);
                assert_eq!(target.panel_type.as_deref(), Some("SSpanel"));
                assert_eq!(target.node_id, Some(100 + uid));
                assert_eq!(target.node_type.as_deref(), Some("V2ray"));
                assert_eq!(target.config_tag.as_deref(), Some(format!("safe-concurrent-tag-{}", idx).as_str()));
                assert!(!target.paused && !target.quarantined);
                assert_eq!(target.counts.pending, 1);
                assert_eq!(target.counts.acked + target.counts.ambiguous + target.counts.in_flight, 0);
            }
            assert!(parsed.records.iter().all(|r| r.state == "pending" && r.attempts == 0));
            // Temp file is owned only by the serialized writer and is renamed away; nothing leaks.
            assert!(!dir.join(format!("{}.tmp", TRAFFIC_STATUS_FILE)).exists(), "derived status temp file leaked");
            let leftovers: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .filter(|n| n.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "temp files left behind: {:?}", leftovers);
            // Serialized repeated refreshes stay complete/stable and still match the same latest state.
            for _ in 0..3 {
                mgr.refresh_status();
                let again = std::fs::read(mgr.status_path()).unwrap();
                assert_eq!(again, raw, "repeated refresh changed bytes without any state change");
                let reparsed: TrafficStatus = serde_json::from_slice(&again).unwrap();
                assert_eq!(reparsed, latest);
            }
            drop(mgr);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn disposition_release_requires_no_other_ambiguous_or_raw_inflight_on_same_target() {
        let target = "a".repeat(64);
        let other_target = "b".repeat(64);
        let ids = vec!["r000000000001-000".to_string(), "r000000000002-000".to_string()];
        let mut state = ReplayState::default();
        state
            .apply(&LedgerEvent::Commit {
                generation: "gen".into(),
                records: ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| StoredRecord {
                        id: id.clone(),
                        target: target.clone(),
                        generation: "gen".into(),
                        uid: 100 + i as i64,
                        upload: 10 + i as i64,
                        download: 20 + i as i64,
                    })
                    .collect(),
                watermarks: vec![],
                frozen: vec![],
            })
            .unwrap();
        // Two independent durable explicit-ambiguous batches on the same target.
        for id in &ids {
            state.apply(&LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec![id.clone()] }).unwrap();
            state.apply(&LedgerEvent::Ambiguous { record_ids: vec![id.clone()], reason: "test".into() }).unwrap();
        }
        assert_eq!(state.paused_targets, HashSet::from([("gen".to_string(), target.clone())]));
        let disposition = |id: &str, op: &str, action: &str, new_state: &str, still: bool| LedgerEvent::Disposition {
            operation_id: op.into(),
            action: action.into(),
            basis: if action == "approve-resend" { Some("accept-duplicate-risk".into()) } else { None },
            target: target.clone(),
            generation: "gen".into(),
            batch_id: derive_batch_id(&target, "gen", &[id.to_string()]),
            record_ids: vec![id.to_string()],
            operator: "ops".into(),
            reason: "test reason".into(),
            evidence_sha256: Some("0".repeat(64)),
            evidence_summary: Some("evidence".into()),
            prior_state: "ambiguous".into(),
            prior_attempts: 1,
            new_state: new_state.into(),
            resulting_attempts: 1,
            target_still_paused: still,
        };
        // Resolving only the first of two same-target ambiguous batches must keep the target paused.
        let wrong = disposition(&ids[0], "op-wrong", "verify-credited", "credited_verified", false);
        assert!(state.clone().apply(&wrong).unwrap_err().contains("target_still_paused"));
        let first = disposition(&ids[0], "op-1", "approve-resend", "resend_approved", true);
        state.apply(&first).unwrap();
        assert_eq!(state.records[&ids[0]].state, RecordState::ResendApproved);
        assert_eq!(state.records[&ids[1]].state, RecordState::Ambiguous);
        assert!(state.paused_targets.contains(&("gen".to_string(), target.clone())), "approved resend must not release while another explicit ambiguous batch exists");
        assert_eq!(state.records[&ids[0]].attempts, 1);
        // Last unresolved explicit ambiguous batch resolves -> target released, other target never touched.
        state
            .apply(&LedgerEvent::Commit {
                generation: "gen".into(),
                records: vec![StoredRecord { id: "r000000000003-000".into(), target: other_target.clone(), generation: "gen".into(), uid: 103, upload: 1, download: 2 }],
                watermarks: vec![],
                frozen: vec![],
            })
            .unwrap();
        state.apply(&LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec!["r000000000003-000".into()] }).unwrap();
        state.apply(&LedgerEvent::Ambiguous { record_ids: vec!["r000000000003-000".into()], reason: "test".into() }).unwrap();
        let last = disposition(&ids[1], "op-2", "write-off-loss", "loss_written_off", false);
        state.apply(&last).unwrap();
        assert!(!state.paused_targets.contains(&("gen".to_string(), target.clone())), "last explicit ambiguous batch resolved");
        assert!(state.paused_targets.contains(&("gen".to_string(), other_target.clone())), "unrelated target quarantine must stay independent");
        assert_eq!(state.dispositions.len(), 2);

        // Raw in-flight B (no explicit terminal yet) on the same target is unresolved for release
        // purposes even while explicit-ambiguous A is being disposed. Audit flag must be true.
        let mut raw = ReplayState::default();
        raw.apply(&LedgerEvent::Commit {
            generation: "gen".into(),
            records: vec![
                StoredRecord { id: "r000000000001-000".into(), target: target.clone(), generation: "gen".into(), uid: 1, upload: 5, download: 6 },
                StoredRecord { id: "r000000000002-000".into(), target: target.clone(), generation: "gen".into(), uid: 2, upload: 7, download: 8 },
            ],
            watermarks: vec![],
            frozen: vec![],
        })
        .unwrap();
        raw.apply(&LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec!["r000000000001-000".into()] }).unwrap();
        raw.apply(&LedgerEvent::Ambiguous { record_ids: vec!["r000000000001-000".into()], reason: "test".into() }).unwrap();
        // B has only AttemptStarted (raw in-flight), not an explicit ambiguous terminal.
        raw.apply(&LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec!["r000000000002-000".into()] }).unwrap();
        let mut wrong_raw = raw.clone();
        let fake_release = disposition(&ids[0], "op-raw-a", "verify-credited", "credited_verified", false);
        assert!(wrong_raw.apply(&fake_release).unwrap_err().contains("target_still_paused"));
        let a_true = disposition(&ids[0], "op-raw-a", "verify-credited", "credited_verified", true);
        raw.apply(&a_true).unwrap();
        assert_eq!(raw.records[&ids[0]].state, RecordState::CreditedVerified);
        assert_eq!(raw.records[&ids[1]].state, RecordState::InFlight);
        assert!(raw.paused_targets.contains(&("gen".to_string(), target.clone())), "other raw in-flight batch keeps target paused");
        assert!(raw.dispositions[0].target_still_paused);
    }

    #[test]
    fn g0_readonly_capacity_real_ledger_bytes_tail_alerts_and_pure_soft_boundaries() {
        let dir = test_dir("g0-capacity-real");
        let mgr = TrafficManager::open_with_generation(&dir, "gen-g0".to_string());
        let target = "a".repeat(64);
        let rec = |i: u32| StoredRecord { id: format!("r000000000001-{:03}", i), target: target.clone(), generation: "gen-g0".into(), uid: 100 + i as i64, upload: 10 + i as i64, download: 20 + i as i64 };
        let ids: Vec<String> = (0..4).map(|i| rec(i).id.clone()).collect();
        {
            let mut inner = mgr.core.inner.lock().unwrap();
            inner.append_event(LedgerEvent::Commit {
                generation: "gen-g0".into(), records: (0..4).map(rec).collect(),
                watermarks: vec![WatermarkFrame { target: target.clone(), generation: "gen-g0".into(), counter: "b".repeat(64), value: 100 }], frozen: vec![],
            }).unwrap();
            inner.append_event(LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec![ids[1].clone()] }).unwrap();
            inner.append_event(LedgerEvent::Acked { record_ids: vec![ids[1].clone()] }).unwrap();
            inner.append_event(LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec![ids[2].clone()] }).unwrap();
            inner.append_event(LedgerEvent::Ambiguous { record_ids: vec![ids[2].clone()], reason: "g0-test-unknown".into() }).unwrap();
            inner.append_event(LedgerEvent::AttemptStarted { attempt_no: 1, record_ids: vec![ids[3].clone()] }).unwrap();
        }
        let raw_before = live_bytes(&mgr);
        let st = mgr.status();
        let cap = &st.ledger_capacity;
        assert!(cap.available);
        assert_eq!(cap.committed_bytes, raw_before.len() as u64);
        assert_eq!(cap.physical_file_bytes, raw_before.len() as u64);
        assert_eq!(cap.uncommitted_tail_bytes, 0);
        assert_eq!(cap.physical_file_bytes, cap.committed_bytes + cap.uncommitted_tail_bytes);
        assert_eq!((cap.committed_frames, cap.highest_committed_seq), (6, 6));
        assert_eq!((st.totals.pending, st.totals.acked, st.totals.ambiguous, st.totals.in_flight), (1, 1, 1, 1));
        assert_eq!(cap.estimated_state_bytes.total, cap.estimated_state_bytes.pending + cap.estimated_state_bytes.acked + cap.estimated_state_bytes.ambiguous + cap.estimated_state_bytes.in_flight);
        assert!(cap.estimated_state_bytes.pending > 0 && cap.estimated_state_bytes.acked > 0 && cap.estimated_state_bytes.ambiguous > 0 && cap.estimated_state_bytes.in_flight > 0);
        assert_eq!(cap.oldest_unsettled_record_id.as_deref(), Some("r000000000001-000"));
        assert_eq!((cap.oldest_unsettled_record_seq, cap.oldest_unsettled_age_frames), (Some(1), Some(5)));
        assert_eq!(cap.generations.len(), 1);
        assert_eq!((cap.generations[0].records, cap.generations[0].watermarks, cap.generations[0].dispositions, cap.generations[0].frozen), (4, 1, 0, 0));
        assert_eq!(st.capacity_pressure, "soft");
        assert_eq!(st.capacity_alert_reasons, vec!["ambiguous_backlog"]);
        assert_eq!(st.uncommitted_tail_bytes, 0);
        // Repeated live observations never append or re-warn; same shared Core/facades share dedup.
        let _ = mgr.status(); let _ = mgr.status();
        assert_eq!(live_bytes(&mgr), raw_before);
        assert_eq!(mgr.test_capacity_soft_alerts_emitted(), 1);
        let derived = mgr.capacity_derived_status_bytes().unwrap();
        assert_eq!(derived, std::fs::metadata(dir.join(TRAFFIC_STATUS_FILE)).unwrap().len());
        drop(mgr);
        // Read-only torn-tail view: reports physical/committed/tail independently and never repairs.
        let torn = b"{\"v\":1,\"seq\":7,\"partial\":true";
        OpenOptions::new().append(true).open(dir.join(TRAFFIC_LEDGER_FILE)).unwrap().write_all(torn).unwrap();
        let raw_torn = std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap();
        let ro = open_ledger_read_only(&dir.join(TRAFFIC_LEDGER_FILE)).unwrap().unwrap();
        assert_eq!(ro.committed_bytes, raw_before.len() as u64);
        assert_eq!(ro.physical_file_bytes, raw_torn.len() as u64);
        assert_eq!(ro.uncommitted_tail_bytes, torn.len() as u64);
        assert_eq!(ro.committed_frames, 6);
        drop(ro);
        assert_eq!(std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap(), raw_torn, "offline read must not truncate torn tail");
        let exported = traffic_status_json(&dir.join("config.yml"), true).unwrap();
        let off: TrafficStatus = serde_json::from_str(&exported).unwrap();
        assert_eq!(off.source, "offline_read_only");
        assert!(off.ledger_capacity.available && off.ledger_capacity.derived_status_file_bytes.is_some());
        assert_eq!(off.ledger_capacity.committed_bytes, raw_before.len() as u64);
        assert_eq!(off.ledger_capacity.physical_file_bytes, raw_torn.len() as u64);
        assert_eq!(off.ledger_capacity.uncommitted_tail_bytes, torn.len() as u64);
        assert_eq!(off.uncommitted_tail_bytes, torn.len() as u64);
        assert_eq!(std::fs::read(dir.join(TRAFFIC_LEDGER_FILE)).unwrap(), raw_torn);
        // Pure advisory boundaries: exact constants, no behavioral side effects.
        let mut m = LedgerCapacityMetrics { available: true, committed_bytes: TRAFFIC_CAPACITY_SOFT_WARN_BYTES - 1, ..Default::default() };
        let mut c = StatusCounts::default(); c.pending = TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED - 1;
        assert!(capacity_alert_reasons(&m, &c).is_empty());
        m.committed_bytes = TRAFFIC_CAPACITY_SOFT_WARN_BYTES;
        assert_eq!(capacity_alert_reasons(&m, &c), vec!["committed_bytes_soft_limit"]);
        m.committed_bytes = 0; c.pending = 0; c.ambiguous = TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS;
        assert_eq!(capacity_alert_reasons(&m, &c), vec!["ambiguous_backlog"]);
        c.ambiguous = 0; c.pending = TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED;
        assert_eq!(capacity_alert_reasons(&m, &c), vec!["unsettled_backlog"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::profiles::AgentQuirkProfile;
use crate::types::{
    ACP_NORMALISED_EVENT_SCHEMA_VERSION, AcpEventKind, AcpNormalisedEventV1, FailureCategory,
    FailureEnvelopeV1, FailureOrigin, FailureStage, MAX_BOUNDED_PAYLOAD_BYTES,
    MAX_BOUNDED_STDERR_CHARS, RecoveryLifecycleState, VendorTelemetryV1,
};
use crate::validate::{
    is_valid_rfc3339, redact_and_bound_bytes, redact_and_bound_chars, truncate_utf8_chars,
};

/// Maximum raw input bytes scanned before redacting a `reason` or diagnostic string.
const MAX_REASON_REDACT_INPUT_BYTES: usize = 32_768;

/// Maximum schema character length for `FailureEnvelopeV1::reason`.
const MAX_REASON_CHARS: usize = 8_192;

/// Maximum schema character length for `VendorTelemetryV1::frame_type` and `vendor_prefix`.
const MAX_TELEMETRY_IDENT_CHARS: usize = 128;

/// Maximum schema character length for `VendorTelemetryV1::validation_error`.
const MAX_VALIDATION_ERROR_CHARS: usize = 2_048;

/// Maximum raw input bytes scanned before redacting a bounded event payload (64 KiB + 16 KiB headroom).
const MAX_PAYLOAD_REDACT_INPUT_BYTES: usize = MAX_BOUNDED_PAYLOAD_BYTES + 16_384;

/// Maximum raw input bytes scanned before redacting `boundedStderr`.
const MAX_STDERR_REDACT_INPUT_BYTES: usize = MAX_BOUNDED_STDERR_CHARS + 16_384;

/// Default maximum byte length of a single stdio JSON-RPC line before
/// [`StdioFrameReader`] marks it oversized and discards the excess bytes without OOM.
pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Sanitises an arbitrary reason string so it is redacted in O(n) time,
/// non-empty (falling back to `fallback`), and `<= 8192` chars.
fn sanitise_reason(raw: &str, fallback: &str) -> String {
    let (bounded, _) = redact_and_bound_chars(raw, MAX_REASON_REDACT_INPUT_BYTES, MAX_REASON_CHARS);
    if bounded.trim().is_empty() {
        fallback.to_string()
    } else {
        bounded
    }
}

/// Sanitises a status code so only valid HTTP status codes (`100..=599`) are kept.
fn sanitise_http_status(status: Option<u16>) -> Option<u16> {
    status.filter(|s| (100..=599).contains(s))
}

/// Sanitises `resetAt`: returns `(valid_rfc3339_reset_at, optional_unparseable_note)`.
/// If `raw` is not a valid RFC 3339 timestamp, `reset_at` is omitted (`None`) and
/// the redacted text is returned so callers can preserve it in `reason`.
fn sanitise_reset_at(raw: Option<String>) -> (Option<String>, Option<String>) {
    match raw {
        Some(val) if is_valid_rfc3339(&val) => (Some(val), None),
        Some(val) => {
            let (redacted, _) = redact_and_bound_chars(&val, 1024, 256);
            if redacted.trim().is_empty() {
                (None, None)
            } else {
                (None, Some(redacted))
            }
        }
        None => (None, None),
    }
}

/// Sanitises a bounded stderr string (bounded pre-redaction + O(n) redaction +
/// schema char cap `<= MAX_BOUNDED_STDERR_CHARS`).
fn sanitise_stderr(stderr: Option<&str>) -> Option<String> {
    stderr.map(|s| {
        let (bounded, _) =
            redact_and_bound_chars(s, MAX_STDERR_REDACT_INPUT_BYTES, MAX_BOUNDED_STDERR_CHARS);
        bounded
    })
}

/// Sanitises a vendor frame method or prefix for `VendorTelemetryV1`.
fn sanitise_telemetry_ident(raw: &str, fallback: &str) -> String {
    let (redacted, _) = redact_and_bound_chars(raw, 4096, MAX_TELEMETRY_IDENT_CHARS);
    if redacted.trim().is_empty() {
        fallback.to_string()
    } else {
        redacted
    }
}

/// A single structured diagnostic entry extracted from an agent harness's local
/// log stream by [`AgentLogReader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLogEntry {
    pub http_status: Option<u16>,
    pub message: String,
    pub reset_at: Option<String>,
    pub is_quota_exhausted: bool,
}

/// Pluggable trait for reading recent harness logs when verifying suspicious
/// `end_turn` frames.
pub trait AgentLogReader {
    fn recent_errors(&self, session_id: &str, turn_id: &str) -> Vec<AgentLogEntry>;
}

/// Default no-op [`AgentLogReader`] returning no log entries.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLogReader;

impl AgentLogReader for NoopLogReader {
    fn recent_errors(&self, _session_id: &str, _turn_id: &str) -> Vec<AgentLogEntry> {
        Vec::new()
    }
}

/// Raw incoming ACP JSON-RPC frame or notification presented to [`AcpNormaliser`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAcpFrame {
    pub method: String,
    pub raw_payload: String,
    pub turn_id: Option<String>,
    pub tool_call_id: Option<String>,
    pub occurred_at: String,
}

/// Mutable state of an in-flight turn tracked by [`AcpNormaliser`].
#[derive(Debug, Clone, Default)]
pub struct TurnContext {
    pub turn_id: String,
    pub prompt_id: String,
    pub emitted_output_bytes: usize,
    pub completed_tool_calls: BTreeSet<String>,
    pub cancelled_or_steered: bool,
    pub background_active: bool,
    pub final_answer_delivered: bool,
    pub mid_stream_continue_attempted: bool,
    pub turn_accepted: bool,
}

/// Classification of a turn that ended with zero assistant output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroOutputClassification {
    CancelledOrSteered,
    BackgroundBusy,
    UnknownEmpty,
}

/// Escalation decision returned by [`BusyBackoffState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscalationAction {
    /// Retry with a remapped internal request ID after the specified backoff.
    RetryAfterMs {
        remapped_request_id: String,
        delay_ms: u64,
        attempt: u32,
    },
    /// Bounded retries exhausted: send cancel first, then terminate if needed.
    CancelThenTerminate { reason: String },
}

/// Bounded backoff state machine for transient `turn.agent_busy` responses,
/// tracking retries **per original request ID** with deterministic internal
/// request ID remapping.
#[derive(Debug, Clone)]
pub struct BusyBackoffState {
    max_retries: u32,
    base_delay_ms: u64,
    attempts_by_request: BTreeMap<String, u32>,
    remapped_ids: BTreeMap<String, String>,
}

impl BusyBackoffState {
    pub fn new(max_retries: u32, base_delay_ms: u64) -> Self {
        Self {
            max_retries,
            base_delay_ms: base_delay_ms.max(100),
            attempts_by_request: BTreeMap::new(),
            remapped_ids: BTreeMap::new(),
        }
    }

    /// Records a `turn.agent_busy` response for `request_id` (which may be
    /// either the caller's original request ID or a previously remapped retry
    /// ID) and returns either a bounded backoff retry with a remapped internal
    /// request ID or a cancel-then-terminate escalation.
    pub fn on_agent_busy(&mut self, request_id: &str) -> EscalationAction {
        let original = self.resolve_original_id(request_id).to_string();
        let entry = self
            .attempts_by_request
            .entry(original.clone())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        let attempt = *entry;

        if attempt > self.max_retries {
            return EscalationAction::CancelThenTerminate {
                reason: format!(
                    "turn.agent_busy exceeded bounded retry limit ({}) for request '{}'",
                    self.max_retries, original
                ),
            };
        }
        let remapped = format!("{original}__retry_{attempt}");
        self.remapped_ids.insert(remapped.clone(), original);
        let shift = (attempt - 1).min(6);
        let delay_ms = self.base_delay_ms.saturating_mul(1u64 << shift).min(30_000);
        EscalationAction::RetryAfterMs {
            remapped_request_id: remapped,
            delay_ms,
            attempt,
        }
    }

    /// Maps an internal remapped request ID back to the caller's original ID.
    pub fn resolve_original_id<'a>(&'a self, internal_id: &'a str) -> &'a str {
        self.remapped_ids
            .get(internal_id)
            .map(String::as_str)
            .unwrap_or(internal_id)
    }

    /// Clears retry state for a single completed request ID (and its remapped IDs).
    pub fn complete_request(&mut self, request_id: &str) {
        let original = self.resolve_original_id(request_id).to_string();
        self.attempts_by_request.remove(&original);
        self.remapped_ids.retain(|_, v| v != &original);
    }

    pub fn reset(&mut self) {
        self.attempts_by_request.clear();
        self.remapped_ids.clear();
    }
}

/// Active `session/load` or `session/resume` attempt tracked for fencing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeAttempt {
    pub attempt_id: u64,
    pub session_id: String,
    pub started_at_ms: u64,
    pub timed_out: bool,
}

/// Outcome of a session resume operation or late-reply check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    Accepted { attempt_id: u64 },
    RejectedPendingSessionId(FailureEnvelopeV1),
    TimedOut(FailureEnvelopeV1),
    DroppedLateReply { attempt_id: u64 },
}

/// Decision for a mid-stream HTTP 400 `INVALID_ARGUMENT` error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidArgumentAction {
    /// Suppress the poison chunk and issue a single `continue` retry because
    /// the turn already produced real output or completed tool calls and the
    /// error matches a known transient mid-stream pattern.
    SuppressPoisonAndContinue,
    /// Surface an honest `turn.failure` (either pre-model 400, terminal error
    /// class, cancelled turn, unsupported profile, or retry already exhausted).
    SurfaceFailure(FailureEnvelopeV1),
}

/// Final outcome emitted for each open prompt when the harness process ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptOutcome {
    pub prompt_id: String,
    pub failure: FailureEnvelopeV1,
}

/// Single-recovery-owner guard enforcing at most one recovery owner per
/// failure class and requiring non-terminal `recovery_scheduled` to transition
/// to a terminal state.
#[derive(Debug, Default, Clone)]
pub struct RecoveryOwnerGuard {
    owners: BTreeMap<FailureCategory, String>,
    states: BTreeMap<FailureCategory, RecoveryLifecycleState>,
}

impl RecoveryOwnerGuard {
    /// Claims exclusive recovery ownership for `category`. Returns `Err` if
    /// another owner already holds ownership OR if this category already
    /// reached a terminal recovery state without an explicit release/reset.
    pub fn claim_owner(
        &mut self,
        category: FailureCategory,
        owner: impl Into<String>,
    ) -> Result<(), String> {
        let owner = owner.into();
        if let Some(state) = self.states.get(&category)
            && state.is_terminal()
        {
            return Err(format!(
                "recovery for {category:?} already reached terminal state {state:?}; reset or release before reclaiming"
            ));
        }
        if let Some(existing) = self.owners.get(&category)
            && existing != &owner
        {
            return Err(format!(
                "recovery owner conflict for {category:?}: already owned by '{existing}'"
            ));
        }
        self.owners.insert(category, owner);
        self.states
            .insert(category, RecoveryLifecycleState::RecoveryScheduled);
        Ok(())
    }

    /// Transitions a scheduled recovery to its terminal outcome
    /// (`recovery_started | recovery_skipped_settled | recovery_failed`).
    pub fn finish_recovery(
        &mut self,
        category: FailureCategory,
        owner: &str,
        terminal: RecoveryLifecycleState,
    ) -> Result<RecoveryLifecycleState, String> {
        if !terminal.is_terminal() {
            return Err("finish_recovery requires a terminal RecoveryLifecycleState".to_string());
        }
        let current_owner = self
            .owners
            .get(&category)
            .ok_or_else(|| format!("no recovery owner registered for {category:?}"))?;
        if current_owner != owner {
            return Err(format!(
                "owner '{owner}' cannot transition recovery owned by '{current_owner}'"
            ));
        }
        let current_state = self
            .states
            .get(&category)
            .copied()
            .unwrap_or(RecoveryLifecycleState::RecoveryScheduled);
        if !current_state.can_transition_to(terminal) {
            return Err(format!(
                "invalid recovery lifecycle transition: {current_state:?} -> {terminal:?}"
            ));
        }
        self.states.insert(category, terminal);
        Ok(terminal)
    }

    /// Cleanly releases recovery ownership for `category` (only permitted for
    /// the current owner).
    pub fn release_owner(&mut self, category: FailureCategory, owner: &str) -> Result<(), String> {
        match self.owners.get(&category) {
            Some(existing) if existing == owner => {
                self.owners.remove(&category);
                self.states.remove(&category);
                Ok(())
            }
            Some(existing) => Err(format!(
                "owner '{owner}' cannot release recovery owned by '{existing}'"
            )),
            None => Err(format!("no recovery owner registered for {category:?}")),
        }
    }

    /// Resets all recovery ownership and lifecycle state (e.g. on new turn or
    /// process respawn).
    pub fn reset_for_turn(&mut self) {
        self.owners.clear();
        self.states.clear();
    }

    /// Returns the current recovery lifecycle state for `category`.
    pub fn state(&self, category: FailureCategory) -> Option<RecoveryLifecycleState> {
        self.states.get(&category).copied()
    }
}

/// Output produced by [`StdioFrameReader`] when decoding newline-delimited
/// JSON-RPC frames from an agent harness's stdout stream (ADR 4.2.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdioFrame {
    /// A complete newline-delimited (or EOF-terminated) UTF-8 line within the
    /// configured byte limit.
    Line(String),
    /// A line that exceeded `max_line_bytes`; excess bytes were discarded
    /// without unbounded allocation so the reader can recover at the next `\n`.
    OversizedLine {
        discarded_bytes: usize,
        limit_bytes: usize,
    },
}

/// Final drain result returned by [`StdioFrameReader::finish_eof`], ensuring
/// stdout frames (including any trailing partial line) and bounded stderr are
/// drained before process-exit classification (ADR 4.2.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioEofDrain {
    pub trailing_frame: Option<StdioFrame>,
    pub bounded_stderr: Option<String>,
    pub stderr_truncated: bool,
    pub saw_oom_marker: bool,
    pub saw_sqlite_busy_marker: bool,
}

/// Bounded newline-delimited stdio frame reader with OOM-safe oversized line
/// recovery, EOF partial-line drain, and bounded stderr capture (ADR 4.2.9).
#[derive(Debug, Clone)]
pub struct StdioFrameReader {
    max_line_bytes: usize,
    max_stderr_bytes: usize,
    stdout_buf: Vec<u8>,
    discarding_oversized: bool,
    discarded_bytes: usize,
    stderr_buf: Vec<u8>,
    stderr_truncated: bool,
    discarding_stderr_line: bool,
    stderr_marker_tail: Vec<u8>,
    saw_oom_marker: bool,
    saw_sqlite_busy_marker: bool,
    eof_reached: bool,
}

impl StdioFrameReader {
    /// Creates a new reader with explicit line and stderr byte caps.
    pub fn new(max_line_bytes: usize, max_stderr_bytes: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(64),
            max_stderr_bytes: max_stderr_bytes.max(64),
            stdout_buf: Vec::new(),
            discarding_oversized: false,
            discarded_bytes: 0,
            stderr_buf: Vec::new(),
            stderr_truncated: false,
            discarding_stderr_line: false,
            stderr_marker_tail: Vec::new(),
            saw_oom_marker: false,
            saw_sqlite_busy_marker: false,
            eof_reached: false,
        }
    }

    /// Creates a reader using the canonical defaults (4 MiB line cap, 64 KiB stderr cap).
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_STDIO_LINE_BYTES, MAX_BOUNDED_STDERR_CHARS)
    }

    /// Feeds a chunk of raw bytes from the harness's stdout and returns any
    /// complete [`StdioFrame`] items decoded from it.
    pub fn push_stdout(&mut self, chunk: &[u8]) -> Vec<StdioFrame> {
        let mut frames = Vec::new();
        let mut cursor = 0;

        while cursor < chunk.len() {
            if self.discarding_oversized {
                if let Some(nl_rel) = chunk[cursor..].iter().position(|&b| b == b'\n') {
                    self.discarded_bytes = self.discarded_bytes.saturating_add(nl_rel + 1);
                    frames.push(StdioFrame::OversizedLine {
                        discarded_bytes: self.discarded_bytes,
                        limit_bytes: self.max_line_bytes,
                    });
                    self.discarding_oversized = false;
                    self.discarded_bytes = 0;
                    cursor += nl_rel + 1;
                } else {
                    self.discarded_bytes =
                        self.discarded_bytes.saturating_add(chunk.len() - cursor);
                    break;
                }
                continue;
            }

            if let Some(nl_rel) = chunk[cursor..].iter().position(|&b| b == b'\n') {
                let seg = &chunk[cursor..cursor + nl_rel];
                let total_len = self.stdout_buf.len().saturating_add(seg.len());
                if total_len > self.max_line_bytes {
                    let discarded = total_len.saturating_add(1);
                    self.stdout_buf.clear();
                    frames.push(StdioFrame::OversizedLine {
                        discarded_bytes: discarded,
                        limit_bytes: self.max_line_bytes,
                    });
                } else {
                    self.stdout_buf.extend_from_slice(seg);
                    if self.stdout_buf.last() == Some(&b'\r') {
                        self.stdout_buf.pop();
                    }
                    let line = String::from_utf8_lossy(&self.stdout_buf).into_owned();
                    self.stdout_buf.clear();
                    frames.push(StdioFrame::Line(line));
                }
                cursor += nl_rel + 1;
            } else {
                let rem = &chunk[cursor..];
                let total_len = self.stdout_buf.len().saturating_add(rem.len());
                if total_len > self.max_line_bytes {
                    self.discarded_bytes = total_len;
                    self.stdout_buf.clear();
                    self.discarding_oversized = true;
                } else {
                    self.stdout_buf.extend_from_slice(rem);
                }
                break;
            }
        }

        frames
    }

    /// Feeds a chunk of raw bytes from the harness's stderr into a bounded tail
    /// buffer, keeping the LAST `max_stderr_bytes` so late fatal markers (e.g.
    /// `SQLITE_BUSY` or `OOMKilled` after verbose output) are preserved.
    /// When truncating, drops through the first newline `\n` (or clears the
    /// buffer if the retained tail has no newline) so no partial secret
    /// prefix/line is severed before redaction.
    ///
    /// Also records whether fatal classification markers (`OOM`, `SQLITE_BUSY`)
    /// appeared in the full raw stderr stream before truncation.
    pub fn push_stderr(&mut self, chunk: &[u8]) {
        const MARKER_TAIL_BYTES: usize = 64;

        if chunk.is_empty() {
            return;
        }
        if !self.saw_oom_marker || !self.saw_sqlite_busy_marker {
            // Check boundary-crossing markers using a short overlap tail plus
            // the leading bytes of the new chunk, then scan the chunk itself.
            if !self.stderr_marker_tail.is_empty() {
                let prefix_len = chunk.len().min(MARKER_TAIL_BYTES);
                let mut overlap = Vec::with_capacity(self.stderr_marker_tail.len() + prefix_len);
                overlap.extend_from_slice(&self.stderr_marker_tail);
                overlap.extend_from_slice(&chunk[..prefix_len]);
                let overlap_lower = String::from_utf8_lossy(&overlap).to_ascii_lowercase();
                if !self.saw_oom_marker && has_oom_stderr_marker(&overlap_lower) {
                    self.saw_oom_marker = true;
                }
                if !self.saw_sqlite_busy_marker && has_sqlite_busy_stderr_marker(&overlap_lower) {
                    self.saw_sqlite_busy_marker = true;
                }
            }
            if !self.saw_oom_marker || !self.saw_sqlite_busy_marker {
                let chunk_lower = String::from_utf8_lossy(chunk).to_ascii_lowercase();
                if !self.saw_oom_marker && has_oom_stderr_marker(&chunk_lower) {
                    self.saw_oom_marker = true;
                }
                if !self.saw_sqlite_busy_marker && has_sqlite_busy_stderr_marker(&chunk_lower) {
                    self.saw_sqlite_busy_marker = true;
                }
            }
            if self.saw_oom_marker && self.saw_sqlite_busy_marker {
                self.stderr_marker_tail.clear();
            } else if chunk.len() >= MARKER_TAIL_BYTES {
                self.stderr_marker_tail.clear();
                self.stderr_marker_tail
                    .extend_from_slice(&chunk[chunk.len() - MARKER_TAIL_BYTES..]);
            } else {
                let total = self.stderr_marker_tail.len() + chunk.len();
                if total > MARKER_TAIL_BYTES {
                    let excess = total - MARKER_TAIL_BYTES;
                    self.stderr_marker_tail.drain(..excess);
                }
                self.stderr_marker_tail.extend_from_slice(chunk);
            }
        }

        let effective_chunk = if self.discarding_stderr_line {
            if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                self.discarding_stderr_line = false;
                &chunk[nl + 1..]
            } else {
                return;
            }
        } else {
            chunk
        };
        if effective_chunk.is_empty() {
            return;
        }

        if effective_chunk.len() >= self.max_stderr_bytes {
            let start = effective_chunk.len() - self.max_stderr_bytes;
            if !self.stderr_buf.is_empty() || start > 0 {
                self.stderr_truncated = true;
            }
            self.stderr_buf.clear();
            self.stderr_buf.extend_from_slice(&effective_chunk[start..]);
            if self.stderr_truncated {
                self.discarding_stderr_line = Self::drop_partial_leading_line(&mut self.stderr_buf);
            }
            return;
        }
        let total = self.stderr_buf.len().saturating_add(effective_chunk.len());
        if total > self.max_stderr_bytes {
            let excess = total - self.max_stderr_bytes;
            self.stderr_buf.drain(..excess);
            self.stderr_truncated = true;
            self.stderr_buf.extend_from_slice(effective_chunk);
            self.discarding_stderr_line = Self::drop_partial_leading_line(&mut self.stderr_buf);
        } else {
            self.stderr_buf.extend_from_slice(effective_chunk);
        }
    }

    /// Drops through the first `\n` in `buf`, or clears `buf` when no `\n` is
    /// present. Returns `true` when the entire buffer was a severed mid-line
    /// fragment so the caller continues discarding until the next `\n`.
    fn drop_partial_leading_line(buf: &mut Vec<u8>) -> bool {
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            buf.drain(..=nl);
            false
        } else {
            // No newline in the retained tail means the entire buffer is a
            // severed mid-line fragment (e.g. cut inside a JSON secret value).
            // Never emit raw severed fragments.
            buf.clear();
            true
        }
    }

    /// Flushes any trailing partial stdout line (or active oversized discard)
    /// and returns the bounded, redacted stderr snapshot on EOF.
    pub fn finish_eof(&mut self) -> StdioEofDrain {
        self.eof_reached = true;
        let trailing_frame = if self.discarding_oversized {
            let discarded = self.discarded_bytes;
            self.discarding_oversized = false;
            self.discarded_bytes = 0;
            Some(StdioFrame::OversizedLine {
                discarded_bytes: discarded,
                limit_bytes: self.max_line_bytes,
            })
        } else if !self.stdout_buf.is_empty() {
            if self.stdout_buf.last() == Some(&b'\r') {
                self.stdout_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.stdout_buf).into_owned();
            self.stdout_buf.clear();
            Some(StdioFrame::Line(line))
        } else {
            None
        };

        let bounded_stderr = if self.stderr_buf.is_empty() {
            None
        } else {
            let raw = String::from_utf8_lossy(&self.stderr_buf);
            sanitise_stderr(Some(&raw))
        };

        StdioEofDrain {
            trailing_frame,
            bounded_stderr,
            stderr_truncated: self.stderr_truncated,
            saw_oom_marker: self.saw_oom_marker,
            saw_sqlite_busy_marker: self.saw_sqlite_busy_marker,
        }
    }

    pub fn is_eof(&self) -> bool {
        self.eof_reached
    }
}

/// Configuration knobs for [`AcpNormaliser`].
#[derive(Debug, Clone)]
pub struct NormaliserConfig {
    pub session_id: String,
    pub profile: AgentQuirkProfile,
}

/// Stateful ACP normalisation engine implementing the Phase 1 contract
/// invariants across heterogeneous harnesses.
#[derive(Debug)]
pub struct AcpNormaliser {
    session_id: String,
    profile: AgentQuirkProfile,
    next_event_seq: u64,
    next_resume_attempt: u64,
    active_resume: Option<ResumeAttempt>,
    active_turn: Option<TurnContext>,
    /// Bounded per-turn state map so steered/cancelled/completed turns keep
    /// their own `cancelled_or_steered` and output counters independent of
    /// whichever turn is currently active.
    turns: BTreeMap<String, TurnContext>,
    turn_order: VecDeque<String>,
    /// Persistent set of finished tool call IDs across turns so late updates
    /// can never reopen finished tool cards even after a subsequent turn starts.
    completed_tool_calls: BTreeSet<String>,
    /// Maps `turn_id` -> `prompt_id` so every terminal path (`end_turn`,
    /// steering/cancellation, `promote_jsonrpc_error`) closes the associated prompt.
    turn_prompts: BTreeMap<String, String>,
    open_prompts: BTreeSet<String>,
    answered_prompts: BTreeSet<String>,
    last_activity_ms: u64,
    pub busy_backoff: BusyBackoffState,
    pub recovery_guard: RecoveryOwnerGuard,
}

impl AcpNormaliser {
    /// Creates a new normaliser for `config`.
    pub fn new(config: NormaliserConfig) -> Self {
        let max_busy = config.profile.max_agent_busy_retries;
        Self {
            session_id: config.session_id,
            profile: config.profile,
            next_event_seq: 1,
            next_resume_attempt: 1,
            active_resume: None,
            active_turn: None,
            turns: BTreeMap::new(),
            turn_order: VecDeque::new(),
            completed_tool_calls: BTreeSet::new(),
            turn_prompts: BTreeMap::new(),
            open_prompts: BTreeSet::new(),
            answered_prompts: BTreeSet::new(),
            last_activity_ms: 0,
            busy_backoff: BusyBackoffState::new(max_busy, 500),
            recovery_guard: RecoveryOwnerGuard::default(),
        }
    }

    pub fn profile(&self) -> &AgentQuirkProfile {
        &self.profile
    }

    fn alloc_event_id(&mut self) -> String {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        format!("acp-evt-{seq:06}")
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        &mut self,
        kind: AcpEventKind,
        turn_id: Option<String>,
        occurred_at: impl Into<String>,
        payload: Option<String>,
        payload_truncated: bool,
        failure: Option<FailureEnvelopeV1>,
        telemetry: Option<VendorTelemetryV1>,
    ) -> AcpNormalisedEventV1 {
        let occurred_at = occurred_at.into();
        let safe_occurred_at = if is_valid_rfc3339(&occurred_at) {
            occurred_at
        } else {
            "1970-01-01T00:00:00Z".to_string()
        };
        let safe_turn_id = turn_id.and_then(|t| {
            let (bounded, _) = truncate_utf8_chars(&t, 256);
            if bounded.trim().is_empty() {
                None
            } else {
                Some(bounded)
            }
        });
        AcpNormalisedEventV1 {
            schema_version: ACP_NORMALISED_EVENT_SCHEMA_VERSION.to_string(),
            event_id: self.alloc_event_id(),
            event_kind: kind,
            session_id: self.session_id.clone(),
            turn_id: safe_turn_id,
            occurred_at: safe_occurred_at,
            harness_name: self.profile.harness_name.clone(),
            payload,
            payload_truncated,
            failure,
            telemetry,
        }
    }

    /// Closes the prompt associated with `turn_id` (if tracked) so keepalives
    /// stop and subsequent process exits do not emit a duplicate outcome.
    fn close_prompt_for_turn(&mut self, turn_id: &str) {
        if let Some(pid) = self.turn_prompts.remove(turn_id) {
            self.open_prompts.remove(&pid);
            self.answered_prompts.insert(pid);
        } else if let Some(turn) = &self.active_turn
            && turn.turn_id == turn_id
        {
            self.open_prompts.remove(&turn.prompt_id);
            self.answered_prompts.insert(turn.prompt_id.clone());
        }
    }

    /// Maximum number of per-turn contexts retained for late `end_turn` or
    /// error classification after a turn is superseded.
    const MAX_TRACKED_TURNS: usize = 256;

    fn upsert_turn_context(&mut self, ctx: TurnContext) {
        let tid = ctx.turn_id.clone();
        if !self.turns.contains_key(&tid) {
            self.turn_order.push_back(tid.clone());
            while self.turn_order.len() > Self::MAX_TRACKED_TURNS {
                if let Some(evicted) = self.turn_order.pop_front() {
                    self.turns.remove(&evicted);
                }
            }
        }
        self.turns.insert(tid, ctx);
    }

    fn sync_active_turn_to_map(&mut self) {
        if let Some(turn) = self.active_turn.clone() {
            self.turns.insert(turn.turn_id.clone(), turn);
        }
    }

    /// Starts tracking a new user turn and registers its prompt ID as open.
    ///
    /// Note: completed tool-call fences are preserved across turns so late
    /// updates from a previous turn can never reopen finished tool cards.
    pub fn start_turn(
        &mut self,
        turn_id: impl Into<String>,
        prompt_id: impl Into<String>,
        now_ms: u64,
    ) {
        self.sync_active_turn_to_map();
        let turn_id = turn_id.into();
        let prompt_id = prompt_id.into();
        self.turn_prompts.insert(turn_id.clone(), prompt_id.clone());
        let ctx = TurnContext {
            turn_id,
            prompt_id: prompt_id.clone(),
            ..TurnContext::default()
        };
        self.upsert_turn_context(ctx.clone());
        self.active_turn = Some(ctx);
        self.open_prompts.insert(prompt_id);
        self.last_activity_ms = now_ms;
    }

    /// Resets process-scoped prompt/resume/backoff/tool-fence state when the
    /// harness process is respawned so reused prompt IDs and tool call IDs
    /// after a respawn are handled cleanly.
    pub fn reset_for_respawn(&mut self) {
        self.active_resume = None;
        self.active_turn = None;
        self.turns.clear();
        self.turn_order.clear();
        self.completed_tool_calls.clear();
        self.turn_prompts.clear();
        self.open_prompts.clear();
        self.answered_prompts.clear();
        self.busy_backoff.reset();
        self.recovery_guard.reset_for_turn();
    }

    /// Marks the active turn as accepted by the model/runtime (e.g. first
    /// streamed token, progress frame, or tool invocation).
    pub fn mark_turn_accepted(&mut self, now_ms: u64) {
        if let Some(turn) = &mut self.active_turn {
            turn.turn_accepted = true;
        }
        self.last_activity_ms = now_ms;
    }

    /// Records streamed assistant output bytes for the active turn without
    /// yet marking the final answer as delivered.
    pub fn record_assistant_output(&mut self, output_bytes: usize, now_ms: u64) {
        if let Some(turn) = &mut self.active_turn {
            turn.emitted_output_bytes = turn.emitted_output_bytes.saturating_add(output_bytes);
            if output_bytes > 0 {
                turn.turn_accepted = true;
            }
        }
        self.last_activity_ms = now_ms;
    }

    /// Marks the active turn as having delivered its final assistant answer.
    pub fn mark_final_answer_delivered(&mut self, output_bytes: usize, now_ms: u64) {
        if let Some(turn) = &mut self.active_turn {
            turn.emitted_output_bytes = turn.emitted_output_bytes.saturating_add(output_bytes);
            turn.final_answer_delivered = true;
            turn.turn_accepted = true;
        }
        self.last_activity_ms = now_ms;
    }

    /// Marks a tool call as finished; subsequent late updates for the same
    /// `tool_call_id` are fenced so finished tool cards never reopen, even
    /// after subsequent turns start.
    pub fn mark_tool_call_finished(&mut self, tool_call_id: impl Into<String>, now_ms: u64) {
        let id = tool_call_id.into();
        self.completed_tool_calls.insert(id.clone());
        if let Some(turn) = &mut self.active_turn {
            turn.completed_tool_calls.insert(id);
            turn.turn_accepted = true;
        }
        self.last_activity_ms = now_ms;
    }

    /// Records a tool update frame. Returns `None` if the tool call is already
    /// finished (late-update fencing), or a redacted, bounded `tool.trace`
    /// event otherwise.
    pub fn ingest_tool_update(
        &mut self,
        tool_call_id: &str,
        payload: &str,
        occurred_at: &str,
        now_ms: u64,
    ) -> Option<AcpNormalisedEventV1> {
        if self.completed_tool_calls.contains(tool_call_id) {
            // Fence late updates so finished tool cards never reopen.
            return None;
        }
        if let Some(turn) = &mut self.active_turn {
            turn.turn_accepted = true;
        }
        self.last_activity_ms = now_ms;
        let turn_id = self.active_turn.as_ref().map(|t| t.turn_id.clone());
        let (bounded, truncated) = redact_and_bound_bytes(
            payload,
            MAX_PAYLOAD_REDACT_INPUT_BYTES,
            MAX_BOUNDED_PAYLOAD_BYTES,
        );
        Some(self.make_event(
            AcpEventKind::ToolTrace,
            turn_id,
            occurred_at,
            Some(bounded),
            truncated,
            None,
            None,
        ))
    }

    /// Normalises a `_vendor_*` or known vendor extension frame (ADR 4.1).
    ///
    /// Never crashes on unknown or malformed frames:
    /// - `_zcode_turn_summary` + valid JSON -> `turn.summary`
    /// - Known vendor progress / usage / limit frames + valid JSON ->
    ///   `turn.progress` / `model.usage` / `turn.limit`
    /// - Other known prefix + valid JSON -> `turn.diagnostic`
    /// - Unknown prefix + valid JSON -> `vendor.extension.unrecognised`
    /// - Invalid JSON -> `vendor.extension.malformed`
    ///
    /// Inputs are bounded BEFORE O(n) secret redaction so oversized payloads
    /// cannot cause quadratic CPU exhaustion; `frameType` and `vendorPrefix`
    /// are also redacted and bounded to schema limits.
    pub fn ingest_vendor_frame(
        &mut self,
        frame: &RawAcpFrame,
        now_ms: u64,
    ) -> AcpNormalisedEventV1 {
        self.last_activity_ms = now_ms;
        let byte_size = (frame.raw_payload.len() as u64).min(1_073_741_824);
        let safe_frame_type = sanitise_telemetry_ident(&frame.method, "_vendor_unknown_frame");
        let vendor_prefix =
            sanitise_telemetry_ident(&extract_vendor_prefix(&frame.method), "_vendor_unknown");

        let is_zcode_turn_summary = frame.method == "_zcode_turn_summary";
        let is_xai_prompt_complete = frame.method == "_x.ai/session/prompt_complete";
        let is_known_prefix = is_zcode_turn_summary
            || is_xai_prompt_complete
            || self
                .profile
                .known_vendor_prefixes
                .iter()
                .any(|p| frame.method.starts_with(p));

        let (bounded_payload, truncated) = redact_and_bound_bytes(
            &frame.raw_payload,
            MAX_PAYLOAD_REDACT_INPUT_BYTES,
            MAX_BOUNDED_PAYLOAD_BYTES,
        );

        match serde_json::from_str::<Value>(&frame.raw_payload) {
            Ok(parsed) if is_known_prefix => {
                let kind = classify_known_vendor_event_kind(&frame.method, &parsed);
                let mut event_payload = bounded_payload;
                let mut event_truncated = truncated;
                if is_xai_prompt_complete
                    && kind == AcpEventKind::TurnLimit
                    && let Ok(mut redacted_val) = serde_json::from_str::<Value>(&event_payload)
                    && let Some(reset_at) = extract_xai_reset_at(&redacted_val)
                    && is_valid_rfc3339(&reset_at)
                    && let Some(obj) = redacted_val.as_object_mut()
                {
                    obj.entry("resetAt".to_string())
                        .or_insert_with(|| Value::String(reset_at));
                    if let Ok(serialised) = serde_json::to_string(&redacted_val)
                        && serialised.len() <= MAX_BOUNDED_PAYLOAD_BYTES
                    {
                        event_payload = serialised;
                    } else {
                        event_truncated = true;
                    }
                }
                if let Some(turn) = &mut self.active_turn {
                    let frame_matches_active_turn = frame
                        .turn_id
                        .as_deref()
                        .is_some_and(|tid| tid == turn.turn_id);
                    if frame_matches_active_turn {
                        turn.turn_accepted = true;
                        if kind == AcpEventKind::TurnSummary
                            && let Some(summary_text) = extract_non_empty_summary_text(&parsed)
                        {
                            turn.emitted_output_bytes =
                                turn.emitted_output_bytes.saturating_add(summary_text.len());
                            turn.final_answer_delivered = true;
                        }
                    }
                }
                self.make_event(
                    kind,
                    frame.turn_id.clone(),
                    &frame.occurred_at,
                    Some(event_payload),
                    event_truncated,
                    None,
                    None,
                )
            }
            Ok(_) => {
                let telemetry = VendorTelemetryV1 {
                    vendor_prefix,
                    frame_type: safe_frame_type,
                    reason: "unrecognised vendor extension frame preserved as bounded telemetry"
                        .to_string(),
                    validation_error: None,
                    harness_name: self.profile.harness_name.clone(),
                    session_id: self.session_id.clone(),
                    byte_size,
                };
                self.make_event(
                    AcpEventKind::VendorExtensionUnrecognised,
                    frame.turn_id.clone(),
                    &frame.occurred_at,
                    Some(bounded_payload),
                    truncated,
                    None,
                    Some(telemetry),
                )
            }
            Err(parse_err) => {
                let (redacted_err, _) = redact_and_bound_chars(
                    &parse_err.to_string(),
                    4096,
                    MAX_VALIDATION_ERROR_CHARS,
                );
                let validation_error = if redacted_err.trim().is_empty() {
                    "malformed JSON payload".to_string()
                } else {
                    redacted_err
                };
                let telemetry = VendorTelemetryV1 {
                    vendor_prefix,
                    frame_type: safe_frame_type,
                    reason: "malformed vendor extension frame".to_string(),
                    validation_error: Some(validation_error),
                    harness_name: self.profile.harness_name.clone(),
                    session_id: self.session_id.clone(),
                    byte_size,
                };
                self.make_event(
                    AcpEventKind::VendorExtensionMalformed,
                    frame.turn_id.clone(),
                    &frame.occurred_at,
                    Some(bounded_payload),
                    truncated,
                    None,
                    Some(telemetry),
                )
            }
        }
    }

    /// Evaluates an `end_turn` notification (ADR 4.2.1 & 4.2.3).
    ///
    /// - Computes whether the turn actually produced assistant output (either
    ///   earlier streamed output or non-empty `summary_text`).
    /// - Only promotes `end_turn` via `AgentLogReader` to a retryable
    ///   `turn.failure` when the turn produced **zero assistant output**
    ///   (ADR 4.2.1). If the turn produced a complete answer after a recovered
    ///   429, the answer is preserved as `turn.summary`.
    /// - An empty `end_turn` with zero output and no recovery error NEVER
    ///   becomes a silent `turn.summary` (ADR 4.2.3): it is classified as
    ///   cancelled/steered, background-busy, or an explicit empty-turn failure.
    /// - Removes the completed prompt from `open_prompts` so later process
    ///   exits or keepalives do not treat the finished turn as still open.
    pub fn handle_end_turn(
        &mut self,
        turn_id: &str,
        summary_text: Option<&str>,
        occurred_at: &str,
        log_reader: &dyn AgentLogReader,
        now_ms: u64,
    ) -> AcpNormalisedEventV1 {
        self.last_activity_ms = now_ms;

        let summary_non_empty = summary_text.is_some_and(|t| !t.trim().is_empty());
        let turn_ctx = self.turn_context_for(turn_id);
        let prior_output_bytes = turn_ctx.map_or(0, |t| t.emitted_output_bytes);
        let is_cancelled = turn_ctx.is_some_and(|t| t.cancelled_or_steered);
        let has_assistant_output = summary_non_empty || prior_output_bytes > 0;

        // ADR 4.2.3a: user-cancelled or steered turns get no failure notice,
        // even if a late end_turn arrives after a new turn started or after
        // partial output had already streamed.
        if is_cancelled && !summary_non_empty {
            self.close_prompt_for_turn(turn_id);
            return self.make_event(
                AcpEventKind::TurnDiagnostic,
                Some(turn_id.to_string()),
                occurred_at,
                Some(
                    r#"{"reason":"turn ended with zero output after user cancellation or steering"}"#
                        .to_string(),
                ),
                false,
                None,
                None,
            );
        }

        // Complete the prompt in `open_prompts` on end_turn.
        if !has_assistant_output && self.profile.false_end_turn_requires_log_check {
            for entry in log_reader.recent_errors(&self.session_id, turn_id) {
                if let Some(status) = sanitise_http_status(entry.http_status)
                    && (status == 400 || status == 429 || status >= 500)
                {
                    self.close_prompt_for_turn(turn_id);
                    let failure = classify_http_failure(
                        status,
                        entry.is_quota_exhausted,
                        entry.reset_at,
                        &entry.message,
                        FailureStage::MidStream,
                        true,
                    );
                    return self.make_event(
                        AcpEventKind::TurnFailure,
                        Some(turn_id.to_string()),
                        occurred_at,
                        None,
                        false,
                        Some(failure),
                        None,
                    );
                }
            }
        }

        if !has_assistant_output {
            // ADR 4.2.3 & 4.2.3a: never turn a zero-output end_turn into silent
            // delivered success; cancelled/steered turns get no failure notice.
            let classification = self.classify_zero_output_turn_for(turn_id);
            self.close_prompt_for_turn(turn_id);
            if classification == ZeroOutputClassification::CancelledOrSteered {
                return self.make_event(
                    AcpEventKind::TurnDiagnostic,
                    Some(turn_id.to_string()),
                    occurred_at,
                    Some(
                        r#"{"reason":"turn ended with zero output after user cancellation or steering"}"#
                            .to_string(),
                    ),
                    false,
                    None,
                    None,
                );
            }
            let (origin, category, retryable, reason) = match classification {
                ZeroOutputClassification::BackgroundBusy => (
                    FailureOrigin::Agent,
                    FailureCategory::ProtocolError,
                    true,
                    "turn ended with zero output while harness background work was active",
                ),
                ZeroOutputClassification::UnknownEmpty
                | ZeroOutputClassification::CancelledOrSteered => (
                    FailureOrigin::Agent,
                    FailureCategory::ProtocolError,
                    false,
                    "turn ended with zero assistant output and no diagnostic error",
                ),
            };
            let failure = FailureEnvelopeV1::new(
                origin,
                FailureStage::MidStream,
                category,
                true,
                retryable,
                reason,
            );
            return self.make_event(
                AcpEventKind::TurnFailure,
                Some(turn_id.to_string()),
                occurred_at,
                None,
                false,
                Some(failure),
                None,
            );
        }

        let (payload, truncated) = match summary_text {
            Some(text) => {
                let (b, t) = redact_and_bound_bytes(
                    text,
                    MAX_PAYLOAD_REDACT_INPUT_BYTES,
                    MAX_BOUNDED_PAYLOAD_BYTES,
                );
                (Some(b), t)
            }
            None => (None, false),
        };
        if let Some(turn) = &mut self.active_turn
            && turn.turn_id == turn_id
        {
            if let Some(p) = &payload {
                turn.emitted_output_bytes = turn.emitted_output_bytes.saturating_add(p.len());
            }
            turn.final_answer_delivered = true;
            turn.turn_accepted = true;
        }
        self.close_prompt_for_turn(turn_id);
        self.make_event(
            AcpEventKind::TurnSummary,
            Some(turn_id.to_string()),
            occurred_at,
            payload,
            truncated,
            None,
            None,
        )
    }

    /// Promotes hidden diagnostic detail inside `error.data` behind a generic
    /// JSON-RPC `Internal error` (`-32603`) or maps `-32054` to
    /// `unknown_start_outcome` (`retryable: false`).
    pub fn promote_jsonrpc_error(
        &mut self,
        code: i64,
        message: &str,
        error_data: Option<&Value>,
        turn_id: Option<String>,
        occurred_at: &str,
    ) -> AcpNormalisedEventV1 {
        if let Some(tid) = turn_id.as_deref() {
            self.close_prompt_for_turn(tid);
        } else if let Some(active_tid) = self.active_turn.as_ref().map(|t| t.turn_id.clone()) {
            self.close_prompt_for_turn(&active_tid);
        }
        let target_cancelled = turn_id
            .as_deref()
            .and_then(|tid| self.turn_context_for(tid))
            .or(self.active_turn.as_ref())
            .is_some_and(|t| t.cancelled_or_steered);
        if code == -32800 && target_cancelled {
            return self.make_event(
                AcpEventKind::TurnDiagnostic,
                turn_id,
                occurred_at,
                Some(
                    r#"{"reason":"request cancelled after user cancellation or steering"}"#
                        .to_string(),
                ),
                false,
                None,
                None,
            );
        }
        if code == -32054 {
            let failure = FailureEnvelopeV1::new(
                FailureOrigin::Protocol,
                FailureStage::PromptDispatch,
                FailureCategory::UnknownStartOutcome,
                false,
                false,
                "prompt dispatch outcome unknown (-32054); automatic resend forbidden",
            );
            return self.make_event(
                AcpEventKind::TurnFailure,
                turn_id,
                occurred_at,
                None,
                false,
                Some(failure),
                None,
            );
        }

        let detail = error_data.and_then(|d| {
            d.get("detail")
                .or_else(|| d.get("message"))
                .or_else(|| d.get("reason"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| d.as_str().map(ToString::to_string))
        });

        let http_status = sanitise_http_status(
            error_data
                .and_then(|d| d.get("httpStatus").or_else(|| d.get("status")))
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok()),
        );

        let raw_reset_at = error_data
            .and_then(|d| d.get("resetAt"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let explicit_quota_flag = error_data
            .and_then(|d| d.get("quotaExhausted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let raw_reason = match detail.as_deref() {
            Some(hidden) if !hidden.trim().is_empty() => hidden,
            _ => message,
        };
        let promoted_reason = sanitise_reason(raw_reason, "unspecified JSON-RPC failure");
        let reason_lower = promoted_reason.to_ascii_lowercase();

        let failure = if let Some(status) = http_status {
            classify_http_failure(
                status,
                explicit_quota_flag,
                raw_reset_at,
                &promoted_reason,
                FailureStage::MidStream,
                true,
            )
        } else if is_quota_exhausted_message(&reason_lower, explicit_quota_flag) {
            let (reset_at, unparseable_reset) = sanitise_reset_at(raw_reset_at);
            let final_reason = append_reset_note(&promoted_reason, unparseable_reset.as_deref());
            let mut env = FailureEnvelopeV1::new(
                FailureOrigin::Provider,
                FailureStage::MidStream,
                FailureCategory::QuotaExhausted,
                true,
                false,
                final_reason,
            );
            env.reset_at = reset_at;
            env
        } else if has_http_429_marker(&reason_lower) || is_rate_limit_message(&reason_lower) {
            let (reset_at, unparseable_reset) = sanitise_reset_at(raw_reset_at);
            let final_reason = append_reset_note(&promoted_reason, unparseable_reset.as_deref());
            let mut env = FailureEnvelopeV1::new(
                FailureOrigin::Provider,
                FailureStage::MidStream,
                FailureCategory::RateLimit,
                true,
                true,
                final_reason,
            );
            env.http_status = has_http_429_marker(&reason_lower).then_some(429);
            env.reset_at = reset_at;
            env
        } else if reason_lower.contains("sqlite_busy")
            || reason_lower.contains("database is locked")
        {
            FailureEnvelopeV1::new(
                FailureOrigin::Runtime,
                FailureStage::MidStream,
                FailureCategory::SqliteBusy,
                true,
                true,
                promoted_reason,
            )
        } else {
            FailureEnvelopeV1::new(
                FailureOrigin::Protocol,
                FailureStage::MidStream,
                FailureCategory::ProtocolError,
                true,
                false,
                promoted_reason,
            )
        };

        self.make_event(
            AcpEventKind::TurnFailure,
            turn_id,
            occurred_at,
            None,
            false,
            Some(failure),
            None,
        )
    }

    fn turn_context_for(&self, turn_id: &str) -> Option<&TurnContext> {
        self.active_turn
            .as_ref()
            .filter(|t| t.turn_id == turn_id)
            .or_else(|| self.turns.get(turn_id))
    }

    /// Classifies a specific turn ID that ended with zero assistant output.
    pub fn classify_zero_output_turn_for(&self, turn_id: &str) -> ZeroOutputClassification {
        let Some(turn) = self.turn_context_for(turn_id) else {
            return ZeroOutputClassification::UnknownEmpty;
        };
        if turn.cancelled_or_steered {
            ZeroOutputClassification::CancelledOrSteered
        } else if turn.background_active && self.profile.can_start_own_turns {
            ZeroOutputClassification::BackgroundBusy
        } else {
            ZeroOutputClassification::UnknownEmpty
        }
    }

    /// Classifies a turn that ended with zero assistant output.
    pub fn classify_zero_output_turn(&self) -> ZeroOutputClassification {
        let Some(turn) = &self.active_turn else {
            return ZeroOutputClassification::UnknownEmpty;
        };
        if turn.cancelled_or_steered {
            ZeroOutputClassification::CancelledOrSteered
        } else if turn.background_active && self.profile.can_start_own_turns {
            ZeroOutputClassification::BackgroundBusy
        } else {
            ZeroOutputClassification::UnknownEmpty
        }
    }

    /// Marks the active turn as cancelled or steered by the user and closes
    /// its open prompt so keepalives stop and later process exits do not emit
    /// a duplicate failure for the cancelled/steered turn (ADR 4.2.8).
    pub fn mark_cancelled_or_steered(&mut self) {
        let tid = self.active_turn.as_ref().map(|t| t.turn_id.clone());
        if let Some(turn) = &mut self.active_turn {
            turn.cancelled_or_steered = true;
        }
        self.sync_active_turn_to_map();
        if let Some(tid) = tid {
            self.close_prompt_for_turn(&tid);
        }
    }

    /// Marks the active turn as running background work.
    pub fn mark_background_active(&mut self, active: bool) {
        if let Some(turn) = &mut self.active_turn {
            turn.background_active = active;
        }
    }

    /// Begins a `session/load` or `session/resume` attempt with fencing.
    /// Rejects synthetic `pending:*` session IDs locally.
    pub fn begin_session_resume(&mut self, session_id: &str, now_ms: u64) -> ResumeOutcome {
        if session_id.starts_with("pending:") {
            let failure = FailureEnvelopeV1::new(
                FailureOrigin::Protocol,
                FailureStage::SessionResume,
                FailureCategory::ProtocolError,
                false,
                false,
                "pending_session_id: cannot resume synthetic pending:* session identifier",
            );
            return ResumeOutcome::RejectedPendingSessionId(failure);
        }
        let attempt_id = self.next_resume_attempt;
        self.next_resume_attempt = self.next_resume_attempt.saturating_add(1);
        self.active_resume = Some(ResumeAttempt {
            attempt_id,
            session_id: session_id.to_string(),
            started_at_ms: now_ms,
            timed_out: false,
        });
        ResumeOutcome::Accepted { attempt_id }
    }

    /// Checks whether the active `session/load` or `session/resume` attempt
    /// has exceeded the profile's timeout (45s default) and synthesises a
    /// `session_resume` failure if so.
    pub fn check_resume_timeout(&mut self, now_ms: u64) -> Option<ResumeOutcome> {
        let timeout_ms = self
            .profile
            .session_resume_timeout_secs
            .saturating_mul(1000);
        let attempt = self.active_resume.as_mut()?;
        if !attempt.timed_out && now_ms.saturating_sub(attempt.started_at_ms) >= timeout_ms {
            attempt.timed_out = true;
            let failure = FailureEnvelopeV1::new(
                FailureOrigin::Transport,
                FailureStage::SessionResume,
                FailureCategory::ProtocolError,
                false,
                true,
                sanitise_reason(
                    &format!(
                        "session/resume timed out after {}s for session '{}'",
                        self.profile.session_resume_timeout_secs, attempt.session_id
                    ),
                    "session/resume timed out",
                ),
            );
            return Some(ResumeOutcome::TimedOut(failure));
        }
        None
    }

    /// Handles a reply for `attempt_id` at `now_ms`, directly enforcing the
    /// resume timeout even if [`Self::check_resume_timeout`] was not polled
    /// first. Returns `TimedOut(failure)` once if the timeout elapsed before
    /// `check_resume_timeout` was polled, and `DroppedLateReply` for subsequent
    /// or superseded replies.
    pub fn handle_resume_reply(&mut self, attempt_id: u64, now_ms: u64) -> ResumeOutcome {
        let timeout_ms = self
            .profile
            .session_resume_timeout_secs
            .saturating_mul(1000);
        match &mut self.active_resume {
            Some(attempt) if attempt.attempt_id == attempt_id => {
                if attempt.timed_out {
                    return ResumeOutcome::DroppedLateReply { attempt_id };
                }
                if now_ms.saturating_sub(attempt.started_at_ms) >= timeout_ms {
                    attempt.timed_out = true;
                    let failure = FailureEnvelopeV1::new(
                        FailureOrigin::Transport,
                        FailureStage::SessionResume,
                        FailureCategory::ProtocolError,
                        false,
                        true,
                        sanitise_reason(
                            &format!(
                                "session/resume timed out after {}s for session '{}'",
                                self.profile.session_resume_timeout_secs, attempt.session_id
                            ),
                            "session/resume timed out",
                        ),
                    );
                    return ResumeOutcome::TimedOut(failure);
                }
                self.active_resume = None;
                ResumeOutcome::Accepted { attempt_id }
            }
            _ => ResumeOutcome::DroppedLateReply { attempt_id },
        }
    }

    /// Handles a mid-stream HTTP 400 `INVALID_ARGUMENT` error (ADR 4.2.7).
    ///
    /// Suppresses the poison chunk and requests a single `continue` retry ONLY
    /// when ALL of the following hold:
    /// 1. The harness quirk profile supports mid-stream 400 continue recovery.
    /// 2. The active turn has NOT been cancelled/steered by the user.
    /// 3. The active turn already produced real output or completed tool calls.
    /// 4. Recovery has not already been attempted in this turn.
    /// 5. The error reason is NOT a terminal 400 class (such as context length
    ///    exceeded, content policy, authentication, billing, or malformed schema)
    ///    and matches a known transient mid-stream 400 pattern.
    pub fn handle_invalid_argument_400(&mut self, reason: &str) -> InvalidArgumentAction {
        let safe_reason = sanitise_reason(reason, "provider returned HTTP 400 INVALID_ARGUMENT");
        if self.profile.supports_mid_stream_invalid_argument_continue
            && is_recoverable_mid_stream_400(&safe_reason)
            && let Some(turn) = &mut self.active_turn
            && !turn.cancelled_or_steered
        {
            let has_real_progress =
                turn.emitted_output_bytes > 0 || !turn.completed_tool_calls.is_empty();
            if has_real_progress && !turn.mid_stream_continue_attempted {
                turn.mid_stream_continue_attempted = true;
                return InvalidArgumentAction::SuppressPoisonAndContinue;
            }
        }

        let turn_accepted = self.active_turn.as_ref().is_some_and(|t| {
            t.turn_accepted || t.emitted_output_bytes > 0 || !t.completed_tool_calls.is_empty()
        });
        let stage = if turn_accepted {
            FailureStage::MidStream
        } else {
            FailureStage::PromptDispatch
        };
        let active_tid = self.active_turn.as_ref().map(|t| t.turn_id.clone());
        if let Some(tid) = active_tid {
            self.close_prompt_for_turn(&tid);
        }
        let mut failure = FailureEnvelopeV1::new(
            FailureOrigin::Provider,
            stage,
            FailureCategory::ProtocolError,
            turn_accepted,
            false,
            safe_reason,
        );
        failure.http_status = Some(400);
        InvalidArgumentAction::SurfaceFailure(failure)
    }

    /// Emits a `session.keepalive` event if at least `keepalive_interval_secs`
    /// (default 30s) have elapsed since the last activity while at least one
    /// prompt is still open. Stops emitting keepalives after `end_turn`.
    pub fn poll_keepalive(
        &mut self,
        now_ms: u64,
        occurred_at: &str,
    ) -> Option<AcpNormalisedEventV1> {
        if self.open_prompts.is_empty() {
            return None;
        }
        let interval_ms = self.profile.keepalive_interval_secs.saturating_mul(1000);
        if self.active_turn.is_some() && now_ms.saturating_sub(self.last_activity_ms) >= interval_ms
        {
            self.last_activity_ms = now_ms;
            let turn_id = self.active_turn.as_ref().map(|t| t.turn_id.clone());
            return Some(self.make_event(
                AcpEventKind::SessionKeepalive,
                turn_id,
                occurred_at,
                None,
                false,
                None,
                None,
            ));
        }
        None
    }

    /// Records a transport failure occurring after the final answer was already
    /// delivered as `stage: "post_output"` without erasing turn success.
    pub fn record_late_transport_failure(
        &mut self,
        reason: &str,
        occurred_at: &str,
    ) -> AcpNormalisedEventV1 {
        let delivered = self
            .active_turn
            .as_ref()
            .is_some_and(|t| t.final_answer_delivered);
        let turn_accepted = self.active_turn.as_ref().is_some_and(|t| {
            t.turn_accepted
                || t.final_answer_delivered
                || t.emitted_output_bytes > 0
                || !t.completed_tool_calls.is_empty()
        });
        let stage = if delivered {
            FailureStage::PostOutput
        } else {
            FailureStage::MidStream
        };
        let failure = FailureEnvelopeV1::new(
            FailureOrigin::Transport,
            stage,
            FailureCategory::ProcessExit,
            turn_accepted,
            false,
            sanitise_reason(reason, "late transport failure"),
        );
        let turn_id = self.active_turn.as_ref().map(|t| t.turn_id.clone());
        if let Some(tid) = turn_id.as_deref() {
            self.close_prompt_for_turn(tid);
        }
        self.make_event(
            AcpEventKind::TurnFailure,
            turn_id,
            occurred_at,
            None,
            false,
            Some(failure),
            None,
        )
    }

    /// Answers every currently open prompt exactly once when the harness
    /// process exits, preventing duplicate or missing terminal prompt responses.
    ///
    /// Completed prompts removed on `end_turn` are NOT emitted as mid-stream
    /// failures.
    pub fn on_process_end(
        &mut self,
        exit_code: Option<i32>,
        signal: Option<&str>,
        stderr: Option<&str>,
    ) -> Vec<PromptOutcome> {
        let delivered = self
            .active_turn
            .as_ref()
            .is_some_and(|t| t.final_answer_delivered);
        let turn_accepted = self.active_turn.as_ref().is_some_and(|t| {
            t.turn_accepted
                || t.final_answer_delivered
                || t.emitted_output_bytes > 0
                || !t.completed_tool_calls.is_empty()
        });
        let base_failure = classify_process_exit_with_acceptance(
            exit_code,
            signal,
            stderr,
            delivered,
            turn_accepted,
        );
        let mut outcomes = Vec::new();
        let open: Vec<String> = self.open_prompts.iter().cloned().collect();
        for prompt_id in open {
            if self.answered_prompts.insert(prompt_id.clone()) {
                outcomes.push(PromptOutcome {
                    prompt_id,
                    failure: base_failure.clone(),
                });
            }
        }
        self.open_prompts.clear();
        self.turn_prompts.clear();
        outcomes
    }
}

fn append_reset_note(reason: &str, unparseable_reset: Option<&str>) -> String {
    match unparseable_reset {
        Some(note) => {
            let combined = format!("{reason} (reset: {note})");
            let (bounded, _) = truncate_utf8_chars(&combined, MAX_REASON_CHARS);
            bounded
        }
        None => reason.to_string(),
    }
}

fn has_ascii_word(haystack: &str, word: &[u8]) -> bool {
    let bytes = haystack.as_bytes();
    if word.is_empty() || bytes.len() < word.len() {
        return false;
    }
    let mut i = 0;
    while i + word.len() <= bytes.len() {
        if &bytes[i..i + word.len()] == word {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok =
                i + word.len() == bytes.len() || !bytes[i + word.len()].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_rate_limit_message(lower: &str) -> bool {
    const RATE_LIMIT_TOKENS: &[&str] = &[
        "requests per minute",
        "tokens per minute",
        "requests per second",
        "rate limit",
        "rate_limit",
        "ratelimit",
        "too many requests",
        "throttl",
    ];
    RATE_LIMIT_TOKENS.iter().any(|tok| lower.contains(tok))
        || has_ascii_word(lower, b"rpm")
        || has_ascii_word(lower, b"tpm")
}

/// Checks whether `lower` mentions HTTP status 429 in an HTTP/status/error/
/// rate-limit context, avoiding false positives on source locations such as
/// `panic at src/main.rs:429:12`.
fn has_http_429_marker(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = b"429";
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("429") {
        let i = pos + rel;
        let end = i + needle.len();
        pos = end;

        // Require non-alphanumeric boundaries around `429`.
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        let next = bytes.get(end).copied();
        if prev.is_some_and(|b| b.is_ascii_alphanumeric())
            || next.is_some_and(|b| b.is_ascii_alphanumeric())
        {
            continue;
        }
        // Reject file:line:col locations like `:429:12` or `line 429` unless preceded by status context.
        let before = lower[..i].trim_end_matches(|c: char| {
            c.is_ascii_whitespace() || c == ':' || c == '=' || c == '"' || c == '\''
        });
        let after = lower[end..].trim_start();

        let has_context_before = [
            "http",
            "status",
            "status_code",
            "statuscode",
            "code",
            "error",
            "err",
            "response",
            "resp",
            "returned",
            "got",
            "received",
            "with",
        ]
        .iter()
        .any(|kw| {
            before.ends_with(kw)
                && match before.len().checked_sub(kw.len()) {
                    Some(0) => true,
                    Some(kw_start) => before
                        .as_bytes()
                        .get(kw_start - 1)
                        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_'),
                    None => false,
                }
        }) || ["http/1.1", "http/1.0", "http/2", "http/2.0"].iter().any(
            |kw| {
                before.ends_with(kw)
                    && match before.len().checked_sub(kw.len()) {
                        Some(0) => true,
                        Some(kw_start) => before
                            .as_bytes()
                            .get(kw_start - 1)
                            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_'),
                        None => false,
                    }
            },
        );

        let has_context_after = after.starts_with("too many requests")
            || after.starts_with("rate limit")
            || after.starts_with("rate_limit")
            || after.starts_with("resource_exhausted");

        let is_parenthesized = prev == Some(b'(') && next == Some(b')');

        if has_context_before || has_context_after || is_parenthesized {
            return true;
        }
    }
    false
}

fn has_hard_quota_exhaustion(lower: &str) -> bool {
    const HARD_QUOTA_TOKENS: &[&str] = &[
        "quota exhausted",
        "quota_exhausted",
        "insufficient_quota",
        "weekly usage exhausted",
        "billing quota",
        "billing hard limit",
        "monthly quota",
        "daily quota",
        "usage cap",
        "out of credits",
        "credits exhausted",
        "credit balance is too low",
        "hard limit reached",
    ];
    HARD_QUOTA_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn has_short_retry_delay(lower: &str) -> bool {
    for phrase in ["retry in ", "try again in "] {
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(phrase) {
            let after_phrase = &lower[pos + rel + phrase.len()..];
            pos += rel + phrase.len();
            let bytes = after_phrase.as_bytes();
            let mut idx = 0;
            let num_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start {
                continue;
            }
            if bytes.get(idx) == Some(&b'.') {
                idx += 1;
                let frac_start = idx;
                while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                    idx += 1;
                }
                if idx == frac_start {
                    continue;
                }
            }
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let unit_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
                idx += 1;
            }
            let unit = &after_phrase[unit_start..idx];
            if matches!(
                unit,
                "ms" | "s"
                    | "sec"
                    | "secs"
                    | "second"
                    | "seconds"
                    | "m"
                    | "min"
                    | "mins"
                    | "minute"
                    | "minutes"
            ) {
                return true;
            }
        }
    }
    false
}

fn is_short_window_rate_limit(lower: &str) -> bool {
    const SHORT_WINDOW_TOKENS: &[&str] = &[
        "requests per minute",
        "tokens per minute",
        "requests per second",
        "tokens per second",
        "per-minute",
    ];
    SHORT_WINDOW_TOKENS.iter().any(|tok| lower.contains(tok))
        || has_ascii_word(lower, b"rpm")
        || has_ascii_word(lower, b"tpm")
        || has_short_retry_delay(lower)
}

fn is_quota_exhausted_message(lower: &str, explicit_flag: bool) -> bool {
    // Explicit structured quota flag takes highest precedence over text heuristics.
    if explicit_flag {
        return true;
    }
    // Explicit hard quota exhaustion markers (insufficient_quota, monthly/daily
    // quota, out of credits, billing hard limit, etc.) are never overridden by
    // short-window or retry-in phrasing.
    if has_hard_quota_exhaustion(lower) {
        return true;
    }
    // Short-window wording ("15 requests per minute. Please retry in 23s")
    // is a retryable rate limit even when the provider appends generic billing
    // boilerplate such as "check your plan and billing details".
    if is_short_window_rate_limit(lower) {
        return false;
    }
    lower.contains("check your plan and billing details")
        || lower.contains("exceeded your current quota")
}

fn is_recoverable_mid_stream_400(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    const TERMINAL_PATTERNS: &[&str] = &[
        "input token count",
        "exceeds the maximum",
        "prompt is too long",
        "context length",
        "context_length",
        "maximum context",
        "token limit",
        "too many tokens",
        "content_policy",
        "content policy",
        "safety",
        "moderation",
        "authentication",
        "unauthorized",
        "unauthenticated",
        "permission_denied",
        "permission denied",
        "permission",
        "billing",
        "insufficient_quota",
        "quota",
        "api key not valid",
        "invalid_api_key",
        "invalid api key",
        "invalid_request_error",
        "model_not_found",
        "model not found",
        "unsupported model",
    ];
    if TERMINAL_PATTERNS.iter().any(|p| lower.contains(p)) {
        return false;
    }

    const TRANSIENT_PATTERNS: &[&str] = &[
        "transient stream poison",
        "transient stream chunk",
        "malformed tool result",
        "incomplete stream chunk",
        "poison chunk",
        "thought_signature",
        "thought signature",
        "malformed chunk",
    ];
    TRANSIENT_PATTERNS.iter().any(|p| lower.contains(p))
}

fn has_sqlite_busy_stderr_marker(lower: &str) -> bool {
    lower.contains("sqlite_busy") || lower.contains("database is locked")
}

fn has_oom_stderr_marker(lower: &str) -> bool {
    if lower.contains("out of memory")
        || lower.contains("oom-kill")
        || lower.contains("oom_kill")
        || lower.contains("oomkilled")
    {
        return true;
    }
    has_ascii_word(lower, b"oom")
}

fn extract_non_empty_summary_text(val: &Value) -> Option<&str> {
    let obj = val.as_object()?;
    for key in ["summary", "text", "content", "message"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn extract_xai_stop_reason(val: &Value) -> Option<&str> {
    let obj = val.as_object()?;
    obj.get("stopReason")
        .or_else(|| obj.get("stop_reason"))
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("update").and_then(|u| {
                u.get("stopReason")
                    .or_else(|| u.get("stop_reason"))
                    .and_then(Value::as_str)
            })
        })
}

fn has_exhausted_limit_signal(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if let Some(stop) = extract_xai_stop_reason(val)
        && matches!(stop, "rate_limit" | "quota_exceeded" | "usage_limit")
    {
        return true;
    }
    if let Some(limit) = obj.get("limit")
        && let Some(limit_obj) = limit.as_object()
        && limit_obj.get("remaining").and_then(Value::as_u64) == Some(0)
    {
        return true;
    }
    obj.get("remaining").and_then(Value::as_u64) == Some(0)
}

fn has_usage_metadata(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.contains_key("usage")
        || obj.contains_key("tokens")
        || obj.contains_key("inputTokens")
        || obj.contains_key("outputTokens")
        || obj.contains_key("input_tokens")
        || obj.contains_key("output_tokens")
}

/// Extracts an RFC 3339 reset timestamp from a Grok
/// `_x.ai/session/prompt_complete` `agentResult` string (e.g.
/// `"You've hit your usage limit. Resets at 2027-01-01T12:00:00Z."`).
///
/// Only valid RFC 3339 timestamps are returned so secrets or malformed text
/// following `"Resets at "` can never be emitted as `resetAt`.
pub fn extract_xai_reset_at(payload: &Value) -> Option<String> {
    let result = payload
        .get("agentResult")
        .or_else(|| payload.get("update").and_then(|u| u.get("agent_result")))
        .and_then(Value::as_str)?;
    let lower = result.to_ascii_lowercase();
    let idx = lower.find("resets at ")?;
    let after = result[idx + "resets at ".len()..].trim_start();
    let end = after
        .find(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .unwrap_or(after.len());
    let candidate = after[..end].trim_end_matches('.');
    if is_valid_rfc3339(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn classify_known_vendor_event_kind(method: &str, payload: &Value) -> AcpEventKind {
    if method == "_x.ai/session/prompt_complete" {
        if has_exhausted_limit_signal(payload) {
            return AcpEventKind::TurnLimit;
        }
        if has_usage_metadata(payload) {
            return AcpEventKind::ModelUsage;
        }
        return AcpEventKind::TurnSummary;
    }
    if method == "_zcode_turn_summary" || method.ends_with("_turn_summary") {
        return AcpEventKind::TurnSummary;
    }
    if method.ends_with("_turn_progress")
        || method.ends_with("_progress")
        || method.ends_with("/progress")
    {
        return AcpEventKind::TurnProgress;
    }
    if method.ends_with("_model_usage") || method.ends_with("_usage") || method.ends_with("/usage")
    {
        return AcpEventKind::ModelUsage;
    }
    if method.ends_with("_turn_limit") || method.ends_with("_limit") || method.ends_with("/limit") {
        return AcpEventKind::TurnLimit;
    }
    AcpEventKind::TurnDiagnostic
}

/// Classifies an HTTP status error into `rate_limit`, `quota_exhausted`, or
/// `protocol_error`.
pub fn classify_http_failure(
    http_status: u16,
    is_quota_exhausted: bool,
    reset_at: Option<String>,
    reason: &str,
    stage: FailureStage,
    turn_accepted: bool,
) -> FailureEnvelopeV1 {
    let safe_status = sanitise_http_status(Some(http_status));
    let base_reason = sanitise_reason(reason, "upstream HTTP error");
    let lower = base_reason.to_ascii_lowercase();
    let (valid_reset_at, unparseable_reset) = sanitise_reset_at(reset_at);
    let final_reason = append_reset_note(&base_reason, unparseable_reset.as_deref());

    let can_classify_rate_limit_from_text = !matches!(safe_status, Some(400 | 401));
    let (category, retryable) = if is_quota_exhausted_message(&lower, is_quota_exhausted) {
        (FailureCategory::QuotaExhausted, false)
    } else if safe_status == Some(429)
        || (can_classify_rate_limit_from_text && is_rate_limit_message(&lower))
    {
        (FailureCategory::RateLimit, true)
    } else if safe_status.is_some_and(|s| s >= 500) {
        (FailureCategory::ProtocolError, true)
    } else {
        (FailureCategory::ProtocolError, false)
    };
    let mut env = FailureEnvelopeV1::new(
        FailureOrigin::Provider,
        stage,
        category,
        turn_accepted,
        retryable,
        final_reason,
    );
    env.http_status = safe_status;
    env.reset_at = valid_reset_at;
    env
}

/// Classifies a process exit code and optional OS signal into a canonical
/// [`FailureEnvelopeV1`]:
/// - Exit 64 pre-start (when turn was NOT yet accepted) -> `origin: launcher`,
///   `stage: pre_start`, `category: launch_failure`, `turnAccepted: false`
/// - SIGKILL / exit 137 / exact OOM stderr markers -> `origin: host`, `category: oom_kill`
/// - SQLite busy stderr -> `origin: runtime`, `category: sqlite_busy`
/// - Delivered final answer -> `stage: post_output`
pub fn classify_process_exit(
    exit_code: Option<i32>,
    signal: Option<&str>,
    stderr: Option<&str>,
    final_answer_delivered: bool,
) -> FailureEnvelopeV1 {
    classify_process_exit_with_acceptance(
        exit_code,
        signal,
        stderr,
        final_answer_delivered,
        final_answer_delivered,
    )
}

/// Like [`classify_process_exit`], with explicit `turn_accepted` state so an
/// exit 64 after a turn has already started/produced tool calls reports
/// `stage: mid_stream` and `turnAccepted: true` rather than `pre_start`.
pub fn classify_process_exit_with_acceptance(
    exit_code: Option<i32>,
    signal: Option<&str>,
    stderr: Option<&str>,
    final_answer_delivered: bool,
    turn_accepted: bool,
) -> FailureEnvelopeV1 {
    // Classify failure markers against the full raw stderr BEFORE truncation
    // so a >64 KiB single line ending in `SQLITE_BUSY: database is locked` or
    // `OOMKilled` is still classified accurately even when the severed line is
    // omitted from `bounded_stderr`.
    let raw_stderr_lower = stderr.map(str::to_ascii_lowercase).unwrap_or_default();
    let saw_oom = has_oom_stderr_marker(&raw_stderr_lower);
    let saw_sqlite_busy = has_sqlite_busy_stderr_marker(&raw_stderr_lower);
    let bounded_stderr = sanitise_stderr(stderr);
    classify_process_exit_inner(
        exit_code,
        signal,
        bounded_stderr,
        saw_oom,
        saw_sqlite_busy,
        final_answer_delivered,
        turn_accepted,
    )
}

/// Classifies a process exit using a [`StdioEofDrain`] produced by
/// [`StdioFrameReader::finish_eof`], honoring `saw_oom_marker` and
/// `saw_sqlite_busy_marker` even when the offending line exceeded the bounded
/// stderr buffer and was dropped from `drain.bounded_stderr`.
pub fn classify_process_exit_from_eof_drain(
    exit_code: Option<i32>,
    signal: Option<&str>,
    drain: &StdioEofDrain,
    final_answer_delivered: bool,
    turn_accepted: bool,
) -> FailureEnvelopeV1 {
    let bounded_lower = drain
        .bounded_stderr
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let saw_oom = drain.saw_oom_marker || has_oom_stderr_marker(&bounded_lower);
    let saw_sqlite_busy =
        drain.saw_sqlite_busy_marker || has_sqlite_busy_stderr_marker(&bounded_lower);
    classify_process_exit_inner(
        exit_code,
        signal,
        drain.bounded_stderr.clone(),
        saw_oom,
        saw_sqlite_busy,
        final_answer_delivered,
        turn_accepted,
    )
}

fn classify_process_exit_inner(
    exit_code: Option<i32>,
    signal: Option<&str>,
    bounded_stderr: Option<String>,
    saw_oom: bool,
    saw_sqlite_busy: bool,
    final_answer_delivered: bool,
    turn_accepted: bool,
) -> FailureEnvelopeV1 {
    let safe_signal = signal.and_then(|s| {
        let (redacted, _) = redact_and_bound_chars(s, 1024, 64);
        if redacted.trim().is_empty() {
            None
        } else {
            Some(redacted)
        }
    });

    if exit_code == Some(64) && !final_answer_delivered && !turn_accepted {
        let mut env = FailureEnvelopeV1::new(
            FailureOrigin::Launcher,
            FailureStage::PreStart,
            FailureCategory::LaunchFailure,
            false,
            false,
            "launcher exited with code 64 (usage or pre-start invocation failure)",
        );
        env.exit_code = Some(64);
        env.bounded_stderr = bounded_stderr;
        return env;
    }

    let effective_turn_accepted = final_answer_delivered || turn_accepted;
    let stage = if final_answer_delivered {
        FailureStage::PostOutput
    } else {
        FailureStage::MidStream
    };

    if safe_signal.as_deref() == Some("SIGKILL") || exit_code == Some(137) || saw_oom {
        let mut env = FailureEnvelopeV1::new(
            FailureOrigin::Host,
            stage,
            FailureCategory::OomKill,
            effective_turn_accepted,
            false,
            "process terminated due to out-of-memory (SIGKILL / exit 137)",
        );
        env.exit_code = exit_code;
        env.signal = safe_signal;
        env.bounded_stderr = bounded_stderr;
        return env;
    }

    if saw_sqlite_busy {
        let mut env = FailureEnvelopeV1::new(
            FailureOrigin::Runtime,
            stage,
            FailureCategory::SqliteBusy,
            effective_turn_accepted,
            true,
            "runtime sqlite store reported SQLITE_BUSY",
        );
        env.exit_code = exit_code;
        env.signal = safe_signal;
        env.bounded_stderr = bounded_stderr;
        return env;
    }

    let reason = sanitise_reason(
        &format!("harness process ended unexpectedly (exit={exit_code:?}, signal={safe_signal:?})"),
        "harness process ended unexpectedly",
    );
    let mut env = FailureEnvelopeV1::new(
        FailureOrigin::Runtime,
        stage,
        FailureCategory::ProcessExit,
        effective_turn_accepted,
        false,
        reason,
    );
    env.exit_code = exit_code;
    env.signal = safe_signal;
    env.bounded_stderr = bounded_stderr;
    env
}

/// Classifies a shell/tool exit code (e.g. exit 1) as `origin: tool`,
/// `category: tool_error`, never misattributed to launcher or runtime.
pub fn classify_tool_exit(exit_code: i32, stderr: Option<&str>) -> FailureEnvelopeV1 {
    let mut env = FailureEnvelopeV1::new(
        FailureOrigin::Tool,
        FailureStage::MidStream,
        FailureCategory::ToolError,
        true,
        false,
        format!("tool command exited with code {exit_code}"),
    );
    env.exit_code = Some(exit_code);
    env.bounded_stderr = sanitise_stderr(stderr);
    env
}

fn extract_vendor_prefix(method: &str) -> String {
    if let Some(rest) = method.strip_prefix("_vendor_")
        && let Some((vendor, _)) = rest.split_once('_')
        && !vendor.is_empty()
    {
        return format!("_vendor_{vendor}");
    }
    if let Some((prefix, _)) = method.split_once('/')
        && !prefix.is_empty()
    {
        return prefix.to_string();
    }
    "_vendor_unknown".to_string()
}

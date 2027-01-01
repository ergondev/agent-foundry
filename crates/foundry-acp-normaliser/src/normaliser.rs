use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::profiles::AgentQuirkProfile;
use crate::types::{
    ACP_NORMALISED_EVENT_SCHEMA_VERSION, AcpEventKind, AcpNormalisedEventV1, FailureCategory,
    FailureEnvelopeV1, FailureOrigin, FailureStage, MAX_BOUNDED_PAYLOAD_BYTES,
    MAX_BOUNDED_STDERR_CHARS, RecoveryLifecycleState, VendorTelemetryV1,
};
use crate::validate::{redact_secrets, truncate_utf8_bytes};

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
    pub emitted_output_bytes: usize,
    pub completed_tool_calls: BTreeSet<String>,
    pub cancelled_or_steered: bool,
    pub background_active: bool,
    pub final_answer_delivered: bool,
    pub mid_stream_continue_attempted: bool,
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
/// with deterministic internal request ID remapping.
#[derive(Debug, Clone)]
pub struct BusyBackoffState {
    max_retries: u32,
    base_delay_ms: u64,
    attempts: u32,
    remapped_ids: BTreeMap<String, String>,
}

impl BusyBackoffState {
    pub fn new(max_retries: u32, base_delay_ms: u64) -> Self {
        Self {
            max_retries,
            base_delay_ms: base_delay_ms.max(100),
            attempts: 0,
            remapped_ids: BTreeMap::new(),
        }
    }

    /// Records a `turn.agent_busy` response for `original_request_id` and
    /// returns either a bounded backoff retry with a remapped internal request
    /// ID or a cancel-then-terminate escalation.
    pub fn on_agent_busy(&mut self, original_request_id: &str) -> EscalationAction {
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts > self.max_retries {
            return EscalationAction::CancelThenTerminate {
                reason: format!(
                    "turn.agent_busy exceeded bounded retry limit ({})",
                    self.max_retries
                ),
            };
        }
        let remapped = format!("{original_request_id}__retry_{}", self.attempts);
        self.remapped_ids
            .insert(remapped.clone(), original_request_id.to_string());
        let shift = (self.attempts - 1).min(6);
        let delay_ms = self.base_delay_ms.saturating_mul(1u64 << shift).min(30_000);
        EscalationAction::RetryAfterMs {
            remapped_request_id: remapped,
            delay_ms,
            attempt: self.attempts,
        }
    }

    /// Maps an internal remapped request ID back to the caller's original ID.
    pub fn resolve_original_id<'a>(&'a self, internal_id: &'a str) -> &'a str {
        self.remapped_ids
            .get(internal_id)
            .map(String::as_str)
            .unwrap_or(internal_id)
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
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
    /// the turn already produced real output or completed tool calls.
    SuppressPoisonAndContinue,
    /// Surface an honest `turn.failure` (either pre-model 400 with no prior
    /// output/tools, unsupported profile, or retry already exhausted).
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
    /// another owner already holds ownership for this failure class.
    pub fn claim_owner(
        &mut self,
        category: FailureCategory,
        owner: impl Into<String>,
    ) -> Result<(), String> {
        let owner = owner.into();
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

    /// Returns the current recovery lifecycle state for `category`.
    pub fn state(&self, category: FailureCategory) -> Option<RecoveryLifecycleState> {
        self.states.get(&category).copied()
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
        AcpNormalisedEventV1 {
            schema_version: ACP_NORMALISED_EVENT_SCHEMA_VERSION.to_string(),
            event_id: self.alloc_event_id(),
            event_kind: kind,
            session_id: self.session_id.clone(),
            turn_id,
            occurred_at: occurred_at.into(),
            harness_name: self.profile.harness_name.clone(),
            payload,
            payload_truncated,
            failure,
            telemetry,
        }
    }

    /// Starts tracking a new user turn and registers its prompt ID as open.
    pub fn start_turn(
        &mut self,
        turn_id: impl Into<String>,
        prompt_id: impl Into<String>,
        now_ms: u64,
    ) {
        let turn_id = turn_id.into();
        let prompt_id = prompt_id.into();
        self.active_turn = Some(TurnContext {
            turn_id,
            ..TurnContext::default()
        });
        self.open_prompts.insert(prompt_id);
        self.last_activity_ms = now_ms;
    }

    /// Marks the active turn as having delivered its final assistant answer.
    pub fn mark_final_answer_delivered(&mut self, output_bytes: usize, now_ms: u64) {
        if let Some(turn) = &mut self.active_turn {
            turn.emitted_output_bytes = turn.emitted_output_bytes.saturating_add(output_bytes);
            turn.final_answer_delivered = true;
        }
        self.last_activity_ms = now_ms;
    }

    /// Marks a tool call as finished; subsequent late updates for the same
    /// `tool_call_id` are fenced so finished tool cards never reopen.
    pub fn mark_tool_call_finished(&mut self, tool_call_id: impl Into<String>, now_ms: u64) {
        if let Some(turn) = &mut self.active_turn {
            turn.completed_tool_calls.insert(tool_call_id.into());
        }
        self.last_activity_ms = now_ms;
    }

    /// Records a tool update frame. Returns `None` if the tool call is already
    /// finished (late-update fencing), or a `tool.trace` event otherwise.
    pub fn ingest_tool_update(
        &mut self,
        tool_call_id: &str,
        payload: &str,
        occurred_at: &str,
        now_ms: u64,
    ) -> Option<AcpNormalisedEventV1> {
        if let Some(turn) = &self.active_turn
            && turn.completed_tool_calls.contains(tool_call_id)
        {
            // Fence late updates so finished tool cards never reopen.
            return None;
        }
        self.last_activity_ms = now_ms;
        let turn_id = self.active_turn.as_ref().map(|t| t.turn_id.clone());
        let (bounded, truncated) = truncate_utf8_bytes(payload, MAX_BOUNDED_PAYLOAD_BYTES);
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

    /// Normalises a `_vendor_*` extension frame.
    ///
    /// Never crashes on unknown or malformed frames:
    /// - Known prefix + valid JSON -> `turn.diagnostic`
    /// - Known prefix + invalid JSON -> `vendor.extension.malformed`
    /// - Unknown prefix + valid JSON -> `vendor.extension.unrecognised`
    /// - Unknown prefix + invalid JSON -> `vendor.extension.malformed`
    ///
    /// Payloads are safely truncated to 64 KiB on UTF-8 character boundaries
    /// and secrets are redacted before emission.
    pub fn ingest_vendor_frame(
        &mut self,
        frame: &RawAcpFrame,
        now_ms: u64,
    ) -> AcpNormalisedEventV1 {
        self.last_activity_ms = now_ms;
        let byte_size = frame.raw_payload.len() as u64;
        let vendor_prefix = extract_vendor_prefix(&frame.method);
        let is_known_prefix = self
            .profile
            .known_vendor_prefixes
            .iter()
            .any(|p| frame.method.starts_with(p));

        let redacted_payload = redact_secrets(&frame.raw_payload);
        let (bounded_payload, truncated) =
            truncate_utf8_bytes(&redacted_payload, MAX_BOUNDED_PAYLOAD_BYTES);

        match serde_json::from_str::<Value>(&frame.raw_payload) {
            Ok(_) if is_known_prefix => self.make_event(
                AcpEventKind::TurnDiagnostic,
                frame.turn_id.clone(),
                &frame.occurred_at,
                Some(bounded_payload),
                truncated,
                None,
                None,
            ),
            Ok(_) => {
                let telemetry = VendorTelemetryV1 {
                    vendor_prefix,
                    frame_type: frame.method.clone(),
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
                let redacted_err = redact_secrets(&parse_err.to_string());
                let telemetry = VendorTelemetryV1 {
                    vendor_prefix,
                    frame_type: frame.method.clone(),
                    reason: "malformed vendor extension frame".to_string(),
                    validation_error: Some(redacted_err),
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

    /// Evaluates an `end_turn` notification. If the harness quirk profile enables
    /// log inspection and the pluggable [`AgentLogReader`] surfaces an HTTP
    /// 400/429/5xx error for this turn, promotes the false `end_turn` into a
    /// typed `turn.failure` event.
    pub fn handle_end_turn(
        &mut self,
        turn_id: &str,
        summary_text: Option<&str>,
        occurred_at: &str,
        log_reader: &dyn AgentLogReader,
        now_ms: u64,
    ) -> AcpNormalisedEventV1 {
        self.last_activity_ms = now_ms;
        if self.profile.false_end_turn_requires_log_check {
            for entry in log_reader.recent_errors(&self.session_id, turn_id) {
                if let Some(status) = entry.http_status
                    && (status == 400 || status == 429 || status >= 500)
                {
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

        let (payload, truncated) = match summary_text {
            Some(text) => {
                let (b, t) = truncate_utf8_bytes(text, MAX_BOUNDED_PAYLOAD_BYTES);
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
        }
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

        let http_status = error_data
            .and_then(|d| d.get("httpStatus").or_else(|| d.get("status")))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok());

        let reset_at = error_data
            .and_then(|d| d.get("resetAt"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let is_quota = error_data
            .and_then(|d| d.get("quotaExhausted"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || detail
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("quota"));

        let promoted_reason = match detail {
            Some(ref hidden) if !hidden.trim().is_empty() => redact_secrets(hidden),
            _ => redact_secrets(message),
        };

        let failure = if let Some(status) = http_status {
            classify_http_failure(
                status,
                is_quota,
                reset_at,
                &promoted_reason,
                FailureStage::MidStream,
                true,
            )
        } else if promoted_reason.to_ascii_lowercase().contains("sqlite_busy")
            || promoted_reason
                .to_ascii_lowercase()
                .contains("database is locked")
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

    /// Marks the active turn as cancelled or steered by the user.
    pub fn mark_cancelled_or_steered(&mut self) {
        if let Some(turn) = &mut self.active_turn {
            turn.cancelled_or_steered = true;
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
                format!(
                    "session/resume timed out after {}s for session '{}'",
                    self.profile.session_resume_timeout_secs, attempt.session_id
                ),
            );
            return Some(ResumeOutcome::TimedOut(failure));
        }
        None
    }

    /// Handles a reply for `attempt_id`, dropping late replies for timed-out or
    /// superseded attempts.
    pub fn handle_resume_reply(&mut self, attempt_id: u64) -> ResumeOutcome {
        match &self.active_resume {
            Some(attempt) if attempt.attempt_id == attempt_id && !attempt.timed_out => {
                self.active_resume = None;
                ResumeOutcome::Accepted { attempt_id }
            }
            _ => ResumeOutcome::DroppedLateReply { attempt_id },
        }
    }

    /// Handles a mid-stream HTTP 400 `INVALID_ARGUMENT` error.
    ///
    /// If the harness profile supports recovery and the active turn has already
    /// produced real output or completed tool calls (and has not yet attempted
    /// recovery), suppresses the poison chunk and requests a `continue` retry.
    /// Otherwise returns an honest failure envelope.
    pub fn handle_invalid_argument_400(&mut self, reason: &str) -> InvalidArgumentAction {
        if self.profile.supports_mid_stream_invalid_argument_continue
            && let Some(turn) = &mut self.active_turn
        {
            let has_real_progress =
                turn.emitted_output_bytes > 0 || !turn.completed_tool_calls.is_empty();
            if has_real_progress && !turn.mid_stream_continue_attempted {
                turn.mid_stream_continue_attempted = true;
                return InvalidArgumentAction::SuppressPoisonAndContinue;
            }
        }

        let turn_accepted = self
            .active_turn
            .as_ref()
            .is_some_and(|t| t.emitted_output_bytes > 0 || !t.completed_tool_calls.is_empty());
        let stage = if turn_accepted {
            FailureStage::MidStream
        } else {
            FailureStage::PromptDispatch
        };
        let mut failure = FailureEnvelopeV1::new(
            FailureOrigin::Provider,
            stage,
            FailureCategory::ProtocolError,
            turn_accepted,
            false,
            redact_secrets(reason),
        );
        failure.http_status = Some(400);
        InvalidArgumentAction::SurfaceFailure(failure)
    }

    /// Emits a `session.keepalive` event if at least `keepalive_interval_secs`
    /// (default 30s) have elapsed since the last activity while a turn is active.
    pub fn poll_keepalive(
        &mut self,
        now_ms: u64,
        occurred_at: &str,
    ) -> Option<AcpNormalisedEventV1> {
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
        let stage = if delivered {
            FailureStage::PostOutput
        } else {
            FailureStage::MidStream
        };
        let failure = FailureEnvelopeV1::new(
            FailureOrigin::Transport,
            stage,
            FailureCategory::ProcessExit,
            true,
            false,
            redact_secrets(reason),
        );
        let turn_id = self.active_turn.as_ref().map(|t| t.turn_id.clone());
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
        let base_failure = classify_process_exit(exit_code, signal, stderr, delivered);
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
        outcomes
    }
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
    let (category, retryable) = if is_quota_exhausted {
        (FailureCategory::QuotaExhausted, false)
    } else if http_status == 429 {
        (FailureCategory::RateLimit, true)
    } else if http_status >= 500 {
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
        redact_secrets(reason),
    );
    env.http_status = Some(http_status);
    env.reset_at = reset_at;
    env
}

/// Classifies a process exit code and optional OS signal into a canonical
/// [`FailureEnvelopeV1`]:
/// - Exit 64 pre-start -> `origin: launcher`, `stage: pre_start`, `category: launch_failure`, `turnAccepted: false`
/// - SIGKILL / exit 137 / OOM stderr -> `origin: host`, `category: oom_kill`
/// - SQLite busy stderr -> `origin: runtime`, `category: sqlite_busy`
/// - Delivered final answer -> `stage: post_output`
pub fn classify_process_exit(
    exit_code: Option<i32>,
    signal: Option<&str>,
    stderr: Option<&str>,
    final_answer_delivered: bool,
) -> FailureEnvelopeV1 {
    let bounded_stderr = stderr.map(|s| {
        let redacted = redact_secrets(s);
        let (b, _) = truncate_utf8_bytes(&redacted, MAX_BOUNDED_STDERR_CHARS);
        b
    });
    let stderr_lower = bounded_stderr
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if exit_code == Some(64) && !final_answer_delivered {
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

    let stage = if final_answer_delivered {
        FailureStage::PostOutput
    } else {
        FailureStage::MidStream
    };

    if signal == Some("SIGKILL")
        || exit_code == Some(137)
        || stderr_lower.contains("out of memory")
        || stderr_lower.contains("oom")
    {
        let mut env = FailureEnvelopeV1::new(
            FailureOrigin::Host,
            stage,
            FailureCategory::OomKill,
            true,
            false,
            "process terminated due to out-of-memory (SIGKILL / exit 137)",
        );
        env.exit_code = exit_code;
        env.signal = signal.map(ToString::to_string);
        env.bounded_stderr = bounded_stderr;
        return env;
    }

    if stderr_lower.contains("sqlite_busy") || stderr_lower.contains("database is locked") {
        let mut env = FailureEnvelopeV1::new(
            FailureOrigin::Runtime,
            stage,
            FailureCategory::SqliteBusy,
            true,
            true,
            "runtime sqlite store reported SQLITE_BUSY",
        );
        env.exit_code = exit_code;
        env.signal = signal.map(ToString::to_string);
        env.bounded_stderr = bounded_stderr;
        return env;
    }

    let mut env = FailureEnvelopeV1::new(
        FailureOrigin::Runtime,
        stage,
        FailureCategory::ProcessExit,
        true,
        false,
        format!("harness process ended unexpectedly (exit={exit_code:?}, signal={signal:?})"),
    );
    env.exit_code = exit_code;
    env.signal = signal.map(ToString::to_string);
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
    env.bounded_stderr = stderr.map(|s| {
        let redacted = redact_secrets(s);
        let (b, _) = truncate_utf8_bytes(&redacted, MAX_BOUNDED_STDERR_CHARS);
        b
    });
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

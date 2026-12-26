//! Canonical `agent-foundry.stop-hook.v1` types, validators, deterministic
//! truncation, and provider flavour mapping.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical schema version identifier for stop-hook v1.
pub const SCHEMA_VERSION: &str = "agent-foundry.stop-hook.v1";

/// Maximum Unicode scalar values allowed in `assistantOutput`.
pub const MAX_ASSISTANT_OUTPUT_CHARS: usize = 262_144;
/// Maximum items allowed in `toolCallsInTurn`.
pub const MAX_TOOL_CALLS: usize = 2_048;
/// Maximum items allowed in `pendingQuestionIds`.
pub const MAX_PENDING_QUESTIONS: usize = 128;
/// Maximum items allowed in `pinnedSkills`.
pub const MAX_PINNED_SKILLS: usize = 128;
/// Maximum UTF-8 JSON bytes allowed for `StopHookRequestV1` (2 MiB).
pub const MAX_REQUEST_BYTES: usize = 2_097_152;
/// Maximum UTF-8 JSON bytes allowed for `StopHookDecisionV1` (64 KiB).
pub const MAX_DECISION_BYTES: usize = 65_536;

/// Supported coding-agent runtime identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeKind {
    #[serde(rename = "claude-code")]
    ClaudeCode,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "antigravity")]
    Antigravity,
    #[serde(rename = "opencode")]
    OpenCode,
    #[serde(rename = "acp")]
    Acp,
    #[serde(rename = "custom")]
    Custom,
}

/// Execution outcome of a single tool call in the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolCallStatus {
    Ok,
    Error,
    Denied,
}

/// Structured summary of a single tool call executed in the current turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolCallSummaryV1 {
    pub tool_name: String,
    pub status: ToolCallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
}

/// Flags recording whether deterministic truncation modified request fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TruncationFlagsV1 {
    pub assistant_output: bool,
    pub tool_calls_in_turn: bool,
    pub pending_question_ids: bool,
}

/// Canonical turn-end stop hook request payload (`StopHookRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopHookRequestV1 {
    pub schema_version: String,
    pub event: String,
    pub runtime: RuntimeKind,
    pub session_id: String,
    pub thread_id: String,
    pub run_id: String,
    pub role: String,
    pub delegated: bool,
    pub pinned_skills: Vec<String>,
    pub stop_hook_attempt: u32,
    pub max_stop_hook_attempts: u32,
    pub stop_hook_active: bool,
    pub assistant_output: String,
    pub tool_calls_in_turn: Vec<ToolCallSummaryV1>,
    pub transcript_path: Option<String>,
    pub pending_question_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<TruncationFlagsV1>,
}

/// Decision action returned by a stop hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    Allow,
    Block,
}

/// Enforcement severity for a stop hook decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Enforce,
    Warn,
}

/// Canonical turn-end stop hook decision payload (`StopHookDecisionV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopHookDecisionV1 {
    pub schema_version: String,
    pub decision: DecisionKind,
    pub gate_id: Option<String>,
    pub reason: Option<String>,
    pub severity: Severity,
}

/// Output flavour expected by a host runtime adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderFlavour {
    #[serde(rename = "canonical")]
    Canonical,
    #[serde(rename = "claude")]
    Claude,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "agy-stop")]
    AgyStop,
    #[serde(rename = "exit2")]
    Exit2,
}

impl fmt::Display for ProviderFlavour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Canonical => "canonical",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::AgyStop => "agy-stop",
            Self::Exit2 => "exit2",
        };
        f.write_str(s)
    }
}

impl std::str::FromStr for ProviderFlavour {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "canonical" => Ok(Self::Canonical),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy-stop" => Ok(Self::AgyStop),
            "exit2" => Ok(Self::Exit2),
            other => Err(format!(
                "unknown provider flavour '{other}' (expected canonical|claude|codex|agy-stop|exit2)"
            )),
        }
    }
}

/// Rendered process exit code and stdio output for a given [`ProviderFlavour`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlavourOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Validation failure collecting all stop-hook contract violations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("stop-hook validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
}

impl ValidationError {
    fn from_violations(violations: Vec<String>) -> Result<(), Self> {
        if violations.is_empty() {
            Ok(())
        } else {
            Err(Self { violations })
        }
    }
}

/// Errors returned while truncating a request to the 2 MiB byte budget.
#[derive(Debug, Error)]
pub enum TruncationError {
    #[error("failed to serialize stop-hook request: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("request exceeds {MAX_REQUEST_BYTES} bytes even after truncating variable fields")]
    MetadataTooLarge,
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

fn check_bounded_str(value: &str, max_chars: usize, field: &str, v: &mut Vec<String>) {
    if !is_non_empty(value) || value.chars().count() > max_chars {
        v.push(format!(
            "{field} must be a non-empty string <= {max_chars} chars"
        ));
    }
}

/// Validates a [`StopHookRequestV1`] against all schema and cross-field invariants.
pub fn validate_request(req: &StopHookRequestV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();

    if req.schema_version != SCHEMA_VERSION {
        v.push(format!("schemaVersion must equal '{SCHEMA_VERSION}'"));
    }
    if req.event != "stop" {
        v.push("event must equal 'stop'".to_string());
    }

    check_bounded_str(&req.session_id, 256, "sessionId", &mut v);
    check_bounded_str(&req.thread_id, 256, "threadId", &mut v);
    check_bounded_str(&req.run_id, 256, "runId", &mut v);
    check_bounded_str(&req.role, 128, "role", &mut v);

    if req.pinned_skills.len() > MAX_PINNED_SKILLS {
        v.push(format!(
            "pinnedSkills must have at most {MAX_PINNED_SKILLS} items"
        ));
    } else {
        for (idx, skill) in req.pinned_skills.iter().enumerate() {
            if !is_non_empty(skill) || skill.chars().count() > 128 {
                v.push(format!(
                    "pinnedSkills[{idx}] must be a non-empty string <= 128 chars"
                ));
            } else if skill.contains(',') {
                v.push(format!("pinnedSkills[{idx}] must not contain commas"));
            }
        }
    }

    if req.pending_question_ids.len() > MAX_PENDING_QUESTIONS {
        v.push(format!(
            "pendingQuestionIds must have at most {MAX_PENDING_QUESTIONS} items"
        ));
    } else {
        for (idx, qid) in req.pending_question_ids.iter().enumerate() {
            if !is_non_empty(qid) || qid.chars().count() > 256 {
                v.push(format!(
                    "pendingQuestionIds[{idx}] must be a non-empty string <= 256 chars"
                ));
            }
        }
    }

    if req.stop_hook_attempt > 10 {
        v.push("stopHookAttempt must be between 0 and 10".to_string());
    }
    if !(1..=10).contains(&req.max_stop_hook_attempts) {
        v.push("maxStopHookAttempts must be between 1 and 10".to_string());
    }
    if req.stop_hook_attempt > req.max_stop_hook_attempts {
        v.push("stopHookAttempt must be <= maxStopHookAttempts".to_string());
    }
    if req.stop_hook_attempt == 0 && req.stop_hook_active {
        v.push("stopHookActive must be false when stopHookAttempt == 0".to_string());
    }
    if req.stop_hook_attempt >= 1 && !req.stop_hook_active {
        v.push("stopHookActive must be true when stopHookAttempt >= 1".to_string());
    }

    if req.assistant_output.chars().count() > MAX_ASSISTANT_OUTPUT_CHARS {
        v.push(format!(
            "assistantOutput must be <= {MAX_ASSISTANT_OUTPUT_CHARS} chars"
        ));
    }

    if req.tool_calls_in_turn.len() > MAX_TOOL_CALLS {
        v.push(format!(
            "toolCallsInTurn must have at most {MAX_TOOL_CALLS} items"
        ));
    } else {
        for (idx, call) in req.tool_calls_in_turn.iter().enumerate() {
            if !is_non_empty(&call.tool_name) || call.tool_name.chars().count() > 256 {
                v.push(format!(
                    "toolCallsInTurn[{idx}].toolName must be a non-empty string <= 256 chars"
                ));
            }
            if let Some(call_id) = &call.call_id
                && (!is_non_empty(call_id) || call_id.chars().count() > 256)
            {
                v.push(format!(
                    "toolCallsInTurn[{idx}].callId must be a non-empty string <= 256 chars"
                ));
            }
        }
    }

    if let Some(path) = &req.transcript_path
        && (!is_non_empty(path) || path.chars().count() > 4096)
    {
        v.push("transcriptPath must be null or a non-empty string <= 4096 chars".to_string());
    }

    ValidationError::from_violations(v)
}

/// Validates a [`StopHookDecisionV1`] against all schema invariants.
pub fn validate_decision(decision: &StopHookDecisionV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();

    if decision.schema_version != SCHEMA_VERSION {
        v.push(format!("schemaVersion must equal '{SCHEMA_VERSION}'"));
    }

    match decision.decision {
        DecisionKind::Allow => {
            if decision.gate_id.is_some() {
                v.push("allow requires gateId to be null".to_string());
            }
            if decision.reason.is_some() {
                v.push("allow requires reason to be null".to_string());
            }
            if decision.severity != Severity::Enforce {
                v.push("allow requires severity to be 'enforce'".to_string());
            }
        }
        DecisionKind::Block => {
            match decision.gate_id.as_deref() {
                Some(g) if is_non_empty(g) && g.chars().count() <= 128 => {}
                _ => v.push("block requires non-empty gateId <= 128 chars".to_string()),
            }
            match decision.reason.as_deref() {
                Some(r) if is_non_empty(r) && r.chars().count() <= 8192 => {}
                _ => v.push("block requires non-empty reason <= 8192 chars".to_string()),
            }
        }
    }

    ValidationError::from_violations(v)
}

/// Truncates `req` in-place according to `specs/stop-hook-v1.md` §4.1 steps 1-4:
///
/// 1. `assistantOutput`: tail-truncate to 262,144 Unicode scalar values.
/// 2. `toolCallsInTurn`: keep the most recent 2,048 items in chronological order.
/// 3. `pendingQuestionIds`: keep the first 128 items.
/// 4. While serialised UTF-8 JSON exceeds `2,097,152` bytes, drop the oldest
///    `toolCallsInTurn` entries first, then trim the head of `assistantOutput`.
pub fn truncate_request_to_budget(
    req: &mut StopHookRequestV1,
) -> Result<TruncationFlagsV1, TruncationError> {
    let mut flags = req.truncated.unwrap_or_default();

    // Step 1: tail-truncate assistantOutput to 262,144 chars.
    let char_count = req.assistant_output.chars().count();
    if char_count > MAX_ASSISTANT_OUTPUT_CHARS {
        let drop_chars = char_count - MAX_ASSISTANT_OUTPUT_CHARS;
        if let Some((byte_idx, _)) = req.assistant_output.char_indices().nth(drop_chars) {
            req.assistant_output.drain(..byte_idx);
        }
        flags.assistant_output = true;
    }

    // Step 2: keep the most recent 2,048 tool calls in chronological order.
    if req.tool_calls_in_turn.len() > MAX_TOOL_CALLS {
        let drop_count = req.tool_calls_in_turn.len() - MAX_TOOL_CALLS;
        req.tool_calls_in_turn.drain(..drop_count);
        flags.tool_calls_in_turn = true;
    }

    // Step 3: keep the first 128 pending question IDs.
    if req.pending_question_ids.len() > MAX_PENDING_QUESTIONS {
        req.pending_question_ids.truncate(MAX_PENDING_QUESTIONS);
        flags.pending_question_ids = true;
    }

    if flags.assistant_output || flags.tool_calls_in_turn || flags.pending_question_ids {
        req.truncated = Some(flags);
    }

    // Step 4: iterative serialised UTF-8 JSON byte budget (<= 2 MiB).
    let mut size = serde_json::to_vec(req)?.len();
    if size <= MAX_REQUEST_BYTES {
        return Ok(flags);
    }

    // Ensure the `truncated` object is accounted for in size checks.
    while size > MAX_REQUEST_BYTES && !req.tool_calls_in_turn.is_empty() {
        flags.tool_calls_in_turn = true;
        req.truncated = Some(flags);
        let len = req.tool_calls_in_turn.len();
        let drop_count = if size - MAX_REQUEST_BYTES > 64 * 1024 && len > 1 {
            (len / 2).max(1)
        } else if len > 16 {
            len / 4
        } else {
            1
        };
        req.tool_calls_in_turn.drain(..drop_count.min(len));
        size = serde_json::to_vec(req)?.len();
    }

    while size > MAX_REQUEST_BYTES && !req.assistant_output.is_empty() {
        flags.assistant_output = true;
        req.truncated = Some(flags);
        let excess = size - MAX_REQUEST_BYTES;
        let current_chars = req.assistant_output.chars().count();
        let drop_chars = if excess > current_chars {
            (current_chars / 2).max(1)
        } else {
            (excess / 2).max(1).min(current_chars)
        };
        if let Some((byte_idx, _)) = req.assistant_output.char_indices().nth(drop_chars) {
            req.assistant_output.drain(..byte_idx);
        } else {
            req.assistant_output.clear();
        }
        size = serde_json::to_vec(req)?.len();
    }

    if size > MAX_REQUEST_BYTES {
        return Err(TruncationError::MetadataTooLarge);
    }

    Ok(flags)
}

/// Formats a validated [`StopHookDecisionV1`] for the requested host runtime flavour.
///
/// Per `specs/stop-hook-v1.md` §5, `block` with `severity: "warn"` maps to the
/// runtime's native allow output so advisory warnings are never escalated into
/// hard blocks.
pub fn format_for_flavour(
    decision: &StopHookDecisionV1,
    flavour: ProviderFlavour,
) -> Result<FlavourOutput, ValidationError> {
    validate_decision(decision)?;

    if flavour == ProviderFlavour::Canonical {
        let stdout = serde_json::to_string(decision).expect("decision serializes");
        return Ok(FlavourOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        });
    }

    let is_enforced_block =
        decision.decision == DecisionKind::Block && decision.severity == Severity::Enforce;

    if !is_enforced_block {
        return Ok(FlavourOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        });
    }

    let reason = decision.reason.as_deref().unwrap_or_default();

    let output = match flavour {
        ProviderFlavour::Canonical => unreachable!(),
        ProviderFlavour::Claude | ProviderFlavour::Codex => FlavourOutput {
            exit_code: 0,
            stdout: serde_json::json!({
                "decision": "block",
                "reason": reason,
            })
            .to_string(),
            stderr: String::new(),
        },
        ProviderFlavour::AgyStop => FlavourOutput {
            exit_code: 0,
            stdout: serde_json::json!({
                "decision": "continue",
                "reason": reason,
            })
            .to_string(),
            stderr: String::new(),
        },
        ProviderFlavour::Exit2 => FlavourOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: reason.to_string(),
        },
    };

    Ok(output)
}

//! Canonical `agent-foundry.stop-hook.v1` types, validators, deterministic
//! truncation, and provider flavour mapping.

use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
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

impl<'de> Deserialize<'de> for RuntimeKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RuntimeKindVisitor;

        impl Visitor<'_> for RuntimeKindVisitor {
            type Value = RuntimeKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a RuntimeKind string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "claude-code" => Ok(RuntimeKind::ClaudeCode),
                    "codex" => Ok(RuntimeKind::Codex),
                    "antigravity" => Ok(RuntimeKind::Antigravity),
                    "opencode" => Ok(RuntimeKind::OpenCode),
                    "acp" => Ok(RuntimeKind::Acp),
                    "custom" => Ok(RuntimeKind::Custom),
                    _ => Err(E::custom(
                        "invalid runtime (expected claude-code|codex|antigravity|opencode|acp|custom)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(RuntimeKindVisitor)
    }
}

/// Execution outcome of a single tool call in the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolCallStatus {
    Ok,
    Error,
    Denied,
}

impl<'de> Deserialize<'de> for ToolCallStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ToolCallStatusVisitor;

        impl Visitor<'_> for ToolCallStatusVisitor {
            type Value = ToolCallStatus;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ToolCallStatus string (ok|error|denied)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "ok" => Ok(ToolCallStatus::Ok),
                    "error" => Ok(ToolCallStatus::Error),
                    "denied" => Ok(ToolCallStatus::Denied),
                    _ => Err(E::custom(
                        "invalid tool call status (expected ok|error|denied)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(ToolCallStatusVisitor)
    }
}

/// Maximum violations collected before stopping further error accumulation.
const MAX_VIOLATIONS: usize = 64;

/// Structured summary of a single tool call executed in the current turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallSummaryV1 {
    pub tool_name: String,
    pub status: ToolCallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
}

impl<'de> Deserialize<'de> for ToolCallSummaryV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ToolCallVisitor;

        impl<'de> Visitor<'de> for ToolCallVisitor {
            type Value = ToolCallSummaryV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ToolCallSummaryV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut tool_name: Option<String> = None;
                let mut status: Option<ToolCallStatus> = None;
                let mut call_id: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "toolName" => {
                            if tool_name.is_some() {
                                return Err(de::Error::duplicate_field("toolName"));
                            }
                            tool_name = Some(map.next_value()?);
                        }
                        "status" => {
                            if status.is_some() {
                                return Err(de::Error::duplicate_field("status"));
                            }
                            status = Some(map.next_value()?);
                        }
                        "callId" => {
                            if call_id.is_some() {
                                return Err(de::Error::duplicate_field("callId"));
                            }
                            // Non-nullable optional string per schema.
                            call_id = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in toolCallSummary"));
                        }
                    }
                }

                Ok(ToolCallSummaryV1 {
                    tool_name: tool_name.ok_or_else(|| de::Error::missing_field("toolName"))?,
                    status: status.ok_or_else(|| de::Error::missing_field("status"))?,
                    call_id,
                })
            }
        }

        deserializer.deserialize_map(ToolCallVisitor)
    }
}

/// Flags recording whether deterministic truncation modified request fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TruncationFlagsV1 {
    pub assistant_output: bool,
    pub tool_calls_in_turn: bool,
    pub pending_question_ids: bool,
}

impl<'de> Deserialize<'de> for TruncationFlagsV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TruncationVisitor;

        impl<'de> Visitor<'de> for TruncationVisitor {
            type Value = TruncationFlagsV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TruncationFlagsV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut assistant_output: Option<bool> = None;
                let mut tool_calls_in_turn: Option<bool> = None;
                let mut pending_question_ids: Option<bool> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "assistantOutput" => {
                            if assistant_output.is_some() {
                                return Err(de::Error::duplicate_field("assistantOutput"));
                            }
                            assistant_output = Some(map.next_value()?);
                        }
                        "toolCallsInTurn" => {
                            if tool_calls_in_turn.is_some() {
                                return Err(de::Error::duplicate_field("toolCallsInTurn"));
                            }
                            tool_calls_in_turn = Some(map.next_value()?);
                        }
                        "pendingQuestionIds" => {
                            if pending_question_ids.is_some() {
                                return Err(de::Error::duplicate_field("pendingQuestionIds"));
                            }
                            pending_question_ids = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in truncated"));
                        }
                    }
                }

                Ok(TruncationFlagsV1 {
                    assistant_output: assistant_output
                        .ok_or_else(|| de::Error::missing_field("assistantOutput"))?,
                    tool_calls_in_turn: tool_calls_in_turn
                        .ok_or_else(|| de::Error::missing_field("toolCallsInTurn"))?,
                    pending_question_ids: pending_question_ids
                        .ok_or_else(|| de::Error::missing_field("pendingQuestionIds"))?,
                })
            }
        }

        deserializer.deserialize_map(TruncationVisitor)
    }
}

/// Canonical turn-end stop hook request payload (`StopHookRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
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

impl<'de> Deserialize<'de> for StopHookRequestV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = StopHookRequestV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a StopHookRequestV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut event: Option<String> = None;
                let mut runtime: Option<RuntimeKind> = None;
                let mut session_id: Option<String> = None;
                let mut thread_id: Option<String> = None;
                let mut run_id: Option<String> = None;
                let mut role: Option<String> = None;
                let mut delegated: Option<bool> = None;
                let mut pinned_skills: Option<Vec<String>> = None;
                let mut stop_hook_attempt: Option<u32> = None;
                let mut max_stop_hook_attempts: Option<u32> = None;
                let mut stop_hook_active: Option<bool> = None;
                let mut assistant_output: Option<String> = None;
                let mut tool_calls_in_turn: Option<Vec<ToolCallSummaryV1>> = None;
                let mut transcript_path: Option<Option<String>> = None;
                let mut pending_question_ids: Option<Vec<String>> = None;
                let mut truncated: Option<TruncationFlagsV1> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "event" => {
                            if event.is_some() {
                                return Err(de::Error::duplicate_field("event"));
                            }
                            event = Some(map.next_value()?);
                        }
                        "runtime" => {
                            if runtime.is_some() {
                                return Err(de::Error::duplicate_field("runtime"));
                            }
                            runtime = Some(map.next_value()?);
                        }
                        "sessionId" => {
                            if session_id.is_some() {
                                return Err(de::Error::duplicate_field("sessionId"));
                            }
                            session_id = Some(map.next_value()?);
                        }
                        "threadId" => {
                            if thread_id.is_some() {
                                return Err(de::Error::duplicate_field("threadId"));
                            }
                            thread_id = Some(map.next_value()?);
                        }
                        "runId" => {
                            if run_id.is_some() {
                                return Err(de::Error::duplicate_field("runId"));
                            }
                            run_id = Some(map.next_value()?);
                        }
                        "role" => {
                            if role.is_some() {
                                return Err(de::Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        "delegated" => {
                            if delegated.is_some() {
                                return Err(de::Error::duplicate_field("delegated"));
                            }
                            delegated = Some(map.next_value()?);
                        }
                        "pinnedSkills" => {
                            if pinned_skills.is_some() {
                                return Err(de::Error::duplicate_field("pinnedSkills"));
                            }
                            pinned_skills = Some(map.next_value()?);
                        }
                        "stopHookAttempt" => {
                            if stop_hook_attempt.is_some() {
                                return Err(de::Error::duplicate_field("stopHookAttempt"));
                            }
                            stop_hook_attempt = Some(map.next_value()?);
                        }
                        "maxStopHookAttempts" => {
                            if max_stop_hook_attempts.is_some() {
                                return Err(de::Error::duplicate_field("maxStopHookAttempts"));
                            }
                            max_stop_hook_attempts = Some(map.next_value()?);
                        }
                        "stopHookActive" => {
                            if stop_hook_active.is_some() {
                                return Err(de::Error::duplicate_field("stopHookActive"));
                            }
                            stop_hook_active = Some(map.next_value()?);
                        }
                        "assistantOutput" => {
                            if assistant_output.is_some() {
                                return Err(de::Error::duplicate_field("assistantOutput"));
                            }
                            assistant_output = Some(map.next_value()?);
                        }
                        "toolCallsInTurn" => {
                            if tool_calls_in_turn.is_some() {
                                return Err(de::Error::duplicate_field("toolCallsInTurn"));
                            }
                            tool_calls_in_turn = Some(map.next_value()?);
                        }
                        "transcriptPath" => {
                            if transcript_path.is_some() {
                                return Err(de::Error::duplicate_field("transcriptPath"));
                            }
                            transcript_path = Some(map.next_value()?);
                        }
                        "pendingQuestionIds" => {
                            if pending_question_ids.is_some() {
                                return Err(de::Error::duplicate_field("pendingQuestionIds"));
                            }
                            pending_question_ids = Some(map.next_value()?);
                        }
                        "truncated" => {
                            if truncated.is_some() {
                                return Err(de::Error::duplicate_field("truncated"));
                            }
                            // Non-nullable optional object per schema.
                            truncated = Some(map.next_value::<TruncationFlagsV1>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in stopHookRequest"));
                        }
                    }
                }

                Ok(StopHookRequestV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    event: event.ok_or_else(|| de::Error::missing_field("event"))?,
                    runtime: runtime.ok_or_else(|| de::Error::missing_field("runtime"))?,
                    session_id: session_id.ok_or_else(|| de::Error::missing_field("sessionId"))?,
                    thread_id: thread_id.ok_or_else(|| de::Error::missing_field("threadId"))?,
                    run_id: run_id.ok_or_else(|| de::Error::missing_field("runId"))?,
                    role: role.ok_or_else(|| de::Error::missing_field("role"))?,
                    delegated: delegated.ok_or_else(|| de::Error::missing_field("delegated"))?,
                    pinned_skills: pinned_skills
                        .ok_or_else(|| de::Error::missing_field("pinnedSkills"))?,
                    stop_hook_attempt: stop_hook_attempt
                        .ok_or_else(|| de::Error::missing_field("stopHookAttempt"))?,
                    max_stop_hook_attempts: max_stop_hook_attempts
                        .ok_or_else(|| de::Error::missing_field("maxStopHookAttempts"))?,
                    stop_hook_active: stop_hook_active
                        .ok_or_else(|| de::Error::missing_field("stopHookActive"))?,
                    assistant_output: assistant_output
                        .ok_or_else(|| de::Error::missing_field("assistantOutput"))?,
                    tool_calls_in_turn: tool_calls_in_turn
                        .ok_or_else(|| de::Error::missing_field("toolCallsInTurn"))?,
                    transcript_path: transcript_path
                        .ok_or_else(|| de::Error::missing_field("transcriptPath"))?,
                    pending_question_ids: pending_question_ids
                        .ok_or_else(|| de::Error::missing_field("pendingQuestionIds"))?,
                    truncated,
                })
            }
        }

        deserializer.deserialize_map(RequestVisitor)
    }
}

/// Decision action returned by a stop hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    Allow,
    Block,
}

impl<'de> Deserialize<'de> for DecisionKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecisionKindVisitor;

        impl Visitor<'_> for DecisionKindVisitor {
            type Value = DecisionKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DecisionKind string (allow|block)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "allow" => Ok(DecisionKind::Allow),
                    "block" => Ok(DecisionKind::Block),
                    _ => Err(E::custom("invalid decision (expected allow|block)")),
                }
            }
        }

        deserializer.deserialize_str(DecisionKindVisitor)
    }
}

/// Enforcement severity for a stop hook decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Enforce,
    Warn,
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SeverityVisitor;

        impl Visitor<'_> for SeverityVisitor {
            type Value = Severity;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Severity string (enforce|warn)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "enforce" => Ok(Severity::Enforce),
                    "warn" => Ok(Severity::Warn),
                    _ => Err(E::custom("invalid severity (expected enforce|warn)")),
                }
            }
        }

        deserializer.deserialize_str(SeverityVisitor)
    }
}

/// Canonical turn-end stop hook decision payload (`StopHookDecisionV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StopHookDecisionV1 {
    pub schema_version: String,
    pub decision: DecisionKind,
    pub gate_id: Option<String>,
    pub reason: Option<String>,
    pub severity: Severity,
}

impl<'de> Deserialize<'de> for StopHookDecisionV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecisionVisitor;

        impl<'de> Visitor<'de> for DecisionVisitor {
            type Value = StopHookDecisionV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a StopHookDecisionV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut decision: Option<DecisionKind> = None;
                let mut gate_id: Option<Option<String>> = None;
                let mut reason: Option<Option<String>> = None;
                let mut severity: Option<Severity> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "decision" => {
                            if decision.is_some() {
                                return Err(de::Error::duplicate_field("decision"));
                            }
                            decision = Some(map.next_value()?);
                        }
                        "gateId" => {
                            if gate_id.is_some() {
                                return Err(de::Error::duplicate_field("gateId"));
                            }
                            gate_id = Some(map.next_value()?);
                        }
                        "reason" => {
                            if reason.is_some() {
                                return Err(de::Error::duplicate_field("reason"));
                            }
                            reason = Some(map.next_value()?);
                        }
                        "severity" => {
                            if severity.is_some() {
                                return Err(de::Error::duplicate_field("severity"));
                            }
                            severity = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in stopHookDecision"));
                        }
                    }
                }

                Ok(StopHookDecisionV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    decision: decision.ok_or_else(|| de::Error::missing_field("decision"))?,
                    gate_id: gate_id.ok_or_else(|| de::Error::missing_field("gateId"))?,
                    reason: reason.ok_or_else(|| de::Error::missing_field("reason"))?,
                    severity: severity.ok_or_else(|| de::Error::missing_field("severity"))?,
                })
            }
        }

        deserializer.deserialize_map(DecisionVisitor)
    }
}

/// Output flavour expected by a host runtime adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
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

impl<'de> Deserialize<'de> for ProviderFlavour {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProviderFlavourVisitor;

        impl Visitor<'_> for ProviderFlavourVisitor {
            type Value = ProviderFlavour;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ProviderFlavour string (canonical|claude|codex|agy-stop|exit2)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                value.parse().map_err(|_| {
                    E::custom(
                        "invalid provider flavour (expected canonical|claude|codex|agy-stop|exit2)",
                    )
                })
            }
        }

        deserializer.deserialize_str(ProviderFlavourVisitor)
    }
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
            if v.len() >= MAX_VIOLATIONS {
                break;
            }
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
            if v.len() >= MAX_VIOLATIONS {
                break;
            }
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
            if v.len() >= MAX_VIOLATIONS {
                break;
            }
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

    if serde_json::to_vec(decision).map_or(true, |b| b.len() > MAX_DECISION_BYTES) {
        v.push(format!(
            "serialized StopHookDecisionV1 exceeds {MAX_DECISION_BYTES} bytes"
        ));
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

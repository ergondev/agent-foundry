use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Canonical schema version for `FailureEnvelopeV1`.
pub const FAILURE_ENVELOPE_SCHEMA_VERSION: &str = "agent-foundry.failure-envelope.v1";

/// Canonical schema version for `AcpNormalisedEventV1`.
pub const ACP_NORMALISED_EVENT_SCHEMA_VERSION: &str = "agent-foundry.acp-normalised-event.v1";

/// Canonical schema version for `VendorExtensionDisplayV1`.
pub const VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION: &str =
    "agent-foundry.vendor-extension-display.v1";

/// Maximum UTF-8 bytes allowed for bounded event payloads (64 KiB).
pub const MAX_BOUNDED_PAYLOAD_BYTES: usize = 65_536;

/// Maximum characters allowed for `boundedStderr`.
pub const MAX_BOUNDED_STDERR_CHARS: usize = 65_536;

/// Subsystem origin of a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureOrigin {
    Host,
    Runtime,
    Launcher,
    Transport,
    Protocol,
    Provider,
    Agent,
    Tool,
}

/// Lifecycle stage at which a failure occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    PreStart,
    SessionResume,
    PromptDispatch,
    MidStream,
    PostOutput,
    Cleanup,
}

/// Semantic failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    LaunchFailure,
    SqliteBusy,
    OomKill,
    RateLimit,
    QuotaExhausted,
    ProtocolError,
    UnknownStartOutcome,
    ProcessExit,
    ToolError,
}

/// Canonical v1 failure envelope (`agent-foundry.failure-envelope.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureEnvelopeV1 {
    pub schema_version: String,
    pub origin: FailureOrigin,
    pub stage: FailureStage,
    pub category: FailureCategory,
    pub turn_accepted: bool,
    pub retryable: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub http_status: Option<u16>,
    pub reset_at: Option<String>,
    pub reason: String,
    pub bounded_stderr: Option<String>,
}

impl<'de> Deserialize<'de> for FailureEnvelopeV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FailureEnvelopeVisitor;

        impl<'de> Visitor<'de> for FailureEnvelopeVisitor {
            type Value = FailureEnvelopeV1;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a FailureEnvelopeV1 JSON object with all required fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut origin: Option<FailureOrigin> = None;
                let mut stage: Option<FailureStage> = None;
                let mut category: Option<FailureCategory> = None;
                let mut turn_accepted: Option<bool> = None;
                let mut retryable: Option<bool> = None;
                let mut exit_code: Option<Option<i32>> = None;
                let mut signal: Option<Option<String>> = None;
                let mut http_status: Option<Option<u16>> = None;
                let mut reset_at: Option<Option<String>> = None;
                let mut reason: Option<String> = None;
                let mut bounded_stderr: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "origin" => {
                            if origin.is_some() {
                                return Err(de::Error::duplicate_field("origin"));
                            }
                            origin = Some(map.next_value()?);
                        }
                        "stage" => {
                            if stage.is_some() {
                                return Err(de::Error::duplicate_field("stage"));
                            }
                            stage = Some(map.next_value()?);
                        }
                        "category" => {
                            if category.is_some() {
                                return Err(de::Error::duplicate_field("category"));
                            }
                            category = Some(map.next_value()?);
                        }
                        "turnAccepted" => {
                            if turn_accepted.is_some() {
                                return Err(de::Error::duplicate_field("turnAccepted"));
                            }
                            turn_accepted = Some(map.next_value()?);
                        }
                        "retryable" => {
                            if retryable.is_some() {
                                return Err(de::Error::duplicate_field("retryable"));
                            }
                            retryable = Some(map.next_value()?);
                        }
                        "exitCode" => {
                            if exit_code.is_some() {
                                return Err(de::Error::duplicate_field("exitCode"));
                            }
                            exit_code = Some(map.next_value()?);
                        }
                        "signal" => {
                            if signal.is_some() {
                                return Err(de::Error::duplicate_field("signal"));
                            }
                            signal = Some(map.next_value()?);
                        }
                        "httpStatus" => {
                            if http_status.is_some() {
                                return Err(de::Error::duplicate_field("httpStatus"));
                            }
                            http_status = Some(map.next_value()?);
                        }
                        "resetAt" => {
                            if reset_at.is_some() {
                                return Err(de::Error::duplicate_field("resetAt"));
                            }
                            reset_at = Some(map.next_value()?);
                        }
                        "reason" => {
                            if reason.is_some() {
                                return Err(de::Error::duplicate_field("reason"));
                            }
                            reason = Some(map.next_value()?);
                        }
                        "boundedStderr" => {
                            if bounded_stderr.is_some() {
                                return Err(de::Error::duplicate_field("boundedStderr"));
                            }
                            bounded_stderr = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "unexpected field '{other}' in FailureEnvelopeV1"
                            )));
                        }
                    }
                }

                Ok(FailureEnvelopeV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    origin: origin.ok_or_else(|| de::Error::missing_field("origin"))?,
                    stage: stage.ok_or_else(|| de::Error::missing_field("stage"))?,
                    category: category.ok_or_else(|| de::Error::missing_field("category"))?,
                    turn_accepted: turn_accepted
                        .ok_or_else(|| de::Error::missing_field("turnAccepted"))?,
                    retryable: retryable.ok_or_else(|| de::Error::missing_field("retryable"))?,
                    exit_code: exit_code.ok_or_else(|| de::Error::missing_field("exitCode"))?,
                    signal: signal.ok_or_else(|| de::Error::missing_field("signal"))?,
                    http_status: http_status
                        .ok_or_else(|| de::Error::missing_field("httpStatus"))?,
                    reset_at: reset_at.ok_or_else(|| de::Error::missing_field("resetAt"))?,
                    reason: reason.ok_or_else(|| de::Error::missing_field("reason"))?,
                    bounded_stderr: bounded_stderr
                        .ok_or_else(|| de::Error::missing_field("boundedStderr"))?,
                })
            }
        }

        deserializer.deserialize_map(FailureEnvelopeVisitor)
    }
}

impl FailureEnvelopeV1 {
    /// Creates a new `FailureEnvelopeV1` with the canonical schema version.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        origin: FailureOrigin,
        stage: FailureStage,
        category: FailureCategory,
        turn_accepted: bool,
        retryable: bool,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: FAILURE_ENVELOPE_SCHEMA_VERSION.to_string(),
            origin,
            stage,
            category,
            turn_accepted,
            retryable,
            exit_code: None,
            signal: None,
            http_status: None,
            reset_at: None,
            reason: reason.into(),
            bounded_stderr: None,
        }
    }
}

/// Canonical normalised ACP event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AcpEventKind {
    #[serde(rename = "turn.summary")]
    TurnSummary,
    #[serde(rename = "turn.progress")]
    TurnProgress,
    #[serde(rename = "tool.trace")]
    ToolTrace,
    #[serde(rename = "model.usage")]
    ModelUsage,
    #[serde(rename = "turn.limit")]
    TurnLimit,
    #[serde(rename = "turn.failure")]
    TurnFailure,
    #[serde(rename = "turn.diagnostic")]
    TurnDiagnostic,
    #[serde(rename = "vendor.extension.unrecognised")]
    VendorExtensionUnrecognised,
    #[serde(rename = "vendor.extension.malformed")]
    VendorExtensionMalformed,
    #[serde(rename = "session.keepalive")]
    SessionKeepalive,
}

/// Redacted vendor extension telemetry attached to unrecognised or malformed frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VendorTelemetryV1 {
    pub vendor_prefix: String,
    pub frame_type: String,
    pub reason: String,
    pub validation_error: Option<String>,
    pub harness_name: String,
    pub session_id: String,
    pub byte_size: u64,
}

impl<'de> Deserialize<'de> for VendorTelemetryV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TelemetryVisitor;

        impl<'de> Visitor<'de> for TelemetryVisitor {
            type Value = VendorTelemetryV1;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a VendorTelemetryV1 JSON object with all required fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut vendor_prefix: Option<String> = None;
                let mut frame_type: Option<String> = None;
                let mut reason: Option<String> = None;
                let mut validation_error: Option<Option<String>> = None;
                let mut harness_name: Option<String> = None;
                let mut session_id: Option<String> = None;
                let mut byte_size: Option<u64> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "vendorPrefix" => {
                            if vendor_prefix.is_some() {
                                return Err(de::Error::duplicate_field("vendorPrefix"));
                            }
                            vendor_prefix = Some(map.next_value()?);
                        }
                        "frameType" => {
                            if frame_type.is_some() {
                                return Err(de::Error::duplicate_field("frameType"));
                            }
                            frame_type = Some(map.next_value()?);
                        }
                        "reason" => {
                            if reason.is_some() {
                                return Err(de::Error::duplicate_field("reason"));
                            }
                            reason = Some(map.next_value()?);
                        }
                        "validationError" => {
                            if validation_error.is_some() {
                                return Err(de::Error::duplicate_field("validationError"));
                            }
                            validation_error = Some(map.next_value()?);
                        }
                        "harnessName" => {
                            if harness_name.is_some() {
                                return Err(de::Error::duplicate_field("harnessName"));
                            }
                            harness_name = Some(map.next_value()?);
                        }
                        "sessionId" => {
                            if session_id.is_some() {
                                return Err(de::Error::duplicate_field("sessionId"));
                            }
                            session_id = Some(map.next_value()?);
                        }
                        "byteSize" => {
                            if byte_size.is_some() {
                                return Err(de::Error::duplicate_field("byteSize"));
                            }
                            byte_size = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "unexpected field '{other}' in VendorTelemetryV1"
                            )));
                        }
                    }
                }

                Ok(VendorTelemetryV1 {
                    vendor_prefix: vendor_prefix
                        .ok_or_else(|| de::Error::missing_field("vendorPrefix"))?,
                    frame_type: frame_type.ok_or_else(|| de::Error::missing_field("frameType"))?,
                    reason: reason.ok_or_else(|| de::Error::missing_field("reason"))?,
                    validation_error: validation_error
                        .ok_or_else(|| de::Error::missing_field("validationError"))?,
                    harness_name: harness_name
                        .ok_or_else(|| de::Error::missing_field("harnessName"))?,
                    session_id: session_id.ok_or_else(|| de::Error::missing_field("sessionId"))?,
                    byte_size: byte_size.ok_or_else(|| de::Error::missing_field("byteSize"))?,
                })
            }
        }

        deserializer.deserialize_map(TelemetryVisitor)
    }
}

/// Canonical normalised ACP event (`agent-foundry.acp-normalised-event.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpNormalisedEventV1 {
    pub schema_version: String,
    pub event_id: String,
    pub event_kind: AcpEventKind,
    pub session_id: String,
    pub turn_id: Option<String>,
    pub occurred_at: String,
    pub harness_name: String,
    pub payload: Option<String>,
    pub payload_truncated: bool,
    pub failure: Option<FailureEnvelopeV1>,
    pub telemetry: Option<VendorTelemetryV1>,
}

impl<'de> Deserialize<'de> for AcpNormalisedEventV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EventVisitor;

        impl<'de> Visitor<'de> for EventVisitor {
            type Value = AcpNormalisedEventV1;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an AcpNormalisedEventV1 JSON object with all required fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut event_id: Option<String> = None;
                let mut event_kind: Option<AcpEventKind> = None;
                let mut session_id: Option<String> = None;
                let mut turn_id: Option<Option<String>> = None;
                let mut occurred_at: Option<String> = None;
                let mut harness_name: Option<String> = None;
                let mut payload: Option<Option<String>> = None;
                let mut payload_truncated: Option<bool> = None;
                let mut failure: Option<Option<FailureEnvelopeV1>> = None;
                let mut telemetry: Option<Option<VendorTelemetryV1>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "eventId" => {
                            if event_id.is_some() {
                                return Err(de::Error::duplicate_field("eventId"));
                            }
                            event_id = Some(map.next_value()?);
                        }
                        "eventKind" => {
                            if event_kind.is_some() {
                                return Err(de::Error::duplicate_field("eventKind"));
                            }
                            event_kind = Some(map.next_value()?);
                        }
                        "sessionId" => {
                            if session_id.is_some() {
                                return Err(de::Error::duplicate_field("sessionId"));
                            }
                            session_id = Some(map.next_value()?);
                        }
                        "turnId" => {
                            if turn_id.is_some() {
                                return Err(de::Error::duplicate_field("turnId"));
                            }
                            turn_id = Some(map.next_value()?);
                        }
                        "occurredAt" => {
                            if occurred_at.is_some() {
                                return Err(de::Error::duplicate_field("occurredAt"));
                            }
                            occurred_at = Some(map.next_value()?);
                        }
                        "harnessName" => {
                            if harness_name.is_some() {
                                return Err(de::Error::duplicate_field("harnessName"));
                            }
                            harness_name = Some(map.next_value()?);
                        }
                        "payload" => {
                            if payload.is_some() {
                                return Err(de::Error::duplicate_field("payload"));
                            }
                            payload = Some(map.next_value()?);
                        }
                        "payloadTruncated" => {
                            if payload_truncated.is_some() {
                                return Err(de::Error::duplicate_field("payloadTruncated"));
                            }
                            payload_truncated = Some(map.next_value()?);
                        }
                        "failure" => {
                            if failure.is_some() {
                                return Err(de::Error::duplicate_field("failure"));
                            }
                            failure = Some(map.next_value()?);
                        }
                        "telemetry" => {
                            if telemetry.is_some() {
                                return Err(de::Error::duplicate_field("telemetry"));
                            }
                            telemetry = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "unexpected field '{other}' in AcpNormalisedEventV1"
                            )));
                        }
                    }
                }

                Ok(AcpNormalisedEventV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    event_id: event_id.ok_or_else(|| de::Error::missing_field("eventId"))?,
                    event_kind: event_kind.ok_or_else(|| de::Error::missing_field("eventKind"))?,
                    session_id: session_id.ok_or_else(|| de::Error::missing_field("sessionId"))?,
                    turn_id: turn_id.ok_or_else(|| de::Error::missing_field("turnId"))?,
                    occurred_at: occurred_at
                        .ok_or_else(|| de::Error::missing_field("occurredAt"))?,
                    harness_name: harness_name
                        .ok_or_else(|| de::Error::missing_field("harnessName"))?,
                    payload: payload.ok_or_else(|| de::Error::missing_field("payload"))?,
                    payload_truncated: payload_truncated
                        .ok_or_else(|| de::Error::missing_field("payloadTruncated"))?,
                    failure: failure.ok_or_else(|| de::Error::missing_field("failure"))?,
                    telemetry: telemetry.ok_or_else(|| de::Error::missing_field("telemetry"))?,
                })
            }
        }

        deserializer.deserialize_map(EventVisitor)
    }
}

/// Display mode for vendor extension frames in client UIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VendorExtensionDisplayMode {
    Hidden,
    CollapsedAfterDone,
    Expanded,
}

/// Visibility state for vendor extension frames in a specific turn phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionVisibilityState {
    Hidden,
    Collapsed,
    Expanded,
}

/// Explicit UI visibility rules enforcing non-negotiable visibility of
/// `pending_question` and `terminal_failure`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisibilityRulesV1 {
    pub pending_question: String,
    pub terminal_failure: String,
    pub vendor_extensions_in_progress: ExtensionVisibilityState,
    pub vendor_extensions_after_done: ExtensionVisibilityState,
}

/// Canonical vendor extension display policy (`agent-foundry.vendor-extension-display.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorExtensionDisplayV1 {
    pub schema_version: String,
    pub vendor_extension_display_mode: VendorExtensionDisplayMode,
    pub visibility_rules: VisibilityRulesV1,
}

impl VendorExtensionDisplayMode {
    /// Builds the canonical [`VendorExtensionDisplayV1`] policy for this display mode.
    ///
    /// `pending_question` and `terminal_failure` are unconditionally `"always_visible"`.
    pub fn to_policy(self) -> VendorExtensionDisplayV1 {
        let (in_progress, after_done) = match self {
            Self::Hidden => (
                ExtensionVisibilityState::Hidden,
                ExtensionVisibilityState::Hidden,
            ),
            Self::CollapsedAfterDone => (
                ExtensionVisibilityState::Expanded,
                ExtensionVisibilityState::Collapsed,
            ),
            Self::Expanded => (
                ExtensionVisibilityState::Expanded,
                ExtensionVisibilityState::Expanded,
            ),
        };
        VendorExtensionDisplayV1 {
            schema_version: VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION.to_string(),
            vendor_extension_display_mode: self,
            visibility_rules: VisibilityRulesV1 {
                pending_question: "always_visible".to_string(),
                terminal_failure: "always_visible".to_string(),
                vendor_extensions_in_progress: in_progress,
                vendor_extensions_after_done: after_done,
            },
        }
    }
}

/// Recovery lifecycle state enforcing non-terminal `recovery_scheduled` -> terminal transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryLifecycleState {
    RecoveryScheduled,
    RecoveryStarted,
    RecoverySkippedSettled,
    RecoveryFailed,
}

impl RecoveryLifecycleState {
    /// Returns `true` if this state is terminal.
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::RecoveryScheduled)
    }

    /// Returns `true` if transitioning from `self` to `next` is valid.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::RecoveryScheduled,
                Self::RecoveryStarted | Self::RecoverySkippedSettled | Self::RecoveryFailed
            )
        )
    }
}

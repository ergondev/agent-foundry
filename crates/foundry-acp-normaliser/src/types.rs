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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VendorTelemetryV1 {
    pub vendor_prefix: String,
    pub frame_type: String,
    pub reason: String,
    pub validation_error: Option<String>,
    pub harness_name: String,
    pub session_id: String,
    pub byte_size: u64,
}

/// Canonical normalised ACP event (`agent-foundry.acp-normalised-event.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

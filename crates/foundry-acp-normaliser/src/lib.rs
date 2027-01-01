#![forbid(unsafe_code)]
//! Canonical ACP normalisation layer, failure envelopes, versioned agent quirk
//! profiles, and vendor extension display policies for Agent Foundry.

pub mod journal;
pub mod normaliser;
pub mod profiles;
pub mod types;
pub mod validate;

pub use journal::{
    JournalConfig, JournalError, JournalRecord, RecoverableStdioJournal, compute_record_checksum,
};

pub use normaliser::{
    AcpNormaliser, AgentLogEntry, AgentLogReader, BusyBackoffState, DEFAULT_MAX_STDIO_LINE_BYTES,
    EscalationAction, InvalidArgumentAction, NoopLogReader, NormaliserConfig, PromptOutcome,
    RawAcpFrame, RecoveryOwnerGuard, ResumeAttempt, ResumeOutcome, StdioEofDrain, StdioFrame,
    StdioFrameReader, TurnContext, ZeroOutputClassification, classify_process_exit_from_eof_drain,
};
pub use profiles::{AgentQuirkProfile, QuirkProfileRegistry};
pub use types::{
    ACP_NORMALISED_EVENT_SCHEMA_VERSION, AcpEventKind, AcpNormalisedEventV1,
    ExtensionVisibilityState, FAILURE_ENVELOPE_SCHEMA_VERSION, FailureCategory, FailureEnvelopeV1,
    FailureOrigin, FailureStage, MAX_BOUNDED_PAYLOAD_BYTES, MAX_BOUNDED_STDERR_CHARS,
    RecoveryLifecycleState, VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION, VendorExtensionDisplayMode,
    VendorExtensionDisplayV1, VendorTelemetryV1, VisibilityRulesV1,
};
pub use validate::{
    ValidationError, is_valid_rfc3339, redact_and_bound_bytes, redact_and_bound_chars,
    redact_secrets, truncate_utf8_bytes, truncate_utf8_chars, validate_acp_normalised_event,
    validate_failure_envelope, validate_vendor_extension_display,
};

use thiserror::Error;

use crate::types::{
    ACP_NORMALISED_EVENT_SCHEMA_VERSION, AcpEventKind, AcpNormalisedEventV1,
    ExtensionVisibilityState, FAILURE_ENVELOPE_SCHEMA_VERSION, FailureCategory, FailureEnvelopeV1,
    FailureOrigin, FailureStage, MAX_BOUNDED_PAYLOAD_BYTES, MAX_BOUNDED_STDERR_CHARS,
    VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION, VendorExtensionDisplayMode, VendorExtensionDisplayV1,
};

/// Validation failure collecting all invariant violations discovered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("acp contract validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
}

impl ValidationError {
    fn finish(violations: Vec<String>) -> Result<(), Self> {
        if violations.is_empty() {
            Ok(())
        } else {
            Err(Self { violations })
        }
    }
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Validates an RFC 3339 date-time string with mandatory timezone designator.
pub fn is_valid_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let parse_digits = |start: usize, len: usize| -> Option<u32> {
        let slice = bytes.get(start..start + len)?;
        if !slice.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };

    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }

    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(0, 4),
        parse_digits(5, 2),
        parse_digits(8, 2),
        parse_digits(11, 2),
        parse_digits(14, 2),
        parse_digits(17, 2),
    ) else {
        return false;
    };

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }

    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return false;
        }
    }

    match bytes.get(idx) {
        Some(b'Z') => idx + 1 == bytes.len(),
        Some(b'+' | b'-') => {
            if idx + 6 != bytes.len() || bytes.get(idx + 3) != Some(&b':') {
                return false;
            }
            let (Some(oh), Some(om)) = (parse_digits(idx + 1, 2), parse_digits(idx + 4, 2)) else {
                return false;
            };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

/// Safely truncates `input` to at most `max_bytes` UTF-8 bytes without splitting
/// a multi-byte character. Returns `(truncated_string, was_truncated)`.
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_string(), true)
}

/// Redacts common credential patterns (bearer tokens, API keys, PEM blocks,
/// basic auth, JWT-like tokens) from diagnostic/telemetry strings.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    const PREFIXES: &[&str] = &[
        "Bearer ",
        "Basic ",
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "AIza",
        "eyJ",
    ];
    for prefix in PREFIXES {
        while let Some(start) = out.find(prefix) {
            let after_prefix = start + prefix.len();
            let mut end = after_prefix;
            for (offset, ch) in out[after_prefix..].char_indices() {
                if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | '}' | ']' | ')' | ';') {
                    break;
                }
                end = after_prefix + offset + ch.len_utf8();
            }
            if end == after_prefix {
                // Avoid infinite loop if nothing followed the prefix.
                out.replace_range(start..after_prefix, "[REDACTED]");
            } else {
                out.replace_range(start..end, "[REDACTED]");
            }
        }
    }
    if let Some(begin) = out.find("-----BEGIN ") {
        out.replace_range(begin.., "[REDACTED_PEM]");
    }
    out
}

/// Validates a [`FailureEnvelopeV1`] against all v1 schema and cross-field invariants.
pub fn validate_failure_envelope(env: &FailureEnvelopeV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if env.schema_version != FAILURE_ENVELOPE_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{FAILURE_ENVELOPE_SCHEMA_VERSION}'"
        ));
    }
    if let Some(sig) = &env.signal
        && (!is_non_empty(sig) || sig.chars().count() > 64)
    {
        v.push("signal must be null or a non-empty string <= 64 chars".to_string());
    }
    if let Some(status) = env.http_status
        && !(100..=599).contains(&status)
    {
        v.push("httpStatus must be null or an integer in 100..=599".to_string());
    }
    if let Some(reset_at) = &env.reset_at
        && !is_valid_rfc3339(reset_at)
    {
        v.push("resetAt must be null or a valid RFC 3339 date-time string".to_string());
    }
    if !is_non_empty(&env.reason) || env.reason.chars().count() > 8192 {
        v.push("reason must be a non-empty non-whitespace string <= 8192 chars".to_string());
    }
    if let Some(stderr) = &env.bounded_stderr
        && stderr.chars().count() > MAX_BOUNDED_STDERR_CHARS
    {
        v.push(format!(
            "boundedStderr must be <= {MAX_BOUNDED_STDERR_CHARS} chars"
        ));
    }

    // Cross-field invariants
    if env.category == FailureCategory::LaunchFailure
        && env.stage == FailureStage::PreStart
        && env.exit_code == Some(64)
    {
        if env.origin != FailureOrigin::Launcher {
            v.push(
                "launch_failure at pre_start with exitCode == 64 requires origin == 'launcher'"
                    .to_string(),
            );
        }
        if env.turn_accepted {
            v.push(
                "launch_failure at pre_start with exitCode == 64 requires turnAccepted == false"
                    .to_string(),
            );
        }
    }
    if env.category == FailureCategory::UnknownStartOutcome && env.retryable {
        v.push("unknown_start_outcome requires retryable == false".to_string());
    }

    ValidationError::finish(v)
}

/// Validates an [`AcpNormalisedEventV1`] against all v1 schema and cross-field invariants.
pub fn validate_acp_normalised_event(event: &AcpNormalisedEventV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if event.schema_version != ACP_NORMALISED_EVENT_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{ACP_NORMALISED_EVENT_SCHEMA_VERSION}'"
        ));
    }
    if !is_non_empty(&event.event_id) || event.event_id.chars().count() > 256 {
        v.push("eventId must be a non-empty string <= 256 chars".to_string());
    }
    if !is_non_empty(&event.session_id) || event.session_id.chars().count() > 256 {
        v.push("sessionId must be a non-empty string <= 256 chars".to_string());
    }
    if let Some(turn_id) = &event.turn_id
        && (!is_non_empty(turn_id) || turn_id.chars().count() > 256)
    {
        v.push("turnId must be null or a non-empty string <= 256 chars".to_string());
    }
    if !is_valid_rfc3339(&event.occurred_at) {
        v.push("occurredAt must be a valid RFC 3339 date-time string".to_string());
    }
    if !is_non_empty(&event.harness_name) || event.harness_name.chars().count() > 128 {
        v.push("harnessName must be a non-empty string <= 128 chars".to_string());
    }
    if let Some(payload) = &event.payload {
        if payload.len() > MAX_BOUNDED_PAYLOAD_BYTES {
            v.push(format!(
                "payload must be <= {MAX_BOUNDED_PAYLOAD_BYTES} UTF-8 bytes"
            ));
        }
    } else if event.payload_truncated {
        v.push("payloadTruncated must be false when payload is null".to_string());
    }

    match (event.event_kind, &event.failure) {
        (AcpEventKind::TurnFailure, Some(failure)) => {
            if let Err(err) = validate_failure_envelope(failure) {
                for msg in err.violations {
                    v.push(format!("failure: {msg}"));
                }
            }
        }
        (AcpEventKind::TurnFailure, None) => {
            v.push("turn.failure requires non-null failure envelope".to_string());
        }
        (_, Some(_)) => {
            v.push("non-failure eventKind requires failure to be null".to_string());
        }
        (_, None) => {}
    }

    if matches!(
        event.event_kind,
        AcpEventKind::VendorExtensionUnrecognised | AcpEventKind::VendorExtensionMalformed
    ) {
        match &event.telemetry {
            None => v.push("vendor extension event requires telemetry object".to_string()),
            Some(t) => {
                if !is_non_empty(&t.vendor_prefix) || t.vendor_prefix.chars().count() > 128 {
                    v.push("telemetry.vendorPrefix must be non-empty <= 128 chars".to_string());
                }
                if !is_non_empty(&t.frame_type) || t.frame_type.chars().count() > 128 {
                    v.push("telemetry.frameType must be non-empty <= 128 chars".to_string());
                }
                if !is_non_empty(&t.reason) || t.reason.chars().count() > 1024 {
                    v.push("telemetry.reason must be non-empty <= 1024 chars".to_string());
                }
                if let Some(verr) = &t.validation_error
                    && (!is_non_empty(verr) || verr.chars().count() > 2048)
                {
                    v.push(
                        "telemetry.validationError must be null or non-empty <= 2048 chars"
                            .to_string(),
                    );
                }
                if event.event_kind == AcpEventKind::VendorExtensionMalformed
                    && t.validation_error.is_none()
                {
                    v.push(
                        "vendor.extension.malformed requires non-null telemetry.validationError"
                            .to_string(),
                    );
                }
                if !is_non_empty(&t.harness_name) || t.harness_name.chars().count() > 128 {
                    v.push("telemetry.harnessName must be non-empty <= 128 chars".to_string());
                }
                if !is_non_empty(&t.session_id) || t.session_id.chars().count() > 256 {
                    v.push("telemetry.sessionId must be non-empty <= 256 chars".to_string());
                }
                if t.byte_size > 1_073_741_824 {
                    v.push("telemetry.byteSize must be <= 1073741824".to_string());
                }
            }
        }
    }

    ValidationError::finish(v)
}

/// Validates a [`VendorExtensionDisplayV1`] policy against all v1 invariants.
pub fn validate_vendor_extension_display(
    policy: &VendorExtensionDisplayV1,
) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if policy.schema_version != VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION}'"
        ));
    }
    if policy.visibility_rules.pending_question != "always_visible" {
        v.push("visibilityRules.pending_question must equal 'always_visible'".to_string());
    }
    if policy.visibility_rules.terminal_failure != "always_visible" {
        v.push("visibilityRules.terminal_failure must equal 'always_visible'".to_string());
    }
    match policy.vendor_extension_display_mode {
        VendorExtensionDisplayMode::Hidden => {
            if policy.visibility_rules.vendor_extensions_in_progress
                != ExtensionVisibilityState::Hidden
                || policy.visibility_rules.vendor_extensions_after_done
                    != ExtensionVisibilityState::Hidden
            {
                v.push(
                    "hidden mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'hidden'"
                        .to_string(),
                );
            }
        }
        VendorExtensionDisplayMode::CollapsedAfterDone => {
            if policy.visibility_rules.vendor_extensions_after_done
                != ExtensionVisibilityState::Collapsed
            {
                v.push(
                    "collapsed_after_done mode requires vendor_extensions_after_done to be 'collapsed'"
                        .to_string(),
                );
            }
        }
        VendorExtensionDisplayMode::Expanded => {
            if policy.visibility_rules.vendor_extensions_in_progress
                != ExtensionVisibilityState::Expanded
                || policy.visibility_rules.vendor_extensions_after_done
                    != ExtensionVisibilityState::Expanded
            {
                v.push(
                    "expanded mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'expanded'"
                        .to_string(),
                );
            }
        }
    }

    ValidationError::finish(v)
}

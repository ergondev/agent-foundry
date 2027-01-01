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

/// Safely truncates `input` to at most `max_chars` Unicode scalar values.
/// Returns `(truncated_string, was_truncated)`.
pub fn truncate_utf8_chars(input: &str, max_chars: usize) -> (String, bool) {
    match input.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => (input[..byte_idx].to_string(), true),
        None => (input.to_string(), false),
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

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b'}' | b']' | b')' | b';' | b'&' | b'<' | b'>'
        )
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && !is_token_delimiter(bytes[end]) {
        end += 1;
    }
    end
}

fn try_match_url_creds(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Must start with an ASCII letter at a word boundary, e.g. `https://user:pass@host`.
    if !is_word_boundary_before(bytes, i) || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    // Scan scheme: [A-Za-z][A-Za-z0-9+.-]{0,23}://
    let mut j = i + 1;
    let scheme_limit = (i + 24).min(bytes.len());
    while j < scheme_limit
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'.' | b'-'))
    {
        j += 1;
    }
    if j + 3 > bytes.len() || &bytes[j..j + 3] != b"://" {
        return None;
    }
    let after_scheme = j + 3;
    // Scan bounded userinfo up to 256 bytes for `user:pass@`.
    let scan_limit = (after_scheme + 256).min(bytes.len());
    let mut k = after_scheme;
    let mut saw_colon = false;
    while k < scan_limit {
        let b = bytes[k];
        if b == b'@' {
            if saw_colon && k > after_scheme {
                return Some((after_scheme, k + 1));
            }
            return None;
        }
        if b == b':' {
            saw_colon = true;
        } else if b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'') {
            return None;
        }
        k += 1;
    }
    None
}

const SECRET_FIELD_KEYS: &[&[u8]] = &[
    b"refresh_token",
    b"access_token",
    b"client_secret",
    b"private_key",
    b"password",
    b"passwd",
    b"api_key",
    b"api-key",
    b"apikey",
    b"secret",
    b"token",
];

fn try_match_json_secret_field(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `"<key>"\s*:\s*"<value>"` starting at `i` where `bytes[i] == b'"'`.
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let key_start = i + 1;
    let mut matched_key_len = None;
    for key in SECRET_FIELD_KEYS {
        if starts_with_ignore_ascii_case(&bytes[key_start..], key)
            && bytes.get(key_start + key.len()) == Some(&b'"')
        {
            matched_key_len = Some(key.len());
            break;
        }
    }
    let key_len = matched_key_len?;
    let mut j = key_start + key_len + 1; // right after closing quote of key
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let val_open_quote = j;
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            // Return (prefix_end including opening quote, end including closing quote)
            return Some((val_open_quote + 1, j + 1));
        }
        j += 1;
    }
    // Unterminated JSON string value: redact to end of input.
    Some((val_open_quote + 1, bytes.len()))
}

fn try_match_kv_secret_field(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `key=value` or `key: value` at a word boundary.
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let mut matched_key_len = None;
    for key in SECRET_FIELD_KEYS {
        if starts_with_ignore_ascii_case(&bytes[i..], key) {
            let after = i + key.len();
            if matches!(bytes.get(after), Some(b'=')) {
                matched_key_len = Some((key.len(), true));
                break;
            }
        }
    }
    let (key_len, _is_eq) = matched_key_len?;
    let val_start = i + key_len + 1; // right after '='
    if val_start >= bytes.len() {
        return Some((val_start, val_start));
    }
    let val_end = if matches!(bytes[val_start], b'"' | b'\'') {
        let quote = bytes[val_start];
        let mut j = val_start + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                j += 1;
                break;
            }
            j += 1;
        }
        j
    } else {
        scan_token_end(bytes, val_start)
    };
    Some((val_start, val_end))
}

fn try_match_cookie_header(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let header_len = if starts_with_ignore_ascii_case(&bytes[i..], b"set-cookie:") {
        "set-cookie:".len()
    } else if starts_with_ignore_ascii_case(&bytes[i..], b"cookie:") {
        "cookie:".len()
    } else {
        return None;
    };
    let mut val_start = i + header_len;
    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
        val_start += 1;
    }
    let mut val_end = val_start;
    while val_end < bytes.len() && !matches!(bytes[val_end], b'\r' | b'\n' | b'"' | b'\'' | b'}') {
        val_end += 1;
    }
    Some((val_start, val_end))
}

fn try_match_auth_scheme(bytes: &[u8], i: usize) -> Option<usize> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let scheme_len = if starts_with_ignore_ascii_case(&bytes[i..], b"bearer") {
        6
    } else if starts_with_ignore_ascii_case(&bytes[i..], b"basic") {
        5
    } else {
        return None;
    };
    let mut j = i + scheme_len;
    if !matches!(bytes.get(j), Some(b' ' | b'\t')) {
        return None;
    }
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let token_end = scan_token_end(bytes, j);
    Some(token_end)
}

const TOKEN_PREFIXES: &[&[u8]] = &[
    b"sk_live_",
    b"sk_test_",
    b"sk-",
    b"glpat-",
    b"github_pat_",
    b"ghp_",
    b"gho_",
    b"ghs_",
    b"ghu_",
    b"xoxb-",
    b"xoxp-",
    b"xoxs-",
    b"AKIA",
    b"ASIA",
    b"AIza",
    b"eyJ",
];

fn try_match_token_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    for prefix in TOKEN_PREFIXES {
        if bytes[i..].starts_with(prefix) {
            let after_prefix = i + prefix.len();
            let end = scan_token_end(bytes, after_prefix);
            return Some(end.max(after_prefix));
        }
    }
    None
}

/// Redacts common credential patterns (bearer/basic tokens, API keys, PEM
/// blocks, cookies, URL credentials, JSON/KV secret fields, JWTs) from
/// diagnostic/telemetry strings in a single O(n) pass.
pub fn redact_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Fast-path non-trigger bytes (whitespace, punctuation, digits, etc.)
        if b < 0x80 && !b.is_ascii_alphabetic() && b != b'-' && b != b'"' {
            out.push(b as char);
            i += 1;
            continue;
        }

        // 1. PEM blocks (`-----BEGIN ... PRIVATE KEY-----` or generic `-----BEGIN ...`)
        if b == b'-' {
            if bytes[i..].starts_with(b"-----BEGIN ") {
                out.push_str("[REDACTED_PEM]");
                if let Some(end_rel) = input[i..].find("-----END ") {
                    let end_start = i + end_rel;
                    if let Some(nl_rel) = input[end_start..].find('\n') {
                        i = end_start + nl_rel + 1;
                    } else {
                        i = bytes.len();
                    }
                } else {
                    i = bytes.len();
                }
                continue;
            }
            out.push('-');
            i += 1;
            continue;
        }

        // 2. JSON secret fields (`"password": "..."`, `"api_key": "..."`, etc.)
        if b == b'"' {
            if let Some((val_content_start, after_closing_quote)) =
                try_match_json_secret_field(bytes, i)
            {
                out.push_str(&input[i..val_content_start]);
                out.push_str("[REDACTED]");
                if after_closing_quote <= bytes.len()
                    && after_closing_quote > val_content_start
                    && bytes[after_closing_quote - 1] == b'"'
                {
                    out.push('"');
                }
                i = after_closing_quote;
                continue;
            }
            out.push('"');
            i += 1;
            continue;
        }

        // All remaining patterns require a word boundary before `i` and ASCII alpha start.
        if b.is_ascii_alphabetic() && is_word_boundary_before(bytes, i) {
            // 3. Token prefixes (`sk-`, `sk_live_`, `glpat-`, `ghp_`, `AIza`, `eyJ`, etc.)
            if matches!(b, b's' | b'g' | b'x' | b'A' | b'e')
                && let Some(end) = try_match_token_prefix(bytes, i)
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // 4. Case-insensitive Bearer / Basic auth with 1+ horizontal whitespace
            if matches!(b, b'b' | b'B')
                && let Some(end) = try_match_auth_scheme(bytes, i)
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // 5. HTTP Cookie / Set-Cookie headers
            if matches!(b, b'c' | b'C' | b's' | b'S')
                && let Some((val_start, val_end)) = try_match_cookie_header(bytes, i)
            {
                out.push_str(&input[i..val_start]);
                out.push_str("[REDACTED]");
                i = val_end;
                continue;
            }

            // 6. Key=value secret fields (`refresh_token=...`, `access_token=...`, `password=...`, etc.)
            if matches!(
                b,
                b'r' | b'R' | b'a' | b'A' | b'c' | b'C' | b'p' | b'P' | b's' | b'S' | b't' | b'T'
            ) && let Some((val_start, val_end)) = try_match_kv_secret_field(bytes, i)
            {
                out.push_str(&input[i..val_start]);
                out.push_str("[REDACTED]");
                i = val_end;
                continue;
            }

            // 7. URL credentials (`scheme://user:pass@host`)
            if let Some((after_scheme, after_at)) = try_match_url_creds(bytes, i) {
                out.push_str(&input[i..after_scheme]);
                out.push_str("[REDACTED]@");
                i = after_at;
                continue;
            }
        }

        // Default: copy next ASCII byte or UTF-8 character verbatim.
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

/// Truncates `input` to `max_input_bytes` BEFORE running O(n) secret redaction,
/// then truncates the redacted output to `max_output_chars` Unicode scalar values.
pub fn redact_and_bound_chars(
    input: &str,
    max_input_bytes: usize,
    max_output_chars: usize,
) -> (String, bool) {
    let (pre_capped, pre_trunc) = truncate_utf8_bytes(input, max_input_bytes);
    let redacted = redact_secrets(&pre_capped);
    let (bounded, post_trunc) = truncate_utf8_chars(&redacted, max_output_chars);
    (bounded, pre_trunc || post_trunc)
}

/// Truncates `input` to `max_input_bytes` BEFORE running O(n) secret redaction,
/// then truncates the redacted output to `max_output_bytes` UTF-8 bytes.
pub fn redact_and_bound_bytes(
    input: &str,
    max_input_bytes: usize,
    max_output_bytes: usize,
) -> (String, bool) {
    let (pre_capped, pre_trunc) = truncate_utf8_bytes(input, max_input_bytes);
    let redacted = redact_secrets(&pre_capped);
    let (bounded, post_trunc) = truncate_utf8_bytes(&redacted, max_output_bytes);
    (bounded, pre_trunc || post_trunc)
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

    let validate_telemetry = |t: &crate::types::VendorTelemetryV1, v: &mut Vec<String>| {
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
            v.push("telemetry.validationError must be null or non-empty <= 2048 chars".to_string());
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
    };

    if matches!(
        event.event_kind,
        AcpEventKind::VendorExtensionUnrecognised | AcpEventKind::VendorExtensionMalformed
    ) {
        match &event.telemetry {
            None => v.push("vendor extension event requires telemetry object".to_string()),
            Some(t) => {
                validate_telemetry(t, &mut v);
                if event.event_kind == AcpEventKind::VendorExtensionMalformed
                    && t.validation_error.is_none()
                {
                    v.push(
                        "vendor.extension.malformed requires non-null telemetry.validationError"
                            .to_string(),
                    );
                }
            }
        }
    } else if let Some(t) = &event.telemetry {
        validate_telemetry(t, &mut v);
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

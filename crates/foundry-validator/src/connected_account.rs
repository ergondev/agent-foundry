//! Strict Draft 2020-12 parity validator for `connected-account-v1`
//! (`agent-foundry.connected-account.v1`).
//!
//! Security invariant: error messages report only field paths and violated rules.
//! They NEVER echo raw field values, unknown property names, or invalid enum values
//! that might accidentally contain a secret.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};
use unicode_normalization::is_nfc;

use crate::approval_contract::is_valid_rfc3339;

const MAX_VALIDATION_ERRORS: usize = 32;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

pub const CONNECTED_ACCOUNT_SCHEMA_VERSION: &str = "agent-foundry.connected-account.v1";
pub const APPROVAL_CONTRACT_VERSION: &str = "agent-resource.approval-contract.v1";

pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
pub const MIN_LEASE_TTL_SECONDS: u64 = 30;
pub const MAX_LEASE_TTL_SECONDS: u64 = 3_600;
pub const MAX_AAD_VERSION: u64 = 65_535;

const TOP_REQUIRED: &[&str] = &[
    "schemaVersion",
    "accountId",
    "provider",
    "displayName",
    "authScheme",
    "custodyMode",
    "rotationState",
    "tokenGeneration",
    "fencingToken",
];
const TOP_OPTIONAL: &[&str] = &[
    "subject",
    "tenant",
    "issuer",
    "pendingRotationId",
    "leaseTtlSeconds",
    "allowLocalDevEndpoints",
    "tokenEndpoint",
    "issuerUrl",
    "proxyUpstream",
    "scopes",
    "federation",
    "approvalPolicy",
    "credentialRef",
    "encryption",
    "metadata",
];

const AUTH_SCHEMES: &[&str] = &[
    "oauth2_rotating",
    "oauth2_static",
    "oidc_federated",
    "saml_sso",
    "cookie_csrf",
    "api_key",
    "mtls",
    "broker_credentials",
    "custom_plugin",
];
const CUSTODY_MODES: &[&str] = &["proxy_only", "short_lived_lease"];
const ROTATION_STATES: &[&str] = &[
    "active",
    "pending_rotation",
    "recovery_needed",
    "revoked",
    "expired",
];
const ENCRYPTION_ALGORITHMS: &[&str] = &["xchacha20poly1305", "aes256gcm"];

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "clientsecret",
    "secret",
    "password",
    "apikey",
    "privatekey",
    "cookie",
    "authorization",
    "bearertoken",
    "sessiontoken",
];

const SECRET_VALUE_PREFIXES: &[&str] = &[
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
    "Bearer ",
    "Basic ",
    "eyJ",
    "-----BEGIN ",
    "LS0tLS1CRUdJTi",
];

fn push_error(errors: &mut Vec<String>, msg: String) -> bool {
    if errors.len() < MAX_VALIDATION_ERRORS {
        errors.push(msg);
        true
    } else {
        false
    }
}

fn finalize_errors(mut errors: Vec<String>, truncated: bool) -> Result<(), Vec<String>> {
    if truncated {
        errors.push(OMITTED_ERRORS_NOTE.to_string());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars()
        .any(|c| (c as u32) <= 0x1F || (0x7F..=0x9F).contains(&(c as u32)))
}

fn normalize_key_for_secret_check(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_forbidden_secret_key(key: &str) -> bool {
    let norm = normalize_key_for_secret_check(key);
    FORBIDDEN_SECRET_KEYS.contains(&norm.as_str())
}

fn percent_decode_ascii(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if decoded.is_ascii() {
                out.push(decoded as char);
                i += 3;
                continue;
            }
        }
        let ch = s[i..].chars().next().expect("valid UTF-8 char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn looks_like_plaintext_secret(s: &str) -> bool {
    let trimmed = s.trim_start();
    if SECRET_VALUE_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }
    if s.contains('/') || s.contains('%') || s.contains(':') {
        let decoded = percent_decode_ascii(s);
        for candidate in [s, decoded.as_str()] {
            if SECRET_VALUE_PREFIXES
                .iter()
                .any(|prefix| candidate.trim_start().starts_with(prefix))
            {
                return true;
            }
            if candidate
                .split(['/', '?', '&', '=', ':'])
                .filter(|seg| !seg.is_empty())
                .any(|seg| {
                    let t = seg.trim_start();
                    SECRET_VALUE_PREFIXES
                        .iter()
                        .any(|prefix| t.starts_with(prefix))
                })
            {
                return true;
            }
        }
    }
    false
}

fn check_keys(
    obj: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
    prefix: &str,
    errors: &mut Vec<String>,
) -> bool {
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|k| !obj.contains_key(*k))
        .collect();
    if !missing.is_empty()
        && !push_error(
            errors,
            format!("{prefix}missing required fields: {missing:?}"),
        )
    {
        return true;
    }

    let mut has_secret_key = false;
    let mut unknown_count: usize = 0;
    for k in obj.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            if is_forbidden_secret_key(k) {
                has_secret_key = true;
            } else {
                unknown_count += 1;
            }
        }
    }
    if has_secret_key
        && !push_error(
            errors,
            format!("{prefix}contains forbidden plaintext secret field"),
        )
    {
        return true;
    }
    if unknown_count > 0
        && !push_error(
            errors,
            format!("{prefix}contains {unknown_count} unexpected field(s)"),
        )
    {
        return true;
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn is_valid_account_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
        && is_nfc(s)
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'.'
                || b == b'_'
                || b == b':'
                || b == b'/'
                || b == b'-'
        })
}

fn is_valid_provider_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 64
        && is_nfc(s)
        && first.is_ascii_lowercase()
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}

fn is_valid_pending_rotation_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
        && is_nfc(s)
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_valid_grant_scope_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 64
        && is_nfc(s)
        && first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_valid_display_string(val: &Value, max_chars: usize) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    !s.is_empty()
        && s.chars().count() <= max_chars
        && s.chars().any(|c| !c.is_whitespace())
        && !has_control_chars(s)
        && is_nfc(s)
}

fn is_valid_scope_string(val: &Value) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    !s.is_empty()
        && s.chars().count() <= 128
        && !s.chars().any(char::is_whitespace)
        && !has_control_chars(s)
        && is_nfc(s)
}

fn is_valid_credential_ref(s: &str) -> bool {
    let char_len = s.chars().count();
    if !(3..=512).contains(&char_len) || has_control_chars(s) || !is_nfc(s) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if scheme.is_empty() || rest.is_empty() {
        return false;
    }
    let mut sbytes = scheme.bytes();
    let Some(first) = sbytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && sbytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
        && !rest
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '?' | '#'))
}

fn is_numeric_label(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if p.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    p.strip_prefix("0x")
        .or_else(|| p.strip_prefix("0X"))
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_numeric_only_ipv4(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if !parts.iter().all(|p| is_numeric_label(p)) {
        return false;
    }
    // Any numeric-only host with != 4 labels (e.g. 2130706433, 127.1, 169.254.43518, 0x7f.1)
    // is a shorthand/non-canonical IPv4 literal and must be rejected.
    if parts.len() != 4 {
        return true;
    }
    // Reject octal/hex dotted 4-label IPv4 forms (e.g. 0177.0.0.1, 0x7f.0.0.1).
    parts.iter().any(|p| {
        p.starts_with("0x")
            || p.starts_with("0X")
            || (p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn is_always_blocked_ip_or_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains('_') || is_numeric_only_ipv4(&lower) {
        return true;
    }
    if let Ok(v4) = lower.parse::<Ipv4Addr>() {
        // Cloud metadata / link-local (169.254.0.0/16) and unspecified (0.0.0.0).
        return v4.is_link_local() || v4.is_unspecified();
    }
    if let Ok(v6) = lower.parse::<Ipv6Addr>() {
        let seg0 = v6.segments()[0];
        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return mapped.is_link_local() || mapped.is_unspecified();
        }
        return is_link_local || v6.is_unspecified();
    }
    false
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    if let Ok(v4) = lower.parse::<Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = lower.parse::<Ipv6Addr>() {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return mapped.is_loopback();
        }
        return v6.is_loopback();
    }
    false
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(1..=65535))
}

fn is_valid_endpoint_url(s: &str, allow_local_dev: bool) -> bool {
    let char_len = s.chars().count();
    if !(8..=512).contains(&char_len) || has_control_chars(s) || !is_nfc(s) {
        return false;
    }
    if s.chars()
        .any(|c| c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return false;
    }
    let (is_https, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || !authority.is_ascii()
        || authority.contains('%')
        || authority.contains('\\')
    {
        return false;
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if ipv6_str.is_empty() || ipv6_str.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return false;
            };
            if !is_valid_port(port) {
                return false;
            }
        }
        ipv6_str
    } else {
        if authority.contains('[') || authority.contains(']') {
            return false;
        }
        match authority.split_once(':') {
            Some((h, port)) => {
                if !is_valid_port(port) {
                    return false;
                }
                h
            }
            None => authority,
        }
    };
    if host.is_empty() || is_always_blocked_ip_or_host(host) {
        return false;
    }
    let is_loopback = is_loopback_host(host);
    if !is_https && (!allow_local_dev || !is_loopback) {
        return false;
    }
    if is_loopback && !allow_local_dev {
        return false;
    }
    true
}

fn uri_has_secret_segment(s: &str) -> bool {
    if looks_like_plaintext_secret(s) {
        return true;
    }
    let Some((_, rest)) = s.split_once("://") else {
        return false;
    };
    rest.split(['/', '?', '&', '=', ':'])
        .filter(|seg| !seg.is_empty())
        .any(looks_like_plaintext_secret)
}

fn check_no_plaintext_secret(val: &Value, path: &str, errors: &mut Vec<String>) -> bool {
    if let Some(s) = val.as_str()
        && looks_like_plaintext_secret(s)
    {
        return !push_error(
            errors,
            format!("{path} must not contain a plaintext secret"),
        );
    }
    false
}

fn check_uri_no_plaintext_secret(val: &Value, path: &str, errors: &mut Vec<String>) -> bool {
    if let Some(s) = val.as_str()
        && uri_has_secret_segment(s)
    {
        return !push_error(
            errors,
            format!("{path} must not contain a plaintext secret"),
        );
    }
    false
}

/// Validates a parsed JSON value as `agent-foundry.connected-account.v1`.
pub fn validate_connected_account_value(value: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let Some(obj) = value.as_object() else {
        return Err(vec!["connected account must be a JSON object".to_string()]);
    };

    if check_keys(obj, TOP_REQUIRED, TOP_OPTIONAL, "", &mut errors) {
        return finalize_errors(errors, true);
    }

    if obj.get("schemaVersion").and_then(Value::as_str) != Some(CONNECTED_ACCOUNT_SCHEMA_VERSION)
        && !push_error(
            &mut errors,
            format!("schemaVersion must equal '{CONNECTED_ACCOUNT_SCHEMA_VERSION}'"),
        )
    {
        return finalize_errors(errors, true);
    }

    if let Some(aid) = obj.get("accountId") {
        if !aid.as_str().is_some_and(is_valid_account_id)
            && !push_error(
                &mut errors,
                "accountId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                    .to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if check_no_plaintext_secret(aid, "accountId", &mut errors) {
            return finalize_errors(errors, true);
        }
    }

    if let Some(prov) = obj.get("provider") {
        if !prov.as_str().is_some_and(is_valid_provider_id)
            && !push_error(
                &mut errors,
                "provider must match ^[a-z][a-z0-9._-]{0,63}$ and be NFC-normalized".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if check_no_plaintext_secret(prov, "provider", &mut errors) {
            return finalize_errors(errors, true);
        }
    }

    if let Some(dn) = obj.get("displayName") {
        if !is_valid_display_string(dn, 256)
            && !push_error(
                &mut errors,
                "displayName must be a non-empty NFC string <= 256 chars without control characters"
                    .to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if check_no_plaintext_secret(dn, "displayName", &mut errors) {
            return finalize_errors(errors, true);
        }
    }

    for (field, max_len) in [("subject", 256), ("tenant", 128), ("issuer", 256)] {
        if let Some(v) = obj.get(field) {
            if !is_valid_display_string(v, max_len)
                && !push_error(
                    &mut errors,
                    format!(
                        "{field} must be a non-empty NFC string <= {max_len} chars without control characters"
                    ),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(v, field, &mut errors) {
                return finalize_errors(errors, true);
            }
        }
    }

    if !obj
        .get("authScheme")
        .and_then(Value::as_str)
        .is_some_and(|s| AUTH_SCHEMES.contains(&s))
        && !push_error(
            &mut errors,
            "authScheme must be a supported enum value".to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    let custody_mode = obj.get("custodyMode").and_then(Value::as_str);
    if !custody_mode.is_some_and(|s| CUSTODY_MODES.contains(&s))
        && !push_error(
            &mut errors,
            "custodyMode must be one of: proxy_only, short_lived_lease".to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    let rotation_state = obj.get("rotationState").and_then(Value::as_str);
    if !rotation_state.is_some_and(|s| ROTATION_STATES.contains(&s))
        && !push_error(
            &mut errors,
            "rotationState must be one of: active, pending_rotation, recovery_needed, revoked, expired"
                .to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    match obj.get("tokenGeneration").and_then(Value::as_u64) {
        Some(n) if (1..=MAX_SAFE_INT).contains(&n) => {}
        _ => {
            if !push_error(
                &mut errors,
                format!("tokenGeneration must be an integer in 1..={MAX_SAFE_INT}"),
            ) {
                return finalize_errors(errors, true);
            }
        }
    }

    let fencing_token = obj.get("fencingToken").and_then(Value::as_u64);
    match fencing_token {
        Some(n) if n <= MAX_SAFE_INT => {}
        _ => {
            if !push_error(
                &mut errors,
                format!("fencingToken must be an integer in 0..={MAX_SAFE_INT}"),
            ) {
                return finalize_errors(errors, true);
            }
        }
    }

    let has_pending_id = obj.contains_key("pendingRotationId");
    if let Some(pid_val) = obj.get("pendingRotationId") {
        if !pid_val.as_str().is_some_and(is_valid_pending_rotation_id)
            && !push_error(
                &mut errors,
                "pendingRotationId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ and be NFC-normalized"
                    .to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if check_no_plaintext_secret(pid_val, "pendingRotationId", &mut errors) {
            return finalize_errors(errors, true);
        }
    }
    if rotation_state == Some("pending_rotation") {
        if !has_pending_id
            && !push_error(
                &mut errors,
                "pendingRotationId is required when rotationState is 'pending_rotation'"
                    .to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if matches!(fencing_token, Some(0))
            && !push_error(
                &mut errors,
                "fencingToken must be >= 1 when rotationState is 'pending_rotation'".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
    }
    if matches!(rotation_state, Some("active" | "revoked" | "expired")) && has_pending_id
        && !push_error(
            &mut errors,
            "pendingRotationId must be omitted unless rotationState is 'pending_rotation' or 'recovery_needed'"
                .to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    if let Some(ttl_val) = obj.get("leaseTtlSeconds") {
        match ttl_val.as_u64() {
            Some(ttl) if (MIN_LEASE_TTL_SECONDS..=MAX_LEASE_TTL_SECONDS).contains(&ttl) => {}
            _ => {
                if !push_error(
                    &mut errors,
                    format!(
                        "leaseTtlSeconds must be an integer in {MIN_LEASE_TTL_SECONDS}..={MAX_LEASE_TTL_SECONDS}"
                    ),
                ) {
                    return finalize_errors(errors, true);
                }
            }
        }
    } else if custody_mode == Some("short_lived_lease")
        && !push_error(
            &mut errors,
            "leaseTtlSeconds is required when custodyMode is 'short_lived_lease'".to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    let allow_local_dev = match obj.get("allowLocalDevEndpoints") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            if !push_error(
                &mut errors,
                "allowLocalDevEndpoints must be a boolean".to_string(),
            ) {
                return finalize_errors(errors, true);
            }
            false
        }
    };

    for field in ["tokenEndpoint", "issuerUrl", "proxyUpstream"] {
        if let Some(url_val) = obj.get(field) {
            if !url_val
                .as_str()
                .is_some_and(|s| is_valid_endpoint_url(s, allow_local_dev))
                && !push_error(
                    &mut errors,
                    format!(
                        "{field} must be a valid https:// URL without userinfo, query, fragment, backslash, percent-encoding, or control characters (loopback allowed only when allowLocalDevEndpoints is true; metadata/unspecified addresses always rejected)"
                    ),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_uri_no_plaintext_secret(url_val, field, &mut errors) {
                return finalize_errors(errors, true);
            }
        }
    }

    if let Some(scopes_val) = obj.get("scopes") {
        let Some(scopes) = scopes_val.as_array() else {
            return finalize_errors(
                vec!["scopes must be an array of strings (never null)".to_string()],
                false,
            );
        };
        if scopes.len() > 64 {
            push_error(&mut errors, "scopes must have at most 64 items".to_string());
        }
        let mut seen = BTreeSet::new();
        for (idx, item) in scopes.iter().enumerate() {
            if !is_valid_scope_string(item) {
                if !push_error(
                    &mut errors,
                    format!(
                        "scopes[{idx}] must be a non-empty NFC string <= 128 chars without whitespace or control characters"
                    ),
                ) {
                    return finalize_errors(errors, true);
                }
                continue;
            }
            let s = item.as_str().unwrap_or_default();
            if !seen.insert(s)
                && !push_error(
                    &mut errors,
                    format!("scopes[{idx}] duplicates an earlier entry"),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(item, &format!("scopes[{idx}]"), &mut errors) {
                return finalize_errors(errors, true);
            }
        }
    }

    if let Some(fed_val) = obj.get("federation") {
        let Some(fobj) = fed_val.as_object() else {
            push_error(
                &mut errors,
                "federation must be an object (never null)".to_string(),
            );
            return finalize_errors(errors, false);
        };
        if check_keys(
            fobj,
            &[],
            &["audience", "subjectPattern", "workloadIdentityProvider"],
            "federation.",
            &mut errors,
        ) {
            return finalize_errors(errors, true);
        }
        for field in ["audience", "subjectPattern", "workloadIdentityProvider"] {
            if let Some(v) = fobj.get(field) {
                if !is_valid_display_string(v, 256)
                    && !push_error(
                        &mut errors,
                        format!(
                            "federation.{field} must be a non-empty NFC string <= 256 chars without control characters"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
                if check_no_plaintext_secret(v, &format!("federation.{field}"), &mut errors) {
                    return finalize_errors(errors, true);
                }
            }
        }
    }

    if let Some(ap_val) = obj.get("approvalPolicy") {
        let Some(aobj) = ap_val.as_object() else {
            push_error(
                &mut errors,
                "approvalPolicy must be an object (never null)".to_string(),
            );
            return finalize_errors(errors, false);
        };
        if check_keys(
            aobj,
            &["contractVersion", "policyId", "requireApproval"],
            &["defaultGrantScope"],
            "approvalPolicy.",
            &mut errors,
        ) {
            return finalize_errors(errors, true);
        }
        if aobj.get("contractVersion").and_then(Value::as_str) != Some(APPROVAL_CONTRACT_VERSION)
            && !push_error(
                &mut errors,
                format!("approvalPolicy.contractVersion must equal '{APPROVAL_CONTRACT_VERSION}'"),
            )
        {
            return finalize_errors(errors, true);
        }
        if let Some(pid) = aobj.get("policyId") {
            if !pid.as_str().is_some_and(is_valid_account_id)
                && !push_error(
                    &mut errors,
                    "approvalPolicy.policyId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                        .to_string(),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(pid, "approvalPolicy.policyId", &mut errors) {
                return finalize_errors(errors, true);
            }
        }
        if !aobj.get("requireApproval").is_some_and(Value::is_boolean)
            && !push_error(
                &mut errors,
                "approvalPolicy.requireApproval must be a boolean".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if let Some(scope_val) = aobj.get("defaultGrantScope") {
            if !scope_val.as_str().is_some_and(is_valid_grant_scope_id)
                && !push_error(
                    &mut errors,
                    "approvalPolicy.defaultGrantScope must match ^[a-z][a-z0-9_]{0,63}$ and be NFC-normalized"
                        .to_string(),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(scope_val, "approvalPolicy.defaultGrantScope", &mut errors)
            {
                return finalize_errors(errors, true);
            }
        }
    }

    if let Some(cred_val) = obj.get("credentialRef") {
        if !cred_val.as_str().is_some_and(is_valid_credential_ref)
            && !push_error(
                &mut errors,
                "credentialRef must be a valid NFC URI pointer (3..=512 chars, no whitespace, userinfo, query, fragment, or control characters)"
                    .to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if check_uri_no_plaintext_secret(cred_val, "credentialRef", &mut errors) {
            return finalize_errors(errors, true);
        }
    }

    if let Some(enc_val) = obj.get("encryption") {
        let Some(eobj) = enc_val.as_object() else {
            push_error(
                &mut errors,
                "encryption must be an object (never null)".to_string(),
            );
            return finalize_errors(errors, false);
        };
        if check_keys(
            eobj,
            &["algorithm", "keyId", "aadVersion"],
            &[],
            "encryption.",
            &mut errors,
        ) {
            return finalize_errors(errors, true);
        }
        if !eobj
            .get("algorithm")
            .and_then(Value::as_str)
            .is_some_and(|s| ENCRYPTION_ALGORITHMS.contains(&s))
            && !push_error(
                &mut errors,
                "encryption.algorithm must be one of: xchacha20poly1305, aes256gcm".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if let Some(kid) = eobj.get("keyId") {
            if !kid.as_str().is_some_and(is_valid_account_id)
                && !push_error(
                    &mut errors,
                    "encryption.keyId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                        .to_string(),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(kid, "encryption.keyId", &mut errors) {
                return finalize_errors(errors, true);
            }
        }
        match eobj.get("aadVersion").and_then(Value::as_u64) {
            Some(v) if (1..=MAX_AAD_VERSION).contains(&v) => {}
            _ => {
                if !push_error(
                    &mut errors,
                    format!("encryption.aadVersion must be an integer in 1..={MAX_AAD_VERSION}"),
                ) {
                    return finalize_errors(errors, true);
                }
            }
        }
    }

    if let Some(meta_val) = obj.get("metadata") {
        let Some(mobj) = meta_val.as_object() else {
            push_error(
                &mut errors,
                "metadata must be an object (never null)".to_string(),
            );
            return finalize_errors(errors, false);
        };
        if check_keys(
            mobj,
            &[],
            &["createdAt", "updatedAt", "lastRotatedAt", "owner", "tags"],
            "metadata.",
            &mut errors,
        ) {
            return finalize_errors(errors, true);
        }
        for ts_field in ["createdAt", "updatedAt", "lastRotatedAt"] {
            if let Some(ts_val) = mobj.get(ts_field)
                && !ts_val.as_str().is_some_and(is_valid_rfc3339)
                && !push_error(
                    &mut errors,
                    format!("metadata.{ts_field} must be a valid RFC 3339 date-time string"),
                )
            {
                return finalize_errors(errors, true);
            }
        }
        if let Some(owner_val) = mobj.get("owner") {
            if !is_valid_display_string(owner_val, 128)
                && !push_error(
                    &mut errors,
                    "metadata.owner must be a non-empty NFC string <= 128 chars without control characters"
                        .to_string(),
                )
            {
                return finalize_errors(errors, true);
            }
            if check_no_plaintext_secret(owner_val, "metadata.owner", &mut errors) {
                return finalize_errors(errors, true);
            }
        }
        if let Some(tags_val) = mobj.get("tags") {
            let Some(tags) = tags_val.as_array() else {
                push_error(
                    &mut errors,
                    "metadata.tags must be an array of strings (never null)".to_string(),
                );
                return finalize_errors(errors, false);
            };
            if tags.len() > 32 {
                push_error(
                    &mut errors,
                    "metadata.tags must have at most 32 items".to_string(),
                );
            }
            let mut seen = BTreeSet::new();
            for (idx, item) in tags.iter().enumerate() {
                if !is_valid_display_string(item, 64) {
                    if !push_error(
                        &mut errors,
                        format!(
                            "metadata.tags[{idx}] must be a non-empty NFC string <= 64 chars without control characters"
                        ),
                    ) {
                        return finalize_errors(errors, true);
                    }
                    continue;
                }
                let s = item.as_str().unwrap_or_default();
                if !seen.insert(s)
                    && !push_error(
                        &mut errors,
                        format!("metadata.tags[{idx}] duplicates an earlier entry"),
                    )
                {
                    return finalize_errors(errors, true);
                }
                if check_no_plaintext_secret(item, &format!("metadata.tags[{idx}]"), &mut errors) {
                    return finalize_errors(errors, true);
                }
            }
        }
    }

    finalize_errors(errors, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_account() -> Value {
        json!({
            "schemaVersion": CONNECTED_ACCOUNT_SCHEMA_VERSION,
            "accountId": "acct:github-prod",
            "provider": "oauth2",
            "displayName": "GitHub Production",
            "authScheme": "oauth2_rotating",
            "custodyMode": "proxy_only",
            "rotationState": "active",
            "tokenGeneration": 1,
            "fencingToken": 0
        })
    }

    #[test]
    fn errors_never_echo_secret_values_or_unknown_keys() {
        let sentinel_enum = "sk-secret-enum-sentinel-value";
        let sentinel_key = "refreshToken";
        let sentinel_val = "ghp_supersecretplaintextvalue12345";
        let mut doc = base_account();
        doc["authScheme"] = json!(sentinel_enum);
        doc["displayName"] = json!(sentinel_val);
        doc[sentinel_key] = json!("never-echo-me");

        let errs = validate_connected_account_value(&doc).unwrap_err();
        for err in &errs {
            assert!(!err.contains(sentinel_enum), "leaked enum: {err}");
            assert!(!err.contains(sentinel_key), "leaked key: {err}");
            assert!(!err.contains(sentinel_val), "leaked value: {err}");
            assert!(!err.contains("never-echo-me"), "leaked secret: {err}");
        }
    }

    #[test]
    fn enforces_pending_rotation_and_terminal_state_invariants() {
        let mut pending = base_account();
        pending["rotationState"] = json!("pending_rotation");
        pending["fencingToken"] = json!(1);
        assert!(validate_connected_account_value(&pending).is_err());

        pending["pendingRotationId"] = json!("rot-2026-0001");
        assert!(validate_connected_account_value(&pending).is_ok());

        pending["fencingToken"] = json!(0);
        assert!(validate_connected_account_value(&pending).is_err());

        let mut active_with_pid = base_account();
        active_with_pid["pendingRotationId"] = json!("rot-stale");
        assert!(validate_connected_account_value(&active_with_pid).is_err());

        let mut recovery = base_account();
        recovery["rotationState"] = json!("recovery_needed");
        assert!(validate_connected_account_value(&recovery).is_ok());
        recovery["pendingRotationId"] = json!("rot-in-doubt");
        assert!(validate_connected_account_value(&recovery).is_ok());
    }

    #[test]
    fn rejects_secret_prefixes_across_identifiers_and_uris() {
        let mut doc = base_account();
        doc["accountId"] = json!("sk-secret-id");
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["accountId"] = json!("acct/ghp_secretsegment");
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["credentialRef"] = json!("vault://brokers/%67hp_secretencoded");
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["pendingRotationId"] = json!("ghp_secretrot");
        doc["rotationState"] = json!("pending_rotation");
        doc["fencingToken"] = json!(1);
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["credentialRef"] = json!("vault://ghp_secretpath");
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["encryption"] = json!({
            "algorithm": "xchacha20poly1305",
            "keyId": "AKIAEXAMPLEKEYID",
            "aadVersion": 1
        });
        assert!(validate_connected_account_value(&doc).is_err());

        let mut doc = base_account();
        doc["approvalPolicy"] = json!({
            "contractVersion": APPROVAL_CONTRACT_VERSION,
            "policyId": "sk-policy-secret",
            "requireApproval": true
        });
        assert!(validate_connected_account_value(&doc).is_err());
    }

    #[test]
    fn rejects_malformed_hosts_and_ssrf_targets() {
        for bad_url in [
            "https://[::1]evil.example/token",
            "https://[evil.example/token",
            "https://[]/xx",
            "https://[::1]:99999/token",
            "https://[::1]:x/token",
            "https://trusted.example\\.evil.example/token",
            "https://oauth%40evil.example/token",
            "https://oauth.example%00/token",
            "https://oauth.\u{202E}example/token",
            "https://oauth.example/token?access_token=ghp_abc",
            "https://169.254.169.254/latest/meta-data",
            "https://0.0.0.0/token",
            "https://[::]/token",
            "https://[fe80::1]/token",
            "https://2130706433/token",
            "https://0177.0.0.1/token",
            "https://0x7f.0.0.1/token",
            "https://127.0.0.1/token",
            "https://127.1/token",
            "https://127.0x.0x.1/token",
            "https://0x7f.1/token",
            "https://169.254.43518/token",
            "https://169.254.169.254./latest/meta-data",
            "https://0x1_0/token",
            "https://localhost/token",
            "https://localhost./token",
            "https://sub.localhost./token",
            "https://[::1]/token",
        ] {
            let mut doc = base_account();
            doc["tokenEndpoint"] = json!(bad_url);
            assert!(
                validate_connected_account_value(&doc).is_err(),
                "expected {bad_url} to be rejected without allowLocalDevEndpoints"
            );
        }

        // Metadata and unspecified remain blocked even with allowLocalDevEndpoints: true.
        for still_blocked in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://0.0.0.0/token",
            "https://2130706433/token",
            "http://[::ffff:169.254.169.254]/token",
        ] {
            let mut doc = base_account();
            doc["allowLocalDevEndpoints"] = json!(true);
            doc["tokenEndpoint"] = json!(still_blocked);
            assert!(
                validate_connected_account_value(&doc).is_err(),
                "expected {still_blocked} to remain rejected with allowLocalDevEndpoints"
            );
        }

        // IPv6 loopback allowed when allowLocalDevEndpoints: true.
        let mut doc = base_account();
        doc["allowLocalDevEndpoints"] = json!(true);
        doc["tokenEndpoint"] = json!("http://[::1]:8080/token");
        assert!(validate_connected_account_value(&doc).is_ok());
    }

    #[test]
    fn enforces_url_scheme_and_local_dev_rules() {
        let mut remote_http = base_account();
        remote_http["tokenEndpoint"] = json!("http://oauth.example/token");
        assert!(validate_connected_account_value(&remote_http).is_err());

        let mut local_without_flag = base_account();
        local_without_flag["tokenEndpoint"] = json!("http://127.0.0.1:8080/token");
        assert!(validate_connected_account_value(&local_without_flag).is_err());

        let mut local_with_flag = base_account();
        local_with_flag["allowLocalDevEndpoints"] = json!(true);
        local_with_flag["tokenEndpoint"] = json!("http://127.0.0.1:8080/token");
        local_with_flag["issuerUrl"] = json!("http://localhost:8081");
        assert!(validate_connected_account_value(&local_with_flag).is_ok());

        let mut remote_http_with_flag = base_account();
        remote_http_with_flag["allowLocalDevEndpoints"] = json!(true);
        remote_http_with_flag["proxyUpstream"] = json!("http://api.example/v1");
        assert!(validate_connected_account_value(&remote_http_with_flag).is_err());
    }

    #[test]
    fn rejects_float_token_generation_and_short_lived_lease_without_ttl() {
        let mut doc = base_account();
        doc["tokenGeneration"] = json!(1.0);
        assert!(validate_connected_account_value(&doc).is_err());

        let mut lease = base_account();
        lease["custodyMode"] = json!("short_lived_lease");
        assert!(validate_connected_account_value(&lease).is_err());

        lease["leaseTtlSeconds"] = json!(300);
        assert!(validate_connected_account_value(&lease).is_ok());
    }
}

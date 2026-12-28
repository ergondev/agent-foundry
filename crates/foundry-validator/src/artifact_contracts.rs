//! Strict Draft 2020-12 parity validators for `artifact-manifest-v1` and
//! `artifact-reference-v1` (`ergondev/agent-foundry`).

use std::collections::BTreeSet;

use semver::{Version, VersionReq};
use serde_json::{Map, Value};
use unicase::UniCase;
use unicode_normalization::is_nfc;

use crate::approval_contract::is_valid_rfc3339;

const MAX_VALIDATION_ERRORS: usize = 32;
const MAX_ECHOED_CHARS: usize = 64;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

pub const ARTIFACT_MANIFEST_SCHEMA_VERSION: &str = "agent-foundry.artifact-manifest.v1";
pub const ARTIFACT_REFERENCE_SCHEMA_VERSION: &str = "agent-foundry.artifact-reference.v1";

const MANIFEST_REQUIRED: &[&str] = &[
    "schemaVersion",
    "artifactId",
    "title",
    "version",
    "entry",
    "deliveryMode",
    "assets",
    "csp",
];
const MANIFEST_OPTIONAL: &[&str] = &["summary", "thumbnail", "hostCapabilities"];

const REFERENCE_REQUIRED: &[&str] = &[
    "schemaVersion",
    "artifactId",
    "revision",
    "title",
    "bundleDigest",
    "entry",
    "deliveryMode",
    "sandboxProfile",
];
const REFERENCE_OPTIONAL: &[&str] = &[
    "summary",
    "thumbnailUrl",
    "thumbnailAsset",
    "launchUrl",
    "requiredHostCapabilities",
    "createdAt",
];

const DELIVERY_MODES: &[&str] = &["singlefile", "multi-file"];
const CAPABILITY_KINDS: &[&str] = &["library", "sdk", "api", "tool"];

fn sanitize_label(value: &str) -> String {
    let mut out = String::new();
    for (count, ch) in value.chars().enumerate() {
        if count >= MAX_ECHOED_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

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
    let extra: Vec<String> = obj
        .keys()
        .filter(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
        .take(MAX_VALIDATION_ERRORS)
        .map(|k| sanitize_label(k))
        .collect();
    if !extra.is_empty() && !push_error(errors, format!("{prefix}unexpected fields: {extra:?}")) {
        return true;
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn has_control_chars(s: &str) -> bool {
    s.chars()
        .any(|c| (c as u32) <= 0x1F || (0x7F..=0x9F).contains(&(c as u32)))
}

fn has_bidi_override(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        (0x202A..=0x202E).contains(&u) || (0x2066..=0x2069).contains(&u)
    })
}

fn is_non_empty_len(val: &Value, max_chars: usize) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    !s.is_empty() && s.chars().count() <= max_chars && s.chars().any(|c| !c.is_whitespace())
}

fn is_valid_title(val: &Value) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    is_non_empty_len(val, 256) && !has_control_chars(s)
}

fn is_valid_artifact_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_valid_capability_id(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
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

fn is_sha256_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_bundle_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_sha256_hex_64)
}

fn is_valid_csp_hash(s: &str) -> bool {
    if s.len() != 51 {
        return false;
    }
    let Some(rest) = s.strip_prefix("sha256-") else {
        return false;
    };
    let Some(payload) = rest.strip_suffix('=') else {
        return false;
    };
    payload.len() == 43
        && payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_media_type_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
        )
}

fn is_valid_media_type(s: &str) -> bool {
    if !(3..=128).contains(&s.len()) {
        return false;
    }
    let mut parts = s.split(';');
    let Some(essence) = parts.next() else {
        return false;
    };
    let Some((top, sub)) = essence.split_once('/') else {
        return false;
    };
    if top.is_empty()
        || sub.is_empty()
        || !top.as_bytes()[0].is_ascii_alphanumeric()
        || !sub.as_bytes()[0].is_ascii_alphanumeric()
        || !top.bytes().all(is_media_type_token_char)
        || !sub.bytes().all(is_media_type_token_char)
    {
        return false;
    }
    for param in parts {
        let trimmed = param.trim_start_matches([' ', '\t']);
        let Some((k, v)) = trimmed.split_once('=') else {
            return false;
        };
        if k.is_empty()
            || v.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            || !v.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'+' || b == b'-'
            })
        {
            return false;
        }
    }
    true
}

fn is_disallowed_url_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
        || (c as u32) <= 0x1F
        || (0x7F..=0x9F).contains(&(c as u32))
        || matches!(c, '\u{00A0}' | '\u{2028}' | '\u{2029}')
}

fn is_valid_https_url(s: &str) -> bool {
    let char_len = s.chars().count();
    if !(9..=2048).contains(&char_len) {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    if s.chars().any(is_disallowed_url_char) {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    match authority.split_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => !authority.is_empty(),
    }
}

fn is_safe_nfc_asset_path(s: &str) -> bool {
    let char_len = s.chars().count();
    if char_len == 0 || char_len > 512 {
        return false;
    }
    if s.chars().next().is_some_and(char::is_whitespace)
        || s.chars().next_back().is_some_and(char::is_whitespace)
    {
        return false;
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains('\\') || s.contains(':') {
        return false;
    }
    if has_control_chars(s) || has_bidi_override(s) {
        return false;
    }
    for seg in s.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.chars().next().is_some_and(char::is_whitespace)
            || seg.chars().next_back().is_some_and(char::is_whitespace)
        {
            return false;
        }
    }
    is_nfc(s)
}

fn is_strict_semver_version(s: &str) -> bool {
    (5..=128).contains(&s.len()) && s.is_ascii() && Version::parse(s).is_ok()
}

fn is_strict_semver_clause(clause: &str) -> bool {
    let rest = if let Some(r) = clause
        .strip_prefix(">=")
        .or_else(|| clause.strip_prefix("<="))
    {
        r
    } else if let Some(r) = clause
        .strip_prefix('>')
        .or_else(|| clause.strip_prefix('<'))
        .or_else(|| clause.strip_prefix('='))
        .or_else(|| clause.strip_prefix('^'))
        .or_else(|| clause.strip_prefix('~'))
    {
        r
    } else {
        clause
    };
    !rest.is_empty() && rest.is_ascii() && Version::parse(rest).is_ok()
}

fn is_strict_semver_range(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 128 || !s.is_ascii() {
        return false;
    }
    if s == "*" {
        return true;
    }
    let parts: Vec<&str> = s.split(',').collect();
    if parts.is_empty() || parts.len() > 32 {
        return false;
    }
    for part in parts {
        let trimmed = part.trim_start_matches([' ', '\t']);
        if !is_strict_semver_clause(trimmed) {
            return false;
        }
    }
    VersionReq::parse(s).is_ok()
}

/// Validates a parsed JSON value against `agent-foundry.artifact-manifest.v1`.
pub fn validate_artifact_manifest_value(value: &Value) -> Result<(), Vec<String>> {
    let Some(obj) = value.as_object() else {
        return Err(vec!["artifact manifest must be a JSON object".to_string()]);
    };
    let mut errors = Vec::new();
    let _ = check_keys(obj, MANIFEST_REQUIRED, MANIFEST_OPTIONAL, "", &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }

    let mut truncated = false;
    if obj["schemaVersion"].as_str() != Some(ARTIFACT_MANIFEST_SCHEMA_VERSION) {
        truncated |= !push_error(
            &mut errors,
            format!("schemaVersion must equal '{ARTIFACT_MANIFEST_SCHEMA_VERSION}'"),
        );
    }
    if !truncated && !obj["artifactId"].as_str().is_some_and(is_valid_artifact_id) {
        truncated |= !push_error(
            &mut errors,
            "artifactId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$".to_string(),
        );
    }
    if !truncated && !is_valid_title(&obj["title"]) {
        truncated |= !push_error(
            &mut errors,
            "title must be a non-empty string <= 256 chars without control characters".to_string(),
        );
    }
    if !truncated
        && let Some(summary) = obj.get("summary")
        && !is_non_empty_len(summary, 2048)
    {
        truncated |= !push_error(
            &mut errors,
            "summary must be a non-empty string <= 2048 chars (never null)".to_string(),
        );
    }
    if !truncated
        && !obj["version"]
            .as_str()
            .is_some_and(is_strict_semver_version)
    {
        truncated |= !push_error(
            &mut errors,
            "version must be a valid ASCII SemVer string <= 128 chars".to_string(),
        );
    }

    let entry = obj["entry"].as_str();
    if !truncated && !entry.is_some_and(is_safe_nfc_asset_path) {
        truncated |= !push_error(
            &mut errors,
            "entry must be a safe NFC-normalized relative POSIX path".to_string(),
        );
    }
    if !truncated
        && !obj["deliveryMode"]
            .as_str()
            .is_some_and(|m| DELIVERY_MODES.contains(&m))
    {
        truncated |= !push_error(&mut errors, "invalid deliveryMode".to_string());
    }

    let thumbnail = obj.get("thumbnail");
    if !truncated
        && let Some(t) = thumbnail
        && !t.as_str().is_some_and(is_safe_nfc_asset_path)
    {
        truncated |= !push_error(
            &mut errors,
            "thumbnail must be a safe NFC-normalized relative POSIX path (never null)".to_string(),
        );
    }

    let mut exact_paths = BTreeSet::new();
    let mut folded_paths: BTreeSet<UniCase<&str>> = BTreeSet::new();
    if !truncated {
        match obj["assets"].as_array() {
            Some(arr) if !arr.is_empty() && arr.len() <= 4096 => {
                for (idx, item) in arr.iter().enumerate() {
                    if errors.len() >= MAX_VALIDATION_ERRORS {
                        truncated = true;
                        break;
                    }
                    let Some(aobj) = item.as_object() else {
                        truncated |=
                            !push_error(&mut errors, format!("assets[{idx}] must be an object"));
                        continue;
                    };
                    if check_keys(
                        aobj,
                        &["path", "mediaType", "sha256", "sizeBytes"],
                        &[],
                        &format!("assets[{idx}] "),
                        &mut errors,
                    ) {
                        truncated = true;
                        break;
                    }
                    if let Some(p) = aobj.get("path").and_then(Value::as_str) {
                        if !is_safe_nfc_asset_path(p) {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "assets[{idx}].path must be a safe NFC-normalized relative POSIX path"
                                ),
                            );
                        } else {
                            if !folded_paths.insert(UniCase::unicode(p)) {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "assets[{idx}].path collides under Unicode case-folding: {:?}",
                                        sanitize_label(p)
                                    ),
                                );
                            }
                            exact_paths.insert(p.to_string());
                        }
                    } else {
                        truncated |= !push_error(
                            &mut errors,
                            format!("assets[{idx}].path must be a string"),
                        );
                    }
                    if !aobj
                        .get("mediaType")
                        .and_then(Value::as_str)
                        .is_some_and(is_valid_media_type)
                    {
                        truncated |= !push_error(
                            &mut errors,
                            format!("assets[{idx}].mediaType must be a valid MIME type"),
                        );
                    }
                    if !aobj
                        .get("sha256")
                        .and_then(Value::as_str)
                        .is_some_and(is_sha256_hex_64)
                    {
                        truncated |= !push_error(
                            &mut errors,
                            format!("assets[{idx}].sha256 must be 64 lowercase hex chars"),
                        );
                    }
                    if !aobj.get("sizeBytes").is_some_and(|v| v.as_u64().is_some()) {
                        truncated |= !push_error(
                            &mut errors,
                            format!("assets[{idx}].sizeBytes must be a non-negative uint64"),
                        );
                    }
                }
            }
            _ => {
                truncated |= !push_error(
                    &mut errors,
                    "assets must be an array with 1..=4096 items".to_string(),
                );
            }
        }
    }

    if !truncated
        && let Some(e) = entry
        && !exact_paths.is_empty()
        && !exact_paths.contains(e)
    {
        truncated |= !push_error(
            &mut errors,
            format!(
                "entry path {:?} does not exist in assets",
                sanitize_label(e)
            ),
        );
    }
    if !truncated
        && let Some(t) = thumbnail.and_then(Value::as_str)
        && !exact_paths.is_empty()
        && !exact_paths.contains(t)
    {
        truncated |= !push_error(
            &mut errors,
            format!(
                "thumbnail path {:?} does not exist in assets",
                sanitize_label(t)
            ),
        );
    }

    if !truncated {
        match obj["csp"].as_object() {
            Some(cobj) => {
                if !check_keys(
                    cobj,
                    &["scriptHashes", "styleHashes"],
                    &[],
                    "csp ",
                    &mut errors,
                ) {
                    for hfield in ["scriptHashes", "styleHashes"] {
                        if let Some(arr) = cobj.get(hfield).and_then(Value::as_array) {
                            if arr.len() > 256 {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!("csp.{hfield} must have at most 256 items"),
                                );
                                continue;
                            }
                            let mut seen = BTreeSet::new();
                            for (idx, item) in arr.iter().enumerate() {
                                if let Some(h) = item.as_str() {
                                    if !is_valid_csp_hash(h) {
                                        truncated |= !push_error(
                                            &mut errors,
                                            format!(
                                                "csp.{hfield}[{idx}] must match ^sha256-[A-Za-z0-9+/]{{43}}=$"
                                            ),
                                        );
                                    } else if !seen.insert(h.to_string()) {
                                        truncated |= !push_error(
                                            &mut errors,
                                            format!("csp.{hfield}[{idx}] duplicate hash"),
                                        );
                                    }
                                } else {
                                    truncated |= !push_error(
                                        &mut errors,
                                        format!("csp.{hfield}[{idx}] must be a string"),
                                    );
                                }
                            }
                        } else {
                            truncated |=
                                !push_error(&mut errors, format!("csp.{hfield} must be an array"));
                        }
                    }
                } else {
                    truncated = true;
                }
            }
            None => {
                truncated |= !push_error(&mut errors, "csp must be an object".to_string());
            }
        }
    }

    if !truncated && let Some(hc) = obj.get("hostCapabilities") {
        match hc.as_object() {
            Some(hobj) => {
                if !check_keys(
                    hobj,
                    &[],
                    &["required", "optional"],
                    "hostCapabilities ",
                    &mut errors,
                ) {
                    let mut seen_ids = BTreeSet::new();
                    for bucket in ["required", "optional"] {
                        let Some(val) = hobj.get(bucket) else {
                            continue;
                        };
                        let Some(arr) = val.as_array() else {
                            truncated |= !push_error(
                                &mut errors,
                                format!("hostCapabilities.{bucket} must be an array (never null)"),
                            );
                            continue;
                        };
                        if arr.len() > 128 {
                            truncated |= !push_error(
                                &mut errors,
                                format!("hostCapabilities.{bucket} must have at most 128 items"),
                            );
                            continue;
                        }
                        for (idx, item) in arr.iter().enumerate() {
                            if errors.len() >= MAX_VALIDATION_ERRORS {
                                truncated = true;
                                break;
                            }
                            let Some(eobj) = item.as_object() else {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!("hostCapabilities.{bucket}[{idx}] must be an object"),
                                );
                                continue;
                            };
                            if check_keys(
                                eobj,
                                &["id", "kind"],
                                &["versionRange", "purpose"],
                                &format!("hostCapabilities.{bucket}[{idx}] "),
                                &mut errors,
                            ) {
                                truncated = true;
                                break;
                            }
                            if let Some(cid) = eobj.get("id").and_then(Value::as_str) {
                                if !is_valid_capability_id(cid) {
                                    truncated |= !push_error(
                                        &mut errors,
                                        format!("hostCapabilities.{bucket}[{idx}].id invalid"),
                                    );
                                } else if !seen_ids.insert(cid.to_string()) {
                                    truncated |= !push_error(
                                        &mut errors,
                                        format!(
                                            "hostCapabilities.{bucket}[{idx}].id duplicates {:?}",
                                            sanitize_label(cid)
                                        ),
                                    );
                                }
                            } else {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!("hostCapabilities.{bucket}[{idx}].id must be a string"),
                                );
                            }
                            if !eobj
                                .get("kind")
                                .and_then(Value::as_str)
                                .is_some_and(|k| CAPABILITY_KINDS.contains(&k))
                            {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!("hostCapabilities.{bucket}[{idx}].kind invalid"),
                                );
                            }
                            if let Some(vr) = eobj.get("versionRange")
                                && !vr.as_str().is_some_and(is_strict_semver_range)
                            {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "hostCapabilities.{bucket}[{idx}].versionRange must be a strict SemVer range"
                                    ),
                                );
                            }
                            if let Some(purpose) = eobj.get("purpose")
                                && !is_non_empty_len(purpose, 512)
                            {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "hostCapabilities.{bucket}[{idx}].purpose must be a non-empty string <= 512 chars (never null)"
                                    ),
                                );
                            }
                        }
                    }
                } else {
                    truncated = true;
                }
            }
            None => {
                truncated |= !push_error(
                    &mut errors,
                    "hostCapabilities must be an object (never null)".to_string(),
                );
            }
        }
    }

    finalize_errors(errors, truncated)
}

/// Validates a parsed JSON value against `agent-foundry.artifact-reference.v1`.
pub fn validate_artifact_reference_value(value: &Value) -> Result<(), Vec<String>> {
    let Some(obj) = value.as_object() else {
        return Err(vec!["artifact reference must be a JSON object".to_string()]);
    };
    let mut errors = Vec::new();
    let _ = check_keys(obj, REFERENCE_REQUIRED, REFERENCE_OPTIONAL, "", &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }

    let mut truncated = false;
    if obj["schemaVersion"].as_str() != Some(ARTIFACT_REFERENCE_SCHEMA_VERSION) {
        truncated |= !push_error(
            &mut errors,
            format!("schemaVersion must equal '{ARTIFACT_REFERENCE_SCHEMA_VERSION}'"),
        );
    }
    if !truncated && !obj["artifactId"].as_str().is_some_and(is_valid_artifact_id) {
        truncated |= !push_error(
            &mut errors,
            "artifactId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$".to_string(),
        );
    }
    if !truncated && !is_non_empty_len(&obj["revision"], 128) {
        truncated |= !push_error(
            &mut errors,
            "revision must be a non-empty string <= 128 chars".to_string(),
        );
    }
    if !truncated && !is_valid_title(&obj["title"]) {
        truncated |= !push_error(
            &mut errors,
            "title must be a non-empty string <= 256 chars without control characters".to_string(),
        );
    }
    if !truncated
        && let Some(summary) = obj.get("summary")
        && !is_non_empty_len(summary, 2048)
    {
        truncated |= !push_error(
            &mut errors,
            "summary must be a non-empty string <= 2048 chars (never null)".to_string(),
        );
    }
    if !truncated
        && !obj["bundleDigest"]
            .as_str()
            .is_some_and(is_valid_bundle_digest)
    {
        truncated |= !push_error(
            &mut errors,
            "bundleDigest must match ^sha256:[0-9a-f]{64}$".to_string(),
        );
    }
    if !truncated && !obj["entry"].as_str().is_some_and(is_safe_nfc_asset_path) {
        truncated |= !push_error(
            &mut errors,
            "entry must be a safe NFC-normalized relative POSIX path".to_string(),
        );
    }
    if !truncated
        && !obj["deliveryMode"]
            .as_str()
            .is_some_and(|m| DELIVERY_MODES.contains(&m))
    {
        truncated |= !push_error(&mut errors, "invalid deliveryMode".to_string());
    }
    if !truncated && obj["sandboxProfile"].as_str() != Some("opaque-origin") {
        truncated |= !push_error(
            &mut errors,
            "sandboxProfile must equal 'opaque-origin'".to_string(),
        );
    }
    if !truncated && obj.contains_key("thumbnailUrl") && obj.contains_key("thumbnailAsset") {
        truncated |= !push_error(
            &mut errors,
            "thumbnailUrl and thumbnailAsset are mutually exclusive".to_string(),
        );
    }
    if !truncated
        && let Some(url) = obj.get("thumbnailUrl")
        && !url.as_str().is_some_and(is_valid_https_url)
    {
        truncated |= !push_error(
            &mut errors,
            "thumbnailUrl must be a strict HTTPS URI <= 2048 chars".to_string(),
        );
    }
    if !truncated
        && let Some(asset) = obj.get("thumbnailAsset")
        && !asset.as_str().is_some_and(is_safe_nfc_asset_path)
    {
        truncated |= !push_error(
            &mut errors,
            "thumbnailAsset must be a safe NFC-normalized relative POSIX path".to_string(),
        );
    }
    if !truncated
        && let Some(url) = obj.get("launchUrl")
        && !url.as_str().is_some_and(is_valid_https_url)
    {
        truncated |= !push_error(
            &mut errors,
            "launchUrl must be a strict HTTPS URI <= 2048 chars".to_string(),
        );
    }
    if !truncated && let Some(caps) = obj.get("requiredHostCapabilities") {
        match caps.as_array() {
            Some(arr) if arr.len() <= 128 => {
                let mut seen = BTreeSet::new();
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(cid) = item.as_str() {
                        if !is_valid_capability_id(cid) {
                            truncated |= !push_error(
                                &mut errors,
                                format!("requiredHostCapabilities[{idx}] invalid capability id"),
                            );
                        } else if !seen.insert(cid.to_string()) {
                            truncated |= !push_error(
                                &mut errors,
                                format!("requiredHostCapabilities[{idx}] duplicate capability id"),
                            );
                        }
                    } else {
                        truncated |= !push_error(
                            &mut errors,
                            format!("requiredHostCapabilities[{idx}] must be a string"),
                        );
                    }
                }
            }
            _ => {
                truncated |= !push_error(
                    &mut errors,
                    "requiredHostCapabilities must be an array with at most 128 items".to_string(),
                );
            }
        }
    }
    if !truncated
        && let Some(created) = obj.get("createdAt")
        && !created.as_str().is_some_and(is_valid_rfc3339)
    {
        truncated |= !push_error(
            &mut errors,
            "createdAt must be a valid RFC 3339 date-time string".to_string(),
        );
    }

    finalize_errors(errors, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_manifest(entry: &str, assets: Value) -> Value {
        json!({
            "schemaVersion": ARTIFACT_MANIFEST_SCHEMA_VERSION,
            "artifactId": "test-bundle",
            "title": "Test Bundle",
            "version": "1.0.0",
            "entry": entry,
            "deliveryMode": "multi-file",
            "assets": assets,
            "csp": { "scriptHashes": [], "styleHashes": [] }
        })
    }

    #[test]
    fn manifest_enforces_real_unicode_nfc() {
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        // Must reject: decomposed Cyrillic и + U+0306, U+212B (Angstrom), U+2126 (Ohm)
        for bad in ["\u{0438}\u{0306}.html", "\u{212B}.html", "\u{2126}.html"] {
            let m = minimal_manifest(
                bad,
                json!([{ "path": bad, "mediaType": "text/html", "sha256": sha, "sizeBytes": 10 }]),
            );
            assert!(
                validate_artifact_manifest_value(&m).is_err(),
                "expected non-NFC path {bad:?} to be rejected"
            );
        }
        // Must accept: valid NFC x + U+0301
        let good = "x\u{0301}.html";
        let m = minimal_manifest(
            good,
            json!([{ "path": good, "mediaType": "text/html", "sha256": sha, "sizeBytes": 10 }]),
        );
        assert!(
            validate_artifact_manifest_value(&m).is_ok(),
            "expected valid NFC path {good:?} to be accepted"
        );
    }

    #[test]
    fn manifest_enforces_full_unicode_case_folding_collisions() {
        let sha1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sha2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let sha3 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        for (a, b) in [
            ("ſ.js", "s.js"),
            ("ﬀ.js", "ff.js"),
            ("ς.js", "σ.js"),
            ("µ.js", "μ.js"),
            ("straße.js", "STRASSE.js"),
        ] {
            let m = minimal_manifest(
                "index.html",
                json!([
                    { "path": "index.html", "mediaType": "text/html", "sha256": sha1, "sizeBytes": 1 },
                    { "path": a, "mediaType": "application/javascript", "sha256": sha2, "sizeBytes": 2 },
                    { "path": b, "mediaType": "application/javascript", "sha256": sha3, "sizeBytes": 3 }
                ]),
            );
            assert!(
                validate_artifact_manifest_value(&m).is_err(),
                "expected case-fold collision between {a:?} and {b:?} to be rejected"
            );
        }
    }

    #[test]
    fn manifest_rejects_crlf_media_type_bad_paths_csp_semver_and_float_size() {
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        // CR/LF in mediaType
        let crlf = minimal_manifest(
            "index.html",
            json!([{ "path": "index.html", "mediaType": "text/html;\r\n\r\na=b", "sha256": sha, "sizeBytes": 1 }]),
        );
        assert!(validate_artifact_manifest_value(&crlf).is_err());

        // Windows drive, colon, trailing slash, bidi override, leading whitespace
        for bad_path in [
            "C:/index.html",
            "a:b.html",
            "dir/index.html/",
            "dir/\u{202E}evil.html",
            " leading.html",
        ] {
            let m = minimal_manifest(
                bad_path,
                json!([{ "path": bad_path, "mediaType": "text/html", "sha256": sha, "sizeBytes": 1 }]),
            );
            assert!(
                validate_artifact_manifest_value(&m).is_err(),
                "expected bad path {bad_path:?} to be rejected"
            );
        }

        // Float sizeBytes
        let float_sz = minimal_manifest(
            "index.html",
            json!([{ "path": "index.html", "mediaType": "text/html", "sha256": sha, "sizeBytes": 1.0 }]),
        );
        assert!(validate_artifact_manifest_value(&float_sz).is_err());

        // Bad CSP hash length
        let mut bad_csp = minimal_manifest(
            "index.html",
            json!([{ "path": "index.html", "mediaType": "text/html", "sha256": sha, "sizeBytes": 1 }]),
        );
        bad_csp["csp"]["scriptHashes"] = json!(["sha256-AAAA"]);
        assert!(validate_artifact_manifest_value(&bad_csp).is_err());

        // Bad versionRange forms
        for bad_vr in ["garbage", ">=01.2.3", ">=*", "1.2.3,"] {
            assert!(
                !is_strict_semver_range(bad_vr),
                "expected versionRange {bad_vr:?} to be rejected"
            );
        }
        assert!(is_strict_semver_range("*"));
        assert!(is_strict_semver_range(">=1.0.0, <2.0.0"));
        assert!(is_strict_semver_range("^5.0.0"));

        // Control char in title
        let mut bad_title = minimal_manifest(
            "index.html",
            json!([{ "path": "index.html", "mediaType": "text/html", "sha256": sha, "sizeBytes": 1 }]),
        );
        bad_title["title"] = json!("bad\u{001C}title");
        assert!(validate_artifact_manifest_value(&bad_title).is_err());
    }

    #[test]
    fn reference_enforces_strict_https_urls_and_char_length() {
        let base = |url: &str| {
            json!({
                "schemaVersion": ARTIFACT_REFERENCE_SCHEMA_VERSION,
                "artifactId": "ref-test",
                "revision": "1",
                "title": "Ref Test",
                "bundleDigest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "entry": "index.html",
                "deliveryMode": "singlefile",
                "sandboxProfile": "opaque-origin",
                "launchUrl": url
            })
        };
        for bad in [
            "http://example.org/a",
            "https://user:pass@example.org/a",
            "https://example.org/a<script>",
            "https://example.org/a\u{00A0}b",
            "https://example.org/a\u{2028}b",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_artifact_reference_value(&base(bad)).is_err(),
                "expected bad URL {bad:?} to be rejected"
            );
        }
        assert!(validate_artifact_reference_value(&base("https://example.org/index.html")).is_ok());
    }
}

//! Strict Draft 2020-12 parity validators for `artifact-manifest-v1` and
//! `artifact-reference-v1` (`ergondev/agent-foundry`).

use std::collections::BTreeSet;

use semver::{Version, VersionReq};
use serde_json::{Map, Value};

use crate::approval_contract::is_valid_rfc3339;
use crate::is_safe_relative_path;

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

fn is_non_empty_len(val: &Value, max_chars: usize) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    !s.is_empty() && s.chars().count() <= max_chars && s.chars().any(|c| !c.is_whitespace())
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
    if !(8..=128).contains(&s.len()) {
        return false;
    }
    let Some(rest) = s.strip_prefix("sha256-") else {
        return false;
    };
    let trimmed = if let Some(t) = rest.strip_suffix("==") {
        t
    } else if let Some(t) = rest.strip_suffix('=') {
        t
    } else {
        rest
    };
    !trimmed.is_empty()
        && trimmed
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
        let trimmed = param.trim_start();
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

fn is_valid_http_url(s: &str) -> bool {
    (8..=2048).contains(&s.len())
        && (s.starts_with("http://") || s.starts_with("https://"))
        && s.bytes().all(|b| !b.is_ascii_whitespace())
}

/// Checks whether a string is likely NFC-normalized without external crates.
/// ASCII strings are always NFC; non-ASCII strings reject combining diacritical
/// marks in the canonical Latin combining block (`U+0300..=U+036F`) following
/// non-combining base characters when the base is ASCII Latin (common NFD form).
fn is_safe_nfc_asset_path(s: &str) -> bool {
    if !is_safe_relative_path(s) || s.chars().count() > 512 {
        return false;
    }
    if s.is_ascii() {
        return true;
    }
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if ('\u{0300}'..='\u{036F}').contains(&ch) && prev.is_some_and(|p| p.is_ascii_alphabetic())
        {
            return false;
        }
        prev = Some(ch);
    }
    true
}

fn casefold_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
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
    if !truncated && !is_non_empty_len(&obj["title"], 256) {
        truncated |= !push_error(
            &mut errors,
            "title must be a non-empty string <= 256 chars".to_string(),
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
            .is_some_and(|v| v.len() <= 128 && Version::parse(v).is_ok())
    {
        truncated |= !push_error(
            &mut errors,
            "version must be a valid SemVer string <= 128 chars".to_string(),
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
    let mut folded_paths = BTreeSet::new();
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
                            let folded = casefold_key(p);
                            if !folded_paths.insert(folded) {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "assets[{idx}].path collides under case-folding: {:?}",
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
                                                "csp.{hfield}[{idx}] must match ^sha256-[A-Za-z0-9+/]+={{0,2}}$"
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
                                && !vr
                                    .as_str()
                                    .is_some_and(|s| s.len() <= 128 && VersionReq::parse(s).is_ok())
                            {
                                truncated |= !push_error(
                                    &mut errors,
                                    format!(
                                        "hostCapabilities.{bucket}[{idx}].versionRange must be a valid SemVer range"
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
    if !truncated && !is_non_empty_len(&obj["title"], 256) {
        truncated |= !push_error(
            &mut errors,
            "title must be a non-empty string <= 256 chars".to_string(),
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
        && !url.as_str().is_some_and(is_valid_http_url)
    {
        truncated |= !push_error(
            &mut errors,
            "thumbnailUrl must be an HTTP(S) URI <= 2048 chars".to_string(),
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
        && !url.as_str().is_some_and(is_valid_http_url)
    {
        truncated |= !push_error(
            &mut errors,
            "launchUrl must be an HTTP(S) URI <= 2048 chars".to_string(),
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

    #[test]
    fn manifest_rejects_nfd_and_case_collision_and_duplicate_capability_ids() {
        // NFD path: "e\u{0301}" instead of NFC "\u{00e9}"
        let nfd = json!({
            "schemaVersion": ARTIFACT_MANIFEST_SCHEMA_VERSION,
            "artifactId": "nfd-test",
            "title": "NFD Test",
            "version": "1.0.0",
            "entry": "cafe\u{0301}.html",
            "deliveryMode": "singlefile",
            "assets": [{
                "path": "cafe\u{0301}.html",
                "mediaType": "text/html",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "sizeBytes": 10
            }],
            "csp": { "scriptHashes": [], "styleHashes": [] }
        });
        assert!(validate_artifact_manifest_value(&nfd).is_err());

        // Duplicate capability id across required and optional
        let dup_cap = json!({
            "schemaVersion": ARTIFACT_MANIFEST_SCHEMA_VERSION,
            "artifactId": "dup-cap-test",
            "title": "Dup Cap",
            "version": "1.0.0",
            "entry": "index.html",
            "deliveryMode": "singlefile",
            "assets": [{
                "path": "index.html",
                "mediaType": "text/html",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "sizeBytes": 10
            }],
            "csp": { "scriptHashes": [], "styleHashes": [] },
            "hostCapabilities": {
                "required": [{ "id": "runtime:kv", "kind": "sdk" }],
                "optional": [{ "id": "runtime:kv", "kind": "sdk" }]
            }
        });
        assert!(validate_artifact_manifest_value(&dup_cap).is_err());
    }

    #[test]
    fn reference_rejects_javascript_launch_url_and_bad_created_at() {
        let js_url = json!({
            "schemaVersion": ARTIFACT_REFERENCE_SCHEMA_VERSION,
            "artifactId": "js-url",
            "revision": "1",
            "title": "JS URL",
            "bundleDigest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "entry": "index.html",
            "deliveryMode": "singlefile",
            "sandboxProfile": "opaque-origin",
            "launchUrl": "javascript:alert(1)"
        });
        assert!(validate_artifact_reference_value(&js_url).is_err());

        let bad_ts = json!({
            "schemaVersion": ARTIFACT_REFERENCE_SCHEMA_VERSION,
            "artifactId": "bad-ts",
            "revision": "1",
            "title": "Bad TS",
            "bundleDigest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "entry": "index.html",
            "deliveryMode": "singlefile",
            "sandboxProfile": "opaque-origin",
            "createdAt": "not-a-timestamp"
        });
        assert!(validate_artifact_reference_value(&bad_ts).is_err());
    }
}

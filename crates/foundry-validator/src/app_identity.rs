//! Strict Draft 2020-12 parity validator for `app-identity-v1`
//! (`agent-foundry.app-identity.v1`).
//!
//! Security invariant: error messages report only field paths and violated rules.
//! They NEVER echo raw field values, unknown property names, or invalid enum values
//! that might accidentally contain a secret.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use unicode_normalization::is_nfc;

pub const APP_IDENTITY_SCHEMA_VERSION: &str = "agent-foundry.app-identity.v1";

const MAX_VALIDATION_ERRORS: usize = 32;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

const TOP_REQUIRED: &[&str] = &[
    "schemaVersion",
    "appIdentityId",
    "repository",
    "secretNamespace",
    "distributionTargets",
    "custodyMode",
    "status",
    "approvalRef",
];

const TARGET_REQUIRED: &[&str] = &[
    "vendor",
    "platforms",
    "appIdentifier",
    "permissionTemplate",
    "credentialRef",
];
const TARGET_OPTIONAL: &[&str] = &["signingCertRefs", "directDistribution"];

const CUSTODY_MODES: &[&str] = &["proxy_only", "short_lived_lease"];
const STATUSES: &[&str] = &["pending_bootstrap", "active", "rotating", "revoked"];
const VENDORS: &[&str] = &["google_play", "apple", "steam", "epic_games"];
const PLATFORMS: &[&str] = &[
    "android", "ios", "ipados", "macos", "tvos", "visionos", "watchos", "windows", "linux",
];
const PERMISSION_TEMPLATES: &[&str] = &[
    "android_app_release_full",
    "apple_per_app_key_shared_org_cert",
    "steam_depot_upload",
    "epic_games_build_upload",
];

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

fn has_zero_width_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c as u32,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060 | 0xFEFF
        )
    })
}

fn is_forbidden_secret_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    FORBIDDEN_SECRET_KEYS.contains(&norm.as_str())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

pub(crate) fn looks_like_plaintext_secret(s: &str) -> bool {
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

pub(crate) fn check_keys(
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
    !missing.is_empty() || has_secret_key || unknown_count > 0
}

pub(crate) fn is_valid_app_identity_id(s: &str) -> bool {
    let len = s.chars().count();
    if !(1..=64).contains(&len) || !is_nfc(s) {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

pub(crate) fn is_valid_identifier(s: &str) -> bool {
    let len = s.chars().count();
    if !(1..=128).contains(&len) || !is_nfc(s) {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

pub(crate) fn is_valid_approval_ref(s: &str) -> bool {
    let len = s.chars().count();
    (1..=128).contains(&len)
        && is_nfc(s)
        && !has_control_chars(s)
        && !has_zero_width_or_bidi(s)
        && !s.trim().is_empty()
        && s == s.trim()
}

pub(crate) fn is_valid_canonical_repository_slug(s: &str) -> bool {
    let len = s.chars().count();
    if !(3..=200).contains(&len) || !is_nfc(s) {
        return false;
    }
    let Some((org, repo)) = s.split_once('/') else {
        return false;
    };
    if org.is_empty() || repo.is_empty() || repo.contains('/') {
        return false;
    }
    if org == "."
        || org == ".."
        || org.contains("..")
        || repo == "."
        || repo == ".."
        || repo.contains("..")
    {
        return false;
    }
    let valid_part = |part: &str| {
        part.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    };
    valid_part(org) && valid_part(repo)
}

pub(crate) fn is_valid_secret_namespace(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("app:") else {
        return false;
    };
    let len = s.chars().count();
    if !(7..=204).contains(&len) || !is_nfc(s) {
        return false;
    }
    let Some((org, repo)) = rest.split_once('/') else {
        return false;
    };
    if org.is_empty() || repo.is_empty() || repo.contains('/') {
        return false;
    }
    if org == "."
        || org == ".."
        || org.contains("..")
        || repo == "."
        || repo == ".."
        || repo.contains("..")
    {
        return false;
    }
    let valid_part = |part: &str| {
        part.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    };
    valid_part(org) && valid_part(repo)
}

pub(crate) fn is_valid_shared_org_ref(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("org:") else {
        return false;
    };
    let len = s.chars().count();
    if !(7..=204).contains(&len) || !is_nfc(s) || has_control_chars(s) || has_zero_width_or_bidi(s)
    {
        return false;
    }
    if rest.ends_with('/')
        || rest
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '#' | '?' | '%'))
    {
        return false;
    }
    let Some((org, name)) = rest.split_once('/') else {
        return false;
    };
    if org.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    if org == "."
        || org == ".."
        || org.contains("..")
        || name == "."
        || name == ".."
        || name.contains("..")
    {
        return false;
    }
    let valid_org = org
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let valid_name = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    valid_org && valid_name
}

pub(crate) fn is_valid_opaque_uri(s: &str) -> bool {
    let len = s.chars().count();
    if !(3..=512).contains(&len) || !is_nfc(s) || has_control_chars(s) || has_zero_width_or_bidi(s)
    {
        return false;
    }
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let mut sb = scheme.bytes();
    let Some(first) = sb.next() else {
        return false;
    };
    if !first.is_ascii_lowercase()
        || !sb.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
    {
        return false;
    }
    if rest
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '@' | '#' | '?' | '%'))
    {
        return false;
    }
    if rest.split('/').any(|seg| seg == ".." || seg == ".") {
        return false;
    }
    let decoded = percent_decode_ascii(rest);
    !(has_control_chars(&decoded)
        || has_zero_width_or_bidi(&decoded)
        || decoded
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '#' | '?'))
        || decoded.split('/').any(|seg| seg == ".." || seg == "."))
}

fn is_valid_app_identifier(s: &str) -> bool {
    let len = s.chars().count();
    (1..=256).contains(&len)
        && is_nfc(s)
        && !has_control_chars(s)
        && !has_zero_width_or_bidi(s)
        && !s.chars().any(char::is_whitespace)
}

fn allowed_platforms_for_vendor(vendor: &str) -> &'static [&'static str] {
    match vendor {
        "google_play" => &["android"],
        "apple" => &["ios", "ipados", "macos", "tvos", "visionos", "watchos"],
        "steam" => &["windows", "linux", "macos"],
        "epic_games" => &["windows", "linux", "macos", "android", "ios"],
        _ => &[],
    }
}

fn required_template_for_vendor(vendor: &str) -> Option<&'static str> {
    match vendor {
        "google_play" => Some("android_app_release_full"),
        "apple" => Some("apple_per_app_key_shared_org_cert"),
        "steam" => Some("steam_depot_upload"),
        "epic_games" => Some("epic_games_build_upload"),
        _ => None,
    }
}

/// Validates a parsed [`Value`] against `agent-foundry.app-identity.v1` invariants
/// without echoing raw field values, unknown field names, or invalid enum values.
pub fn validate_app_identity_value(value: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let mut truncated = false;

    let Some(obj) = value.as_object() else {
        return Err(vec!["app identity must be a JSON object".to_string()]);
    };

    if check_keys(obj, TOP_REQUIRED, &[], "", &mut errors) {
        return finalize_errors(errors, false);
    }

    if obj.get("schemaVersion").and_then(Value::as_str) != Some(APP_IDENTITY_SCHEMA_VERSION) {
        truncated |= !push_error(
            &mut errors,
            format!("schemaVersion must equal '{APP_IDENTITY_SCHEMA_VERSION}'"),
        );
    }

    match obj.get("appIdentityId").and_then(Value::as_str) {
        Some(id) if is_valid_app_identity_id(id) => {
            if looks_like_plaintext_secret(id) {
                truncated |= !push_error(
                    &mut errors,
                    "appIdentityId must not contain a plaintext secret".to_string(),
                );
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "appIdentityId must match ^[a-z0-9][a-z0-9._-]{0,63}$ and be NFC-normalized"
                    .to_string(),
            );
        }
    }

    let repository = obj.get("repository").and_then(Value::as_str);
    let valid_repo = repository.is_some_and(is_valid_canonical_repository_slug);
    if !valid_repo {
        truncated |= !push_error(
            &mut errors,
            "repository must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'".to_string(),
        );
    }

    let namespace = obj.get("secretNamespace").and_then(Value::as_str);
    match namespace {
        Some(ns) if is_valid_secret_namespace(ns) => {
            if looks_like_plaintext_secret(ns) {
                truncated |= !push_error(
                    &mut errors,
                    "secretNamespace must not contain a plaintext secret".to_string(),
                );
            }
            if let Some(repo) = repository
                && valid_repo
                && ns != format!("app:{repo}")
            {
                truncated |= !push_error(
                    &mut errors,
                    "secretNamespace must equal 'app:<repository>'".to_string(),
                );
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "secretNamespace must match ^app:[a-z0-9._-]+/[a-z0-9._-]+$ without '..'"
                    .to_string(),
            );
        }
    }

    let custody_mode = obj.get("custodyMode").and_then(Value::as_str);
    let valid_custody_mode = custody_mode.is_some_and(|m| CUSTODY_MODES.contains(&m));
    if !valid_custody_mode {
        truncated |= !push_error(
            &mut errors,
            "custodyMode must be one of: proxy_only, short_lived_lease".to_string(),
        );
    }

    if !matches!(
        obj.get("status").and_then(Value::as_str),
        Some(s) if STATUSES.contains(&s)
    ) {
        truncated |= !push_error(
            &mut errors,
            "status must be one of: pending_bootstrap, active, rotating, revoked".to_string(),
        );
    }

    match obj.get("approvalRef").and_then(Value::as_str) {
        Some(ap) if is_valid_approval_ref(ap) => {
            if looks_like_plaintext_secret(ap) {
                truncated |= !push_error(
                    &mut errors,
                    "approvalRef must not contain a plaintext secret".to_string(),
                );
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "approvalRef must be a non-empty string (1..=128 chars, NFC, no control or zero-width chars)"
                    .to_string(),
            );
        }
    }

    match obj.get("distributionTargets").and_then(Value::as_array) {
        Some(targets) if (1..=16).contains(&targets.len()) => {
            let mut seen_targets = BTreeSet::new();
            for (idx, item) in targets.iter().enumerate() {
                if errors.len() >= MAX_VALIDATION_ERRORS {
                    truncated = true;
                    break;
                }
                let prefix = format!("distributionTargets[{idx}].");
                let Some(tobj) = item.as_object() else {
                    truncated |= !push_error(
                        &mut errors,
                        format!("distributionTargets[{idx}] must be an object"),
                    );
                    continue;
                };
                if check_keys(tobj, TARGET_REQUIRED, TARGET_OPTIONAL, &prefix, &mut errors) {
                    continue;
                }

                let mut canonical_obj = tobj.clone();
                if let Some(Value::Array(plats)) = canonical_obj.get_mut("platforms")
                    && plats.iter().all(Value::is_string)
                {
                    plats.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                }
                if let Ok(canonical) = serde_json::to_string(&Value::Object(canonical_obj))
                    && !seen_targets.insert(canonical)
                {
                    truncated |= !push_error(
                        &mut errors,
                        format!("distributionTargets[{idx}] duplicates an earlier entry"),
                    );
                }

                let vendor = tobj.get("vendor").and_then(Value::as_str);
                let valid_vendor = vendor.is_some_and(|v| VENDORS.contains(&v));
                if !valid_vendor {
                    truncated |= !push_error(
                        &mut errors,
                        format!("{prefix}vendor must be a supported enum value"),
                    );
                } else if vendor == Some("apple")
                    && valid_custody_mode
                    && custody_mode != Some("proxy_only")
                {
                    truncated |= !push_error(
                        &mut errors,
                        format!(
                            "{prefix}vendor 'apple' requires top-level custodyMode 'proxy_only'"
                        ),
                    );
                }

                let template = tobj.get("permissionTemplate").and_then(Value::as_str);
                if !template.is_some_and(|t| PERMISSION_TEMPLATES.contains(&t)) {
                    truncated |= !push_error(
                        &mut errors,
                        format!("{prefix}permissionTemplate must be a supported enum value"),
                    );
                } else if let (Some(v), Some(t)) = (vendor, template)
                    && valid_vendor
                    && required_template_for_vendor(v) != Some(t)
                {
                    truncated |= !push_error(
                        &mut errors,
                        format!("{prefix}permissionTemplate is not compatible with vendor"),
                    );
                }

                let mut has_macos = false;
                match tobj.get("platforms").and_then(Value::as_array) {
                    Some(plats) if (1..=9).contains(&plats.len()) => {
                        let allowed = vendor.map(allowed_platforms_for_vendor).unwrap_or(&[]);
                        let mut seen = BTreeSet::new();
                        for (pidx, pval) in plats.iter().enumerate() {
                            match pval.as_str() {
                                Some(p) if PLATFORMS.contains(&p) => {
                                    if p == "macos" {
                                        has_macos = true;
                                    }
                                    if !seen.insert(p) {
                                        truncated |= !push_error(
                                            &mut errors,
                                            format!(
                                                "{prefix}platforms[{pidx}] duplicates an earlier entry"
                                            ),
                                        );
                                    }
                                    if valid_vendor && !allowed.contains(&p) {
                                        truncated |= !push_error(
                                            &mut errors,
                                            format!(
                                                "{prefix}platforms[{pidx}] is not supported for vendor"
                                            ),
                                        );
                                    }
                                }
                                _ => {
                                    truncated |= !push_error(
                                        &mut errors,
                                        format!(
                                            "{prefix}platforms[{pidx}] must be a supported platform"
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    _ => {
                        truncated |= !push_error(
                            &mut errors,
                            format!(
                                "{prefix}platforms must be a non-empty array with at most 9 items"
                            ),
                        );
                    }
                }

                match tobj.get("appIdentifier").and_then(Value::as_str) {
                    Some(aid) if is_valid_app_identifier(aid) => {
                        if looks_like_plaintext_secret(aid) {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "{prefix}appIdentifier must not contain a plaintext secret"
                                ),
                            );
                        }
                    }
                    _ => {
                        truncated |=
                            !push_error(&mut errors, format!("{prefix}appIdentifier invalid"));
                    }
                }

                match tobj.get("credentialRef").and_then(Value::as_str) {
                    Some(cref) if is_valid_opaque_uri(cref) => {
                        if looks_like_plaintext_secret(cref) {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "{prefix}credentialRef must not contain a plaintext secret"
                                ),
                            );
                        }
                    }
                    _ => {
                        truncated |= !push_error(
                            &mut errors,
                            format!(
                                "{prefix}credentialRef must be a valid opaque URI without userinfo, query, fragment, percent-encoding, traversal, zero-width, or control chars"
                            ),
                        );
                    }
                }

                if let Some(certs_val) = tobj.get("signingCertRefs") {
                    match certs_val.as_array() {
                        Some(certs) if certs.len() <= 16 => {
                            let mut seen = BTreeSet::new();
                            for (cidx, cval) in certs.iter().enumerate() {
                                match cval.as_str() {
                                    Some(cert_ref) if is_valid_shared_org_ref(cert_ref) => {
                                        if !seen.insert(cert_ref) {
                                            truncated |= !push_error(
                                                &mut errors,
                                                format!(
                                                    "{prefix}signingCertRefs[{cidx}] duplicates an earlier entry"
                                                ),
                                            );
                                        }
                                        if looks_like_plaintext_secret(cert_ref) {
                                            truncated |= !push_error(
                                                &mut errors,
                                                format!(
                                                    "{prefix}signingCertRefs[{cidx}] must not contain a plaintext secret"
                                                ),
                                            );
                                        }
                                    }
                                    _ => {
                                        truncated |= !push_error(
                                            &mut errors,
                                            format!(
                                                "{prefix}signingCertRefs[{cidx}] must match ^org:[a-z0-9-]+/[a-z0-9._-]+$ without '..' or trailing '/'"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        _ => {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "{prefix}signingCertRefs must be an array with at most 16 items"
                                ),
                            );
                        }
                    }
                }

                if let Some(dd) = tobj.get("directDistribution") {
                    match dd.as_bool() {
                        Some(true) if !has_macos => {
                            truncated |= !push_error(
                                &mut errors,
                                format!(
                                    "{prefix}directDistribution may only be true when platforms includes 'macos'"
                                ),
                            );
                        }
                        Some(_) => {}
                        None => {
                            truncated |= !push_error(
                                &mut errors,
                                format!("{prefix}directDistribution must be a boolean"),
                            );
                        }
                    }
                }
            }
        }
        _ => {
            truncated |= !push_error(
                &mut errors,
                "distributionTargets must be an array with 1..=16 items".to_string(),
            );
        }
    }

    finalize_errors(errors, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_doc() -> Value {
        json!({
            "schemaVersion": APP_IDENTITY_SCHEMA_VERSION,
            "appIdentityId": "acme-mobile-suite",
            "repository": "acme/mobile-suite",
            "secretNamespace": "app:acme/mobile-suite",
            "distributionTargets": [{
                "vendor": "apple",
                "platforms": ["ios", "macos"],
                "appIdentifier": "com.example.mobilesuite",
                "permissionTemplate": "apple_per_app_key_shared_org_cert",
                "credentialRef": "vault://apps/acme/mobile-suite/apple-api-key",
                "signingCertRefs": ["org:acme/apple-distribution"],
                "directDistribution": true
            }],
            "custodyMode": "proxy_only",
            "status": "active",
            "approvalRef": "apr_mobile_suite_bootstrap"
        })
    }

    #[test]
    fn valid_app_identity_passes() {
        assert!(validate_app_identity_value(&valid_doc()).is_ok());
    }

    #[test]
    fn rejects_invalid_app_identity_id_and_approval_ref_types() {
        let mut d = valid_doc();
        d["appIdentityId"] = json!("appid:acme-mobile");
        assert!(validate_app_identity_value(&d).is_err());

        let mut d = valid_doc();
        d["appIdentityId"] = json!("UPPERCASE");
        assert!(validate_app_identity_value(&d).is_err());

        let mut d = valid_doc();
        d["approvalRef"] = json!({"contractVersion": "agent-resource.approval-contract.v1", "approvalId": "apr_1"});
        assert!(validate_app_identity_value(&d).is_err());

        let mut d = valid_doc();
        d["approvalRef"] = json!("   ");
        assert!(validate_app_identity_value(&d).is_err());
    }

    #[test]
    fn rejects_bad_uris_and_secret_prefixes_without_echoing() {
        for bad in [
            "vault://user@example.org/key",
            "vault://example.org/key?tok=1",
            "vault://example.org/key#frag",
            "vault://example.org/key%40host",
            "vault://example.org/key%3Fquery",
            "vault://example.org/key%0a",
            "vault://example.org/%2e%2e/key",
            "vault://example.org/../key",
            "vault://example.org/key\u{200B}x",
            "vault://example.org/AIzaSyDummyKeyValue",
            "vault://example.org/LS0tLS1CRUdJTiBSU0E=",
        ] {
            let mut d = valid_doc();
            d["distributionTargets"][0]["credentialRef"] = json!(bad);
            let errs = validate_app_identity_value(&d).expect_err("must reject bad URI");
            for err in errs {
                assert!(!err.contains(bad), "error leaked raw URI: {err}");
            }
        }
    }

    #[test]
    fn rejects_bad_signing_cert_refs() {
        for bad in [
            "vault://shared/org-certs/apple-distribution",
            "org:Acme/apple-distribution",
            "org:acme/../escape",
            "org:acme/trailing/",
            "org:acme/cert?foo=bar",
            "org:acme/cert#frag",
            "org:acme/user@cert",
        ] {
            let mut d = valid_doc();
            d["distributionTargets"][0]["signingCertRefs"] = json!([bad]);
            assert!(
                validate_app_identity_value(&d).is_err(),
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_targets_and_direct_distribution_without_macos() {
        let mut d = valid_doc();
        let t = d["distributionTargets"][0].clone();
        d["distributionTargets"] = json!([t.clone(), t]);
        assert!(validate_app_identity_value(&d).is_err());

        let mut d = valid_doc();
        d["distributionTargets"][0]["platforms"] = json!(["ios"]);
        d["distributionTargets"][0]["directDistribution"] = json!(true);
        assert!(validate_app_identity_value(&d).is_err());
    }

    #[test]
    fn rejects_apple_with_short_lived_lease() {
        let mut d = valid_doc();
        d["distributionTargets"] = json!([
            {
                "vendor": "google_play",
                "platforms": ["android"],
                "appIdentifier": "com.example.companion",
                "permissionTemplate": "android_app_release_full",
                "credentialRef": "vault://apps/acme/companion/google-play-key"
            },
            {
                "vendor": "apple",
                "platforms": ["ios", "tvos"],
                "appIdentifier": "com.example.companion",
                "permissionTemplate": "apple_per_app_key_shared_org_cert",
                "credentialRef": "vault://apps/acme/companion/apple-key",
                "signingCertRefs": ["org:acme/apple-distribution"]
            }
        ]);
        d["custodyMode"] = json!("short_lived_lease");
        let errs = validate_app_identity_value(&d).expect_err("must reject apple non-proxy_only");
        assert!(
            errs.iter().any(|e| e.contains("proxy_only")),
            "expected proxy_only error, got {errs:?}"
        );
    }

    #[test]
    fn rejects_uppercase_repository_and_namespace() {
        let mut d = valid_doc();
        d["repository"] = json!("Acme/Suite");
        d["secretNamespace"] = json!("app:Acme/Suite");
        assert!(validate_app_identity_value(&d).is_err());
    }

    #[test]
    fn rejects_duplicate_targets_with_reordered_platforms() {
        let mut d = valid_doc();
        let t1 = d["distributionTargets"][0].clone();
        let mut t2 = t1.clone();
        t2["platforms"] = json!(["macos", "ios"]);
        d["distributionTargets"] = json!([t1, t2]);
        let errs = validate_app_identity_value(&d).expect_err("must reject reordered duplicate");
        assert!(
            errs.iter().any(|e| e.contains("duplicates")),
            "expected duplicate error, got {errs:?}"
        );
    }
}

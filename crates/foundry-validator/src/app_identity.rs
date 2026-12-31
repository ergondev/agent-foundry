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
pub const APPROVAL_CONTRACT_VERSION: &str = "agent-resource.approval-contract.v1";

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

const APPROVAL_REQUIRED: &[&str] = &["contractVersion", "approvalId"];
const APPROVAL_OPTIONAL: &[&str] = &["grantScope"];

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
    "Bearer ",
    "Basic ",
    "eyJ",
    "-----BEGIN ",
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

pub(crate) fn is_valid_grant_scope(s: &str) -> bool {
    let len = s.chars().count();
    if !(1..=64).contains(&len) || !is_nfc(s) {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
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
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_part(org) && valid_part(repo)
}

pub(crate) fn is_valid_opaque_uri(s: &str) -> bool {
    let len = s.chars().count();
    if !(3..=512).contains(&len) || !is_nfc(s) || has_control_chars(s) {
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
    !rest
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '@' | '#' | '?'))
}

fn is_valid_app_identifier(s: &str) -> bool {
    let len = s.chars().count();
    (1..=256).contains(&len)
        && is_nfc(s)
        && !has_control_chars(s)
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
        Some(id) if is_valid_identifier(id) => {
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
                "appIdentityId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                    .to_string(),
            );
        }
    }

    let repository = obj.get("repository").and_then(Value::as_str);
    let valid_repo = repository.is_some_and(crate::is_valid_repository_slug);
    if !valid_repo {
        truncated |= !push_error(
            &mut errors,
            "repository must be a valid 'owner/repo' slug without '..'".to_string(),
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
                "secretNamespace must match ^app:[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ without '..'"
                    .to_string(),
            );
        }
    }

    if !matches!(
        obj.get("custodyMode").and_then(Value::as_str),
        Some(m) if CUSTODY_MODES.contains(&m)
    ) {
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

    match obj.get("approvalRef").and_then(Value::as_object) {
        Some(ap) => {
            if !check_keys(
                ap,
                APPROVAL_REQUIRED,
                APPROVAL_OPTIONAL,
                "approvalRef.",
                &mut errors,
            ) {
                if ap.get("contractVersion").and_then(Value::as_str)
                    != Some(APPROVAL_CONTRACT_VERSION)
                {
                    truncated |= !push_error(
                        &mut errors,
                        format!(
                            "approvalRef.contractVersion must equal '{APPROVAL_CONTRACT_VERSION}'"
                        ),
                    );
                }
                match ap.get("approvalId").and_then(Value::as_str) {
                    Some(id) if is_valid_identifier(id) => {
                        if looks_like_plaintext_secret(id) {
                            truncated |= !push_error(
                                &mut errors,
                                "approvalRef.approvalId must not contain a plaintext secret"
                                    .to_string(),
                            );
                        }
                    }
                    _ => {
                        truncated |=
                            !push_error(&mut errors, "approvalRef.approvalId invalid".to_string());
                    }
                }
                if let Some(gs_val) = ap.get("grantScope") {
                    match gs_val.as_str() {
                        Some(gs) if is_valid_grant_scope(gs) => {
                            if looks_like_plaintext_secret(gs) {
                                truncated |= !push_error(
                                    &mut errors,
                                    "approvalRef.grantScope must not contain a plaintext secret"
                                        .to_string(),
                                );
                            }
                        }
                        _ => {
                            truncated |= !push_error(
                                &mut errors,
                                "approvalRef.grantScope invalid".to_string(),
                            );
                        }
                    }
                }
            }
        }
        None => {
            truncated |= !push_error(&mut errors, "approvalRef must be an object".to_string());
        }
    }

    match obj.get("distributionTargets").and_then(Value::as_array) {
        Some(targets) if (1..=16).contains(&targets.len()) => {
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

                let vendor = tobj.get("vendor").and_then(Value::as_str);
                let valid_vendor = vendor.is_some_and(|v| VENDORS.contains(&v));
                if !valid_vendor {
                    truncated |= !push_error(
                        &mut errors,
                        format!("{prefix}vendor must be a supported enum value"),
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

                match tobj.get("platforms").and_then(Value::as_array) {
                    Some(plats) if (1..=9).contains(&plats.len()) => {
                        let allowed = vendor.map(allowed_platforms_for_vendor).unwrap_or(&[]);
                        let mut seen = BTreeSet::new();
                        for (pidx, pval) in plats.iter().enumerate() {
                            match pval.as_str() {
                                Some(p) if PLATFORMS.contains(&p) => {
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
                                "{prefix}credentialRef must be a valid opaque URI without userinfo, query, fragment, or control chars"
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
                                    Some(uri) if is_valid_opaque_uri(uri) => {
                                        if !seen.insert(uri) {
                                            truncated |= !push_error(
                                                &mut errors,
                                                format!(
                                                    "{prefix}signingCertRefs[{cidx}] duplicates an earlier entry"
                                                ),
                                            );
                                        }
                                        if looks_like_plaintext_secret(uri) {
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
                                                "{prefix}signingCertRefs[{cidx}] invalid opaque URI"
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

                if let Some(dd) = tobj.get("directDistribution")
                    && !dd.is_boolean()
                {
                    truncated |= !push_error(
                        &mut errors,
                        format!("{prefix}directDistribution must be a boolean"),
                    );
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

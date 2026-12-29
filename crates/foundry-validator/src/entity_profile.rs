//! Strict Draft 2020-12 parity validator for `entity-profile-v1`
//! (`agent-foundry.entity-profile.v1`).

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use unicode_normalization::is_nfc;

use crate::approval_contract::is_valid_rfc3339;

const MAX_VALIDATION_ERRORS: usize = 32;
const MAX_ECHOED_CHARS: usize = 64;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

pub const ENTITY_PROFILE_SCHEMA_VERSION: &str = "agent-foundry.entity-profile.v1";

pub const MIN_GATED_PII_TTL_SECONDS: u64 = 60;
pub const MAX_GATED_PII_TTL_SECONDS: u64 = 86_400;
pub const DEFAULT_GATED_PII_TTL_SECONDS: u64 = 900;

const PROFILE_REQUIRED: &[&str] = &["schemaVersion", "entityId", "kind", "displayName", "fields"];
const PROFILE_OPTIONAL: &[&str] = &["aliases", "relationships", "metadata"];
const ENTITY_KINDS: &[&str] = &["organization", "customer", "person", "brand", "workspace"];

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

fn is_valid_entity_id(s: &str) -> bool {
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

fn is_valid_field_key(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 128
        && is_nfc(s)
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_valid_relationship_type(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= 64
        && is_nfc(s)
        && first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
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

fn is_valid_locale_tag(s: &str) -> bool {
    if !(2..=64).contains(&s.len()) {
        return false;
    }
    let mut parts = s.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=8).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn is_valid_secret_ref(s: &str) -> bool {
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

fn validate_scalar_value(val: &Value, prefix: &str, errors: &mut Vec<String>) -> bool {
    match val {
        Value::String(s) => {
            if s.chars().count() > 1024 {
                return !push_error(errors, format!("{prefix} string exceeds 1024 characters"));
            }
            false
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return !push_error(errors, format!("{prefix} number must be finite"));
            }
            false
        }
        Value::Bool(_) => false,
        _ => !push_error(
            errors,
            format!("{prefix} must be a string, number, or boolean"),
        ),
    }
}

fn validate_public_field_value(val: &Value, prefix: &str, errors: &mut Vec<String>) -> bool {
    match val {
        Value::String(s) => {
            if s.chars().count() > 4096 {
                return !push_error(errors, format!("{prefix} string exceeds 4096 characters"));
            }
            false
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return !push_error(errors, format!("{prefix} number must be finite"));
            }
            false
        }
        Value::Bool(_) => false,
        Value::Array(items) => {
            if items.len() > 128 {
                return !push_error(errors, format!("{prefix} array exceeds 128 items"));
            }
            for (idx, item) in items.iter().enumerate() {
                match item.as_str() {
                    Some(s) if s.chars().count() <= 512 => {}
                    Some(_) => {
                        if !push_error(
                            errors,
                            format!("{prefix}[{idx}] string exceeds 512 characters"),
                        ) {
                            return true;
                        }
                    }
                    None => {
                        if !push_error(errors, format!("{prefix}[{idx}] must be a string")) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        Value::Object(map) => {
            if map.len() > 64 {
                return !push_error(errors, format!("{prefix} object exceeds 64 properties"));
            }
            for (k, v) in map {
                if !is_valid_field_key(k) {
                    if !push_error(
                        errors,
                        format!("{prefix}.{}: invalid flat object key", sanitize_label(k)),
                    ) {
                        return true;
                    }
                    continue;
                }
                if validate_scalar_value(v, &format!("{prefix}.{}", sanitize_label(k)), errors) {
                    return true;
                }
            }
            false
        }
        Value::Null => !push_error(errors, format!("{prefix} must not be null")),
    }
}

/// Validates a parsed JSON value as `agent-foundry.entity-profile.v1`.
pub fn validate_entity_profile_value(value: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let Some(obj) = value.as_object() else {
        return Err(vec!["entity profile must be a JSON object".to_string()]);
    };

    if check_keys(obj, PROFILE_REQUIRED, PROFILE_OPTIONAL, "", &mut errors) {
        return finalize_errors(errors, true);
    }

    if obj.get("schemaVersion").and_then(Value::as_str) != Some(ENTITY_PROFILE_SCHEMA_VERSION)
        && !push_error(
            &mut errors,
            format!("schemaVersion must equal '{ENTITY_PROFILE_SCHEMA_VERSION}'"),
        )
    {
        return finalize_errors(errors, true);
    }

    if !obj
        .get("entityId")
        .and_then(Value::as_str)
        .is_some_and(is_valid_entity_id)
        && !push_error(
            &mut errors,
            "entityId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized"
                .to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    if !obj
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| ENTITY_KINDS.contains(&k))
        && !push_error(&mut errors, format!("kind must be one of {ENTITY_KINDS:?}"))
    {
        return finalize_errors(errors, true);
    }

    if !obj
        .get("displayName")
        .is_some_and(|v| is_valid_display_string(v, 256))
        && !push_error(
            &mut errors,
            "displayName must be a non-empty NFC string <= 256 chars without control characters"
                .to_string(),
        )
    {
        return finalize_errors(errors, true);
    }

    if let Some(aliases_val) = obj.get("aliases") {
        let Some(aliases) = aliases_val.as_array() else {
            return finalize_errors(
                vec!["aliases must be an array of strings (never null)".to_string()],
                false,
            );
        };
        if aliases.len() > 64 {
            push_error(
                &mut errors,
                "aliases must have at most 64 items".to_string(),
            );
        }
        let mut seen = BTreeSet::new();
        for (idx, item) in aliases.iter().enumerate() {
            if !is_valid_display_string(item, 256) {
                if !push_error(
                    &mut errors,
                    format!(
                        "aliases[{idx}] must be a non-empty NFC string <= 256 chars without control characters"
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
                    format!("aliases[{idx}] duplicates '{}'", sanitize_label(s)),
                )
            {
                return finalize_errors(errors, true);
            }
        }
    }

    if let Some(rels_val) = obj.get("relationships") {
        let Some(rels) = rels_val.as_array() else {
            push_error(
                &mut errors,
                "relationships must be an array (never null)".to_string(),
            );
            return finalize_errors(errors, false);
        };
        if rels.len() > 256 {
            push_error(
                &mut errors,
                "relationships must have at most 256 items".to_string(),
            );
        }
        for (idx, item) in rels.iter().enumerate() {
            let prefix = format!("relationships[{idx}].");
            let Some(robj) = item.as_object() else {
                if !push_error(
                    &mut errors,
                    format!("relationships[{idx}] must be an object"),
                ) {
                    return finalize_errors(errors, true);
                }
                continue;
            };
            if check_keys(robj, &["type", "targetEntityId"], &[], &prefix, &mut errors) {
                return finalize_errors(errors, true);
            }
            if !robj
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(is_valid_relationship_type)
                && !push_error(
                    &mut errors,
                    format!(
                        "{prefix}type must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ and be NFC-normalized"
                    ),
                )
            {
                return finalize_errors(errors, true);
            }
            if !robj
                .get("targetEntityId")
                .and_then(Value::as_str)
                .is_some_and(is_valid_entity_id)
                && !push_error(
                    &mut errors,
                    format!(
                        "{prefix}targetEntityId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{{0,127}}$ and be NFC-normalized"
                    ),
                )
            {
                return finalize_errors(errors, true);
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
            &["locale", "updatedAt", "sources"],
            "metadata.",
            &mut errors,
        ) {
            return finalize_errors(errors, true);
        }
        if let Some(loc_val) = mobj.get("locale")
            && !loc_val.as_str().is_some_and(is_valid_locale_tag)
            && !push_error(
                &mut errors,
                "metadata.locale must be a valid BCP 47 tag (2..=64 chars)".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if let Some(ts_val) = mobj.get("updatedAt")
            && !ts_val.as_str().is_some_and(is_valid_rfc3339)
            && !push_error(
                &mut errors,
                "metadata.updatedAt must be a valid RFC 3339 date-time string".to_string(),
            )
        {
            return finalize_errors(errors, true);
        }
        if let Some(sources_val) = mobj.get("sources") {
            let Some(sources) = sources_val.as_array() else {
                push_error(
                    &mut errors,
                    "metadata.sources must be an array of strings (never null)".to_string(),
                );
                return finalize_errors(errors, false);
            };
            if sources.len() > 64 {
                push_error(
                    &mut errors,
                    "metadata.sources must have at most 64 items".to_string(),
                );
            }
            let mut seen = BTreeSet::new();
            for (idx, item) in sources.iter().enumerate() {
                if !is_valid_display_string(item, 256) {
                    if !push_error(
                        &mut errors,
                        format!(
                            "metadata.sources[{idx}] must be a non-empty NFC string <= 256 chars without control characters"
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
                        format!("metadata.sources[{idx}] duplicates '{}'", sanitize_label(s)),
                    )
                {
                    return finalize_errors(errors, true);
                }
            }
        }
    }

    let Some(fields) = obj.get("fields").and_then(Value::as_object) else {
        push_error(&mut errors, "fields must be a JSON object".to_string());
        return finalize_errors(errors, false);
    };
    if fields.len() > 256 {
        push_error(
            &mut errors,
            "fields must have at most 256 entries".to_string(),
        );
    }

    for (key, field_val) in fields {
        let safe_key = sanitize_label(key);
        let prefix = format!("fields.{safe_key}.");
        if !is_valid_field_key(key)
            && !push_error(
                &mut errors,
                format!(
                    "fields.{safe_key}: key must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ and be NFC-normalized"
                ),
            )
        {
            return finalize_errors(errors, true);
        }
        let Some(fobj) = field_val.as_object() else {
            if !push_error(
                &mut errors,
                format!("fields.{safe_key} must be a JSON object"),
            ) {
                return finalize_errors(errors, true);
            }
            continue;
        };
        let tier = fobj.get("tier").and_then(Value::as_str);
        match tier {
            Some("public") => {
                if check_keys(
                    fobj,
                    &["tier", "value"],
                    &["description"],
                    &prefix,
                    &mut errors,
                ) {
                    return finalize_errors(errors, true);
                }
                if let Some(val) = fobj.get("value")
                    && validate_public_field_value(val, &format!("{prefix}value"), &mut errors)
                {
                    return finalize_errors(errors, true);
                }
                if let Some(desc) = fobj.get("description")
                    && !is_valid_display_string(desc, 512)
                    && !push_error(
                        &mut errors,
                        format!(
                            "{prefix}description must be a non-empty NFC string <= 512 chars without control characters"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
            }
            Some("gated_pii") => {
                if check_keys(
                    fobj,
                    &["tier", "ttlSeconds"],
                    &["value", "redacted", "description"],
                    &prefix,
                    &mut errors,
                ) {
                    return finalize_errors(errors, true);
                }
                match fobj.get("ttlSeconds").and_then(Value::as_u64) {
                    Some(ttl)
                        if (MIN_GATED_PII_TTL_SECONDS..=MAX_GATED_PII_TTL_SECONDS)
                            .contains(&ttl) => {}
                    _ => {
                        if !push_error(
                            &mut errors,
                            format!(
                                "{prefix}ttlSeconds must be an integer in {MIN_GATED_PII_TTL_SECONDS}..={MAX_GATED_PII_TTL_SECONDS}"
                            ),
                        ) {
                            return finalize_errors(errors, true);
                        }
                    }
                }
                let has_value = fobj.contains_key("value");
                let has_redacted = fobj.contains_key("redacted");
                if has_value == has_redacted
                    && !push_error(
                        &mut errors,
                        format!(
                            "{prefix}gated_pii field must set exactly one of 'value' or 'redacted: true'"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
                if let Some(val) = fobj.get("value")
                    && validate_public_field_value(val, &format!("{prefix}value"), &mut errors)
                {
                    return finalize_errors(errors, true);
                }
                if let Some(redacted) = fobj.get("redacted")
                    && redacted.as_bool() != Some(true)
                    && !push_error(
                        &mut errors,
                        format!("{prefix}redacted must equal boolean true"),
                    )
                {
                    return finalize_errors(errors, true);
                }
                if let Some(desc) = fobj.get("description")
                    && !is_valid_display_string(desc, 512)
                    && !push_error(
                        &mut errors,
                        format!(
                            "{prefix}description must be a non-empty NFC string <= 512 chars without control characters"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
            }
            Some("secret_ref") => {
                if fobj.contains_key("value") {
                    if !push_error(
                        &mut errors,
                        format!("{prefix}secret_ref field must not carry plaintext 'value'"),
                    ) {
                        return finalize_errors(errors, true);
                    }
                    continue;
                }
                if check_keys(
                    fobj,
                    &["tier", "secretRef"],
                    &["description"],
                    &prefix,
                    &mut errors,
                ) {
                    return finalize_errors(errors, true);
                }
                if !fobj
                    .get("secretRef")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_secret_ref)
                    && !push_error(
                        &mut errors,
                        format!(
                            "{prefix}secretRef must be a valid NFC URI pointer (3..=512 chars, no whitespace or control characters)"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
                if let Some(desc) = fobj.get("description")
                    && !is_valid_display_string(desc, 512)
                    && !push_error(
                        &mut errors,
                        format!(
                            "{prefix}description must be a non-empty NFC string <= 512 chars without control characters"
                        ),
                    )
                {
                    return finalize_errors(errors, true);
                }
            }
            _ => {
                if !push_error(
                    &mut errors,
                    format!("{prefix}expected tier to be one of: public, gated_pii, secret_ref"),
                ) {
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

    #[test]
    fn rejects_float_ttl_seconds() {
        let doc = json!({
            "schemaVersion": ENTITY_PROFILE_SCHEMA_VERSION,
            "entityId": "person:test",
            "kind": "person",
            "displayName": "Test",
            "fields": {
                "email": {
                    "tier": "gated_pii",
                    "ttlSeconds": 900.0,
                    "redacted": true
                }
            }
        });
        assert!(validate_entity_profile_value(&doc).is_err());
    }

    #[test]
    fn rejects_nfd_display_name() {
        let doc = json!({
            "schemaVersion": ENTITY_PROFILE_SCHEMA_VERSION,
            "entityId": "person:nfd",
            "kind": "person",
            "displayName": "Cafe\u{0301}",
            "fields": {}
        });
        assert!(validate_entity_profile_value(&doc).is_err());
    }

    #[test]
    fn rejects_duplicate_aliases_and_sources() {
        let doc = json!({
            "schemaVersion": ENTITY_PROFILE_SCHEMA_VERSION,
            "entityId": "org:dup",
            "kind": "organization",
            "displayName": "Dup Org",
            "aliases": ["Same", "Same"],
            "metadata": {
                "sources": ["src:a", "src:a"]
            },
            "fields": {}
        });
        let errs = validate_entity_profile_value(&doc).unwrap_err();
        assert!(errs.len() >= 2);
    }

    #[test]
    fn invalid_tier_does_not_echo_value() {
        let sentinel = "super-secret-tier-sentinel";
        let doc = json!({
            "schemaVersion": ENTITY_PROFILE_SCHEMA_VERSION,
            "entityId": "org:tier",
            "kind": "organization",
            "displayName": "Tier Org",
            "fields": {
                "token": {
                    "tier": sentinel,
                    "value": "ignored"
                }
            }
        });
        let errs = validate_entity_profile_value(&doc).unwrap_err();
        assert!(errs.iter().all(|e| !e.contains(sentinel)));
    }

    #[test]
    fn rejects_secret_ref_with_userinfo_query_or_fragment() {
        for bad_ref in [
            "vault://user:pass@vault.example/key",
            "vault://vault.example/key?token=abc",
            "vault://vault.example/key#frag",
        ] {
            let doc = json!({
                "schemaVersion": ENTITY_PROFILE_SCHEMA_VERSION,
                "entityId": "org:ref",
                "kind": "organization",
                "displayName": "Ref Org",
                "fields": {
                    "api_token": {
                        "tier": "secret_ref",
                        "secretRef": bad_ref
                    }
                }
            });
            assert!(
                validate_entity_profile_value(&doc).is_err(),
                "expected {bad_ref} to be rejected"
            );
        }
    }
}

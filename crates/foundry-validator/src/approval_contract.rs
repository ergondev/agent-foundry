//! Strict Draft 2020-12 schema validator for `approval-contract-v1`
//! (`ergondev/agent-resource`, `schemas/approval-contract-v1.schema.json`).

use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

const MAX_VALIDATION_ERRORS: usize = 32;
const MAX_ECHOED_CHARS: usize = 64;
const OMITTED_ERRORS_NOTE: &str = "additional validation errors omitted";

const APPROVAL_GRANT_SCOPES: &[&str] = &["one_shot", "same_thread", "thread_tree"];
const DECISION_STATUSES: &[&str] = &["approved", "declined"];
const DECISION_ACTOR_KINDS: &[&str] = &["owner", "agent", "system"];

const SUBJECT_REQUIRED: &[&str] = &["node"];
const SUBJECT_OPTIONAL: &[&str] = &[
    "namespace",
    "pod",
    "pod_uid",
    "session",
    "thread",
    "lineage",
    "unit",
];

const REQUEST_REQUIRED: &[&str] = &[
    "schema_version",
    "approval_id",
    "request_hash",
    "action",
    "grant_scope",
    "title",
    "summary",
    "expires_at",
    "subject",
    "target",
];
const REQUEST_OPTIONAL: &[&str] = &["reason", "controls"];

const DECISION_REQUIRED: &[&str] = &[
    "schema_version",
    "approval_id",
    "request_hash",
    "decision",
    "decided_by",
    "actor_kind",
    "decided_at",
    "settled",
];
const DECISION_OPTIONAL: &[&str] = &["granted", "reason", "action", "thread_id"];

/// JSON value wrapper whose `Deserialize` implementation rejects duplicate object keys
/// at any nesting depth.
pub(crate) struct StrictJsonValue(pub(crate) Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(|n| StrictJsonValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                StrictJsonValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    vec.push(elem.0);
                }
                Ok(StrictJsonValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = Map::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJsonValue>()? {
                    if obj.contains_key(&k) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    obj.insert(k, v.0);
                }
                Ok(StrictJsonValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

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

fn finalize_errors(mut errors: Vec<String>, truncated: bool) -> Vec<String> {
    if truncated {
        errors.push(OMITTED_ERRORS_NOTE.to_string());
    }
    errors
}

fn check_keys(
    obj: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
    prefix: &str,
    errors: &mut Vec<String>,
) -> bool {
    let mut missing = Vec::new();
    for &req in required {
        if !obj.contains_key(req) {
            missing.push(req);
        }
    }
    if !missing.is_empty()
        && !push_error(
            errors,
            format!("{prefix}missing required fields: {missing:?}"),
        )
    {
        return true;
    }
    let mut extra = Vec::new();
    for key in obj.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            extra.push(sanitize_label(key));
            if extra.len() >= MAX_VALIDATION_ERRORS {
                break;
            }
        }
    }
    if !extra.is_empty() {
        let mut msg = format!("{prefix}unexpected fields: {extra:?}");
        if obj
            .keys()
            .filter(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
            .count()
            > extra.len()
        {
            msg.push_str(" (truncated)");
        }
        if !push_error(errors, msg) {
            return true;
        }
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn is_schema_version_one(val: &Value) -> bool {
    val.as_u64() == Some(1)
}

fn is_valid_approval_id(val: &Value) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_sha256_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_action_kind(val: &Value) -> bool {
    val.as_str().is_some_and(|s| !s.is_empty())
}

fn is_u64(val: &Value) -> bool {
    val.as_u64().is_some()
}

fn is_json_number(val: &Value) -> bool {
    val.is_number()
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Validates an RFC 3339 date-time string (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`).
pub fn is_valid_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_digits(&b[0..4]),
        parse_ascii_digits(&b[5..7]),
        parse_ascii_digits(&b[8..10]),
        parse_ascii_digits(&b[11..13]),
        parse_ascii_digits(&b[14..16]),
        parse_ascii_digits(&b[17..19]),
    ) else {
        return false;
    };

    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return false,
    };
    if !(1..=max_day).contains(&day) {
        return false;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }

    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return false;
        }
    }

    let tz = &b[idx..];
    if tz == b"Z" {
        return true;
    }
    if tz.len() == 6 && (tz[0] == b'+' || tz[0] == b'-') && tz[3] == b':' {
        let (Some(off_h), Some(off_m)) =
            (parse_ascii_digits(&tz[1..3]), parse_ascii_digits(&tz[4..6]))
        else {
            return false;
        };
        return off_h <= 23 && off_m <= 59;
    }
    false
}

fn validate_subject(val: &Value, errors: &mut Vec<String>) -> bool {
    let Some(obj) = val.as_object() else {
        return !push_error(errors, "subject must be an object".to_string());
    };
    if check_keys(obj, SUBJECT_REQUIRED, SUBJECT_OPTIONAL, "subject ", errors) {
        return true;
    }
    for field in [
        "node",
        "namespace",
        "pod",
        "pod_uid",
        "session",
        "thread",
        "unit",
    ] {
        if let Some(v) = obj.get(field)
            && !v.is_string()
            && !push_error(errors, format!("subject.{field} must be a string"))
        {
            return true;
        }
    }
    if let Some(lineage) = obj.get("lineage") {
        match lineage.as_array() {
            Some(arr) if arr.iter().all(Value::is_string) => {}
            _ => {
                if !push_error(
                    errors,
                    "subject.lineage must be an array of strings".to_string(),
                ) {
                    return true;
                }
            }
        }
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn validate_memory_headroom(val: &Value, prefix: &str, errors: &mut Vec<String>) -> bool {
    let Some(obj) = val.as_object() else {
        return !push_error(errors, format!("{prefix} must be an object"));
    };
    if check_keys(
        obj,
        &[
            "host_total_bytes",
            "host_available_bytes",
            "host_reserve_ratio",
        ],
        &["psi_some_avg60", "psi_full_avg60"],
        &format!("{prefix} "),
        errors,
    ) {
        return true;
    }
    for field in ["host_total_bytes", "host_available_bytes"] {
        if let Some(v) = obj.get(field)
            && !is_u64(v)
            && !push_error(errors, format!("{prefix}.{field} must be a uint64 integer"))
        {
            return true;
        }
    }
    if let Some(v) = obj.get("host_reserve_ratio")
        && !is_json_number(v)
        && !push_error(
            errors,
            format!("{prefix}.host_reserve_ratio must be a number"),
        )
    {
        return true;
    }
    for field in ["psi_some_avg60", "psi_full_avg60"] {
        if let Some(v) = obj.get(field)
            && !v.is_null()
            && !is_json_number(v)
            && !push_error(errors, format!("{prefix}.{field} must be a number or null"))
        {
            return true;
        }
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn validate_control(val: &Value, idx: usize, errors: &mut Vec<String>) -> bool {
    let prefix = format!("controls[{idx}]");
    let Some(obj) = val.as_object() else {
        return !push_error(errors, format!("{prefix} must be an object"));
    };
    let Some(ctype) = obj.get("type").and_then(Value::as_str) else {
        return !push_error(
            errors,
            format!("{prefix}.type must be a string discriminator"),
        );
    };
    match ctype {
        "duration_select" => {
            if check_keys(
                obj,
                &[
                    "type",
                    "id",
                    "label",
                    "options_secs",
                    "requested_secs",
                    "min_secs",
                    "max_secs",
                ],
                &["allow_custom"],
                &format!("{prefix} "),
                errors,
            ) {
                return true;
            }
            for field in ["id", "label"] {
                if let Some(v) = obj.get(field)
                    && !v.is_string()
                    && !push_error(errors, format!("{prefix}.{field} must be a string"))
                {
                    return true;
                }
            }
            if let Some(opts) = obj.get("options_secs") {
                match opts.as_array() {
                    Some(arr) if arr.iter().all(is_u64) => {}
                    _ => {
                        if !push_error(
                            errors,
                            format!("{prefix}.options_secs must be an array of uint64 integers"),
                        ) {
                            return true;
                        }
                    }
                }
            }
            for field in ["requested_secs", "min_secs", "max_secs"] {
                if let Some(v) = obj.get(field)
                    && !is_u64(v)
                    && !push_error(errors, format!("{prefix}.{field} must be a uint64 integer"))
                {
                    return true;
                }
            }
            if let Some(v) = obj.get("allow_custom")
                && !v.is_boolean()
                && !push_error(errors, format!("{prefix}.allow_custom must be a boolean"))
            {
                return true;
            }
        }
        "memory_slider" => {
            if check_keys(
                obj,
                &[
                    "type",
                    "id",
                    "label",
                    "current_bytes",
                    "requested_bytes",
                    "min_bytes",
                    "max_bytes",
                    "step_bytes",
                ],
                &["headroom"],
                &format!("{prefix} "),
                errors,
            ) {
                return true;
            }
            for field in ["id", "label"] {
                if let Some(v) = obj.get(field)
                    && !v.is_string()
                    && !push_error(errors, format!("{prefix}.{field} must be a string"))
                {
                    return true;
                }
            }
            for field in [
                "current_bytes",
                "requested_bytes",
                "min_bytes",
                "max_bytes",
                "step_bytes",
            ] {
                if let Some(v) = obj.get(field)
                    && !is_u64(v)
                    && !push_error(errors, format!("{prefix}.{field} must be a uint64 integer"))
                {
                    return true;
                }
            }
            if let Some(v) = obj.get("headroom")
                && !v.is_null()
                && validate_memory_headroom(v, &format!("{prefix}.headroom"), errors)
            {
                return true;
            }
        }
        "cpu_slider" => {
            if check_keys(
                obj,
                &[
                    "type",
                    "id",
                    "label",
                    "current_milli",
                    "requested_milli",
                    "min_milli",
                    "max_milli",
                    "step_milli",
                ],
                &[],
                &format!("{prefix} "),
                errors,
            ) {
                return true;
            }
            for field in ["id", "label"] {
                if let Some(v) = obj.get(field)
                    && !v.is_string()
                    && !push_error(errors, format!("{prefix}.{field} must be a string"))
                {
                    return true;
                }
            }
            for field in [
                "current_milli",
                "requested_milli",
                "min_milli",
                "max_milli",
                "step_milli",
            ] {
                if let Some(v) = obj.get(field)
                    && !is_u64(v)
                    && !push_error(errors, format!("{prefix}.{field} must be a uint64 integer"))
                {
                    return true;
                }
            }
        }
        other => {
            if !push_error(
                errors,
                format!("{prefix}.type invalid: {:?}", sanitize_label(other)),
            ) {
                return true;
            }
        }
    }
    errors.len() >= MAX_VALIDATION_ERRORS
}

fn validate_request(obj: &Map<String, Value>) -> Vec<String> {
    let mut errors = Vec::new();
    let _ = check_keys(obj, REQUEST_REQUIRED, REQUEST_OPTIONAL, "", &mut errors);
    if !errors.is_empty() {
        return errors;
    }

    let mut truncated = false;
    if !is_schema_version_one(&obj["schema_version"]) {
        truncated |= !push_error(
            &mut errors,
            "schema_version must equal integer 1".to_string(),
        );
    }
    if !truncated && !is_valid_approval_id(&obj["approval_id"]) {
        truncated |= !push_error(
            &mut errors,
            "approval_id must match ^[A-Za-z0-9_-]{1,128}$".to_string(),
        );
    }
    if !truncated {
        match obj["request_hash"].as_str() {
            Some("") => {}
            Some(h) if is_sha256_hex_64(h) => {}
            _ => {
                truncated |= !push_error(
                    &mut errors,
                    "request_hash must be empty or 64 lowercase hex chars".to_string(),
                );
            }
        }
    }
    if !truncated && !is_valid_action_kind(&obj["action"]) {
        truncated |= !push_error(&mut errors, "action must be a non-empty string".to_string());
    }
    if !truncated
        && !obj["grant_scope"]
            .as_str()
            .is_some_and(|s| APPROVAL_GRANT_SCOPES.contains(&s))
    {
        truncated |= !push_error(&mut errors, "invalid grant_scope".to_string());
    }
    for field in ["title", "summary"] {
        if !truncated && !obj[field].is_string() {
            truncated |= !push_error(&mut errors, format!("{field} must be a string"));
        }
    }
    if !truncated
        && let Some(v) = obj.get("reason")
        && !v.is_string()
    {
        truncated |= !push_error(&mut errors, "reason must be a string".to_string());
    }
    if !truncated && !obj["expires_at"].as_str().is_some_and(is_valid_rfc3339) {
        truncated |= !push_error(
            &mut errors,
            "expires_at must be a valid RFC 3339 date-time string".to_string(),
        );
    }
    if !truncated {
        truncated |= validate_subject(&obj["subject"], &mut errors);
    }
    if !truncated && let Some(controls) = obj.get("controls") {
        match controls.as_array() {
            Some(arr) => {
                for (idx, ctrl) in arr.iter().enumerate() {
                    if errors.len() >= MAX_VALIDATION_ERRORS {
                        truncated = true;
                        break;
                    }
                    if validate_control(ctrl, idx, &mut errors) && idx + 1 < arr.len() {
                        truncated = true;
                        break;
                    }
                }
            }
            None => {
                truncated |= !push_error(&mut errors, "controls must be an array".to_string());
            }
        }
    }
    finalize_errors(errors, truncated)
}

fn validate_decision(obj: &Map<String, Value>) -> Vec<String> {
    let mut errors = Vec::new();
    let _ = check_keys(obj, DECISION_REQUIRED, DECISION_OPTIONAL, "", &mut errors);
    if !errors.is_empty() {
        return errors;
    }

    let mut truncated = false;
    if !is_schema_version_one(&obj["schema_version"]) {
        truncated |= !push_error(
            &mut errors,
            "schema_version must equal integer 1".to_string(),
        );
    }
    if !truncated && !is_valid_approval_id(&obj["approval_id"]) {
        truncated |= !push_error(
            &mut errors,
            "approval_id must match ^[A-Za-z0-9_-]{1,128}$".to_string(),
        );
    }
    if !truncated && !obj["request_hash"].as_str().is_some_and(is_sha256_hex_64) {
        truncated |= !push_error(
            &mut errors,
            "request_hash must be 64 lowercase hex chars".to_string(),
        );
    }
    if !truncated
        && !obj["decision"]
            .as_str()
            .is_some_and(|s| DECISION_STATUSES.contains(&s))
    {
        truncated |= !push_error(&mut errors, "invalid decision".to_string());
    }
    if !truncated && !obj["decided_by"].is_string() {
        truncated |= !push_error(&mut errors, "decided_by must be a string".to_string());
    }
    if !truncated
        && !obj["actor_kind"]
            .as_str()
            .is_some_and(|s| DECISION_ACTOR_KINDS.contains(&s))
    {
        truncated |= !push_error(&mut errors, "invalid actor_kind".to_string());
    }
    if !truncated && !obj["decided_at"].as_str().is_some_and(is_valid_rfc3339) {
        truncated |= !push_error(
            &mut errors,
            "decided_at must be a valid RFC 3339 date-time string".to_string(),
        );
    }
    if !truncated && !obj["settled"].is_boolean() {
        truncated |= !push_error(&mut errors, "settled must be a boolean".to_string());
    }
    if !truncated && let Some(granted) = obj.get("granted") {
        match granted.as_object() {
            None => {
                truncated |= !push_error(&mut errors, "granted must be an object".to_string());
            }
            Some(g) => {
                truncated |= check_keys(
                    g,
                    &[],
                    &["duration_seconds", "memory_bytes", "cpu_millis", "extra"],
                    "granted ",
                    &mut errors,
                );
                for field in ["duration_seconds", "memory_bytes", "cpu_millis"] {
                    if !truncated
                        && let Some(v) = g.get(field)
                        && !v.is_null()
                        && !is_u64(v)
                    {
                        truncated |= !push_error(
                            &mut errors,
                            format!("granted.{field} must be a uint64 integer or null"),
                        );
                    }
                }
                if !truncated
                    && let Some(extra) = g.get("extra")
                    && !extra.as_object().is_some_and(Map::is_empty)
                {
                    truncated |= !push_error(
                        &mut errors,
                        "granted.extra must be an empty object".to_string(),
                    );
                }
            }
        }
    }
    if !truncated
        && let Some(v) = obj.get("reason")
        && !v.is_null()
        && !v.is_string()
    {
        truncated |= !push_error(&mut errors, "reason must be a string or null".to_string());
    }
    if !truncated
        && let Some(v) = obj.get("action")
        && !v.is_null()
        && !is_valid_action_kind(v)
    {
        truncated |= !push_error(
            &mut errors,
            "action must be a non-empty string or null".to_string(),
        );
    }
    if !truncated
        && let Some(v) = obj.get("thread_id")
        && !v.is_null()
        && !v.is_string()
    {
        truncated |= !push_error(
            &mut errors,
            "thread_id must be a string or null".to_string(),
        );
    }
    finalize_errors(errors, truncated)
}

fn summarize_errors(label: &str, errs: &[String]) -> String {
    let joined = errs.join("; ");
    let mut out = format!("{label}: ");
    for (count, ch) in joined.chars().enumerate() {
        if count >= 512 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Validates a parsed JSON value against the `approval-contract-v1` `oneOf` schema.
pub fn validate_approval_contract_value(value: &Value) -> Result<(), Vec<String>> {
    let Some(obj) = value.as_object() else {
        return Err(vec![
            "approval contract payload must be a JSON object".to_string(),
        ]);
    };
    let req_errors = validate_request(obj);
    let dec_errors = validate_decision(obj);
    match (req_errors.is_empty(), dec_errors.is_empty()) {
        (true, false) | (false, true) => Ok(()),
        (true, true) => Err(vec![
            "payload matched both StructuredApprovalRequest and StructuredApprovalDecision"
                .to_string(),
        ]),
        (false, false) => Err(vec![
            summarize_errors("request", &req_errors),
            summarize_errors("decision", &dec_errors),
        ]),
    }
}

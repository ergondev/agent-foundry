use std::collections::BTreeSet;

use thiserror::Error;

use crate::types::{
    INTERACTION_SINK_SCHEMA_VERSION, InteractionSinkV1, SettledAskerPolicy, TargetThreadState,
};

/// Validation failure collecting all invariant violations discovered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("interaction sink validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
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

/// Validates an [`InteractionSinkV1`] document against all v1 invariants.
pub fn validate_interaction_sink(doc: &InteractionSinkV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if doc.schema_version != INTERACTION_SINK_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{INTERACTION_SINK_SCHEMA_VERSION}'"
        ));
    }
    if !is_non_empty(&doc.request_id) || doc.request_id.chars().count() > 256 {
        v.push("requestId must be a non-empty string <= 256 chars".to_string());
    }
    if !is_non_empty(&doc.routing.default_sink) || doc.routing.default_sink.chars().count() > 128 {
        v.push("routing.defaultSink must be a non-empty string <= 128 chars".to_string());
    }
    if doc.routing.routes.len() > 32 {
        v.push("routing.routes must have at most 32 items".to_string());
    }
    let mut seen_kinds = BTreeSet::new();
    for (idx, route) in doc.routing.routes.iter().enumerate() {
        if !seen_kinds.insert(route.kind) {
            v.push(format!(
                "routing.routes contains duplicate kind {:?}",
                route.kind
            ));
        }
        if !is_non_empty(&route.sink) || route.sink.chars().count() > 128 {
            v.push(format!(
                "routing.routes[{idx}].sink must be a non-empty string <= 128 chars"
            ));
        }
    }

    let d = &doc.delivery;
    if !is_non_empty(&d.asker_thread) || d.asker_thread.chars().count() > 256 {
        v.push("delivery.askerThread must be a non-empty string <= 256 chars".to_string());
    }
    if let Some(owner) = &d.owner_thread
        && (!is_non_empty(owner) || owner.chars().count() > 256)
    {
        v.push("delivery.ownerThread must be null or a non-empty string <= 256 chars".to_string());
    }
    if !is_non_empty(&d.environment) || d.environment.chars().count() > 128 {
        v.push("delivery.environment must be a non-empty string <= 128 chars".to_string());
    }
    if d.revision < 1 || d.revision > 9_007_199_254_740_991 {
        v.push("delivery.revision must be >= 1".to_string());
    }
    if let Some(exp) = &d.expiry
        && !is_valid_rfc3339(exp)
    {
        v.push("delivery.expiry must be null or valid RFC 3339".to_string());
    }
    if d.attempts > 1_000_000 {
        v.push("delivery.attempts must be <= 1000000".to_string());
    }
    if let Some(acc) = &d.transport_accepted_at {
        if !is_valid_rfc3339(acc) {
            v.push("delivery.transportAcceptedAt must be null or valid RFC 3339".to_string());
        }
        if d.attempts < 1 {
            v.push("delivery.attempts must be >= 1 when transportAcceptedAt is set".to_string());
        }
    }
    if let Some(han) = &d.handled_at {
        if !is_valid_rfc3339(han) {
            v.push("delivery.handledAt must be null or valid RFC 3339".to_string());
        }
        if d.transport_accepted_at.is_none() {
            v.push("delivery.handledAt requires non-null transportAcceptedAt".to_string());
        }
    }
    if d.target_state == TargetThreadState::Settled
        && d.settled_asker_policy == SettledAskerPolicy::ReassignToOwner
        && !d.owner_thread.as_deref().is_some_and(is_non_empty)
    {
        v.push(
            "delivery.ownerThread is required when targetState == 'settled' and settledAskerPolicy == 'reassign_to_owner'"
                .to_string(),
        );
    }

    if v.is_empty() {
        Ok(())
    } else {
        Err(ValidationError { violations: v })
    }
}

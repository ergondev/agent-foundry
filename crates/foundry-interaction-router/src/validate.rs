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

/// Parses a valid RFC 3339 date-time string into a comparable UTC tuple
/// `(utc_seconds_since_unix_epoch, nanos)`. Returns `None` if invalid.
pub fn parse_rfc3339_utc(value: &str) -> Option<(i128, u32)> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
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
        return None;
    }

    let (year, month, day, hour, minute, second) = (
        parse_digits(0, 4)?,
        parse_digits(5, 2)?,
        parse_digits(8, 2)?,
        parse_digits(11, 2)?,
        parse_digits(14, 2)?,
        parse_digits(17, 2)?,
    );

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut idx = 19;
    let mut nanos: u32 = 0;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac_slice = &bytes[frac_start..idx];
        let mut mult: u32 = 100_000_000;
        for &b in frac_slice.iter().take(9) {
            nanos += u32::from(b - b'0') * mult;
            mult /= 10;
        }
    }

    let offset_secs: i128 = match bytes.get(idx) {
        Some(b'Z') if idx + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) => {
            if idx + 6 != bytes.len() || bytes.get(idx + 3) != Some(&b':') {
                return None;
            }
            let (oh, om) = (parse_digits(idx + 1, 2)?, parse_digits(idx + 4, 2)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let total = i128::from(oh) * 3600 + i128::from(om) * 60;
            if *sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    // Civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
    let y = i128::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i128::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i128::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let local_secs =
        days * 86_400 + i128::from(hour) * 3600 + i128::from(minute) * 60 + i128::from(second);
    Some((local_secs - offset_secs, nanos))
}

/// Validates an RFC 3339 date-time string with mandatory timezone designator.
pub fn is_valid_rfc3339(value: &str) -> bool {
    parse_rfc3339_utc(value).is_some()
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
        if let (Some(t_han), Some(t_acc)) = (
            parse_rfc3339_utc(han),
            d.transport_accepted_at
                .as_deref()
                .and_then(parse_rfc3339_utc),
        ) && t_han < t_acc
        {
            v.push("delivery.handledAt must be >= transportAcceptedAt".to_string());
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

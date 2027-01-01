//! Canonical `agent-foundry.message-delivery.v1` types, validators, and
//! race-free per-thread delivery coordinator.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical schema version identifier for message-delivery v1.
pub const SCHEMA_VERSION: &str = "agent-foundry.message-delivery.v1";

/// Canonical user-message delivery lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryState {
    Sending,
    Queued,
    Steering,
    Committed,
    Failed,
}

impl<'de> Deserialize<'de> for DeliveryState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DeliveryStateVisitor;

        impl Visitor<'_> for DeliveryStateVisitor {
            type Value = DeliveryState;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DeliveryState string (sending|queued|steering|committed|failed)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "sending" => Ok(DeliveryState::Sending),
                    "queued" => Ok(DeliveryState::Queued),
                    "steering" => Ok(DeliveryState::Steering),
                    "committed" => Ok(DeliveryState::Committed),
                    "failed" => Ok(DeliveryState::Failed),
                    _ => Err(E::custom(
                        "invalid DeliveryState (expected sending|queued|steering|committed|failed)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(DeliveryStateVisitor)
    }
}

impl DeliveryState {
    /// Returns the canonical wire string for this state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sending => "sending",
            Self::Queued => "queued",
            Self::Steering => "steering",
            Self::Committed => "committed",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for DeliveryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` if transitioning from `from` to `to` is allowed by the v1 spec.
pub const fn is_transition_allowed(from: Option<DeliveryState>, to: DeliveryState) -> bool {
    matches!(
        (from, to),
        (None, DeliveryState::Sending)
            | (
                Some(DeliveryState::Sending),
                DeliveryState::Queued
                    | DeliveryState::Steering
                    | DeliveryState::Committed
                    | DeliveryState::Failed,
            )
            | (
                Some(DeliveryState::Queued),
                DeliveryState::Steering | DeliveryState::Committed | DeliveryState::Failed,
            )
            | (
                Some(DeliveryState::Steering),
                DeliveryState::Committed | DeliveryState::Queued,
            )
            | (Some(DeliveryState::Failed), DeliveryState::Sending)
    )
}

/// Canonical v1 snapshot of a single user message's delivery state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDeliveryEnvelopeV1 {
    pub schema_version: String,
    pub client_message_id: String,
    pub message_id: Option<String>,
    pub delivery_state: DeliveryState,
    pub bound_run_id: Option<String>,
    pub sequence_ordinal: Option<u64>,
    pub queue_position: Option<u64>,
    pub failure_reason: Option<String>,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_by_model_step: Option<String>,
}

impl<'de> Deserialize<'de> for MessageDeliveryEnvelopeV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = MessageDeliveryEnvelopeV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a MessageDeliveryEnvelopeV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut client_message_id: Option<String> = None;
                let mut message_id: Option<Option<String>> = None;
                let mut delivery_state: Option<DeliveryState> = None;
                let mut bound_run_id: Option<Option<String>> = None;
                let mut sequence_ordinal: Option<Option<u64>> = None;
                let mut queue_position: Option<Option<u64>> = None;
                let mut failure_reason: Option<Option<String>> = None;
                let mut updated_at: Option<String> = None;
                let mut consumed_by_model_step: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "clientMessageId" => {
                            if client_message_id.is_some() {
                                return Err(de::Error::duplicate_field("clientMessageId"));
                            }
                            client_message_id = Some(map.next_value()?);
                        }
                        "messageId" => {
                            if message_id.is_some() {
                                return Err(de::Error::duplicate_field("messageId"));
                            }
                            message_id = Some(map.next_value()?);
                        }
                        "deliveryState" => {
                            if delivery_state.is_some() {
                                return Err(de::Error::duplicate_field("deliveryState"));
                            }
                            delivery_state = Some(map.next_value()?);
                        }
                        "boundRunId" => {
                            if bound_run_id.is_some() {
                                return Err(de::Error::duplicate_field("boundRunId"));
                            }
                            bound_run_id = Some(map.next_value()?);
                        }
                        "sequenceOrdinal" => {
                            if sequence_ordinal.is_some() {
                                return Err(de::Error::duplicate_field("sequenceOrdinal"));
                            }
                            sequence_ordinal = Some(map.next_value()?);
                        }
                        "queuePosition" => {
                            if queue_position.is_some() {
                                return Err(de::Error::duplicate_field("queuePosition"));
                            }
                            queue_position = Some(map.next_value()?);
                        }
                        "failureReason" => {
                            if failure_reason.is_some() {
                                return Err(de::Error::duplicate_field("failureReason"));
                            }
                            failure_reason = Some(map.next_value()?);
                        }
                        "updatedAt" => {
                            if updated_at.is_some() {
                                return Err(de::Error::duplicate_field("updatedAt"));
                            }
                            updated_at = Some(map.next_value()?);
                        }
                        "consumedByModelStep" => {
                            if consumed_by_model_step.is_some() {
                                return Err(de::Error::duplicate_field("consumedByModelStep"));
                            }
                            consumed_by_model_step = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in envelope"));
                        }
                    }
                }

                Ok(MessageDeliveryEnvelopeV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    client_message_id: client_message_id
                        .ok_or_else(|| de::Error::missing_field("clientMessageId"))?,
                    message_id: message_id.ok_or_else(|| de::Error::missing_field("messageId"))?,
                    delivery_state: delivery_state
                        .ok_or_else(|| de::Error::missing_field("deliveryState"))?,
                    bound_run_id: bound_run_id
                        .ok_or_else(|| de::Error::missing_field("boundRunId"))?,
                    sequence_ordinal: sequence_ordinal
                        .ok_or_else(|| de::Error::missing_field("sequenceOrdinal"))?,
                    queue_position: queue_position
                        .ok_or_else(|| de::Error::missing_field("queuePosition"))?,
                    failure_reason: failure_reason
                        .ok_or_else(|| de::Error::missing_field("failureReason"))?,
                    updated_at: updated_at.ok_or_else(|| de::Error::missing_field("updatedAt"))?,
                    consumed_by_model_step: consumed_by_model_step.flatten(),
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

/// Canonical v1 event emitted when a message transitions between delivery states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryTransitionEventV1 {
    pub schema_version: String,
    pub event_id: String,
    pub client_message_id: String,
    pub message_id: Option<String>,
    pub from_state: Option<DeliveryState>,
    pub to_state: DeliveryState,
    pub occurred_at: String,
    pub envelope: MessageDeliveryEnvelopeV1,
}

impl<'de> Deserialize<'de> for DeliveryTransitionEventV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EventVisitor;

        impl<'de> Visitor<'de> for EventVisitor {
            type Value = DeliveryTransitionEventV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DeliveryTransitionEventV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut event_id: Option<String> = None;
                let mut client_message_id: Option<String> = None;
                let mut message_id: Option<Option<String>> = None;
                let mut from_state: Option<Option<DeliveryState>> = None;
                let mut to_state: Option<DeliveryState> = None;
                let mut occurred_at: Option<String> = None;
                let mut envelope: Option<MessageDeliveryEnvelopeV1> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "eventId" => {
                            if event_id.is_some() {
                                return Err(de::Error::duplicate_field("eventId"));
                            }
                            event_id = Some(map.next_value()?);
                        }
                        "clientMessageId" => {
                            if client_message_id.is_some() {
                                return Err(de::Error::duplicate_field("clientMessageId"));
                            }
                            client_message_id = Some(map.next_value()?);
                        }
                        "messageId" => {
                            if message_id.is_some() {
                                return Err(de::Error::duplicate_field("messageId"));
                            }
                            message_id = Some(map.next_value()?);
                        }
                        "fromState" => {
                            if from_state.is_some() {
                                return Err(de::Error::duplicate_field("fromState"));
                            }
                            from_state = Some(map.next_value()?);
                        }
                        "toState" => {
                            if to_state.is_some() {
                                return Err(de::Error::duplicate_field("toState"));
                            }
                            to_state = Some(map.next_value()?);
                        }
                        "occurredAt" => {
                            if occurred_at.is_some() {
                                return Err(de::Error::duplicate_field("occurredAt"));
                            }
                            occurred_at = Some(map.next_value()?);
                        }
                        "envelope" => {
                            if envelope.is_some() {
                                return Err(de::Error::duplicate_field("envelope"));
                            }
                            envelope = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in transition event"));
                        }
                    }
                }

                Ok(DeliveryTransitionEventV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    event_id: event_id.ok_or_else(|| de::Error::missing_field("eventId"))?,
                    client_message_id: client_message_id
                        .ok_or_else(|| de::Error::missing_field("clientMessageId"))?,
                    message_id: message_id.ok_or_else(|| de::Error::missing_field("messageId"))?,
                    from_state: from_state.ok_or_else(|| de::Error::missing_field("fromState"))?,
                    to_state: to_state.ok_or_else(|| de::Error::missing_field("toState"))?,
                    occurred_at: occurred_at
                        .ok_or_else(|| de::Error::missing_field("occurredAt"))?,
                    envelope: envelope.ok_or_else(|| de::Error::missing_field("envelope"))?,
                })
            }
        }

        deserializer.deserialize_map(EventVisitor)
    }
}

/// Validation failure collecting all invariant violations discovered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("delivery validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
}

impl ValidationError {
    fn from_violations(violations: Vec<String>) -> Result<(), Self> {
        if violations.is_empty() {
            Ok(())
        } else {
            Err(Self { violations })
        }
    }
}

/// Errors produced by [`ThreadDeliveryCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoordinatorError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("message not found: {0}")]
    MessageNotFound(String),
    #[error("forbidden transition for {client_message_id}: {from:?} -> {to}")]
    ForbiddenTransition {
        client_message_id: String,
        from: Option<DeliveryState>,
        to: DeliveryState,
    },
    #[error("run {run_id} is not active or steering window is closed")]
    SteeringWindowClosed { run_id: String },
    #[error("run {run_id} is already active")]
    RunAlreadyActive { run_id: String },
    #[error("run {run_id} is not active")]
    RunNotActive { run_id: String },
    #[error(
        "cannot commit unconsumed steering message {client_message_id} for run {run_id}: consumedByModelStep is not set"
    )]
    UnconsumedSteerCannotCommit {
        client_message_id: String,
        run_id: String,
    },
    #[error(
        "consumption watermark already set for {client_message_id}: existing={existing}, attempted={attempted}"
    )]
    WatermarkAlreadySet {
        client_message_id: String,
        existing: String,
        attempted: String,
    },
    #[error("sequence ordinal overflow")]
    SequenceOverflow,
    #[error("coordinator lock poisoned")]
    LockPoisoned,
}

fn is_non_empty(value: &str) -> bool {
    // Match JSON Schema / ECMAScript `\S`: U+0085 (NEL) is non-whitespace,
    // while U+FEFF (BOM) is whitespace.
    value
        .chars()
        .any(|c| c == '\u{0085}' || !(c.is_whitespace() || c == '\u{FEFF}'))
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

fn validate_optional_non_empty(value: &Option<String>, field: &str, violations: &mut Vec<String>) {
    if let Some(s) = value
        && !is_non_empty(s)
    {
        violations.push(format!(
            "{field} must be null or a non-empty non-whitespace string"
        ));
    }
}

/// Validates a [`MessageDeliveryEnvelopeV1`] against all v1 contract invariants.
pub fn validate_envelope(envelope: &MessageDeliveryEnvelopeV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();

    if envelope.schema_version != SCHEMA_VERSION {
        v.push(format!("schemaVersion must equal '{SCHEMA_VERSION}'"));
    }
    if !is_non_empty(&envelope.client_message_id) {
        v.push("clientMessageId must be a non-empty non-whitespace string".to_string());
    }
    if !is_valid_rfc3339(&envelope.updated_at) {
        v.push("updatedAt must be a valid RFC 3339 date-time string".to_string());
    }

    validate_optional_non_empty(&envelope.message_id, "messageId", &mut v);
    validate_optional_non_empty(&envelope.bound_run_id, "boundRunId", &mut v);
    validate_optional_non_empty(&envelope.failure_reason, "failureReason", &mut v);
    validate_optional_non_empty(
        &envelope.consumed_by_model_step,
        "consumedByModelStep",
        &mut v,
    );

    if let Some(pos) = envelope.queue_position
        && pos < 1
    {
        v.push("queuePosition must be null or >= 1".to_string());
    }

    match envelope.delivery_state {
        DeliveryState::Sending => {
            if envelope.message_id.is_some() {
                v.push("sending requires messageId to be null".to_string());
            }
            if envelope.bound_run_id.is_some() {
                v.push("sending requires boundRunId to be null".to_string());
            }
            if envelope.sequence_ordinal.is_some() {
                v.push("sending requires sequenceOrdinal to be null".to_string());
            }
            if envelope.queue_position.is_some() {
                v.push("sending requires queuePosition to be null".to_string());
            }
            if envelope.failure_reason.is_some() {
                v.push("sending requires failureReason to be null".to_string());
            }
            if envelope.consumed_by_model_step.is_some() {
                v.push("sending requires consumedByModelStep to be null".to_string());
            }
        }
        DeliveryState::Queued => {
            if !envelope.message_id.as_deref().is_some_and(is_non_empty) {
                v.push("queued requires non-empty messageId".to_string());
            }
            if envelope.bound_run_id.is_some() {
                v.push("queued requires boundRunId to be null".to_string());
            }
            if envelope.sequence_ordinal.is_some() {
                v.push("queued requires sequenceOrdinal to be null".to_string());
            }
            if !envelope.queue_position.is_some_and(|p| p >= 1) {
                v.push("queued requires queuePosition >= 1".to_string());
            }
            if envelope.failure_reason.is_some() {
                v.push("queued requires failureReason to be null".to_string());
            }
            if envelope.consumed_by_model_step.is_some() {
                v.push("queued requires consumedByModelStep to be null".to_string());
            }
        }
        DeliveryState::Steering | DeliveryState::Committed => {
            let state = envelope.delivery_state;
            if !envelope.message_id.as_deref().is_some_and(is_non_empty) {
                v.push(format!("{state} requires non-empty messageId"));
            }
            if !envelope.bound_run_id.as_deref().is_some_and(is_non_empty) {
                v.push(format!("{state} requires non-empty boundRunId"));
            }
            if envelope.sequence_ordinal.is_none() {
                v.push(format!("{state} requires uint64 sequenceOrdinal"));
            }
            if envelope.queue_position.is_some() {
                v.push(format!("{state} requires queuePosition to be null"));
            }
            if envelope.failure_reason.is_some() {
                v.push(format!("{state} requires failureReason to be null"));
            }
        }
        DeliveryState::Failed => {
            if envelope.bound_run_id.is_some() {
                v.push("failed requires boundRunId to be null".to_string());
            }
            if envelope.sequence_ordinal.is_some() {
                v.push("failed requires sequenceOrdinal to be null".to_string());
            }
            if envelope.queue_position.is_some() {
                v.push("failed requires queuePosition to be null".to_string());
            }
            if !envelope.failure_reason.as_deref().is_some_and(is_non_empty) {
                v.push("failed requires non-empty failureReason".to_string());
            }
            if envelope.consumed_by_model_step.is_some() {
                v.push("failed requires consumedByModelStep to be null".to_string());
            }
        }
    }

    ValidationError::from_violations(v)
}

/// Validates a [`DeliveryTransitionEventV1`] including cross-field invariants
/// (`envelope.deliveryState == toState`, `clientMessageId`, and `messageId`).
pub fn validate_transition_event(event: &DeliveryTransitionEventV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();

    if event.schema_version != SCHEMA_VERSION {
        v.push(format!("schemaVersion must equal '{SCHEMA_VERSION}'"));
    }
    if !is_non_empty(&event.event_id) {
        v.push("eventId must be a non-empty non-whitespace string".to_string());
    }
    if !is_non_empty(&event.client_message_id) {
        v.push("clientMessageId must be a non-empty non-whitespace string".to_string());
    }
    validate_optional_non_empty(&event.message_id, "messageId", &mut v);
    if !is_valid_rfc3339(&event.occurred_at) {
        v.push("occurredAt must be a valid RFC 3339 date-time string".to_string());
    }

    if !is_transition_allowed(event.from_state, event.to_state) {
        v.push(format!(
            "forbidden transition: {:?} -> {}",
            event.from_state, event.to_state
        ));
    }

    if let Err(env_err) = validate_envelope(&event.envelope) {
        for msg in env_err.violations {
            v.push(format!("envelope: {msg}"));
        }
    } else {
        if event.envelope.delivery_state != event.to_state {
            v.push(format!(
                "envelope.deliveryState ({}) != toState ({})",
                event.envelope.delivery_state, event.to_state
            ));
        }
        if event.envelope.client_message_id != event.client_message_id {
            v.push("envelope.clientMessageId != event.clientMessageId".to_string());
        }
        if event.envelope.message_id != event.message_id {
            v.push("envelope.messageId != event.messageId".to_string());
        }
        if event.from_state == Some(DeliveryState::Steering)
            && event.to_state == DeliveryState::Committed
            && !event
                .envelope
                .consumed_by_model_step
                .as_deref()
                .is_some_and(is_non_empty)
        {
            v.push(
                "steering -> committed requires non-empty envelope.consumedByModelStep".to_string(),
            );
        }
    }

    ValidationError::from_violations(v)
}

#[derive(Debug)]
struct ActiveRun {
    run_id: String,
    steering_window_open: bool,
}

#[derive(Debug)]
struct CoordinatorState {
    thread_id: String,
    next_sequence_ordinal: u64,
    next_event_id: u64,
    active_run: Option<ActiveRun>,
    /// Retained message envelopes for this thread. Grows monotonically with
    /// distinct `client_message_id`s; callers managing long-lived daemons
    /// should drop coordinators for archived threads or prune externally.
    messages: HashMap<String, MessageDeliveryEnvelopeV1>,
    queue: VecDeque<String>,
    /// Client message IDs currently in `queue` forming the steer-ordering
    /// barrier: any `queued` message on the thread (including steers requeued
    /// from an earlier run's unconsumed `steering` state, messages queued
    /// between runs or while the steering window is closed, and later steers
    /// held behind them). While any queued message remains in the queue or
    /// barrier, newly arriving steers queue behind it instead of overtaking it
    /// until the queue drains.
    steer_barrier: HashSet<String>,
}

impl CoordinatorState {
    fn alloc_event_id(&mut self) -> String {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        format!("evt_{}_{}", self.thread_id, id)
    }

    fn alloc_ordinal(&mut self) -> Result<u64, CoordinatorError> {
        let ord = self.next_sequence_ordinal;
        self.next_sequence_ordinal = ord
            .checked_add(1)
            .ok_or(CoordinatorError::SequenceOverflow)?;
        Ok(ord)
    }

    fn reindex_queue(&mut self) {
        for (idx, cmsg_id) in self.queue.iter().enumerate() {
            if let Some(env) = self.messages.get_mut(cmsg_id)
                && env.delivery_state == DeliveryState::Queued
            {
                env.queue_position = Some((idx + 1) as u64);
            }
        }
    }

    fn remove_from_queue(&mut self, client_message_id: &str) {
        self.steer_barrier.remove(client_message_id);
        if let Some(pos) = self.queue.iter().position(|id| id == client_message_id) {
            self.queue.remove(pos);
            self.reindex_queue();
        }
    }

    fn can_steer_into(&self, run_id: Option<&str>) -> Option<String> {
        let active = self.active_run.as_ref()?;
        if !active.steering_window_open {
            return None;
        }
        match run_id {
            Some(requested) if requested != active.run_id => None,
            _ => Some(active.run_id.clone()),
        }
    }

    fn make_event(
        &mut self,
        from_state: Option<DeliveryState>,
        envelope: MessageDeliveryEnvelopeV1,
        occurred_at: String,
    ) -> DeliveryTransitionEventV1 {
        let event_id = self.alloc_event_id();
        DeliveryTransitionEventV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            event_id,
            client_message_id: envelope.client_message_id.clone(),
            message_id: envelope.message_id.clone(),
            from_state,
            to_state: envelope.delivery_state,
            occurred_at,
            envelope,
        }
    }
}

/// Thread-safe in-memory delivery coordinator enforcing the v1 state machine,
/// single-owner steering-window lock, `clientMessageId` idempotency, FIFO queue
/// lane, and monotonic `u64` `sequenceOrdinal` allocation.
#[derive(Debug)]
pub struct ThreadDeliveryCoordinator {
    state: Mutex<CoordinatorState>,
}

impl ThreadDeliveryCoordinator {
    /// Creates a new coordinator for the given thread identifier.
    pub fn new(thread_id: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(CoordinatorState {
                thread_id: thread_id.into(),
                next_sequence_ordinal: 0,
                next_event_id: 1,
                active_run: None,
                messages: HashMap::new(),
                queue: VecDeque::new(),
                steer_barrier: HashSet::new(),
            }),
        }
    }

    /// Starts an active run with its steering window open.
    pub fn begin_run(&self, run_id: impl Into<String>) -> Result<(), CoordinatorError> {
        let run_id = run_id.into();
        if !is_non_empty(&run_id) {
            return Err(CoordinatorError::InvalidArgument(
                "run_id must be non-empty".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        if let Some(active) = &st.active_run {
            return Err(CoordinatorError::RunAlreadyActive {
                run_id: active.run_id.clone(),
            });
        }
        st.active_run = Some(ActiveRun {
            run_id,
            steering_window_open: true,
        });
        Ok(())
    }

    /// Atomically starts an active run with its steering window open and, if a
    /// `queued` follow-up message is waiting, promotes the front message into
    /// `steering` for the new run before releasing the lock.
    ///
    /// This prevents a newly arriving steer from overtaking a requeued steer
    /// during follow-up run startup.
    pub fn begin_run_with_next_follow_up(
        &self,
        run_id: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<Option<DeliveryTransitionEventV1>, CoordinatorError> {
        let run_id = run_id.into();
        let now = now_rfc3339.into();
        if !is_non_empty(&run_id) {
            return Err(CoordinatorError::InvalidArgument(
                "run_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        if let Some(active) = &st.active_run {
            return Err(CoordinatorError::RunAlreadyActive {
                run_id: active.run_id.clone(),
            });
        }

        let promoted = if let Some(front_id) = st.queue.front().cloned() {
            if let Some(current) = st.messages.get(&front_id).cloned() {
                if current.delivery_state != DeliveryState::Queued {
                    return Err(CoordinatorError::ForbiddenTransition {
                        client_message_id: front_id,
                        from: Some(current.delivery_state),
                        to: DeliveryState::Steering,
                    });
                }
                let ordinal = st.alloc_ordinal()?;
                st.queue.pop_front();
                st.steer_barrier.remove(&front_id);
                st.reindex_queue();
                Some((front_id, current, ordinal))
            } else {
                st.queue.pop_front();
                st.steer_barrier.remove(&front_id);
                st.reindex_queue();
                None
            }
        } else {
            None
        };

        st.active_run = Some(ActiveRun {
            run_id: run_id.clone(),
            steering_window_open: true,
        });

        let Some((front_id, current, ordinal)) = promoted else {
            return Ok(None);
        };

        let updated = MessageDeliveryEnvelopeV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            client_message_id: current.client_message_id,
            message_id: current.message_id,
            delivery_state: DeliveryState::Steering,
            bound_run_id: Some(run_id),
            sequence_ordinal: Some(ordinal),
            queue_position: None,
            failure_reason: None,
            updated_at: now.clone(),
            consumed_by_model_step: None,
        };
        st.messages.insert(front_id, updated.clone());
        Ok(Some(st.make_event(
            Some(DeliveryState::Queued),
            updated,
            now,
        )))
    }

    /// Closes the steering window for the active run without completing it.
    pub fn close_steering_window(&self, run_id: &str) -> Result<(), CoordinatorError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let active = st
            .active_run
            .as_mut()
            .filter(|r| r.run_id == run_id)
            .ok_or_else(|| CoordinatorError::RunNotActive {
                run_id: run_id.to_string(),
            })?;
        active.steering_window_open = false;
        Ok(())
    }

    /// Atomically closes the active run:
    /// - Every `steering` message bound to `run_id` that has been acknowledged
    ///   as consumed by a model step (`consumed_by_model_step.is_some()`) is
    ///   transitioned to `committed`, preserving exact `boundRunId` and
    ///   `sequenceOrdinal`.
    /// - Every `steering` message bound to `run_id` that was NOT consumed by a
    ///   model step (`consumed_by_model_step.is_none()`) is automatically
    ///   requeued to the front of the FIFO queue lane (`steering -> queued`,
    ///   clearing `boundRunId` and `sequenceOrdinal` so it will start a
    ///   follow-up turn and never be silently dropped or falsely committed).
    pub fn complete_run(
        &self,
        run_id: &str,
        now_rfc3339: impl Into<String>,
    ) -> Result<Vec<DeliveryTransitionEventV1>, CoordinatorError> {
        self.finish_run_internal(run_id, now_rfc3339.into())
    }

    /// Atomically terminates a failed active run with the same zero-dropped-steer
    /// guarantee as [`Self::complete_run`]: consumed steers commit, unconsumed
    /// steers requeue to the front of the FIFO queue in original order, and the
    /// active run slot is cleared so a subsequent run can start.
    pub fn fail_run(
        &self,
        run_id: &str,
        reason: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<Vec<DeliveryTransitionEventV1>, CoordinatorError> {
        let reason = reason.into();
        if !is_non_empty(&reason) {
            return Err(CoordinatorError::InvalidArgument(
                "reason must be non-empty".to_string(),
            ));
        }
        self.finish_run_internal(run_id, now_rfc3339.into())
    }

    /// Atomically terminates a cancelled/aborted active run with the same
    /// zero-dropped-steer guarantee as [`Self::complete_run`]: consumed steers
    /// commit, unconsumed steers requeue to the front of the FIFO queue in
    /// original order, and the active run slot is cleared so a subsequent run
    /// can start.
    pub fn cancel_run(
        &self,
        run_id: &str,
        reason: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<Vec<DeliveryTransitionEventV1>, CoordinatorError> {
        let reason = reason.into();
        if !is_non_empty(&reason) {
            return Err(CoordinatorError::InvalidArgument(
                "reason must be non-empty".to_string(),
            ));
        }
        self.finish_run_internal(run_id, now_rfc3339.into())
    }

    fn finish_run_internal(
        &self,
        run_id: &str,
        now: String,
    ) -> Result<Vec<DeliveryTransitionEventV1>, CoordinatorError> {
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        if st.active_run.as_ref().map(|r| r.run_id.as_str()) != Some(run_id) {
            return Err(CoordinatorError::RunNotActive {
                run_id: run_id.to_string(),
            });
        }
        st.active_run = None;

        let mut bound_steering: Vec<(u64, String, bool)> = st
            .messages
            .values()
            .filter(|env| {
                env.delivery_state == DeliveryState::Steering
                    && env.bound_run_id.as_deref() == Some(run_id)
            })
            .map(|env| {
                (
                    env.sequence_ordinal.unwrap_or(0),
                    env.client_message_id.clone(),
                    env.consumed_by_model_step.is_some(),
                )
            })
            .collect();
        bound_steering.sort_by_key(|(ord, _, _)| *ord);

        let mut events = Vec::with_capacity(bound_steering.len());
        let mut requeue_ids = Vec::new();
        for (_, cmsg_id, consumed) in bound_steering {
            if consumed {
                let Some(env) = st.messages.get_mut(&cmsg_id) else {
                    continue;
                };
                env.delivery_state = DeliveryState::Committed;
                env.updated_at = now.clone();
                let snapshot = env.clone();
                events.push(st.make_event(Some(DeliveryState::Steering), snapshot, now.clone()));
            } else {
                requeue_ids.push(cmsg_id);
            }
        }

        // Preserve original ordinal order at the front of the FIFO queue so
        // unconsumed steers execute before later queued messages.
        for cmsg_id in requeue_ids.iter().rev() {
            if !st.queue.iter().any(|id| id == cmsg_id) {
                st.queue.push_front(cmsg_id.clone());
            }
            st.steer_barrier.insert(cmsg_id.clone());
        }
        for cmsg_id in &requeue_ids {
            if let Some(env) = st.messages.get_mut(cmsg_id) {
                env.delivery_state = DeliveryState::Queued;
                env.bound_run_id = None;
                env.sequence_ordinal = None;
                env.consumed_by_model_step = None;
                env.updated_at = now.clone();
            }
        }
        st.reindex_queue();
        for cmsg_id in requeue_ids {
            if let Some(snapshot) = st.messages.get(&cmsg_id).cloned() {
                events.push(st.make_event(Some(DeliveryState::Steering), snapshot, now.clone()));
            }
        }
        Ok(events)
    }

    /// Marks a `steering` message bound to `run_id` as actually consumed by a
    /// model step (`consumed_by_model_step = Some(step_id)`).
    ///
    /// This watermark is distinct from server acknowledgement or transcript
    /// persistence. Only messages marked consumed will transition to
    /// `committed` when the run finishes; unconsumed steers are automatically
    /// requeued for a follow-up turn.
    ///
    /// Idempotent when called again with the same `model_step_id`. Returns
    /// [`CoordinatorError::WatermarkAlreadySet`] if a different step id was
    /// already recorded.
    pub fn mark_consumed_by_model_step(
        &self,
        client_message_id: &str,
        run_id: &str,
        model_step_id: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<MessageDeliveryEnvelopeV1, CoordinatorError> {
        let model_step_id = model_step_id.into();
        let now = now_rfc3339.into();
        if !is_non_empty(run_id) {
            return Err(CoordinatorError::InvalidArgument(
                "run_id must be non-empty".to_string(),
            ));
        }
        if !is_non_empty(&model_step_id) {
            return Err(CoordinatorError::InvalidArgument(
                "model_step_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let env = st
            .messages
            .get_mut(client_message_id)
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if env.delivery_state != DeliveryState::Steering {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(env.delivery_state),
                to: DeliveryState::Steering,
            });
        }
        if env.bound_run_id.as_deref() != Some(run_id) {
            return Err(CoordinatorError::RunNotActive {
                run_id: run_id.to_string(),
            });
        }
        if let Some(existing) = env.consumed_by_model_step.as_deref() {
            if existing == model_step_id {
                return Ok(env.clone());
            }
            return Err(CoordinatorError::WatermarkAlreadySet {
                client_message_id: client_message_id.to_string(),
                existing: existing.to_string(),
                attempted: model_step_id,
            });
        }
        env.consumed_by_model_step = Some(model_step_id);
        env.updated_at = now;
        Ok(env.clone())
    }

    /// Returns `true` if any `queued` message is waiting for a follow-up turn.
    pub fn has_pending_follow_up(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !st.queue.is_empty()
    }

    /// Peeks the next FIFO `queued` message for starting a follow-up turn,
    /// returning its envelope snapshot without removing it from tracking.
    ///
    /// Callers should start the new run atomically with
    /// [`Self::begin_run_with_next_follow_up`] (or call [`Self::begin_run`]
    /// followed by [`Self::promote_queued_to_steering`] on the returned
    /// `client_message_id`).
    pub fn next_follow_up(&self) -> Option<MessageDeliveryEnvelopeV1> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = st.queue.front()?;
        st.messages.get(id).cloned()
    }

    /// Optimistically submits a new message locally (`null -> sending`).
    ///
    /// Idempotent: if `client_message_id` is already tracked, returns the
    /// existing envelope without allocating a new state transition.
    pub fn submit_local(
        &self,
        client_message_id: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<(MessageDeliveryEnvelopeV1, Option<DeliveryTransitionEventV1>), CoordinatorError>
    {
        let client_message_id = client_message_id.into();
        let now = now_rfc3339.into();
        if !is_non_empty(&client_message_id) {
            return Err(CoordinatorError::InvalidArgument(
                "client_message_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        if let Some(existing) = st.messages.get(&client_message_id) {
            return Ok((existing.clone(), None));
        }

        let env = MessageDeliveryEnvelopeV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            client_message_id: client_message_id.clone(),
            message_id: None,
            delivery_state: DeliveryState::Sending,
            bound_run_id: None,
            sequence_ordinal: None,
            queue_position: None,
            failure_reason: None,
            updated_at: now.clone(),
            consumed_by_model_step: None,
        };
        st.messages.insert(client_message_id, env.clone());
        let evt = st.make_event(None, env.clone(), now);
        Ok((env, Some(evt)))
    }

    /// Server acknowledgement under the single-owner steering-window lock.
    ///
    /// - If the target run (or active run) is active and inside its steering
    ///   window AND no earlier `queued` message remains in the FIFO queue or
    ///   steer barrier, allocates the next monotonic `sequenceOrdinal` and
    ///   transitions the message to `steering`.
    /// - Otherwise, appends the message to the FIFO queue lane (`queued` with
    ///   1-based `queuePosition`) and records it in the barrier so later steers
    ///   cannot overtake it until the queue drains (even if it arrived between
    ///   runs or while the steering window was closed).
    /// - Idempotent: if the message is already `queued`, `steering`, or
    ///   `committed`, returns its current snapshot with `None`.
    pub fn acknowledge(
        &self,
        client_message_id: &str,
        message_id: impl Into<String>,
        preferred_run_id: Option<&str>,
        now_rfc3339: impl Into<String>,
    ) -> Result<(MessageDeliveryEnvelopeV1, Option<DeliveryTransitionEventV1>), CoordinatorError>
    {
        let message_id = message_id.into();
        let now = now_rfc3339.into();
        if !is_non_empty(&message_id) {
            return Err(CoordinatorError::InvalidArgument(
                "message_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        match current.delivery_state {
            DeliveryState::Queued | DeliveryState::Steering | DeliveryState::Committed => {
                return Ok((current, None));
            }
            DeliveryState::Failed => {
                return Err(CoordinatorError::ForbiddenTransition {
                    client_message_id: client_message_id.to_string(),
                    from: Some(DeliveryState::Failed),
                    to: DeliveryState::Queued,
                });
            }
            DeliveryState::Sending => {}
        }

        let updated = if st.queue.is_empty()
            && st.steer_barrier.is_empty()
            && let Some(run_id) = st.can_steer_into(preferred_run_id)
        {
            let ordinal = st.alloc_ordinal()?;
            MessageDeliveryEnvelopeV1 {
                schema_version: SCHEMA_VERSION.to_string(),
                client_message_id: client_message_id.to_string(),
                message_id: Some(message_id),
                delivery_state: DeliveryState::Steering,
                bound_run_id: Some(run_id),
                sequence_ordinal: Some(ordinal),
                queue_position: None,
                failure_reason: None,
                updated_at: now.clone(),
                consumed_by_model_step: None,
            }
        } else {
            st.steer_barrier.insert(client_message_id.to_string());
            st.queue.push_back(client_message_id.to_string());
            let queue_pos = st.queue.len() as u64;
            MessageDeliveryEnvelopeV1 {
                schema_version: SCHEMA_VERSION.to_string(),
                client_message_id: client_message_id.to_string(),
                message_id: Some(message_id),
                delivery_state: DeliveryState::Queued,
                bound_run_id: None,
                sequence_ordinal: None,
                queue_position: Some(queue_pos),
                failure_reason: None,
                updated_at: now.clone(),
                consumed_by_model_step: None,
            }
        };

        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        let evt = st.make_event(Some(DeliveryState::Sending), updated.clone(), now);
        Ok((updated, Some(evt)))
    }

    /// Promotes the front `queued` message into `steering` for `run_id` if its
    /// steering window is currently open.
    ///
    /// Enforces strict FIFO ordering: attempting to promote a queued message
    /// past an earlier waiting queued message returns
    /// [`CoordinatorError::ForbiddenTransition`].
    pub fn promote_queued_to_steering(
        &self,
        client_message_id: &str,
        run_id: &str,
        now_rfc3339: impl Into<String>,
    ) -> Result<DeliveryTransitionEventV1, CoordinatorError> {
        let now = now_rfc3339.into();
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if current.delivery_state != DeliveryState::Queued {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(current.delivery_state),
                to: DeliveryState::Steering,
            });
        }

        if st.queue.front().map(String::as_str) != Some(client_message_id) {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(DeliveryState::Queued),
                to: DeliveryState::Steering,
            });
        }

        let bound_run_id = st.can_steer_into(Some(run_id)).ok_or_else(|| {
            CoordinatorError::SteeringWindowClosed {
                run_id: run_id.to_string(),
            }
        })?;

        let ordinal = st.alloc_ordinal()?;
        st.remove_from_queue(client_message_id);

        let updated = MessageDeliveryEnvelopeV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            client_message_id: current.client_message_id,
            message_id: current.message_id,
            delivery_state: DeliveryState::Steering,
            bound_run_id: Some(bound_run_id),
            sequence_ordinal: Some(ordinal),
            queue_position: None,
            failure_reason: None,
            updated_at: now.clone(),
            consumed_by_model_step: None,
        };
        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        Ok(st.make_event(Some(DeliveryState::Queued), updated, now))
    }

    /// Commits a `steering` message to `run_id`, preserving its exact
    /// `boundRunId` and `sequenceOrdinal`.
    ///
    /// Enforces the zero-dropped-steer invariant:
    /// - For `steering`: `boundRunId` must match `run_id` and
    ///   `consumedByModelStep` must already be set via
    ///   [`Self::mark_consumed_by_model_step`].
    /// - For `queued` and `sending`: direct commit without explicit model-step
    ///   consumption proof is rejected. Callers should either promote to
    ///   `steering` and call [`Self::mark_consumed_by_model_step`] first, or
    ///   use [`Self::commit_message_with_step`].
    pub fn commit_message(
        &self,
        client_message_id: &str,
        _message_id_if_sending: Option<&str>,
        run_id: &str,
        now_rfc3339: impl Into<String>,
    ) -> Result<DeliveryTransitionEventV1, CoordinatorError> {
        let now = now_rfc3339.into();
        if !is_non_empty(run_id) {
            return Err(CoordinatorError::InvalidArgument(
                "run_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if !is_transition_allowed(Some(current.delivery_state), DeliveryState::Committed) {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(current.delivery_state),
                to: DeliveryState::Committed,
            });
        }

        let updated = match current.delivery_state {
            DeliveryState::Steering => {
                if current.bound_run_id.as_deref() != Some(run_id) {
                    return Err(CoordinatorError::RunNotActive {
                        run_id: run_id.to_string(),
                    });
                }
                if current.consumed_by_model_step.is_none() {
                    return Err(CoordinatorError::UnconsumedSteerCannotCommit {
                        client_message_id: client_message_id.to_string(),
                        run_id: run_id.to_string(),
                    });
                }
                MessageDeliveryEnvelopeV1 {
                    delivery_state: DeliveryState::Committed,
                    updated_at: now.clone(),
                    ..current.clone()
                }
            }
            DeliveryState::Queued | DeliveryState::Sending => {
                return Err(CoordinatorError::UnconsumedSteerCannotCommit {
                    client_message_id: client_message_id.to_string(),
                    run_id: run_id.to_string(),
                });
            }
            DeliveryState::Committed | DeliveryState::Failed => unreachable!(),
        };

        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        Ok(st.make_event(Some(current.delivery_state), updated, now))
    }

    /// Commits a message to `run_id` with an explicit model-step consumption
    /// watermark (`model_step_id`), upholding the zero-dropped-steer invariant
    /// across `steering`, `queued`, and `sending` transitions.
    pub fn commit_message_with_step(
        &self,
        client_message_id: &str,
        message_id_if_sending: Option<&str>,
        run_id: &str,
        model_step_id: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<DeliveryTransitionEventV1, CoordinatorError> {
        let model_step_id = model_step_id.into();
        let now = now_rfc3339.into();
        if !is_non_empty(run_id) {
            return Err(CoordinatorError::InvalidArgument(
                "run_id must be non-empty".to_string(),
            ));
        }
        if !is_non_empty(&model_step_id) {
            return Err(CoordinatorError::InvalidArgument(
                "model_step_id must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if !is_transition_allowed(Some(current.delivery_state), DeliveryState::Committed) {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(current.delivery_state),
                to: DeliveryState::Committed,
            });
        }

        let updated = match current.delivery_state {
            DeliveryState::Steering => {
                if current.bound_run_id.as_deref() != Some(run_id) {
                    return Err(CoordinatorError::RunNotActive {
                        run_id: run_id.to_string(),
                    });
                }
                if let Some(existing) = current.consumed_by_model_step.as_deref()
                    && existing != model_step_id
                {
                    return Err(CoordinatorError::WatermarkAlreadySet {
                        client_message_id: client_message_id.to_string(),
                        existing: existing.to_string(),
                        attempted: model_step_id,
                    });
                }
                MessageDeliveryEnvelopeV1 {
                    delivery_state: DeliveryState::Committed,
                    updated_at: now.clone(),
                    consumed_by_model_step: Some(model_step_id),
                    ..current.clone()
                }
            }
            DeliveryState::Queued => {
                if st.active_run.as_ref().map(|r| r.run_id.as_str()) != Some(run_id) {
                    return Err(CoordinatorError::RunNotActive {
                        run_id: run_id.to_string(),
                    });
                }
                st.remove_from_queue(client_message_id);
                let ordinal = st.alloc_ordinal()?;
                MessageDeliveryEnvelopeV1 {
                    schema_version: SCHEMA_VERSION.to_string(),
                    client_message_id: current.client_message_id,
                    message_id: current.message_id,
                    delivery_state: DeliveryState::Committed,
                    bound_run_id: Some(run_id.to_string()),
                    sequence_ordinal: Some(ordinal),
                    queue_position: None,
                    failure_reason: None,
                    updated_at: now.clone(),
                    consumed_by_model_step: Some(model_step_id),
                }
            }
            DeliveryState::Sending => {
                if st.active_run.as_ref().map(|r| r.run_id.as_str()) != Some(run_id) {
                    return Err(CoordinatorError::RunNotActive {
                        run_id: run_id.to_string(),
                    });
                }
                let msg_id = message_id_if_sending
                    .filter(|s| is_non_empty(s))
                    .ok_or_else(|| {
                        CoordinatorError::InvalidArgument(
                            "message_id required when committing directly from sending".to_string(),
                        )
                    })?;
                let ordinal = st.alloc_ordinal()?;
                MessageDeliveryEnvelopeV1 {
                    schema_version: SCHEMA_VERSION.to_string(),
                    client_message_id: current.client_message_id,
                    message_id: Some(msg_id.to_string()),
                    delivery_state: DeliveryState::Committed,
                    bound_run_id: Some(run_id.to_string()),
                    sequence_ordinal: Some(ordinal),
                    queue_position: None,
                    failure_reason: None,
                    updated_at: now.clone(),
                    consumed_by_model_step: Some(model_step_id),
                }
            }
            DeliveryState::Committed | DeliveryState::Failed => unreachable!(),
        };

        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        Ok(st.make_event(Some(current.delivery_state), updated, now))
    }

    /// Marks a `sending` or `queued` message as `failed`.
    pub fn fail_message(
        &self,
        client_message_id: &str,
        reason: impl Into<String>,
        now_rfc3339: impl Into<String>,
    ) -> Result<DeliveryTransitionEventV1, CoordinatorError> {
        let reason = reason.into();
        let now = now_rfc3339.into();
        if !is_non_empty(&reason) {
            return Err(CoordinatorError::InvalidArgument(
                "reason must be non-empty".to_string(),
            ));
        }
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if !is_transition_allowed(Some(current.delivery_state), DeliveryState::Failed) {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(current.delivery_state),
                to: DeliveryState::Failed,
            });
        }

        if current.delivery_state == DeliveryState::Queued {
            st.remove_from_queue(client_message_id);
        }

        let updated = MessageDeliveryEnvelopeV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            client_message_id: current.client_message_id,
            message_id: current.message_id,
            delivery_state: DeliveryState::Failed,
            bound_run_id: None,
            sequence_ordinal: None,
            queue_position: None,
            failure_reason: Some(reason),
            updated_at: now.clone(),
            consumed_by_model_step: None,
        };
        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        Ok(st.make_event(Some(current.delivery_state), updated, now))
    }

    /// Explicit user retry moving a `failed` message back to `sending`.
    pub fn retry_failed(
        &self,
        client_message_id: &str,
        now_rfc3339: impl Into<String>,
    ) -> Result<DeliveryTransitionEventV1, CoordinatorError> {
        let now = now_rfc3339.into();
        if !is_valid_rfc3339(&now) {
            return Err(CoordinatorError::InvalidArgument(
                "updated_at must be valid RFC 3339".to_string(),
            ));
        }
        let mut st = self
            .state
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        let current = st
            .messages
            .get(client_message_id)
            .cloned()
            .ok_or_else(|| CoordinatorError::MessageNotFound(client_message_id.to_string()))?;

        if current.delivery_state != DeliveryState::Failed {
            return Err(CoordinatorError::ForbiddenTransition {
                client_message_id: client_message_id.to_string(),
                from: Some(current.delivery_state),
                to: DeliveryState::Sending,
            });
        }

        let updated = MessageDeliveryEnvelopeV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            client_message_id: current.client_message_id,
            message_id: None,
            delivery_state: DeliveryState::Sending,
            bound_run_id: None,
            sequence_ordinal: None,
            queue_position: None,
            failure_reason: None,
            updated_at: now.clone(),
            consumed_by_model_step: None,
        };
        st.messages
            .insert(client_message_id.to_string(), updated.clone());
        Ok(st.make_event(Some(DeliveryState::Failed), updated, now))
    }

    /// Returns a snapshot of the envelope for `client_message_id`, if known.
    pub fn get_envelope(&self, client_message_id: &str) -> Option<MessageDeliveryEnvelopeV1> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.messages.get(client_message_id).cloned()
    }

    /// Returns all currently `queued` messages in strict FIFO order.
    pub fn queue_snapshot(&self) -> Vec<MessageDeliveryEnvelopeV1> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.queue
            .iter()
            .filter_map(|id| st.messages.get(id).cloned())
            .collect()
    }

    /// Returns all bound (`steering` or `committed`) messages sorted strictly
    /// by `sequenceOrdinal` ascending.
    pub fn transcript_snapshot(&self) -> Vec<MessageDeliveryEnvelopeV1> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut bound: Vec<MessageDeliveryEnvelopeV1> = st
            .messages
            .values()
            .filter(|e| {
                matches!(
                    e.delivery_state,
                    DeliveryState::Steering | DeliveryState::Committed
                )
            })
            .cloned()
            .collect();
        bound.sort_by_key(|e| e.sequence_ordinal.unwrap_or(0));
        bound
    }
}

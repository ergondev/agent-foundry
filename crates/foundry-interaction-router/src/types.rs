use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Canonical schema version for `InteractionSinkV1`.
pub const INTERACTION_SINK_SCHEMA_VERSION: &str = "agent-foundry.interaction-sink.v1";

/// Canonical interaction kinds routed through [`crate::InteractionRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionKind {
    Question,
    Approval,
    SignOff,
    AdrReview,
    SecretRequest,
}

/// Distinct target thread lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetThreadState {
    Active,
    Archived,
    Settled,
    Deleted,
    UnknownEnv,
}

/// Policy applied when the asking thread is already settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettledAskerPolicy {
    ResumeAsker,
    ReassignToOwner,
}

/// A single per-kind route override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractionRouteV1 {
    pub kind: InteractionKind,
    pub sink: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed: Option<bool>,
}

impl<'de> Deserialize<'de> for InteractionRouteV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RouteVisitor;

        impl<'de> Visitor<'de> for RouteVisitor {
            type Value = InteractionRouteV1;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an InteractionRouteV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut kind: Option<InteractionKind> = None;
                let mut sink: Option<String> = None;
                let mut fail_closed: Option<bool> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "sink" => {
                            if sink.is_some() {
                                return Err(de::Error::duplicate_field("sink"));
                            }
                            sink = Some(map.next_value()?);
                        }
                        "failClosed" => {
                            if fail_closed.is_some() {
                                return Err(de::Error::duplicate_field("failClosed"));
                            }
                            // Must be a non-null boolean when present (reject `failClosed: null`).
                            let val: bool = map.next_value()?;
                            fail_closed = Some(val);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "unexpected field '{other}' in InteractionRouteV1"
                            )));
                        }
                    }
                }

                Ok(InteractionRouteV1 {
                    kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
                    sink: sink.ok_or_else(|| de::Error::missing_field("sink"))?,
                    fail_closed,
                })
            }
        }

        deserializer.deserialize_map(RouteVisitor)
    }
}

/// Declarative routing configuration for interaction sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractionRouterConfig {
    pub default_sink: String,
    pub fail_closed: bool,
    pub routes: Vec<InteractionRouteV1>,
}

impl InteractionRouterConfig {
    /// Resolves `(sink_name, fail_closed)` for `kind`.
    pub fn resolve_route(&self, kind: InteractionKind) -> (&str, bool) {
        for route in &self.routes {
            if route.kind == kind {
                return (
                    route.sink.as_str(),
                    route.fail_closed.unwrap_or(self.fail_closed),
                );
            }
        }
        (self.default_sink.as_str(), self.fail_closed)
    }
}

/// Delivery tracking record separating transport acceptance from recipient handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryRecordV1 {
    pub asker_thread: String,
    pub owner_thread: Option<String>,
    pub environment: String,
    pub revision: u64,
    pub expiry: Option<String>,
    pub attempts: u32,
    pub transport_accepted_at: Option<String>,
    pub handled_at: Option<String>,
    pub target_state: TargetThreadState,
    pub settled_asker_policy: SettledAskerPolicy,
}

impl<'de> Deserialize<'de> for DeliveryRecordV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DeliveryVisitor;

        impl<'de> Visitor<'de> for DeliveryVisitor {
            type Value = DeliveryRecordV1;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DeliveryRecordV1 JSON object with all required fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut asker_thread: Option<String> = None;
                let mut owner_thread: Option<Option<String>> = None;
                let mut environment: Option<String> = None;
                let mut revision: Option<u64> = None;
                let mut expiry: Option<Option<String>> = None;
                let mut attempts: Option<u32> = None;
                let mut transport_accepted_at: Option<Option<String>> = None;
                let mut handled_at: Option<Option<String>> = None;
                let mut target_state: Option<TargetThreadState> = None;
                let mut settled_asker_policy: Option<SettledAskerPolicy> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "askerThread" => {
                            if asker_thread.is_some() {
                                return Err(de::Error::duplicate_field("askerThread"));
                            }
                            asker_thread = Some(map.next_value()?);
                        }
                        "ownerThread" => {
                            if owner_thread.is_some() {
                                return Err(de::Error::duplicate_field("ownerThread"));
                            }
                            owner_thread = Some(map.next_value()?);
                        }
                        "environment" => {
                            if environment.is_some() {
                                return Err(de::Error::duplicate_field("environment"));
                            }
                            environment = Some(map.next_value()?);
                        }
                        "revision" => {
                            if revision.is_some() {
                                return Err(de::Error::duplicate_field("revision"));
                            }
                            revision = Some(map.next_value()?);
                        }
                        "expiry" => {
                            if expiry.is_some() {
                                return Err(de::Error::duplicate_field("expiry"));
                            }
                            expiry = Some(map.next_value()?);
                        }
                        "attempts" => {
                            if attempts.is_some() {
                                return Err(de::Error::duplicate_field("attempts"));
                            }
                            attempts = Some(map.next_value()?);
                        }
                        "transportAcceptedAt" => {
                            if transport_accepted_at.is_some() {
                                return Err(de::Error::duplicate_field("transportAcceptedAt"));
                            }
                            transport_accepted_at = Some(map.next_value()?);
                        }
                        "handledAt" => {
                            if handled_at.is_some() {
                                return Err(de::Error::duplicate_field("handledAt"));
                            }
                            handled_at = Some(map.next_value()?);
                        }
                        "targetState" => {
                            if target_state.is_some() {
                                return Err(de::Error::duplicate_field("targetState"));
                            }
                            target_state = Some(map.next_value()?);
                        }
                        "settledAskerPolicy" => {
                            if settled_asker_policy.is_some() {
                                return Err(de::Error::duplicate_field("settledAskerPolicy"));
                            }
                            settled_asker_policy = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::custom(format!(
                                "unexpected field '{other}' in DeliveryRecordV1"
                            )));
                        }
                    }
                }

                Ok(DeliveryRecordV1 {
                    asker_thread: asker_thread
                        .ok_or_else(|| de::Error::missing_field("askerThread"))?,
                    owner_thread: owner_thread
                        .ok_or_else(|| de::Error::missing_field("ownerThread"))?,
                    environment: environment
                        .ok_or_else(|| de::Error::missing_field("environment"))?,
                    revision: revision.ok_or_else(|| de::Error::missing_field("revision"))?,
                    expiry: expiry.ok_or_else(|| de::Error::missing_field("expiry"))?,
                    attempts: attempts.ok_or_else(|| de::Error::missing_field("attempts"))?,
                    transport_accepted_at: transport_accepted_at
                        .ok_or_else(|| de::Error::missing_field("transportAcceptedAt"))?,
                    handled_at: handled_at.ok_or_else(|| de::Error::missing_field("handledAt"))?,
                    target_state: target_state
                        .ok_or_else(|| de::Error::missing_field("targetState"))?,
                    settled_asker_policy: settled_asker_policy
                        .ok_or_else(|| de::Error::missing_field("settledAskerPolicy"))?,
                })
            }
        }

        deserializer.deserialize_map(DeliveryVisitor)
    }
}

/// Canonical wire contract `agent-foundry.interaction-sink.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractionSinkV1 {
    pub schema_version: String,
    pub request_id: String,
    pub kind: InteractionKind,
    pub routing: InteractionRouterConfig,
    pub delivery: DeliveryRecordV1,
}

/// A single `oneOf` option presented in a structured interaction request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractionOptionV1 {
    pub id: String,
    pub label: String,
}

/// Structured interaction request submitted to [`crate::InteractionRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractionRequestV1 {
    pub request_id: String,
    pub kind: InteractionKind,
    pub prompt: String,
    pub options: Vec<InteractionOptionV1>,
    pub delivery: DeliveryRecordV1,
}

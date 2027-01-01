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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractionRouteV1 {
    pub kind: InteractionKind,
    pub sink: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed: Option<bool>,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

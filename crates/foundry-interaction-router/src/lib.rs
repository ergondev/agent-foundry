#![forbid(unsafe_code)]
//! Canonical interaction sink router (`agent-foundry.interaction-sink.v1`),
//! fail-closed sink dispatch, exact `oneOf` answer mapping, and orphaned-ask
//! lifecycle tracking.

pub mod router;
pub mod types;
pub mod validate;

pub use router::{
    AnswerMappingError, BackgroundPermissionOutcome, InteractionRouter, InteractionSink,
    OrphanedAskTracker, RouteDecision, RouterError, SinkAcceptance,
};
pub use types::{
    DeliveryRecordV1, INTERACTION_SINK_SCHEMA_VERSION, InteractionKind, InteractionOptionV1,
    InteractionRequestV1, InteractionRouteV1, InteractionRouterConfig, InteractionSinkV1,
    SettledAskerPolicy, TargetThreadState,
};
pub use validate::{ValidationError, is_valid_rfc3339, validate_interaction_sink};

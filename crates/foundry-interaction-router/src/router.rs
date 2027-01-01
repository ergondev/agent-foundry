use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::types::{
    DeliveryRecordV1, InteractionOptionV1, InteractionRequestV1, InteractionRouterConfig,
    SettledAskerPolicy, TargetThreadState,
};

/// Result of sink transport acceptance (explicitly distinct from recipient handling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkAcceptance {
    pub sink_name: String,
    pub transport_accepted_at: String,
}

/// Errors returned by [`InteractionRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    #[error("sink '{sink}' is unavailable (fail-closed)")]
    SinkUnavailable { sink: String },
    #[error("target thread '{thread}' is not deliverable (state={state:?})")]
    UndeliverableTarget {
        thread: String,
        state: TargetThreadState,
    },
    #[error("settled asker '{asker}' requires ownerThread under reassign_to_owner policy")]
    MissingOwnerForReassign { asker: String },
}

/// Errors returned by exact `oneOf` answer mapping.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnswerMappingError {
    #[error("answer '{answer}' does not exactly match any declared oneOf option")]
    NoExactMatch { answer: String },
    #[error("negative or ambiguous free-text answer rejected without fuzzy matching")]
    NegativeAnswerRejected,
}

/// Pluggable sink implementation.
pub trait InteractionSink {
    fn name(&self) -> &str;
    fn is_available(&self) -> bool;
    fn dispatch(
        &mut self,
        request: &InteractionRequestV1,
        now_rfc3339: &str,
    ) -> Result<SinkAcceptance, String>;
}

/// Outcome of routing an interaction request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub sink_name: String,
    pub effective_target_thread: String,
    pub delivery: DeliveryRecordV1,
}

/// Outcome of a permission request raised during a background turn with no open
/// user run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundPermissionOutcome {
    /// Returns `cancelled` rather than fabricating a user rejection.
    Cancelled,
    /// An open user run exists, so the permission request may be routed normally.
    RouteToSink,
}

/// Evaluates whether a permission request during a background turn may be
/// routed or must immediately return `cancelled` (never fabricating a user
/// rejection).
pub const fn evaluate_background_permission(
    has_open_user_run: bool,
) -> BackgroundPermissionOutcome {
    if has_open_user_run {
        BackgroundPermissionOutcome::RouteToSink
    } else {
        BackgroundPermissionOutcome::Cancelled
    }
}

/// Maps a raw answer strictly against `options` (`oneOf`), preserving exact
/// option IDs and never fuzzy-matching negative answers (such as `"no"`,
/// `"cancel"`, `"reject"`, `"deny"`, `"skip"`).
pub fn map_exact_one_of_answer<'a>(
    options: &'a [InteractionOptionV1],
    raw_answer: &str,
) -> Result<&'a InteractionOptionV1, AnswerMappingError> {
    if let Some(exact) = options.iter().find(|opt| opt.id == raw_answer) {
        return Ok(exact);
    }

    let trimmed_lower = raw_answer.trim().to_ascii_lowercase();
    if matches!(
        trimmed_lower.as_str(),
        "no" | "n" | "nope" | "cancel" | "reject" | "deny" | "decline" | "skip" | "abort"
    ) {
        return Err(AnswerMappingError::NegativeAnswerRejected);
    }

    Err(AnswerMappingError::NoExactMatch {
        answer: raw_answer.to_string(),
    })
}

/// Tracks open asks per thread so unanswered asks are cancelled before the next
/// prompt and late answers for cancelled asks are dropped.
#[derive(Debug, Default, Clone)]
pub struct OrphanedAskTracker {
    open_asks: BTreeSet<String>,
    cancelled_asks: BTreeSet<String>,
}

impl OrphanedAskTracker {
    pub fn register_ask(&mut self, request_id: impl Into<String>) {
        let id = request_id.into();
        self.cancelled_asks.remove(&id);
        self.open_asks.insert(id);
    }

    /// Cancels all currently unanswered asks before dispatching a new prompt
    /// and returns the list of cancelled request IDs.
    pub fn cancel_unanswered_before_next_prompt(&mut self) -> Vec<String> {
        let cancelled: Vec<String> = self.open_asks.iter().cloned().collect();
        for id in &cancelled {
            self.cancelled_asks.insert(id.clone());
        }
        self.open_asks.clear();
        cancelled
    }

    /// Attempts to accept an incoming answer for `request_id`.
    /// Returns `true` if the ask was open (and closes it), or `false` if the
    /// ask was already cancelled/orphaned (dropping the late answer).
    pub fn accept_answer(&mut self, request_id: &str) -> bool {
        if self.cancelled_asks.contains(request_id) {
            return false;
        }
        self.open_asks.remove(request_id)
    }

    pub fn is_open(&self, request_id: &str) -> bool {
        self.open_asks.contains(request_id)
    }

    pub fn is_cancelled(&self, request_id: &str) -> bool {
        self.cancelled_asks.contains(request_id)
    }
}

/// Declarative interaction router supporting fail-closed dispatch, distinct
/// target thread state handling, settled-asker policies, and separate
/// acceptance vs handling timestamps.
pub struct InteractionRouter {
    config: InteractionRouterConfig,
    sinks: BTreeMap<String, Box<dyn InteractionSink>>,
    pub orphan_tracker: OrphanedAskTracker,
}

impl InteractionRouter {
    pub fn new(config: InteractionRouterConfig) -> Self {
        Self {
            config,
            sinks: BTreeMap::new(),
            orphan_tracker: OrphanedAskTracker::default(),
        }
    }

    pub fn register_sink(&mut self, sink: Box<dyn InteractionSink>) {
        self.sinks.insert(sink.name().to_string(), sink);
    }

    /// Resolves the target thread according to `target_state` and
    /// `settled_asker_policy`, selects the configured sink, and dispatches
    /// fail-closed when `fail_closed = true`.
    pub fn route_request(
        &mut self,
        request: &InteractionRequestV1,
        now_rfc3339: &str,
    ) -> Result<RouteDecision, RouterError> {
        let effective_target_thread = match request.delivery.target_state {
            TargetThreadState::Active => request.delivery.asker_thread.clone(),
            TargetThreadState::Settled => match request.delivery.settled_asker_policy {
                SettledAskerPolicy::ResumeAsker => request.delivery.asker_thread.clone(),
                SettledAskerPolicy::ReassignToOwner => request
                    .delivery
                    .owner_thread
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| RouterError::MissingOwnerForReassign {
                        asker: request.delivery.asker_thread.clone(),
                    })?,
            },
            state @ (TargetThreadState::Archived
            | TargetThreadState::Deleted
            | TargetThreadState::UnknownEnv) => {
                return Err(RouterError::UndeliverableTarget {
                    thread: request.delivery.asker_thread.clone(),
                    state,
                });
            }
        };

        let (primary_sink_name, fail_closed) = self.config.resolve_route(request.kind);
        let primary_sink_name = primary_sink_name.to_string();

        let chosen_sink = if self
            .sinks
            .get(&primary_sink_name)
            .is_some_and(|s| s.is_available())
        {
            primary_sink_name
        } else if fail_closed {
            return Err(RouterError::SinkUnavailable {
                sink: primary_sink_name,
            });
        } else if self
            .sinks
            .get(&self.config.default_sink)
            .is_some_and(|s| s.is_available())
        {
            self.config.default_sink.clone()
        } else {
            return Err(RouterError::SinkUnavailable {
                sink: primary_sink_name,
            });
        };

        let sink =
            self.sinks
                .get_mut(&chosen_sink)
                .ok_or_else(|| RouterError::SinkUnavailable {
                    sink: chosen_sink.clone(),
                })?;

        let acceptance =
            sink.dispatch(request, now_rfc3339)
                .map_err(|_| RouterError::SinkUnavailable {
                    sink: chosen_sink.clone(),
                })?;

        let mut delivery = request.delivery.clone();
        delivery.attempts = delivery.attempts.saturating_add(1);
        delivery.transport_accepted_at = Some(acceptance.transport_accepted_at);
        // Transport acceptance does NOT imply recipient handling.
        delivery.handled_at = None;

        self.orphan_tracker.register_ask(request.request_id.clone());

        Ok(RouteDecision {
            sink_name: acceptance.sink_name,
            effective_target_thread,
            delivery,
        })
    }

    /// Marks an accepted delivery record as handled at `handled_at_rfc3339`.
    pub fn mark_handled(delivery: &mut DeliveryRecordV1, handled_at_rfc3339: impl Into<String>) {
        delivery.handled_at = Some(handled_at_rfc3339.into());
    }
}

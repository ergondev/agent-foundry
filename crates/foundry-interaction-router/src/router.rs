use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::types::{
    DeliveryRecordV1, InteractionOptionV1, InteractionRequestV1, InteractionRouterConfig,
    SettledAskerPolicy, TargetThreadState,
};
use crate::validate::parse_rfc3339_utc;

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
    #[error("request '{request_id}' was previously cancelled and cannot be re-registered")]
    CancelledRequestId { request_id: String },
    #[error(
        "request '{request_id}' is already open on thread '{existing_thread}' and cannot be registered for '{attempted_thread}'"
    )]
    ConflictingRequestThread {
        request_id: String,
        existing_thread: String,
        attempted_thread: String,
    },
    #[error("request '{request_id}' has already expired")]
    RequestExpired { request_id: String },
}

/// Errors returned by exact `oneOf` answer mapping.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnswerMappingError {
    #[error("answer does not exactly match any declared oneOf option")]
    NoExactMatch,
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
        effective_target_thread: &str,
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
///
/// Raw user answer text is never echoed in the returned error.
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

    Err(AnswerMappingError::NoExactMatch)
}

#[derive(Debug, Clone)]
struct OpenAskRecord {
    thread_id: String,
    expiry: Option<String>,
}

/// Tracks open asks **per thread** so unanswered asks on one thread are
/// cancelled before that thread's next prompt without affecting other threads,
/// cancelled request IDs cannot be re-registered, and expired or late answers
/// are rejected.
#[derive(Debug, Default, Clone)]
pub struct OrphanedAskTracker {
    open_asks: BTreeMap<String, OpenAskRecord>,
    cancelled_asks: BTreeSet<String>,
}

impl OrphanedAskTracker {
    /// Checks whether `request_id` can be registered for `thread_id` without
    /// violating cancelled-ID or cross-thread isolation guards.
    pub fn check_can_register(&self, thread_id: &str, request_id: &str) -> Result<(), RouterError> {
        if self.cancelled_asks.contains(request_id) {
            return Err(RouterError::CancelledRequestId {
                request_id: request_id.to_string(),
            });
        }
        if let Some(existing) = self.open_asks.get(request_id)
            && existing.thread_id != thread_id
        {
            return Err(RouterError::ConflictingRequestThread {
                request_id: request_id.to_string(),
                existing_thread: existing.thread_id.clone(),
                attempted_thread: thread_id.to_string(),
            });
        }
        Ok(())
    }

    /// Registers an open ask for `thread_id` with an optional RFC 3339 `expiry`.
    /// Rejects re-registering an already-cancelled `request_id` or an open
    /// `request_id` owned by a different `thread_id`.
    pub fn register_ask(
        &mut self,
        thread_id: impl Into<String>,
        request_id: impl Into<String>,
        expiry: Option<String>,
    ) -> Result<(), RouterError> {
        let id = request_id.into();
        let thread_id = thread_id.into();
        self.check_can_register(&thread_id, &id)?;
        self.open_asks
            .insert(id, OpenAskRecord { thread_id, expiry });
        Ok(())
    }

    /// Cancels all currently unanswered asks scoped to `thread_id` before
    /// dispatching a new prompt on that thread, leaving other threads' asks
    /// untouched. Returns the list of cancelled request IDs.
    pub fn cancel_unanswered_before_next_prompt(&mut self, thread_id: &str) -> Vec<String> {
        let cancelled: Vec<String> = self
            .open_asks
            .iter()
            .filter(|(_, rec)| rec.thread_id == thread_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &cancelled {
            self.open_asks.remove(id);
            self.cancelled_asks.insert(id.clone());
        }
        cancelled
    }

    /// Attempts to accept an incoming answer for `request_id` at `now_rfc3339`.
    /// Returns `true` if the ask was open and not expired (and closes it), or
    /// `false` if the ask was already cancelled, unknown, or expired.
    pub fn accept_answer(&mut self, request_id: &str, now_rfc3339: &str) -> bool {
        if self.cancelled_asks.contains(request_id) {
            return false;
        }
        let Some(rec) = self.open_asks.get(request_id) else {
            return false;
        };
        if let Some(exp) = &rec.expiry
            && is_expired(exp, now_rfc3339)
        {
            self.open_asks.remove(request_id);
            self.cancelled_asks.insert(request_id.to_string());
            return false;
        }
        self.open_asks.remove(request_id).is_some()
    }

    pub fn is_open(&self, request_id: &str) -> bool {
        self.open_asks.contains_key(request_id)
    }

    pub fn is_cancelled(&self, request_id: &str) -> bool {
        self.cancelled_asks.contains(request_id)
    }
}

fn is_expired(expiry_rfc3339: &str, now_rfc3339: &str) -> bool {
    match (
        parse_rfc3339_utc(expiry_rfc3339),
        parse_rfc3339_utc(now_rfc3339),
    ) {
        (Some(t_exp), Some(t_now)) => t_now >= t_exp,
        // Fail closed: unparseable expiry or current timestamp is treated as expired/invalid.
        _ => true,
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
    /// `settled_asker_policy`, enforces expiry and cancelled-ID guards, selects
    /// the configured sink, and dispatches fail-closed when `fail_closed = true`.
    pub fn route_request(
        &mut self,
        request: &InteractionRequestV1,
        now_rfc3339: &str,
    ) -> Result<RouteDecision, RouterError> {
        if self.orphan_tracker.is_cancelled(&request.request_id) {
            return Err(RouterError::CancelledRequestId {
                request_id: request.request_id.clone(),
            });
        }
        if let Some(exp) = &request.delivery.expiry
            && is_expired(exp, now_rfc3339)
        {
            return Err(RouterError::RequestExpired {
                request_id: request.request_id.clone(),
            });
        }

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

        self.orphan_tracker
            .check_can_register(&effective_target_thread, &request.request_id)?;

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

        let acceptance = sink
            .dispatch(request, &effective_target_thread, now_rfc3339)
            .map_err(|_| RouterError::SinkUnavailable {
                sink: chosen_sink.clone(),
            })?;

        let mut delivery = request.delivery.clone();
        delivery.attempts = delivery.attempts.saturating_add(1);
        delivery.transport_accepted_at = Some(acceptance.transport_accepted_at);
        // Transport acceptance does NOT imply recipient handling.
        delivery.handled_at = None;

        self.orphan_tracker.register_ask(
            effective_target_thread.clone(),
            request.request_id.clone(),
            delivery.expiry.clone(),
        )?;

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

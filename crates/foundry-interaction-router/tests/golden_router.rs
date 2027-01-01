use std::sync::{Arc, Mutex};

use foundry_interaction_router::{
    AnswerMappingError, BackgroundPermissionOutcome, DeliveryRecordV1,
    INTERACTION_SINK_SCHEMA_VERSION, InteractionKind, InteractionOptionV1, InteractionRequestV1,
    InteractionRouteV1, InteractionRouter, InteractionRouterConfig, InteractionSink,
    InteractionSinkV1, RouterError, SettledAskerPolicy, SinkAcceptance, TargetThreadState,
    router::{evaluate_background_permission, map_exact_one_of_answer},
    validate_interaction_sink,
};
use serde_json::json;

struct StubSink {
    name: String,
    available: bool,
    dispatched: Arc<Mutex<Vec<(String, String)>>>,
}

impl StubSink {
    fn new(name: &str, available: bool) -> Self {
        Self {
            name: name.to_string(),
            available,
            dispatched: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_log(name: &str, available: bool, log: Arc<Mutex<Vec<(String, String)>>>) -> Self {
        Self {
            name: name.to_string(),
            available,
            dispatched: log,
        }
    }
}

impl InteractionSink for StubSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn dispatch(
        &mut self,
        request: &InteractionRequestV1,
        effective_target_thread: &str,
        now_rfc3339: &str,
    ) -> Result<SinkAcceptance, String> {
        if !self.available {
            return Err("sink offline".to_string());
        }
        self.dispatched.lock().unwrap().push((
            request.request_id.clone(),
            effective_target_thread.to_string(),
        ));
        Ok(SinkAcceptance {
            sink_name: self.name.clone(),
            transport_accepted_at: now_rfc3339.to_string(),
        })
    }
}

fn base_delivery(state: TargetThreadState, policy: SettledAskerPolicy) -> DeliveryRecordV1 {
    DeliveryRecordV1 {
        asker_thread: "thread-worker-1".to_string(),
        owner_thread: Some("thread-orch-1".to_string()),
        environment: "cluster-east".to_string(),
        revision: 1,
        expiry: Some("2027-01-01T15:00:00Z".to_string()),
        attempts: 0,
        transport_accepted_at: None,
        handled_at: None,
        target_state: state,
        settled_asker_policy: policy,
    }
}

#[test]
fn case_01_fail_closed_returns_sink_unavailable_without_silent_fallback() {
    let config = InteractionRouterConfig {
        default_sink: "local-ui".to_string(),
        fail_closed: true,
        routes: vec![InteractionRouteV1 {
            kind: InteractionKind::SecretRequest,
            sink: "secret-vault".to_string(),
            fail_closed: Some(true),
        }],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("local-ui", true)));
    router.register_sink(Box::new(StubSink::new("secret-vault", false)));

    let req = InteractionRequestV1 {
        request_id: "req-sec-1".to_string(),
        kind: InteractionKind::SecretRequest,
        prompt: "Grant deploy token".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };

    let err = router
        .route_request(&req, "2027-01-01T10:00:00Z")
        .expect_err("fail-closed must reject unavailable primary sink");
    assert_eq!(
        err,
        RouterError::SinkUnavailable {
            sink: "secret-vault".to_string()
        }
    );
}

#[test]
fn case_02_delivery_separates_transport_accepted_from_handled() {
    let config = InteractionRouterConfig {
        default_sink: "issue-tracker".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config.clone());
    router.register_sink(Box::new(StubSink::new("issue-tracker", true)));

    let req = InteractionRequestV1 {
        request_id: "req-q-1".to_string(),
        kind: InteractionKind::Question,
        prompt: "Choose target region".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };

    let mut decision = router
        .route_request(&req, "2027-01-01T10:00:00Z")
        .expect("routing must succeed");
    assert_eq!(decision.delivery.attempts, 1);
    assert_eq!(
        decision.delivery.transport_accepted_at.as_deref(),
        Some("2027-01-01T10:00:00Z")
    );
    assert!(
        decision.delivery.handled_at.is_none(),
        "transport acceptance must remain distinct from handling"
    );

    InteractionRouter::mark_handled(&mut decision.delivery, "2027-01-01T10:03:00Z");
    let wire = InteractionSinkV1 {
        schema_version: INTERACTION_SINK_SCHEMA_VERSION.to_string(),
        request_id: req.request_id,
        kind: req.kind,
        routing: config,
        delivery: decision.delivery,
    };
    validate_interaction_sink(&wire).expect("handled wire contract must validate");
}

#[test]
fn case_03_distinct_target_states_archived_deleted_unknown_env() {
    let config = InteractionRouterConfig {
        default_sink: "issue-tracker".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("issue-tracker", true)));

    for state in [
        TargetThreadState::Archived,
        TargetThreadState::Deleted,
        TargetThreadState::UnknownEnv,
    ] {
        let req = InteractionRequestV1 {
            request_id: format!("req-{state:?}"),
            kind: InteractionKind::SignOff,
            prompt: "Verify release".to_string(),
            options: vec![],
            delivery: base_delivery(state, SettledAskerPolicy::ResumeAsker),
        };
        let err = router
            .route_request(&req, "2027-01-01T10:00:00Z")
            .expect_err("undeliverable target state must be rejected distinctly");
        assert_eq!(
            err,
            RouterError::UndeliverableTarget {
                thread: "thread-worker-1".to_string(),
                state,
            }
        );
    }
}

#[test]
fn case_04_settled_asker_policies_pass_effective_target_to_sink() {
    let config = InteractionRouterConfig {
        default_sink: "issue-tracker".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let dispatch_log = Arc::new(Mutex::new(Vec::new()));
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::with_log(
        "issue-tracker",
        true,
        dispatch_log.clone(),
    )));

    let resume_req = InteractionRequestV1 {
        request_id: "req-settled-resume".to_string(),
        kind: InteractionKind::AdrReview,
        prompt: "Approve ADR".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Settled, SettledAskerPolicy::ResumeAsker),
    };
    let resume_dec = router
        .route_request(&resume_req, "2027-01-01T10:00:00Z")
        .expect("resume_asker must target asker");
    assert_eq!(resume_dec.effective_target_thread, "thread-worker-1");

    let reassign_req = InteractionRequestV1 {
        request_id: "req-settled-reassign".to_string(),
        kind: InteractionKind::Approval,
        prompt: "Approve scaling".to_string(),
        options: vec![],
        delivery: base_delivery(
            TargetThreadState::Settled,
            SettledAskerPolicy::ReassignToOwner,
        ),
    };
    let reassign_dec = router
        .route_request(&reassign_req, "2027-01-01T10:00:00Z")
        .expect("reassign_to_owner must target ownerThread");
    assert_eq!(reassign_dec.effective_target_thread, "thread-orch-1");

    // Verify the sink itself received the reassigned effective_target_thread
    let log = dispatch_log.lock().unwrap();
    assert_eq!(
        log.as_slice(),
        &[
            (
                "req-settled-resume".to_string(),
                "thread-worker-1".to_string()
            ),
            (
                "req-settled-reassign".to_string(),
                "thread-orch-1".to_string()
            ),
        ]
    );
}

#[test]
fn case_05_exact_one_of_answer_mapping_redacts_raw_answer_and_rejects_negatives() {
    let options = vec![
        InteractionOptionV1 {
            id: "approve_once".to_string(),
            label: "Approve once".to_string(),
        },
        InteractionOptionV1 {
            id: "approve_session".to_string(),
            label: "Approve for session".to_string(),
        },
    ];

    let matched = map_exact_one_of_answer(&options, "approve_once").expect("exact ID must match");
    assert_eq!(matched.id, "approve_once");

    // Negative answers must never fuzzy-match any option
    for neg in ["no", "cancel", "reject", "deny", "skip"] {
        assert_eq!(
            map_exact_one_of_answer(&options, neg),
            Err(AnswerMappingError::NegativeAnswerRejected)
        );
    }

    // Near-match / secret free-text is rejected AND never echoed in error message
    let err = map_exact_one_of_answer(&options, "sensitive-free-text-answer").unwrap_err();
    assert_eq!(err, AnswerMappingError::NoExactMatch);
    assert!(!err.to_string().contains("sensitive-free-text-answer"));
}

#[test]
fn case_06_per_thread_orphaned_asks_cancelled_id_and_expiry_enforcement() {
    let config = InteractionRouterConfig {
        default_sink: "local-ui".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("local-ui", true)));

    // Thread A ask
    let req_a = InteractionRequestV1 {
        request_id: "req-orphan-a".to_string(),
        kind: InteractionKind::Question,
        prompt: "Proceed A?".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };
    router
        .route_request(&req_a, "2027-01-01T10:00:00Z")
        .expect("route A ok");

    // Thread B ask
    let mut delivery_b = base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker);
    delivery_b.asker_thread = "thread-worker-2".to_string();
    let req_b = InteractionRequestV1 {
        request_id: "req-orphan-b".to_string(),
        kind: InteractionKind::Question,
        prompt: "Proceed B?".to_string(),
        options: vec![],
        delivery: delivery_b,
    };
    router
        .route_request(&req_b, "2027-01-01T10:00:00Z")
        .expect("route B ok");

    // New prompt on thread-worker-1 cancels ONLY thread-worker-1's ask, NOT thread-worker-2's!
    let cancelled = router
        .orphan_tracker
        .cancel_unanswered_before_next_prompt("thread-worker-1");
    assert_eq!(cancelled, vec!["req-orphan-a".to_string()]);
    assert!(router.orphan_tracker.is_cancelled("req-orphan-a"));
    assert!(router.orphan_tracker.is_open("req-orphan-b"));

    // Late answer for cancelled ask is dropped
    assert!(
        !router
            .orphan_tracker
            .accept_answer("req-orphan-a", "2027-01-01T10:05:00Z")
    );

    // Re-registering an already-cancelled request ID is rejected
    assert_eq!(
        router.route_request(&req_a, "2027-01-01T10:06:00Z"),
        Err(RouterError::CancelledRequestId {
            request_id: "req-orphan-a".to_string()
        })
    );

    // Expired answer on thread-worker-2 is rejected (expiry is 15:00:00Z)
    assert!(
        !router
            .orphan_tracker
            .accept_answer("req-orphan-b", "2027-01-01T16:00:00Z")
    );

    // Routing an already-expired request is rejected
    let expired_req = InteractionRequestV1 {
        request_id: "req-expired-1".to_string(),
        kind: InteractionKind::Question,
        prompt: "Too late?".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };
    assert_eq!(
        router.route_request(&expired_req, "2027-01-01T15:00:00Z"),
        Err(RouterError::RequestExpired {
            request_id: "req-expired-1".to_string()
        })
    );

    // Background turn permission request with no open user run returns Cancelled
    assert_eq!(
        evaluate_background_permission(false),
        BackgroundPermissionOutcome::Cancelled
    );
    assert_eq!(
        evaluate_background_permission(true),
        BackgroundPermissionOutcome::RouteToSink
    );
}

#[test]
fn case_07_schema_validator_parity_handled_before_accepted_and_strict_fields() {
    // handledAt < transportAcceptedAt must be rejected
    let mut delivery = base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker);
    delivery.attempts = 1;
    delivery.transport_accepted_at = Some("2027-01-01T10:05:00Z".to_string());
    delivery.handled_at = Some("2027-01-01T10:02:00Z".to_string());
    let wire = InteractionSinkV1 {
        schema_version: INTERACTION_SINK_SCHEMA_VERSION.to_string(),
        request_id: "req-order-1".to_string(),
        kind: InteractionKind::Question,
        routing: InteractionRouterConfig {
            default_sink: "issue-tracker".to_string(),
            fail_closed: true,
            routes: vec![],
        },
        delivery,
    };
    let err =
        validate_interaction_sink(&wire).expect_err("handledAt < transportAcceptedAt must fail");
    assert!(
        err.violations
            .iter()
            .any(|v| v.contains("handledAt must be >= transportAcceptedAt"))
    );

    // `failClosed: null` on a route must fail deserialization
    let null_fail_closed = json!({
        "kind": "approval",
        "sink": "resource-broker",
        "failClosed": null
    });
    assert!(
        serde_json::from_value::<InteractionRouteV1>(null_fail_closed).is_err(),
        "failClosed: null on route must be rejected"
    );

    // Missing required nullable `ownerThread` in DeliveryRecordV1 must fail deserialization
    let missing_owner = json!({
        "askerThread": "thread-worker-1",
        "environment": "cluster-east",
        "revision": 1,
        "expiry": null,
        "attempts": 0,
        "transportAcceptedAt": null,
        "handledAt": null,
        "targetState": "active",
        "settledAskerPolicy": "resume_asker"
    });
    assert!(
        serde_json::from_value::<DeliveryRecordV1>(missing_owner).is_err(),
        "missing nullable ownerThread must be rejected"
    );
}

#[test]
fn case_08_router_isolation_and_fail_closed_expiry() {
    let config = InteractionRouterConfig {
        default_sink: "local-ui".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("local-ui", true)));

    // NB #1: Reject re-registering an open request ID from a different thread_id
    let req_thread_1 = InteractionRequestV1 {
        request_id: "req-shared-id".to_string(),
        kind: InteractionKind::Question,
        prompt: "Thread 1 question".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };
    router
        .route_request(&req_thread_1, "2027-01-01T10:00:00Z")
        .expect("initial registration on thread-worker-1 succeeds");

    let mut delivery_thread_2 =
        base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker);
    delivery_thread_2.asker_thread = "thread-worker-2".to_string();
    let req_thread_2 = InteractionRequestV1 {
        request_id: "req-shared-id".to_string(),
        kind: InteractionKind::Question,
        prompt: "Hijack attempt from thread 2".to_string(),
        options: vec![],
        delivery: delivery_thread_2,
    };
    assert_eq!(
        router.route_request(&req_thread_2, "2027-01-01T10:01:00Z"),
        Err(RouterError::ConflictingRequestThread {
            request_id: "req-shared-id".to_string(),
            existing_thread: "thread-worker-1".to_string(),
            attempted_thread: "thread-worker-2".to_string(),
        })
    );

    // NB #2: Unparseable expires_at or now fails closed (treated as expired/invalid)
    let mut bad_expiry_delivery =
        base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker);
    bad_expiry_delivery.expiry = Some("not-a-timestamp".to_string());
    let bad_expiry_req = InteractionRequestV1 {
        request_id: "req-bad-expiry".to_string(),
        kind: InteractionKind::Question,
        prompt: "Bad expiry".to_string(),
        options: vec![],
        delivery: bad_expiry_delivery,
    };
    assert_eq!(
        router.route_request(&bad_expiry_req, "2027-01-01T10:00:00Z"),
        Err(RouterError::RequestExpired {
            request_id: "req-bad-expiry".to_string(),
        })
    );

    // Valid expiry with unparseable `now` also fails closed
    let valid_expiry_req = InteractionRequestV1 {
        request_id: "req-bad-now".to_string(),
        kind: InteractionKind::Question,
        prompt: "Bad now".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };
    assert_eq!(
        router.route_request(&valid_expiry_req, "garbage-now"),
        Err(RouterError::RequestExpired {
            request_id: "req-bad-now".to_string(),
        })
    );
    assert!(
        !router
            .orphan_tracker
            .accept_answer("req-shared-id", "garbage-now"),
        "accept_answer with unparseable now must fail closed"
    );
}

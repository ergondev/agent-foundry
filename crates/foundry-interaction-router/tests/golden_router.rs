use foundry_interaction_router::{
    AnswerMappingError, BackgroundPermissionOutcome, DeliveryRecordV1,
    INTERACTION_SINK_SCHEMA_VERSION, InteractionKind, InteractionOptionV1, InteractionRequestV1,
    InteractionRouteV1, InteractionRouter, InteractionRouterConfig, InteractionSink,
    InteractionSinkV1, RouterError, SettledAskerPolicy, SinkAcceptance, TargetThreadState,
    router::{evaluate_background_permission, map_exact_one_of_answer},
    validate_interaction_sink,
};

struct StubSink {
    name: String,
    available: bool,
    dispatched: Vec<String>,
}

impl StubSink {
    fn new(name: &str, available: bool) -> Self {
        Self {
            name: name.to_string(),
            available,
            dispatched: Vec::new(),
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
        now_rfc3339: &str,
    ) -> Result<SinkAcceptance, String> {
        if !self.available {
            return Err("sink offline".to_string());
        }
        self.dispatched.push(request.request_id.clone());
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
fn case_04_settled_asker_policies_resume_vs_reassign_to_owner() {
    let config = InteractionRouterConfig {
        default_sink: "issue-tracker".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("issue-tracker", true)));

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
}

#[test]
fn case_05_exact_one_of_answer_mapping_never_fuzzy_matches_negatives() {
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

    // Near-match / label text is also rejected unless exact ID
    assert!(matches!(
        map_exact_one_of_answer(&options, "Approve once"),
        Err(AnswerMappingError::NoExactMatch { .. })
    ));
}

#[test]
fn case_06_orphaned_asks_cancelled_and_background_permissions_cancelled() {
    let config = InteractionRouterConfig {
        default_sink: "local-ui".to_string(),
        fail_closed: true,
        routes: vec![],
    };
    let mut router = InteractionRouter::new(config);
    router.register_sink(Box::new(StubSink::new("local-ui", true)));

    let req = InteractionRequestV1 {
        request_id: "req-orphan-1".to_string(),
        kind: InteractionKind::Question,
        prompt: "Proceed?".to_string(),
        options: vec![],
        delivery: base_delivery(TargetThreadState::Active, SettledAskerPolicy::ResumeAsker),
    };
    router
        .route_request(&req, "2027-01-01T10:00:00Z")
        .expect("route ok");
    assert!(router.orphan_tracker.is_open("req-orphan-1"));

    // Next prompt arrives before user answers -> cancel unanswered ask
    let cancelled = router.orphan_tracker.cancel_unanswered_before_next_prompt();
    assert_eq!(cancelled, vec!["req-orphan-1".to_string()]);
    assert!(router.orphan_tracker.is_cancelled("req-orphan-1"));

    // Late answer is dropped
    assert!(!router.orphan_tracker.accept_answer("req-orphan-1"));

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

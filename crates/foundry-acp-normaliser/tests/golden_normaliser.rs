use foundry_acp_normaliser::{
    AcpEventKind, AcpNormaliser, AgentLogEntry, AgentLogReader, AgentQuirkProfile,
    EscalationAction, FailureCategory, FailureOrigin, FailureStage, InvalidArgumentAction,
    MAX_BOUNDED_PAYLOAD_BYTES, NoopLogReader, NormaliserConfig, QuirkProfileRegistry, RawAcpFrame,
    RecoveryLifecycleState, ResumeOutcome, VendorExtensionDisplayMode, ZeroOutputClassification,
    normaliser::{classify_http_failure, classify_process_exit, classify_tool_exit},
    validate_acp_normalised_event, validate_failure_envelope, validate_vendor_extension_display,
};
use serde_json::json;

struct StubLogReader {
    entries: Vec<AgentLogEntry>,
}

impl AgentLogReader for StubLogReader {
    fn recent_errors(&self, _session_id: &str, _turn_id: &str) -> Vec<AgentLogEntry> {
        self.entries.clone()
    }
}

fn make_normaliser(harness: &str) -> AcpNormaliser {
    let registry = QuirkProfileRegistry::with_builtins();
    let profile = registry.resolve(harness);
    AcpNormaliser::new(NormaliserConfig {
        session_id: "sess-golden-01".to_string(),
        profile,
    })
}

#[test]
fn case_01_known_unknown_and_malformed_vendor_frames_bounded_and_redacted() {
    let mut norm = make_normaliser("codex");

    // Known prefix + valid JSON -> turn.diagnostic
    let known = norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_vendor_codex_reasoning".to_string(),
            raw_payload: r#"{"step":"plan","auth":"Bearer secret-token-123"}"#.to_string(),
            turn_id: Some("turn-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:00Z".to_string(),
        },
        1_000,
    );
    assert_eq!(known.event_kind, AcpEventKind::TurnDiagnostic);
    assert!(
        !known
            .payload
            .as_deref()
            .unwrap()
            .contains("secret-token-123"),
        "bearer token must be redacted"
    );
    validate_acp_normalised_event(&known).expect("known vendor event must validate");

    // Unknown prefix + oversized multi-byte UTF-8 JSON -> vendor.extension.unrecognised, bounded <= 64 KiB
    let big_value = "é".repeat(40_000); // 80,000 bytes
    let raw_big = format!(r#"{{"token":"sk-live-abc123","blob":"{big_value}"}}"#);
    let unknown = norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_vendor_acme_custom".to_string(),
            raw_payload: raw_big.clone(),
            turn_id: Some("turn-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:01Z".to_string(),
        },
        2_000,
    );
    assert_eq!(
        unknown.event_kind,
        AcpEventKind::VendorExtensionUnrecognised
    );
    assert!(unknown.payload_truncated);
    assert!(unknown.payload.as_ref().unwrap().len() <= MAX_BOUNDED_PAYLOAD_BYTES);
    assert!(
        !unknown
            .payload
            .as_deref()
            .unwrap()
            .contains("sk-live-abc123")
    );
    let tel = unknown.telemetry.as_ref().expect("telemetry required");
    assert_eq!(tel.vendor_prefix, "_vendor_acme");
    assert_eq!(tel.byte_size, raw_big.len() as u64);
    validate_acp_normalised_event(&unknown).expect("unrecognised vendor event must validate");

    // Malformed JSON -> vendor.extension.malformed with validationError
    let malformed = norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_vendor_codex_broken".to_string(),
            raw_payload: "{not-valid-json".to_string(),
            turn_id: Some("turn-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:02Z".to_string(),
        },
        3_000,
    );
    assert_eq!(malformed.event_kind, AcpEventKind::VendorExtensionMalformed);
    assert!(
        malformed
            .telemetry
            .as_ref()
            .and_then(|t| t.validation_error.as_ref())
            .is_some()
    );
    validate_acp_normalised_event(&malformed).expect("malformed vendor event must validate");
}

#[test]
fn case_02_false_end_turn_promoted_via_log_reader() {
    let mut norm = make_normaliser("claude");
    norm.start_turn("turn-2", "prompt-2", 1_000);
    let logs = StubLogReader {
        entries: vec![AgentLogEntry {
            http_status: Some(429),
            message: "upstream 429 too many requests".to_string(),
            reset_at: Some("2027-01-01T10:05:00Z".to_string()),
            is_quota_exhausted: false,
        }],
    };
    let evt = norm.handle_end_turn("turn-2", None, "2027-01-01T10:00:10Z", &logs, 10_000);
    assert_eq!(evt.event_kind, AcpEventKind::TurnFailure);
    let fail = evt.failure.as_ref().expect("failure envelope required");
    assert_eq!(fail.category, FailureCategory::RateLimit);
    assert_eq!(fail.http_status, Some(429));
    assert_eq!(fail.reset_at.as_deref(), Some("2027-01-01T10:05:00Z"));
    assert!(fail.retryable);
    validate_acp_normalised_event(&evt).expect("promoted failure must validate");
}

#[test]
fn case_03_hidden_error_data_promoted_behind_internal_error() {
    let mut norm = make_normaliser("codex");
    let data = json!({
        "detail": "SQLITE_BUSY: state database is locked",
    });
    let evt = norm.promote_jsonrpc_error(
        -32603,
        "Internal error",
        Some(&data),
        Some("turn-3".to_string()),
        "2027-01-01T10:01:00Z",
    );
    assert_eq!(evt.event_kind, AcpEventKind::TurnFailure);
    let fail = evt.failure.as_ref().unwrap();
    assert_eq!(fail.origin, FailureOrigin::Runtime);
    assert_eq!(fail.category, FailureCategory::SqliteBusy);
    assert!(fail.reason.contains("SQLITE_BUSY"));
    validate_acp_normalised_event(&evt).expect("promoted sqlite_busy must validate");
}

#[test]
fn case_04_zero_output_turn_classification() {
    let mut norm = make_normaliser("antigravity");
    norm.start_turn("turn-4a", "prompt-4a", 1_000);
    assert_eq!(
        norm.classify_zero_output_turn(),
        ZeroOutputClassification::UnknownEmpty
    );

    norm.mark_background_active(true);
    assert_eq!(
        norm.classify_zero_output_turn(),
        ZeroOutputClassification::BackgroundBusy
    );

    norm.mark_cancelled_or_steered();
    assert_eq!(
        norm.classify_zero_output_turn(),
        ZeroOutputClassification::CancelledOrSteered
    );

    // Harness with can_start_own_turns=false never classifies as BackgroundBusy
    let mut codex = make_normaliser("codex");
    codex.start_turn("turn-4b", "prompt-4b", 1_000);
    codex.mark_background_active(true);
    assert_eq!(
        codex.classify_zero_output_turn(),
        ZeroOutputClassification::UnknownEmpty
    );
}

#[test]
fn case_05_agent_busy_bounded_backoff_remap_and_escalation() {
    let mut norm = make_normaliser("codex");
    let mut last_remapped = String::new();
    for expected_attempt in 1..=3 {
        match norm.busy_backoff.on_agent_busy("req-42") {
            EscalationAction::RetryAfterMs {
                remapped_request_id,
                delay_ms,
                attempt,
            } => {
                assert_eq!(attempt, expected_attempt);
                assert!(delay_ms >= 500);
                assert_eq!(
                    norm.busy_backoff.resolve_original_id(&remapped_request_id),
                    "req-42"
                );
                last_remapped = remapped_request_id;
            }
            other => panic!("expected RetryAfterMs, got {other:?}"),
        }
    }
    assert_ne!(last_remapped, "req-42");

    match norm.busy_backoff.on_agent_busy("req-42") {
        EscalationAction::CancelThenTerminate { reason } => {
            assert!(reason.contains("bounded retry limit"));
        }
        other => panic!("expected CancelThenTerminate, got {other:?}"),
    }
}

#[test]
fn case_06_session_resume_fencing_pending_timeout_and_late_reply() {
    let mut norm = make_normaliser("claude");

    // Reject pending:* locally
    match norm.begin_session_resume("pending:abc-123", 1_000) {
        ResumeOutcome::RejectedPendingSessionId(fail) => {
            assert_eq!(fail.stage, FailureStage::SessionResume);
            assert!(fail.reason.contains("pending_session_id"));
            validate_failure_envelope(&fail).unwrap();
        }
        other => panic!("expected RejectedPendingSessionId, got {other:?}"),
    }

    // Valid resume attempt times out after 45s default
    let attempt_id = match norm.begin_session_resume("sess-real-01", 10_000) {
        ResumeOutcome::Accepted { attempt_id } => attempt_id,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert!(norm.check_resume_timeout(54_999).is_none());
    match norm.check_resume_timeout(55_000) {
        Some(ResumeOutcome::TimedOut(fail)) => {
            assert_eq!(fail.stage, FailureStage::SessionResume);
            assert!(fail.reason.contains("45s"));
            validate_failure_envelope(&fail).unwrap();
        }
        other => panic!("expected TimedOut, got {other:?}"),
    }

    // Late reply for timed-out attempt is dropped
    assert_eq!(
        norm.handle_resume_reply(attempt_id),
        ResumeOutcome::DroppedLateReply { attempt_id }
    );
}

#[test]
fn case_07_quota_exhausted_vs_rate_limit_classification() {
    let rate_limit = classify_http_failure(
        429,
        false,
        Some("2027-01-01T11:00:00Z".to_string()),
        "throttled",
        FailureStage::MidStream,
        true,
    );
    assert_eq!(rate_limit.category, FailureCategory::RateLimit);
    assert!(rate_limit.retryable);
    validate_failure_envelope(&rate_limit).unwrap();

    let quota = classify_http_failure(
        429,
        true,
        Some("2027-01-02T00:00:00Z".to_string()),
        "monthly quota exhausted",
        FailureStage::MidStream,
        true,
    );
    assert_eq!(quota.category, FailureCategory::QuotaExhausted);
    assert!(!quota.retryable);
    validate_failure_envelope(&quota).unwrap();
}

#[test]
fn case_08_mid_stream_invalid_argument_400_recovery_vs_pre_model_failure() {
    // Pre-model 400 with no output or tool calls -> honest failure
    let mut pre = make_normaliser("antigravity");
    pre.start_turn("turn-8a", "prompt-8a", 1_000);
    match pre.handle_invalid_argument_400("INVALID_ARGUMENT: malformed request") {
        InvalidArgumentAction::SurfaceFailure(fail) => {
            assert_eq!(fail.stage, FailureStage::PromptDispatch);
            assert!(!fail.turn_accepted);
            assert_eq!(fail.http_status, Some(400));
            validate_failure_envelope(&fail).unwrap();
        }
        other => panic!("expected SurfaceFailure on pre-model 400, got {other:?}"),
    }

    // Mid-stream 400 after tool calls -> suppress poison chunk and continue once
    let mut mid = make_normaliser("antigravity");
    mid.start_turn("turn-8b", "prompt-8b", 1_000);
    mid.mark_tool_call_finished("tool-1", 2_000);
    assert_eq!(
        mid.handle_invalid_argument_400("INVALID_ARGUMENT: transient stream chunk"),
        InvalidArgumentAction::SuppressPoisonAndContinue
    );
    // Second 400 in same turn surfaces honest failure
    assert!(matches!(
        mid.handle_invalid_argument_400("INVALID_ARGUMENT: repeated"),
        InvalidArgumentAction::SurfaceFailure(_)
    ));
}

#[test]
fn case_09_keepalive_30s_and_late_tool_update_fencing() {
    let mut norm = make_normaliser("codex");
    norm.start_turn("turn-9", "prompt-9", 1_000);

    // No keepalive before 30s
    assert!(
        norm.poll_keepalive(30_999, "2027-01-01T10:00:30Z")
            .is_none()
    );
    // Keepalive fires at 30s
    let ka = norm
        .poll_keepalive(31_000, "2027-01-01T10:00:31Z")
        .expect("keepalive must fire at 30s");
    assert_eq!(ka.event_kind, AcpEventKind::SessionKeepalive);
    validate_acp_normalised_event(&ka).unwrap();

    // Finished tool call is fenced against late updates
    norm.mark_tool_call_finished("tc-100", 32_000);
    assert!(
        norm.ingest_tool_update("tc-100", "late stdout", "2027-01-01T10:00:33Z", 33_000)
            .is_none()
    );
    // Unfinished tool call still emits tool.trace
    let live = norm
        .ingest_tool_update("tc-101", "running", "2027-01-01T10:00:34Z", 34_000)
        .expect("live tool call must emit");
    assert_eq!(live.event_kind, AcpEventKind::ToolTrace);
    validate_acp_normalised_event(&live).unwrap();
}

#[test]
fn case_10_process_end_answers_each_open_prompt_once_and_preserves_post_output() {
    let mut norm = make_normaliser("codex");
    norm.start_turn("turn-10", "prompt-10", 1_000);
    let summary = norm.handle_end_turn(
        "turn-10",
        Some("Final answer delivered."),
        "2027-01-01T10:01:00Z",
        &NoopLogReader,
        5_000,
    );
    assert_eq!(summary.event_kind, AcpEventKind::TurnSummary);

    let late = norm.record_late_transport_failure("broken pipe", "2027-01-01T10:01:01Z");
    assert_eq!(
        late.failure.as_ref().unwrap().stage,
        FailureStage::PostOutput
    );
    validate_acp_normalised_event(&late).unwrap();

    let first_end = norm.on_process_end(Some(1), None, Some("broken pipe"));
    assert_eq!(first_end.len(), 1);
    assert_eq!(first_end[0].prompt_id, "prompt-10");
    assert_eq!(first_end[0].failure.stage, FailureStage::PostOutput);

    // Calling on_process_end again does not double-answer
    let second_end = norm.on_process_end(Some(1), None, None);
    assert!(second_end.is_empty());
}

#[test]
fn case_11_exit_64_vs_tool_exit_1_vs_sqlite_busy_vs_oom_kill() {
    let exit64 = classify_process_exit(Some(64), None, Some("bad flags"), false);
    assert_eq!(exit64.origin, FailureOrigin::Launcher);
    assert_eq!(exit64.stage, FailureStage::PreStart);
    assert_eq!(exit64.category, FailureCategory::LaunchFailure);
    assert!(!exit64.turn_accepted);
    validate_failure_envelope(&exit64).unwrap();

    let tool1 = classify_tool_exit(1, Some("grep: no matches"));
    assert_eq!(tool1.origin, FailureOrigin::Tool);
    assert_eq!(tool1.category, FailureCategory::ToolError);
    validate_failure_envelope(&tool1).unwrap();

    let sqlite = classify_process_exit(Some(1), None, Some("SQLITE_BUSY: locked"), false);
    assert_eq!(sqlite.origin, FailureOrigin::Runtime);
    assert_eq!(sqlite.category, FailureCategory::SqliteBusy);
    assert!(sqlite.retryable);
    validate_failure_envelope(&sqlite).unwrap();

    let oom = classify_process_exit(Some(137), Some("SIGKILL"), Some("Killed"), false);
    assert_eq!(oom.origin, FailureOrigin::Host);
    assert_eq!(oom.category, FailureCategory::OomKill);
    assert!(!oom.retryable);
    validate_failure_envelope(&oom).unwrap();
}

#[test]
fn case_12_unknown_start_outcome_32054_never_auto_resent() {
    let mut norm = make_normaliser("kimi");
    let evt = norm.promote_jsonrpc_error(
        -32054,
        "Unknown start outcome",
        None,
        Some("turn-12".to_string()),
        "2027-01-01T10:02:00Z",
    );
    let fail = evt.failure.as_ref().unwrap();
    assert_eq!(fail.category, FailureCategory::UnknownStartOutcome);
    assert!(!fail.retryable);
    assert!(!fail.turn_accepted);
    validate_acp_normalised_event(&evt).unwrap();
}

#[test]
fn case_13_single_recovery_owner_and_lifecycle_transitions() {
    let mut norm = make_normaliser("grok");
    norm.recovery_guard
        .claim_owner(FailureCategory::RateLimit, "supervisor-a")
        .expect("initial claim must succeed");

    // Second owner is rejected
    assert!(
        norm.recovery_guard
            .claim_owner(FailureCategory::RateLimit, "supervisor-b")
            .is_err()
    );
    assert_eq!(
        norm.recovery_guard.state(FailureCategory::RateLimit),
        Some(RecoveryLifecycleState::RecoveryScheduled)
    );

    // Non-terminal transition rejected
    assert!(
        norm.recovery_guard
            .finish_recovery(
                FailureCategory::RateLimit,
                "supervisor-a",
                RecoveryLifecycleState::RecoveryScheduled
            )
            .is_err()
    );

    // Valid terminal transition succeeds once
    let state = norm
        .recovery_guard
        .finish_recovery(
            FailureCategory::RateLimit,
            "supervisor-a",
            RecoveryLifecycleState::RecoveryStarted,
        )
        .expect("scheduled -> started must succeed");
    assert_eq!(state, RecoveryLifecycleState::RecoveryStarted);

    // Second transition from terminal state is rejected
    assert!(
        norm.recovery_guard
            .finish_recovery(
                FailureCategory::RateLimit,
                "supervisor-a",
                RecoveryLifecycleState::RecoveryFailed
            )
            .is_err()
    );
}

#[test]
fn case_14_vendor_extension_display_modes_and_quirk_profile_registry() {
    for mode in [
        VendorExtensionDisplayMode::Hidden,
        VendorExtensionDisplayMode::CollapsedAfterDone,
        VendorExtensionDisplayMode::Expanded,
    ] {
        let policy = mode.to_policy();
        assert_eq!(policy.visibility_rules.pending_question, "always_visible");
        assert_eq!(policy.visibility_rules.terminal_failure, "always_visible");
        validate_vendor_extension_display(&policy).expect("generated policy must validate");
    }

    let registry = QuirkProfileRegistry::with_builtins();
    for name in [
        "codex",
        "claude",
        "antigravity",
        "kimi",
        "grok",
        "glm",
        "generic",
    ] {
        let p = registry.resolve(name);
        assert_eq!(p.harness_name, name);
        assert_eq!(p.session_resume_timeout_secs, 45);
        assert_eq!(p.keepalive_interval_secs, 30);
    }
    assert!(registry.resolve("antigravity").can_start_own_turns);
    assert!(!registry.resolve("codex").can_start_own_turns);
    assert_eq!(
        registry.resolve("unknown-future-agent"),
        AgentQuirkProfile::generic()
    );
}

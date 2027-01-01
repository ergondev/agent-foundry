use std::time::Instant;

use foundry_acp_normaliser::{
    AcpEventKind, AcpNormalisedEventV1, AcpNormaliser, AgentLogEntry, AgentLogReader,
    AgentQuirkProfile, EscalationAction, FailureCategory, FailureEnvelopeV1, FailureOrigin,
    FailureStage, InvalidArgumentAction, MAX_BOUNDED_PAYLOAD_BYTES, NoopLogReader,
    NormaliserConfig, QuirkProfileRegistry, RawAcpFrame, RecoveryLifecycleState, ResumeOutcome,
    StdioFrame, StdioFrameReader, VendorExtensionDisplayMode, ZeroOutputClassification,
    normaliser::{
        classify_http_failure, classify_process_exit, classify_process_exit_with_acceptance,
        classify_tool_exit,
    },
    redact_secrets, validate_acp_normalised_event, validate_failure_envelope,
    validate_vendor_extension_display,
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

    // Malformed JSON -> vendor.extension.malformed with validationError, frameType redacted
    let malformed = norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_vendor_codex_broken_sk-secret999".to_string(),
            raw_payload: "{not-valid-json".to_string(),
            turn_id: Some("turn-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:02Z".to_string(),
        },
        3_000,
    );
    assert_eq!(malformed.event_kind, AcpEventKind::VendorExtensionMalformed);
    let mal_tel = malformed.telemetry.as_ref().expect("telemetry required");
    assert!(mal_tel.validation_error.is_some());
    assert!(!mal_tel.frame_type.contains("sk-secret999"));
    validate_acp_normalised_event(&malformed).expect("malformed vendor event must validate");
}

#[test]
fn case_02_false_end_turn_promoted_only_on_zero_output_and_empty_never_silent_success() {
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

    // ADR 4.2.1: If the turn DID produce a complete answer after a recovered 429,
    // preserve the answer as turn.summary instead of overwriting with turn.failure.
    norm.start_turn("turn-2b", "prompt-2b", 11_000);
    let recovered = norm.handle_end_turn(
        "turn-2b",
        Some("Recovered and completed answer."),
        "2027-01-01T10:00:20Z",
        &logs,
        20_000,
    );
    assert_eq!(recovered.event_kind, AcpEventKind::TurnSummary);
    assert_eq!(
        recovered.payload.as_deref(),
        Some("Recovered and completed answer.")
    );
    validate_acp_normalised_event(&recovered).expect("recovered summary must validate");

    // ADR 4.2.3: An empty end_turn with zero output and no log error must NEVER
    // become a silent delivered turn.summary.
    norm.start_turn("turn-2c", "prompt-2c", 21_000);
    let empty_end = norm.handle_end_turn(
        "turn-2c",
        None,
        "2027-01-01T10:00:30Z",
        &NoopLogReader,
        30_000,
    );
    assert_eq!(empty_end.event_kind, AcpEventKind::TurnFailure);
    assert!(empty_end.failure.is_some());
    validate_acp_normalised_event(&empty_end).expect("empty end_turn failure must validate");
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
fn case_05_agent_busy_per_request_backoff_remap_and_escalation() {
    let mut norm = make_normaliser("codex");
    let mut last_remapped = String::new();
    for expected_attempt in 1..=3 {
        // Passing either original or previously remapped ID resolves to "req-42"
        let input_id = if expected_attempt == 1 {
            "req-42"
        } else {
            last_remapped.as_str()
        };
        match norm.busy_backoff.on_agent_busy(input_id) {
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

    // Exhausting req-42 does NOT exhaust an independent req-99
    match norm.busy_backoff.on_agent_busy("req-99") {
        EscalationAction::RetryAfterMs { attempt, .. } => assert_eq!(attempt, 1),
        other => panic!("independent request must start at attempt 1, got {other:?}"),
    }

    match norm.busy_backoff.on_agent_busy(&last_remapped) {
        EscalationAction::CancelThenTerminate { reason } => {
            assert!(reason.contains("bounded retry limit"));
        }
        other => panic!("expected CancelThenTerminate, got {other:?}"),
    }
}

#[test]
fn case_06_session_resume_fencing_pending_timeout_and_direct_reply_timeout() {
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
        norm.handle_resume_reply(attempt_id, 56_000),
        ResumeOutcome::DroppedLateReply { attempt_id }
    );

    // Direct timeout enforcement inside handle_resume_reply even without polling check_resume_timeout
    let attempt_2 = match norm.begin_session_resume("sess-real-02", 100_000) {
        ResumeOutcome::Accepted { attempt_id } => attempt_id,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(
        norm.handle_resume_reply(attempt_2, 145_000),
        ResumeOutcome::DroppedLateReply {
            attempt_id: attempt_2
        }
    );
}

#[test]
fn case_07_quota_exhausted_vs_rate_limit_classification() {
    let rate_limit = classify_http_failure(
        429,
        false,
        Some("2027-01-01T11:00:00Z".to_string()),
        "Quota exceeded: requests per minute limit reached",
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

    // Quota exhaustion without HTTP status code -> quota_exhausted (not protocol_error)
    let mut norm = make_normaliser("codex");
    let no_http = norm.promote_jsonrpc_error(
        -32603,
        "Internal error",
        Some(&json!({ "detail": "insufficient_quota: billing quota reached" })),
        Some("turn-7".to_string()),
        "2027-01-01T10:01:00Z",
    );
    let fail = no_http.failure.as_ref().unwrap();
    assert_eq!(fail.category, FailureCategory::QuotaExhausted);
    assert!(!fail.retryable);
    assert_eq!(fail.http_status, None);
    validate_acp_normalised_event(&no_http).unwrap();
}

#[test]
fn case_08_mid_stream_invalid_argument_400_recovery_terminal_and_cancel_guards() {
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

    // Mid-stream 400 with terminal error classes must NEVER be suppressed
    let mut term = make_normaliser("antigravity");
    term.start_turn("turn-8t", "prompt-8t", 1_000);
    term.mark_tool_call_finished("tool-t1", 2_000);
    for terminal_msg in [
        "context length exceeded for model",
        "invalid_request_error: bad schema",
        "content_policy violation detected",
        "authentication failed",
        "billing account disabled",
    ] {
        assert!(
            matches!(
                term.handle_invalid_argument_400(terminal_msg),
                InvalidArgumentAction::SurfaceFailure(_)
            ),
            "terminal 400 '{terminal_msg}' must never be suppressed"
        );
    }

    // Cancelled turn must NEVER be continued even on transient 400
    let mut cancelled = make_normaliser("antigravity");
    cancelled.start_turn("turn-8c", "prompt-8c", 1_000);
    cancelled.mark_tool_call_finished("tool-c1", 2_000);
    cancelled.mark_cancelled_or_steered();
    assert!(matches!(
        cancelled.handle_invalid_argument_400("INVALID_ARGUMENT: transient stream chunk"),
        InvalidArgumentAction::SurfaceFailure(_)
    ));

    // Mid-stream transient 400 after tool calls -> suppress poison chunk and continue once
    let mut mid = make_normaliser("antigravity");
    mid.start_turn("turn-8b", "prompt-8b", 1_000);
    mid.mark_tool_call_finished("tool-1", 2_000);
    assert_eq!(
        mid.handle_invalid_argument_400("INVALID_ARGUMENT: transient stream chunk"),
        InvalidArgumentAction::SuppressPoisonAndContinue
    );
    // Second 400 in same turn surfaces honest failure
    assert!(matches!(
        mid.handle_invalid_argument_400("INVALID_ARGUMENT: transient stream chunk"),
        InvalidArgumentAction::SurfaceFailure(_)
    ));
}

#[test]
fn case_09_keepalive_stops_after_end_turn_and_tool_fence_survives_turns() {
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
    // Unfinished tool call still emits tool.trace with secrets redacted
    let live = norm
        .ingest_tool_update(
            "tc-101",
            "running with api_key=\"secret-999\"",
            "2027-01-01T10:00:34Z",
            34_000,
        )
        .expect("live tool call must emit");
    assert_eq!(live.event_kind, AcpEventKind::ToolTrace);
    assert!(!live.payload.as_deref().unwrap().contains("secret-999"));
    validate_acp_normalised_event(&live).unwrap();

    // End turn -> keepalives must STOP
    let summary = norm.handle_end_turn(
        "turn-9",
        Some("Done"),
        "2027-01-01T10:00:35Z",
        &NoopLogReader,
        35_000,
    );
    assert_eq!(summary.event_kind, AcpEventKind::TurnSummary);
    assert!(
        norm.poll_keepalive(100_000, "2027-01-01T10:01:40Z")
            .is_none(),
        "keepalives must stop after end_turn"
    );

    // Start turn 2 -> finished tool fence from turn 1 must STILL block late updates
    norm.start_turn("turn-9b", "prompt-9b", 101_000);
    assert!(
        norm.ingest_tool_update(
            "tc-100",
            "very late stdout",
            "2027-01-01T10:01:42Z",
            102_000
        )
        .is_none(),
        "completed tool fence must survive start_turn"
    );
}

#[test]
fn case_10_process_end_answers_only_open_prompts_and_respawn_resets_answered() {
    let mut norm = make_normaliser("codex");
    // Turn 1 completes cleanly via end_turn -> removed from open_prompts
    norm.start_turn("turn-10a", "prompt-10a", 1_000);
    let summary = norm.handle_end_turn(
        "turn-10a",
        Some("Final answer delivered."),
        "2027-01-01T10:01:00Z",
        &NoopLogReader,
        5_000,
    );
    assert_eq!(summary.event_kind, AcpEventKind::TurnSummary);
    validate_acp_normalised_event(&summary).unwrap();

    // Late transport failure after delivered turn records PostOutput
    let late = norm.record_late_transport_failure("broken pipe", "2027-01-01T10:01:01Z");
    assert_eq!(
        late.failure.as_ref().unwrap().stage,
        FailureStage::PostOutput
    );
    validate_acp_normalised_event(&late).unwrap();

    // Turn 2 starts and is still open when process dies
    norm.start_turn("turn-10b", "prompt-10b", 6_000);
    norm.record_assistant_output(12, 6_500);
    let first_end = norm.on_process_end(Some(1), None, Some("broken pipe"));
    assert_eq!(first_end.len(), 1);
    assert_eq!(first_end[0].prompt_id, "prompt-10b");
    assert_eq!(first_end[0].failure.stage, FailureStage::MidStream);
    validate_failure_envelope(&first_end[0].failure).unwrap();

    // Calling on_process_end again does not double-answer
    let second_end = norm.on_process_end(Some(1), None, None);
    assert!(second_end.is_empty());

    // After process respawn, reset_for_respawn clears answered_prompts so reused IDs work
    norm.reset_for_respawn();
    norm.start_turn("turn-10c", "prompt-10b", 10_000);
    let after_respawn = norm.on_process_end(Some(1), None, Some("crash after respawn"));
    assert_eq!(after_respawn.len(), 1);
    assert_eq!(after_respawn[0].prompt_id, "prompt-10b");
}

#[test]
fn case_11_exit_64_pre_vs_mid_stream_and_exact_oom_detection() {
    // Pre-start exit 64
    let exit64_pre = classify_process_exit(Some(64), None, Some("bad flags"), false);
    assert_eq!(exit64_pre.origin, FailureOrigin::Launcher);
    assert_eq!(exit64_pre.stage, FailureStage::PreStart);
    assert_eq!(exit64_pre.category, FailureCategory::LaunchFailure);
    assert!(!exit64_pre.turn_accepted);
    validate_failure_envelope(&exit64_pre).unwrap();

    // Exit 64 AFTER turn already accepted / tool call ran -> MidStream, turnAccepted: true
    let exit64_mid = classify_process_exit_with_acceptance(
        Some(64),
        None,
        Some("subcommand exited 64"),
        false,
        true,
    );
    assert_eq!(exit64_mid.stage, FailureStage::MidStream);
    assert!(exit64_mid.turn_accepted);
    assert_eq!(exit64_mid.category, FailureCategory::ProcessExit);
    validate_failure_envelope(&exit64_mid).unwrap();

    let tool1 = classify_tool_exit(1, Some("grep: no matches"));
    assert_eq!(tool1.origin, FailureOrigin::Tool);
    assert_eq!(tool1.category, FailureCategory::ToolError);
    validate_failure_envelope(&tool1).unwrap();

    let sqlite = classify_process_exit(Some(1), None, Some("SQLITE_BUSY: locked"), false);
    assert_eq!(sqlite.origin, FailureOrigin::Runtime);
    assert_eq!(sqlite.category, FailureCategory::SqliteBusy);
    assert!(sqlite.retryable);
    validate_failure_envelope(&sqlite).unwrap();

    // OOM false positives ("no room left", "zoom failed") MUST NOT be OOM
    for non_oom in ["no room left on device", "zoom failed to connect"] {
        let env = classify_process_exit(Some(1), None, Some(non_oom), false);
        assert_ne!(
            env.category,
            FailureCategory::OomKill,
            "'{non_oom}' must not be classified as OOM"
        );
        validate_failure_envelope(&env).unwrap();
    }

    // Genuine OOM markers
    for oom_stderr in [
        "Killed: out of memory",
        "container OOMKilled",
        "cgroup oom-kill triggered",
        "fatal: oom detected",
    ] {
        let env = classify_process_exit(Some(1), None, Some(oom_stderr), false);
        assert_eq!(env.category, FailureCategory::OomKill);
        validate_failure_envelope(&env).unwrap();
    }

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
fn case_13_single_recovery_owner_lifecycle_and_release() {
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

    // Reclaiming after terminal state without release/reset is rejected
    assert!(
        norm.recovery_guard
            .claim_owner(FailureCategory::RateLimit, "supervisor-a")
            .is_err()
    );

    // Releasing by wrong owner fails; releasing by owner succeeds and allows fresh claim
    assert!(
        norm.recovery_guard
            .release_owner(FailureCategory::RateLimit, "supervisor-b")
            .is_err()
    );
    norm.recovery_guard
        .release_owner(FailureCategory::RateLimit, "supervisor-a")
        .expect("owner release must succeed");
    norm.recovery_guard
        .claim_owner(FailureCategory::RateLimit, "supervisor-b")
        .expect("fresh claim after release must succeed");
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

#[test]
fn case_15_secret_redaction_completeness_no_over_redaction_and_linear_time() {
    // Word-boundary guard: "task-runner" must NOT be mangled!
    assert_eq!(redact_secrets("task-runner started"), "task-runner started");
    assert_eq!(redact_secrets("disk-cache ok"), "disk-cache ok");

    // All required secret patterns
    let sample = concat!(
        r#"{"password": "p1", "api_key": "k1", "apiKey": "k2", "token": "t1", "secret": "s1"} "#,
        "Cookie: sid=abc123; theme=dark\n",
        "Set-Cookie: session=xyz789; HttpOnly\n",
        "Authorization: bearer   multi-space-tok ",
        "url=https://alice:hunter2@db.example.com/app ",
        "sk_live_1111 sk_test_2222 glpat-3333 ",
        "refresh_token=rt4444 access_token=at5555 ",
        "ghp_6666 gho_7777 AIzaSy8888 ",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
    );
    let redacted = redact_secrets(sample);
    for leaked in [
        "p1",
        "k1",
        "k2",
        "t1",
        "s1",
        "sid=abc123",
        "session=xyz789",
        "multi-space-tok",
        "alice:hunter2",
        "sk_live_1111",
        "sk_test_2222",
        "glpat-3333",
        "rt4444",
        "at5555",
        "ghp_6666",
        "gho_7777",
        "AIzaSy8888",
        "MIIEowIBAAKCAQEA",
    ] {
        assert!(
            !redacted.contains(leaked),
            "secret '{leaked}' leaked in redacted output: {redacted}"
        );
    }
    assert!(redacted.contains("https://[REDACTED]@db.example.com/app"));

    // O(n) DoS regression: 256 KiB of repeated "sk-a " must finish in < 50 ms even in debug builds
    let dos_input = "sk-a ".repeat(52_428); // ~262 KiB
    let t0 = Instant::now();
    let dos_out = redact_secrets(&dos_input);
    let elapsed = t0.elapsed();
    assert!(!dos_out.contains("sk-a"));
    assert!(
        elapsed.as_millis() < 50,
        "O(n) redactor took {} ms on 256 KiB input (must be < 50 ms)",
        elapsed.as_millis()
    );
}

#[test]
fn case_16_normaliser_always_emits_validator_valid_events() {
    let mut norm = make_normaliser("codex");

    // Overlong reason (> 8192 chars), httpStatus 0, unparseable resetAt
    let huge_reason = "x".repeat(20_000);
    let evt1 = norm.promote_jsonrpc_error(
        -32603,
        "Internal error",
        Some(&json!({
            "detail": huge_reason,
            "httpStatus": 0,
            "resetAt": "in 5 minutes",
        })),
        Some("turn-16".to_string()),
        "2027-01-01T10:00:00Z",
    );
    let f1 = evt1.failure.as_ref().unwrap();
    assert_eq!(f1.http_status, None);
    assert_eq!(f1.reset_at, None);
    assert!(f1.reason.chars().count() <= 8192);
    validate_acp_normalised_event(&evt1).expect("overlong/status0/bad-reset event must validate");

    // Empty reason falls back to non-empty string
    let evt2 = norm.promote_jsonrpc_error(
        -32603,
        "   ",
        None,
        Some("turn-16".to_string()),
        "2027-01-01T10:00:01Z",
    );
    assert!(!evt2.failure.as_ref().unwrap().reason.trim().is_empty());
    validate_acp_normalised_event(&evt2).expect("empty-reason fallback must validate");

    // Empty and overlong vendor method names produce validator-valid events
    for method in ["", &"m".repeat(500)] {
        let evt = norm.ingest_vendor_frame(
            &RawAcpFrame {
                method: method.to_string(),
                raw_payload: r#"{"ok":true}"#.to_string(),
                turn_id: Some("turn-16".to_string()),
                tool_call_id: None,
                occurred_at: "2027-01-01T10:00:02Z".to_string(),
            },
            2_000,
        );
        validate_acp_normalised_event(&evt).expect("empty/overlong vendor method must validate");
    }
}

#[test]
fn case_17_adr_typed_vendor_frames_and_stdio_frame_reader() {
    let mut norm = make_normaliser("codex");

    // _zcode_turn_summary -> turn.summary (ADR 4.1)
    let zcode = norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_zcode_turn_summary".to_string(),
            raw_payload: r#"{"summary":"All checks green"}"#.to_string(),
            turn_id: Some("turn-17".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:00Z".to_string(),
        },
        1_000,
    );
    assert_eq!(zcode.event_kind, AcpEventKind::TurnSummary);
    validate_acp_normalised_event(&zcode).unwrap();

    // Known vendor progress, usage, limit frames
    for (method, expected_kind) in [
        ("_vendor_codex_turn_progress", AcpEventKind::TurnProgress),
        ("_vendor_codex_model_usage", AcpEventKind::ModelUsage),
        ("_vendor_codex_turn_limit", AcpEventKind::TurnLimit),
    ] {
        let evt = norm.ingest_vendor_frame(
            &RawAcpFrame {
                method: method.to_string(),
                raw_payload: r#"{"tokens":123}"#.to_string(),
                turn_id: Some("turn-17".to_string()),
                tool_call_id: None,
                occurred_at: "2027-01-01T10:00:01Z".to_string(),
            },
            2_000,
        );
        assert_eq!(evt.event_kind, expected_kind);
        validate_acp_normalised_event(&evt).unwrap();
    }

    // ADR 4.2.9: StdioFrameReader bounded framing, oversized line recovery, EOF partial-line drain
    let mut reader = StdioFrameReader::new(64, 128);
    let oversized = format!("{}\n{{\"ok\":1}}\n{{\"partial\":true}}", "a".repeat(200));
    let frames = reader.push_stdout(oversized.as_bytes());
    assert_eq!(frames.len(), 2);
    assert!(matches!(frames[0], StdioFrame::OversizedLine { .. }));
    assert_eq!(frames[1], StdioFrame::Line(r#"{"ok":1}"#.to_string()));

    reader.push_stderr(b"warn: Bearer leaked-tok-999\n");
    let drain = reader.finish_eof();
    assert_eq!(
        drain.trailing_frame,
        Some(StdioFrame::Line(r#"{"partial":true}"#.to_string()))
    );
    let stderr_str = drain.bounded_stderr.expect("stderr must be drained");
    assert!(!stderr_str.contains("leaked-tok-999"));
}

#[test]
fn case_18_strict_deserialization_parity_missing_nullable_fields() {
    // Missing required nullable `exitCode` in FailureEnvelopeV1 must fail deserialization
    let missing_exit_code = json!({
        "schemaVersion": "agent-foundry.failure-envelope.v1",
        "origin": "provider",
        "stage": "mid_stream",
        "category": "rate_limit",
        "turnAccepted": true,
        "retryable": true,
        "signal": null,
        "httpStatus": 429,
        "resetAt": "2027-01-01T12:00:00Z",
        "reason": "throttled",
        "boundedStderr": null
    });
    assert!(
        serde_json::from_value::<FailureEnvelopeV1>(missing_exit_code).is_err(),
        "missing nullable exitCode must be rejected"
    );

    // Missing required nullable `turnId` in AcpNormalisedEventV1 must fail deserialization
    let missing_turn_id = json!({
        "schemaVersion": "agent-foundry.acp-normalised-event.v1",
        "eventId": "evt-1",
        "eventKind": "turn.summary",
        "sessionId": "sess-1",
        "occurredAt": "2027-01-01T10:00:00Z",
        "harnessName": "codex",
        "payload": "ok",
        "payloadTruncated": false,
        "failure": null,
        "telemetry": null
    });
    assert!(
        serde_json::from_value::<AcpNormalisedEventV1>(missing_turn_id).is_err(),
        "missing nullable turnId must be rejected"
    );

    // Non-vendor event with junk telemetry object must fail deserialization
    let junk_telemetry = json!({
        "schemaVersion": "agent-foundry.acp-normalised-event.v1",
        "eventId": "evt-2",
        "eventKind": "turn.summary",
        "sessionId": "sess-1",
        "turnId": "turn-1",
        "occurredAt": "2027-01-01T10:00:00Z",
        "harnessName": "codex",
        "payload": "ok",
        "payloadTruncated": false,
        "failure": null,
        "telemetry": { "junk": 1 }
    });
    assert!(
        serde_json::from_value::<AcpNormalisedEventV1>(junk_telemetry).is_err(),
        "junk telemetry object on non-vendor event must be rejected"
    );
}

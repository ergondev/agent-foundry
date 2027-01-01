use std::time::Instant;

use foundry_acp_normaliser::{
    AcpEventKind, AcpNormalisedEventV1, AcpNormaliser, AgentLogEntry, AgentLogReader,
    AgentQuirkProfile, EscalationAction, FailureCategory, FailureEnvelopeV1, FailureOrigin,
    FailureStage, InvalidArgumentAction, JournalConfig, JournalError, JournalRecord,
    MAX_BOUNDED_PAYLOAD_BYTES, NoopLogReader, NormaliserConfig, QuirkProfileRegistry, RawAcpFrame,
    RecoverableStdioJournal, RecoveryLifecycleState, ResumeOutcome, StdioFrame, StdioFrameReader,
    VendorExtensionDisplayMode, ZeroOutputClassification,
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

    // Direct timeout enforcement inside handle_resume_reply even without polling check_resume_timeout:
    // must emit TimedOut(failure) exactly once (not silently drop as DroppedLateReply).
    let attempt_2 = match norm.begin_session_resume("sess-real-02", 100_000) {
        ResumeOutcome::Accepted { attempt_id } => attempt_id,
        other => panic!("expected Accepted, got {other:?}"),
    };
    match norm.handle_resume_reply(attempt_2, 145_000) {
        ResumeOutcome::TimedOut(fail) => {
            assert_eq!(fail.stage, FailureStage::SessionResume);
            assert!(fail.reason.contains("45s"));
            validate_failure_envelope(&fail).unwrap();
        }
        other => panic!("expected TimedOut on late reply before timeout poll, got {other:?}"),
    }
    // Subsequent poll or duplicate late reply must NOT emit a second timeout failure.
    assert!(norm.check_resume_timeout(146_000).is_none());
    assert_eq!(
        norm.handle_resume_reply(attempt_2, 147_000),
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
    // Word-boundary guard: "task-runner" and "basic usage error" must NOT be mangled!
    assert_eq!(redact_secrets("task-runner started"), "task-runner started");
    assert_eq!(redact_secrets("disk-cache ok"), "disk-cache ok");
    assert_eq!(
        redact_secrets("basic usage error: missing flag"),
        "basic usage error: missing flag"
    );

    // Authorization: Basic <cred> and base64-like Basic <cred> ARE redacted
    let auth_basic = redact_secrets("Authorization: Basic dXNlcjpwYXNz");
    assert!(!auth_basic.contains("dXNlcjpwYXNz"));
    let standalone_basic = redact_secrets("header Basic dXNlcjpwYXNzd29yZA==");
    assert!(!standalone_basic.contains("dXNlcjpwYXNzd29yZA=="));

    // All required secret patterns (text scanner)
    let sample = concat!(
        r#"{"password": "p1", "api_key": "k1", "apiKey": "k2", "token": "t1", "secret": "s1"} "#,
        "Cookie: sid=abc123; theme=dark\n",
        "Set-Cookie: session=xyz789; HttpOnly\n",
        "Authorization: bearer   multi-space-tok ",
        "url=https://alice:hunter2@db.example.com/app ",
        "sk_live_1111 sk_test_2222 glpat-3333 ",
        "refresh_token=rt4444 access_token=at5555 ",
        "ghp_6666 gho_7777 AIzaSy8888 ",
        "password: colon_pw1 api_key: colon_ak2 X-Api-Key: colon_xak3 ",
        "password = eq_space_pw4 AWS_SECRET_ACCESS_KEY=aws_sec_5555 ",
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
        "colon_pw1",
        "colon_ak2",
        "colon_xak3",
        "eq_space_pw4",
        "aws_sec_5555",
        "MIIEowIBAAKCAQEA",
    ] {
        assert!(
            !redacted.contains(leaked),
            "secret '{leaked}' leaked in redacted output: {redacted}"
        );
    }
    assert!(redacted.contains("https://[REDACTED]@db.example.com/app"));

    // JSON-aware redaction: sensitive keys (normalised), escaped sequences in string values,
    // and nested JSON strings
    let json_probes = [
        (
            r#"{"stdout":"env:\nsk-ant-api03-SECRETVAL"}"#,
            "sk-ant-api03-SECRETVAL",
        ),
        (r#"{"log":"prefix\nghp_GHSECRET999"}"#, "ghp_GHSECRET999"),
        (r#"{"log":"prefix\tAIzaSyNESTED888"}"#, "AIzaSyNESTED888"),
        (r#"{"log":"hdr\nBearer BEARER_ESC_777"}"#, "BEARER_ESC_777"),
        (r#"{"log":"env\npassword=PW_ESC_666"}"#, "PW_ESC_666"),
        (
            r#"{"log":"hdr\r\nCookie: sid=COOKIE_ESC_555"}"#,
            "COOKIE_ESC_555",
        ),
        (
            r#"{"inner":"{\"password\":\"NESTED_JSON_PW_444\",\"db_password\":\"NESTED_DB_333\"}"}"#,
            "NESTED_JSON_PW_444",
        ),
        (
            r#"{"X-Api-Key":"XAK_JSON_222","aws_secret_access_key":"AWS_JSON_111","custom_service_token":"CST_000"}"#,
            "XAK_JSON_222",
        ),
    ];
    for (probe, secret) in json_probes {
        let out = redact_secrets(probe);
        assert!(
            !out.contains(secret),
            "JSON probe leaked '{secret}' in: {out}"
        );
    }
    // Truncated / non-JSON raw text with escaped delimiters (`\n`, `\t`, `\"`)
    let raw_truncated_json = r#"{"stdout":"env:\nsk-ant-api03-TRUNC1\nghp_TRUNC2\tAIzaTRUNC3\nBearer TRUNC4\npassword=TRUNC5\r\nCookie: sid=TRUNC6","nested":"{\"password\":\"TRUNC7\"}"#;
    let raw_out = redact_secrets(raw_truncated_json);
    for secret in [
        "sk-ant-api03-TRUNC1",
        "ghp_TRUNC2",
        "AIzaTRUNC3",
        "TRUNC4",
        "TRUNC5",
        "sid=TRUNC6",
        "TRUNC7",
    ] {
        assert!(
            !raw_out.contains(secret),
            "truncated raw JSON probe leaked '{secret}' in: {raw_out}"
        );
    }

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

#[test]
fn case_19_b2_empty_or_stale_zcode_turn_summary_never_causes_silent_success() {
    let logs_429 = StubLogReader {
        entries: vec![AgentLogEntry {
            http_status: Some(429),
            message: "429 too many requests".to_string(),
            reset_at: Some("2027-01-01T10:10:00Z".to_string()),
            is_quota_exhausted: false,
        }],
    };

    // 1. Empty object `{}`
    // 2. JSON `null`
    // 3. `{"summary":""}` (or whitespace-only)
    for (idx, payload) in ["{}", "null", r#"{"summary":""}"#, r#"{"summary":"   "}"#]
        .iter()
        .enumerate()
    {
        let mut norm = make_normaliser("claude");
        let tid = format!("turn-b2-{idx}");
        norm.start_turn(&tid, format!("prompt-b2-{idx}"), 1_000);
        let zevt = norm.ingest_vendor_frame(
            &RawAcpFrame {
                method: "_zcode_turn_summary".to_string(),
                raw_payload: (*payload).to_string(),
                turn_id: Some(tid.clone()),
                tool_call_id: None,
                occurred_at: "2027-01-01T10:00:01Z".to_string(),
            },
            1_500,
        );
        assert_eq!(zevt.event_kind, AcpEventKind::TurnSummary);
        // Must NOT mark turn as delivered, so held 429 in AgentLogReader is promoted!
        let end = norm.handle_end_turn(&tid, None, "2027-01-01T10:00:02Z", &logs_429, 2_000);
        assert_eq!(
            end.event_kind,
            AcpEventKind::TurnFailure,
            "payload '{payload}' must not suppress 429 promotion"
        );
        assert_eq!(
            end.failure.as_ref().unwrap().category,
            FailureCategory::RateLimit
        );
    }

    // 4. Stale `_zcode_turn_summary` for turn-1 must NEVER mark empty turn-2 as delivered
    let mut norm = make_normaliser("claude");
    norm.start_turn("turn-1", "prompt-1", 1_000);
    norm.handle_end_turn(
        "turn-1",
        Some("Answer 1"),
        "2027-01-01T10:00:01Z",
        &NoopLogReader,
        1_500,
    );
    norm.start_turn("turn-2", "prompt-2", 2_000);
    // Late summary arrives with turn_id = turn-1 while active turn is turn-2
    norm.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_zcode_turn_summary".to_string(),
            raw_payload: r#"{"summary":"Late summary from turn 1"}"#.to_string(),
            turn_id: Some("turn-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:02Z".to_string(),
        },
        2_500,
    );
    let end2 = norm.handle_end_turn("turn-2", None, "2027-01-01T10:00:03Z", &logs_429, 3_000);
    assert_eq!(end2.event_kind, AcpEventKind::TurnFailure);
    assert_eq!(
        end2.failure.as_ref().unwrap().category,
        FailureCategory::RateLimit
    );
}

#[test]
fn case_20_b3_cancelled_or_steered_empty_turn_emits_zero_turn_failure() {
    let mut norm = make_normaliser("claude");
    norm.start_turn("turn-cancel", "prompt-cancel", 1_000);
    norm.mark_cancelled_or_steered();

    let logs = StubLogReader {
        entries: vec![AgentLogEntry {
            http_status: Some(429),
            message: "429 during cancel".to_string(),
            reset_at: None,
            is_quota_exhausted: false,
        }],
    };
    let end = norm.handle_end_turn("turn-cancel", None, "2027-01-01T10:00:05Z", &logs, 5_000);
    assert_ne!(
        end.event_kind,
        AcpEventKind::TurnFailure,
        "ADR 4.2.3a: cancelled/steered empty turn must never emit turn.failure"
    );
    assert_eq!(end.event_kind, AcpEventKind::TurnDiagnostic);
    assert!(end.failure.is_none());
    validate_acp_normalised_event(&end).unwrap();
}

#[test]
fn case_21_b4_prompts_closed_on_steering_and_jsonrpc_error() {
    // 1. Steering: t1 steered -> keepalives stop -> t2 starts -> exit only reports t2 (not t1)
    let mut norm = make_normaliser("codex");
    norm.start_turn("t1", "p1", 1_000);
    norm.mark_cancelled_or_steered();
    assert!(
        norm.poll_keepalive(40_000, "2027-01-01T10:00:40Z")
            .is_none(),
        "keepalives must stop immediately after steering"
    );
    norm.start_turn("t2", "p2", 41_000);
    let outcomes = norm.on_process_end(Some(1), None, Some("crash during t2"));
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].prompt_id, "p2");

    // 2. JSON-RPC error -> prompt closed -> keepalives stop -> exit emits zero outcomes
    let mut norm2 = make_normaliser("codex");
    norm2.start_turn("t-err", "p-err", 1_000);
    let err_evt = norm2.promote_jsonrpc_error(
        -32603,
        "Internal error",
        Some(&json!({"detail": "boom"})),
        Some("t-err".to_string()),
        "2027-01-01T10:00:02Z",
    );
    assert_eq!(err_evt.event_kind, AcpEventKind::TurnFailure);
    assert!(
        norm2
            .poll_keepalive(60_000, "2027-01-01T10:01:00Z")
            .is_none(),
        "keepalives must stop immediately after promote_jsonrpc_error"
    );
    let exit_outcomes = norm2.on_process_end(Some(1), None, Some("exited after error"));
    assert!(
        exit_outcomes.is_empty(),
        "already-closed prompt must not emit a second failure on process exit"
    );
}

#[test]
fn case_22_b6_provider_error_classification_probes() {
    // 1. Mid-stream 400: "streamGenerateContent" and "upstream" must NOT be suppressed as transient!
    let mut norm = make_normaliser("antigravity");
    norm.start_turn("turn-b6", "prompt-b6", 1_000);
    norm.mark_tool_call_finished("tool-1", 2_000);
    for terminal_400 in [
        "POST streamGenerateContent returned 400: input token count exceeds the maximum",
        "upstream 400 error: prompt is too long for model",
        "streamGenerateContent: API key not valid",
        "upstream error: permission denied for resource",
    ] {
        assert!(
            matches!(
                norm.handle_invalid_argument_400(terminal_400),
                InvalidArgumentAction::SurfaceFailure(_)
            ),
            "terminal 400 '{terminal_400}' must NOT be suppressed"
        );
    }
    // Specific transient mid-stream 400 poison pattern IS suppressed once
    assert_eq!(
        norm.handle_invalid_argument_400(
            "INVALID_ARGUMENT: malformed tool result in incomplete stream chunk"
        ),
        InvalidArgumentAction::SuppressPoisonAndContinue
    );

    // 2. Strict word-boundary for tpm/rpm: "httpmethod" and "httpmanager" must NOT match rate_limit
    for false_tpm in [
        "invalid httpmethod in request",
        "httpmanager connection reset",
    ] {
        let env = classify_http_failure(500, false, None, false_tpm, FailureStage::MidStream, true);
        assert_ne!(
            env.category,
            FailureCategory::RateLimit,
            "'{false_tpm}' must not match tpm rate_limit"
        );
    }
    // Genuine standalone TPM/RPM does match rate_limit (when status is not 400/401)
    let genuine_tpm = classify_http_failure(
        503,
        false,
        None,
        "exceeded 100000 tpm limit",
        FailureStage::MidStream,
        true,
    );
    assert_eq!(genuine_tpm.category, FailureCategory::RateLimit);

    // 3. Explicit quota flag takes precedence over "Rate limit reached" text
    let explicit_quota = classify_http_failure(
        429,
        true,
        Some("2027-01-08T00:00:00Z".to_string()),
        "Rate limit reached: weekly usage exhausted",
        FailureStage::MidStream,
        true,
    );
    assert_eq!(explicit_quota.category, FailureCategory::QuotaExhausted);
    assert!(!explicit_quota.retryable);

    // 4. HTTP 400 or 401 must NEVER be classified as rate_limit from text alone
    for status in [400u16, 401u16] {
        let env = classify_http_failure(
            status,
            false,
            None,
            "rate limit parameter invalid in request",
            FailureStage::PromptDispatch,
            false,
        );
        assert_eq!(
            env.category,
            FailureCategory::ProtocolError,
            "HTTP {status} must never become rate_limit from text"
        );
        assert!(!env.retryable);
    }

    // 5. Common quota wording classified as quota_exhausted
    for quota_msg in [
        "You exceeded your current quota, please check your plan and billing details.",
        "Rate limit reached: weekly usage exhausted",
        "insufficient_quota",
        "quota exhausted for this billing period",
    ] {
        let env = classify_http_failure(429, false, None, quota_msg, FailureStage::MidStream, true);
        assert_eq!(
            env.category,
            FailureCategory::QuotaExhausted,
            "'{quota_msg}' must classify as quota_exhausted"
        );
        assert!(!env.retryable);
    }
}

#[test]
fn case_23_b7_grok_xai_prompt_complete_and_recoverable_stdio_journal() {
    // ADR 4.2.6: Grok `_x.ai/session/prompt_complete` mapped from real upstream shape
    let mut grok = make_normaliser("grok");
    grok.start_turn("turn-grok-1", "prompt-grok-1", 1_000);
    let real_grok_limit = grok.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            raw_payload: r#"{"sessionId":"s1","stopReason":"rate_limit","agentResult":"You've hit your usage limit. Resets at 2027-01-01T12:00:00Z."}"#.to_string(),
            turn_id: Some("turn-grok-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:05Z".to_string(),
        },
        5_000,
    );
    assert_eq!(real_grok_limit.event_kind, AcpEventKind::TurnLimit);
    assert!(real_grok_limit.telemetry.is_none());
    let limit_payload: serde_json::Value =
        serde_json::from_str(real_grok_limit.payload.as_deref().unwrap()).unwrap();
    assert_eq!(
        limit_payload.get("resetAt").and_then(|v| v.as_str()),
        Some("2027-01-01T12:00:00Z")
    );
    validate_acp_normalised_event(&real_grok_limit).unwrap();

    // Negative: `{"limit":null,"usage":{...}}` must classify as ModelUsage, NOT TurnLimit
    let null_limit = grok.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            raw_payload: r#"{"limit":null,"usage":{"inputTokens":1200,"outputTokens":300}}"#
                .to_string(),
            turn_id: Some("turn-grok-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:05Z".to_string(),
        },
        5_500,
    );
    assert_eq!(null_limit.event_kind, AcpEventKind::ModelUsage);
    validate_acp_normalised_event(&null_limit).unwrap();

    // Negative: `{"remaining":500,"stopReason":"end_turn"}` must classify as TurnSummary, NOT TurnLimit
    let remaining_ok = grok.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            raw_payload: r#"{"remaining":500,"stopReason":"end_turn"}"#.to_string(),
            turn_id: Some("turn-grok-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:05Z".to_string(),
        },
        5_700,
    );
    assert_eq!(remaining_ok.event_kind, AcpEventKind::TurnSummary);
    validate_acp_normalised_event(&remaining_ok).unwrap();

    // Existing exhausted limit shape still maps to TurnLimit
    let limit_evt = grok.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            raw_payload: r#"{"limit":{"remaining":0,"resetAt":"2027-01-01T12:00:00Z"},"usage":{"inputTokens":1200,"outputTokens":300}}"#.to_string(),
            turn_id: Some("turn-grok-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:05Z".to_string(),
        },
        5_800,
    );
    assert_eq!(limit_evt.event_kind, AcpEventKind::TurnLimit);
    assert!(limit_evt.telemetry.is_none());
    validate_acp_normalised_event(&limit_evt).unwrap();

    let usage_evt = grok.ingest_vendor_frame(
        &RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            raw_payload: r#"{"usage":{"inputTokens":400,"outputTokens":100}}"#.to_string(),
            turn_id: Some("turn-grok-1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:06Z".to_string(),
        },
        6_000,
    );
    assert_eq!(usage_evt.event_kind, AcpEventKind::ModelUsage);
    validate_acp_normalised_event(&usage_evt).unwrap();

    // ADR 4.2.9: RecoverableStdioJournal 6 guarantees
    let mut journal = RecoverableStdioJournal::new(
        "boot-001",
        JournalConfig {
            max_records: 3,
            max_bytes: 64,
            max_committed_prompts: 3,
        },
    );

    // 1. Monotonic sequence numbers + append
    let r1 = journal.append("frame-1").unwrap();
    let r2 = journal.append("frame-2").unwrap();
    assert_eq!(r1.seq, 1);
    assert_eq!(r2.seq, 2);
    assert!(r1.verify_checksum());

    // 2. boot_id fencing
    let stale = JournalRecord::new("boot-old", 3, "stale-frame");
    assert_eq!(
        journal.ingest_record(stale),
        Err(JournalError::StaleBootId {
            expected: "boot-001".to_string(),
            found: "boot-old".to_string(),
        })
    );

    // 3. Per-record integrity checksum corruption rejection
    let mut corrupted = JournalRecord::new("boot-001", 3, "frame-3");
    corrupted.checksum ^= 0x1;
    assert!(matches!(
        journal.ingest_record(corrupted),
        Err(JournalError::ChecksumMismatch { seq: 3, .. })
    ));

    // 4. Sequence-gap detection (ingest & replay)
    let gapped = JournalRecord::new("boot-001", 5, "frame-5");
    assert_eq!(
        journal.ingest_record(gapped),
        Err(JournalError::SequenceGap {
            expected: 3,
            found: 5,
        })
    );

    // 5. Bounded retention (max_records = 3 evicts seq 1 when seq 3 & 4 arrive)
    journal
        .ingest_record(JournalRecord::new("boot-001", 3, "frame-3"))
        .unwrap();
    journal
        .ingest_record(JournalRecord::new("boot-001", 4, "frame-4"))
        .unwrap();
    assert_eq!(journal.retained_len(), 3);
    assert_eq!(
        journal.replay_since(0),
        Err(JournalError::SequenceGap {
            expected: 1,
            found: 2,
        })
    );
    let replayed = journal.replay_since(2).unwrap();
    assert_eq!(replayed.len(), 2);
    assert_eq!(replayed[0].seq, 3);
    assert_eq!(replayed[1].seq, 4);

    // 6. Acknowledged input cursor tracking (`ack_seq`)
    assert_eq!(journal.acknowledge_input(2).unwrap(), 2);
    assert_eq!(journal.ack_seq(), 2);
    assert_eq!(
        journal.acknowledge_input(1),
        Err(JournalError::AckRegression {
            current: 2,
            attempted: 1,
        })
    );
    assert_eq!(
        journal.acknowledge_input(99),
        Err(JournalError::AckOutOfRange {
            latest: 4,
            attempted: 99,
        })
    );

    // 7. Explicit `no_prompt_replay` guard + bounded FIFO eviction (NB 5)
    journal.guard_no_prompt_replay("prompt-abc").unwrap();
    assert!(journal.is_prompt_committed("prompt-abc"));
    assert_eq!(
        journal.guard_no_prompt_replay("prompt-abc"),
        Err(JournalError::PromptReplayForbidden {
            prompt_id: "prompt-abc".to_string(),
        })
    );
    journal.guard_no_prompt_replay("prompt-2").unwrap();
    journal.guard_no_prompt_replay("prompt-3").unwrap();
    journal.guard_no_prompt_replay("prompt-4").unwrap();
    assert!(
        !journal.is_prompt_committed("prompt-abc"),
        "oldest committed prompt must be evicted when max_committed_prompts=3 is exceeded"
    );
    assert!(journal.is_prompt_committed("prompt-4"));
}

#[test]
fn case_24_non_blocking_stderr_tail_tool_fence_respawn_signal_and_summary_redaction() {
    // NB #5: Stderr tail buffer preserves LAST 64 bytes (e.g. final SQLITE_BUSY after noisy output)
    let mut reader = StdioFrameReader::new(256, 64);
    let noise = "verbose debug line\n".repeat(20);
    reader.push_stderr(noise.as_bytes());
    reader.push_stderr(b"fatal: SQLITE_BUSY database is locked\n");
    let drain = reader.finish_eof();
    assert!(drain.stderr_truncated);
    let tail = drain.bounded_stderr.expect("tail stderr present");
    assert!(
        tail.contains("SQLITE_BUSY"),
        "stderr tail must retain final SQLITE_BUSY marker, got: {tail}"
    );
    let classified =
        classify_process_exit_with_acceptance(Some(1), None, Some(&tail), false, false);
    assert_eq!(classified.category, FailureCategory::SqliteBusy);
    // NB #3: turn_accepted propagated accurately (false here)
    assert!(!classified.turn_accepted);

    // NB #4: Huge 20,000-char raw signal with secret still produces validator-valid envelope
    let huge_signal = format!("SIG_sk-ant-api03-LEAK_{}", "X".repeat(20_000));
    let sig_env =
        classify_process_exit_with_acceptance(Some(1), Some(&huge_signal), None, false, false);
    assert!(!sig_env.reason.contains("sk-ant-api03-LEAK"));
    assert!(!sig_env.turn_accepted);
    validate_failure_envelope(&sig_env).expect("huge signal failure must validate");

    // NB #6: Tool fence cleared on reset_for_respawn so reused call_1 works after respawn
    let mut norm = make_normaliser("codex");
    norm.start_turn("t1", "p1", 1_000);
    norm.mark_tool_call_finished("call_1", 2_000);
    assert!(
        norm.ingest_tool_update("call_1", "late", "2027-01-01T10:00:02Z", 2_500)
            .is_none()
    );
    norm.reset_for_respawn();
    norm.start_turn("t2", "p2", 3_000);
    let after_respawn = norm
        .ingest_tool_update("call_1", "fresh output", "2027-01-01T10:00:03Z", 3_500)
        .expect("reused call_1 must be accepted after reset_for_respawn");
    assert_eq!(after_respawn.event_kind, AcpEventKind::ToolTrace);

    // NB #7: End-turn summaries redact secrets consistently
    let summary = norm.handle_end_turn(
        "t2",
        Some("Done. Used token sk-ant-api03-SUMMARYSECRET"),
        "2027-01-01T10:00:04Z",
        &NoopLogReader,
        4_000,
    );
    assert_eq!(summary.event_kind, AcpEventKind::TurnSummary);
    assert!(
        !summary
            .payload
            .as_deref()
            .unwrap()
            .contains("sk-ant-api03-SUMMARYSECRET"),
        "end_turn summary must redact secrets"
    );
    validate_acp_normalised_event(&summary).unwrap();
}

#[test]
fn case_25_r3_blocking_findings_1_to_3_redaction_regressions() {
    // Finding 1a: JSON redaction fails closed at MAX_JSON_REDACT_DEPTH (32)
    let mut deep = r#"{"password":"DEEP_SECRET","log":"Bearer DEEP_BEARER"}"#.to_string();
    for _ in 0..34 {
        deep = format!("[{deep}]");
    }
    let deep_redacted = redact_secrets(&deep);
    assert!(
        !deep_redacted.contains("DEEP_SECRET"),
        "deep JSON password leaked: {deep_redacted}"
    );
    assert!(
        !deep_redacted.contains("DEEP_BEARER"),
        "deep JSON bearer leaked: {deep_redacted}"
    );
    assert!(deep_redacted.contains("[REDACTED]"));

    // Finding 1b: Secret-bearing JSON object keys must be redacted
    let obj_keys =
        redact_secrets(r#"{"sk-ant-api03-KEYSECRET":true,"Authorization: Bearer HDRKEY":1}"#);
    assert!(
        !obj_keys.contains("KEYSECRET"),
        "object key secret leaked: {obj_keys}"
    );
    assert!(
        !obj_keys.contains("HDRKEY"),
        "object key bearer leaked: {obj_keys}"
    );

    // Finding 2: Key/value scanner consumes auth scheme + credential
    for (input, secret) in [
        ("access_token: Bearer ACT_SECRET_1", "ACT_SECRET_1"),
        ("X-Auth-Token: Bearer XAUTH_SECRET_2", "XAUTH_SECRET_2"),
        (r#"{"log":"token = Bearer LOG_SECRET_3"}"#, "LOG_SECRET_3"),
        ("Authorization: ApiKey APIKEY_SECRET_4", "APIKEY_SECRET_4"),
    ] {
        let out = redact_secrets(input);
        assert!(
            !out.contains(secret),
            "auth scheme credential '{secret}' leaked in: {out}"
        );
    }

    // Finding 3: Escaped-quote values and Python dict form
    let escaped_probes = [
        (r#"PASSWORD=\"ESC_PW_1\""#, "ESC_PW_1"),
        (r#"INFO {"cmd":"api_key=\"ESC_AK_2\" run"}"#, "ESC_AK_2"),
        ("{'password': 'PY_DICT_PW_3'}", "PY_DICT_PW_3"),
    ];
    for (input, secret) in escaped_probes {
        let out = redact_secrets(input);
        assert!(
            !out.contains(secret),
            "escaped/python-dict secret '{secret}' leaked in: {out}"
        );
    }

    // Finding 3b: >80 KiB payload with escaped quotes
    let padding = "x".repeat(82_000);
    let huge_escaped = format!(r#"INFO {{"pad":"{padding}","cmd":"api_key=\"HUGE_ESC_4\" run"}}"#);
    let huge_out = redact_secrets(&huge_escaped);
    assert!(
        !huge_out.contains("HUGE_ESC_4"),
        "escaped secret in >80 KiB payload leaked"
    );
}

#[test]
fn case_26_r3_blocking_finding_4_stderr_tail_truncation_redacts_straddling_secrets() {
    use foundry_acp_normaliser::MAX_BOUNDED_STDERR_CHARS;

    // 1. PEM private key straddling the default 64 KiB truncation boundary
    let mut reader = StdioFrameReader::with_defaults();
    let prefix = "noise line before pem\n".repeat(3_000); // ~66,000 bytes
    let pem_body = "MIIEowIBAAKCAQEA0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n";
    let pem = format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{pem_body}-----END RSA PRIVATE KEY-----\nfinal error line\n"
    );
    let prefix_len = MAX_BOUNDED_STDERR_CHARS.saturating_sub(pem.len() - 10);
    let padded_prefix = if prefix.len() >= prefix_len {
        prefix[..prefix_len].to_string()
    } else {
        "a\n".repeat(prefix_len / 2 + 1)
    };
    reader.push_stderr(padded_prefix.as_bytes());
    reader.push_stderr(pem.as_bytes());
    let drain = reader.finish_eof();
    assert!(drain.stderr_truncated);
    let tail = drain.bounded_stderr.expect("tail stderr present");
    assert!(
        !tail.contains("MIIEowIBAAKCAQEA"),
        "truncated PEM body leaked in stderr tail: {tail}"
    );
    assert!(tail.contains("final error line"));

    // 2. sk-ant-... token straddling the default 64 KiB truncation boundary
    let mut reader2 = StdioFrameReader::with_defaults();
    let lead = "x".repeat(MAX_BOUNDED_STDERR_CHARS - 20);
    let token_line = format!(
        "\ntoken=sk-ant-api03-STRADDLE_SECRET_999\n{}\n",
        "y\n".repeat(32_760)
    );
    reader2.push_stderr(lead.as_bytes());
    reader2.push_stderr(token_line.as_bytes());
    let drain2 = reader2.finish_eof();
    assert!(drain2.stderr_truncated);
    let tail2 = drain2.bounded_stderr.expect("tail stderr present");
    assert!(
        !tail2.contains("STRADDLE_SECRET_999"),
        "truncated sk-ant token leaked in stderr tail"
    );
}

#[test]
fn case_27_r3_blocking_findings_5_and_7_per_turn_cancel_and_prompt_closure() {
    let logs_429 = StubLogReader {
        entries: vec![AgentLogEntry {
            http_status: Some(429),
            message: "429 too many requests".to_string(),
            reset_at: None,
            is_quota_exhausted: false,
        }],
    };

    // Finding 5a: Normal steer order: start(t1) + streamed output -> cancel t1 -> start(t2)
    // -> late empty end_turn(t1) MUST NOT emit turn.failure for t1.
    let mut norm = make_normaliser("claude");
    norm.start_turn("t1", "p1", 1_000);
    norm.record_assistant_output(12, 1_500);
    norm.mark_cancelled_or_steered();
    norm.start_turn("t2", "p2", 2_000);
    let late_t1 = norm.handle_end_turn("t1", None, "2027-01-01T10:00:02Z", &logs_429, 2_500);
    assert_eq!(late_t1.event_kind, AcpEventKind::TurnDiagnostic);
    assert!(late_t1.failure.is_none());
    validate_acp_normalised_event(&late_t1).unwrap();

    // Finding 5b: Reverse order: t1 fails with logged 429, t2 is cancelled
    // -> t1 MUST still emit turn.failure (must NOT be hidden by t2's cancel).
    let mut rev = make_normaliser("claude");
    rev.start_turn("t1", "p1", 1_000);
    rev.start_turn("t2", "p2", 2_000);
    rev.mark_cancelled_or_steered();
    let t1_end = rev.handle_end_turn("t1", None, "2027-01-01T10:00:03Z", &logs_429, 3_000);
    assert_eq!(t1_end.event_kind, AcpEventKind::TurnFailure);
    assert_eq!(
        t1_end.failure.as_ref().unwrap().category,
        FailureCategory::RateLimit
    );
    validate_acp_normalised_event(&t1_end).unwrap();

    // Finding 5c: JSON-RPC -32800 on a cancelled turn emits TurnDiagnostic, not TurnFailure
    let mut rpc = make_normaliser("codex");
    rpc.start_turn("tc", "pc", 1_000);
    rpc.mark_cancelled_or_steered();
    let cancelled_rpc = rpc.promote_jsonrpc_error(
        -32800,
        "Request cancelled",
        None,
        Some("tc".to_string()),
        "2027-01-01T10:00:04Z",
    );
    assert_eq!(cancelled_rpc.event_kind, AcpEventKind::TurnDiagnostic);
    assert!(cancelled_rpc.failure.is_none());
    validate_acp_normalised_event(&cancelled_rpc).unwrap();

    // Finding 7a: handle_invalid_argument_400 returning SurfaceFailure closes prompt
    let mut p400 = make_normaliser("antigravity");
    p400.start_turn("t400", "p400", 1_000);
    assert!(matches!(
        p400.handle_invalid_argument_400("INVALID_ARGUMENT: malformed request"),
        InvalidArgumentAction::SurfaceFailure(_)
    ));
    assert!(
        p400.poll_keepalive(60_000, "2027-01-01T10:01:00Z")
            .is_none()
    );
    assert!(p400.on_process_end(Some(1), None, None).is_empty());

    // Finding 7b: record_late_transport_failure before delivery closes prompt
    let mut late = make_normaliser("codex");
    late.start_turn("tlate", "plate", 1_000);
    let late_evt = late.record_late_transport_failure("broken pipe", "2027-01-01T10:00:02Z");
    assert_eq!(late_evt.event_kind, AcpEventKind::TurnFailure);
    assert_eq!(
        late_evt.failure.as_ref().unwrap().stage,
        FailureStage::MidStream
    );
    assert!(
        late.poll_keepalive(60_000, "2027-01-01T10:01:00Z")
            .is_none()
    );
    assert!(late.on_process_end(Some(1), None, None).is_empty());
}

#[test]
fn case_28_r3_non_blocking_findings_1_to_4_regressions() {
    // NB 1: Per-minute / retry-in wording wins over "exceeded your current quota"
    let rpm_quota = classify_http_failure(
        429,
        false,
        None,
        "You exceeded your current quota ... 15 requests per minute. Please retry in 23s.",
        FailureStage::MidStream,
        true,
    );
    assert_eq!(rpm_quota.category, FailureCategory::RateLimit);
    assert!(rpm_quota.retryable);

    // NB 2: JSON-RPC "429 Too Many Requests" without httpStatus classifies as retryable rate_limit
    let mut norm = make_normaliser("codex");
    let rpc_429 = norm.promote_jsonrpc_error(
        -32603,
        "429 Too Many Requests",
        None,
        Some("t-429".to_string()),
        "2027-01-01T10:00:00Z",
    );
    let fail_429 = rpc_429.failure.as_ref().unwrap();
    assert_eq!(fail_429.category, FailureCategory::RateLimit);
    assert!(fail_429.retryable);
    assert_eq!(fail_429.http_status, Some(429));

    // NB 3: Clean JSON preserves formatting/key order/large int, and numeric maxToken is NOT redacted
    let clean_json = "{\n  \"z\": 9007199254740993,\n  \"maxToken\": 4096,\n  \"a\": \"ok\"\n}";
    assert_eq!(redact_secrets(clean_json), clean_json);

    // NB 4: secret_key, passphrase, xai- tokens, >64 char values, and ASIA Pacific false positive
    let nb4 = redact_secrets(
        "secret_key=SK_VAL_1 passphrase=PP_VAL_2 xai-XAI_VAL_3 region=ASIA Pacific key=AKIAIOSFODNN7EXAMPLE",
    );
    assert!(!nb4.contains("SK_VAL_1"));
    assert!(!nb4.contains("PP_VAL_2"));
    assert!(!nb4.contains("XAI_VAL_3"));
    assert!(!nb4.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(
        nb4.contains("ASIA Pacific"),
        "ASIA Pacific must not be falsely redacted: {nb4}"
    );

    let long_key = format!("custom_{}_secret_key", "a".repeat(80));
    let long_input = format!("{long_key}=LONG_KEY_SECRET_4");
    assert!(!redact_secrets(&long_input).contains("LONG_KEY_SECRET_4"));
}

#[test]
fn r4_blocking_1_xai_reset_at_validates_rfc3339_and_never_leaks() {
    let mut norm = make_normaliser("grok");

    for (raw, forbidden) in [
        (
            r#"{"stopReason":"rate_limit","agentResult":"Resets at sk-ant-api03-SECRET_VALUE_1 now"}"#,
            "sk-ant-api03-SECRET_VALUE_1",
        ),
        (
            r#"{"stopReason":"rate_limit","agentResult":"Resets at password=SECRET_VALUE_2 now"}"#,
            "SECRET_VALUE_2",
        ),
        (
            r#"{"stopReason":"rate_limit","agentResult":"Resets at https://user:SECRET_VALUE_3@host.example/x now"}"#,
            "SECRET_VALUE_3",
        ),
        (
            r#"{"stopReason":"rate_limit","agentResult":"Resets at 12:00 PM UTC"}"#,
            "resetAt",
        ),
    ] {
        let frame = RawAcpFrame {
            method: "_x.ai/session/prompt_complete".to_string(),
            turn_id: Some("t-r4-b1".to_string()),
            tool_call_id: None,
            occurred_at: "2027-01-01T10:00:00Z".to_string(),
            raw_payload: raw.to_string(),
        };
        let ev = norm.ingest_vendor_frame(&frame, 1);
        assert_eq!(ev.event_kind, AcpEventKind::TurnLimit);
        let payload = ev.payload.as_deref().unwrap_or("");
        assert!(
            !payload.contains(forbidden),
            "must not contain {forbidden} in payload: {payload}"
        );
        let parsed: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert!(
            parsed.get("resetAt").is_none(),
            "non-RFC3339 resetAt must be omitted: {payload}"
        );
    }

    // Valid RFC 3339 timestamp must still be extracted and emitted.
    let valid_frame = RawAcpFrame {
        method: "_x.ai/session/prompt_complete".to_string(),
        turn_id: Some("t-r4-b1-ok".to_string()),
        tool_call_id: None,
        occurred_at: "2027-01-01T10:00:00Z".to_string(),
        raw_payload:
            r#"{"stopReason":"rate_limit","agentResult":"Resets at 2027-01-01T12:00:00Z."}"#
                .to_string(),
    };
    let ev_ok = norm.ingest_vendor_frame(&valid_frame, 2);
    assert_eq!(ev_ok.event_kind, AcpEventKind::TurnLimit);
    let parsed_ok: serde_json::Value =
        serde_json::from_str(ev_ok.payload.as_deref().unwrap()).unwrap();
    assert_eq!(
        parsed_ok.get("resetAt").and_then(|v| v.as_str()),
        Some("2027-01-01T12:00:00Z")
    );
}

#[test]
fn r4_blocking_2_duplicate_json_keys_never_leak() {
    let top_dup = r#"{"msg":"sk-ant-api03-DUP_SECRET_TOP","msg":"ok"}"#;
    let out_top = redact_secrets(top_dup);
    assert!(
        !out_top.contains("sk-ant-api03-DUP_SECRET_TOP"),
        "top-level duplicate key leaked: {out_top}"
    );
    assert!(out_top.contains(r#""msg":"ok""#), "unexpected: {out_top}");

    let nested_dup = r#"{"a":{"k":"sk-ant-api03-DUP_SECRET_NESTED","k":"ok"}}"#;
    let out_nested = redact_secrets(nested_dup);
    assert!(
        !out_nested.contains("sk-ant-api03-DUP_SECRET_NESTED"),
        "nested duplicate key leaked: {out_nested}"
    );
    assert!(
        out_nested.contains(r#""k":"ok""#),
        "unexpected: {out_nested}"
    );

    // Stringified nested JSON with duplicate keys must also not leak.
    let stringified_dup = r#"{"inner":"{\"k\":\"sk-ant-api03-DUP_STR_SECRET\",\"k\":\"ok\"}"}"#;
    let out_str = redact_secrets(stringified_dup);
    assert!(
        !out_str.contains("sk-ant-api03-DUP_STR_SECRET"),
        "stringified nested duplicate key leaked: {out_str}"
    );
}

#[test]
fn r4_blocking_3_authorization_params_and_quoted_credentials() {
    let cases = [
        (
            r#"Authorization: OAuth oauth_token="SECRET_OAUTH_1""#,
            "SECRET_OAUTH_1",
        ),
        (
            r#"Authorization: ApiKey api_key="SECRET_APIKEY_2""#,
            "SECRET_APIKEY_2",
        ),
        (
            r#"Authorization: Bearer "SECRET_BEARER_3""#,
            "SECRET_BEARER_3",
        ),
        (r#"token=Bearer 'SECRET_BEARER_4'"#, "SECRET_BEARER_4"),
        (r#"Token token="SECRET_TOKEN_5""#, "SECRET_TOKEN_5"),
        (
            r#"Authorization: Token token="SECRET_TOKEN_6""#,
            "SECRET_TOKEN_6",
        ),
        (
            r#"Authorization: Digest username="u", response="SECRET_DIGEST_7""#,
            "SECRET_DIGEST_7",
        ),
    ];
    for (input, secret) in cases {
        let out = redact_secrets(input);
        assert!(
            !out.contains(secret),
            "secret {secret} leaked from {input:?} -> {out:?}"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] for {input:?} -> {out:?}"
        );
        assert!(
            !out.contains(r#"[REDACTED]""#),
            "unexpected trailing quote fragment for {input:?} -> {out:?}"
        );
    }
}

#[test]
fn r4_blocking_4_stderr_truncation_classifies_before_drop_and_never_leaks_partial_line() {
    // >64 KiB single line ending in SQLITE_BUSY: database is locked\n
    let pad = "x".repeat(70 * 1024);
    let busy_line = format!("{pad} SQLITE_BUSY: database is locked\n");
    let busy_env = classify_process_exit(Some(1), None, Some(&busy_line), false);
    assert_eq!(
        busy_env.category,
        FailureCategory::SqliteBusy,
        "must classify SQLITE_BUSY even when single line exceeds 64 KiB"
    );

    // >64 KiB single-line JSON log cut inside a "password" value (with and without trailing \n)
    let json_pad = "a".repeat(70 * 1024);
    let json_no_nl = format!(r#"{{"pad":"{json_pad}","password":"super-secret-value"}}"#);
    let json_with_nl = format!("{json_no_nl}\n");
    for input in [&json_no_nl, &json_with_nl] {
        let mut reader = StdioFrameReader::new(4096, 65_536);
        reader.push_stderr(input.as_bytes());
        let drain = reader.finish_eof();
        assert!(drain.stderr_truncated);
        let tail = drain.bounded_stderr.unwrap_or_default();
        assert!(
            !tail.contains("super-secret-value"),
            "severed stderr tail leaked secret: {tail}"
        );
        assert!(
            tail.is_empty(),
            "single oversized line with no earlier newline must be dropped entirely, got {tail:?}"
        );
    }
}

#[test]
fn r4_nb1_and_nb2_quota_with_short_window_and_contextual_429() {
    // NB1: Both "check your plan and billing details" AND "15 requests per minute. Please retry in 23s"
    // must classify as retryable rate_limit, not non-retryable quota_exhausted.
    let mixed = "You exceeded your current quota, please check your plan and billing details. Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 15 requests per minute. Please retry in 23s.";
    let mixed_env = classify_http_failure(429, false, None, mixed, FailureStage::MidStream, true);
    assert_eq!(mixed_env.category, FailureCategory::RateLimit);
    assert!(mixed_env.retryable);

    // NB2: Standalone 429 in file:line:col must NOT trigger rate_limit or http_status 429.
    let mut norm = make_normaliser("claude");
    let panic_ev = norm.promote_jsonrpc_error(
        -32000,
        "panic at src/main.rs:429:12",
        None,
        Some("t-nb2".to_string()),
        "2027-01-01T10:00:00Z",
    );
    let panic_fail = panic_ev.failure.as_ref().unwrap();
    assert_eq!(panic_fail.category, FailureCategory::ProtocolError);
    assert_eq!(panic_fail.http_status, None);
    assert!(!panic_fail.retryable);
}

#[test]
fn r5_blocking_1_chunked_stderr_never_leaks_severed_secret_tail() {
    let chunk_size = 4096usize;

    for offset in [0usize, 13, 255, 1024, 3000] {
        // Case A: `"password":"super-secret-value-XYZ"}` crossing the 64 KiB boundary
        let pad_len = 65_536 - 16 + offset;
        let pad = "a".repeat(pad_len);
        let payload = format!(r#"{{"pad":"{pad}","password":"super-secret-value-XYZ"}}"#);
        let payload_with_nl = format!("{payload}\nnext-safe-line\n");
        let mut reader = StdioFrameReader::new(4096, 65_536);
        for chunk in payload_with_nl.as_bytes().chunks(chunk_size) {
            reader.push_stderr(chunk);
        }
        let drain = reader.finish_eof();
        assert!(drain.stderr_truncated);
        let tail = drain.bounded_stderr.unwrap_or_default();
        assert!(
            !tail.contains("super-secret-value-XYZ")
                && !tail.contains("ret-value-XYZ")
                && !tail.contains("XYZ"),
            "offset={offset}: chunked stderr leaked password tail: {tail:?}"
        );
        assert_eq!(tail.trim(), "next-safe-line");

        // Case B: JSON-escaped PEM key crossing the 64 KiB boundary
        let pem_pad = "b".repeat(pad_len);
        let pem_payload = format!(
            "{{\"pad\":\"{pem_pad}\",\"key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0SECRET\\n-----END PRIVATE KEY-----\"}}\n"
        );
        let mut pem_reader = StdioFrameReader::new(4096, 65_536);
        for chunk in pem_payload.as_bytes().chunks(chunk_size) {
            pem_reader.push_stderr(chunk);
        }
        let pem_drain = pem_reader.finish_eof();
        assert!(pem_drain.stderr_truncated);
        let pem_tail = pem_drain.bounded_stderr.unwrap_or_default();
        assert!(
            !pem_tail.contains("MIIEvgIBADANBgkqhkiG9w0SECRET")
                && !pem_tail.contains("SECRET")
                && !pem_tail.contains("PRIVATE KEY"),
            "offset={offset}: chunked stderr leaked PEM tail: {pem_tail:?}"
        );
    }

    // Exact split example: oversized line without \n followed by remainder chunk
    let mut reader = StdioFrameReader::new(4096, 65_536);
    let first = format!(r#"{{"pad":"{}","password":"super-sec"#, "x".repeat(65_536));
    reader.push_stderr(first.as_bytes());
    reader.push_stderr(b"ret-value-XYZ\"}\n");
    let drain = reader.finish_eof();
    assert!(drain.stderr_truncated);
    assert!(
        drain.bounded_stderr.as_deref().unwrap_or("").is_empty(),
        "severed tail must not leak: {:?}",
        drain.bounded_stderr
    );
}

#[test]
fn r5_blocking_2_authorization_escaped_quotes_spaces_and_semicolons() {
    let cases = [
        (
            "prefix\n{\"msg\":\"Authorization: OAuth oauth_token=\\\"SEKRET99\\\"\"}\nsuffix",
            "SEKRET99",
        ),
        (
            r#"Authorization: Digest username = "u", response = "DIGEST_SPACE_X""#,
            "DIGEST_SPACE_X",
        ),
        (
            r#"Authorization: OAuth oauth_token = "OAUTH_SPACE_X""#,
            "OAUTH_SPACE_X",
        ),
        (
            r#"Authorization: Custom a="u"; sig="CUSTOM_SEMI_X""#,
            "CUSTOM_SEMI_X",
        ),
        (
            "{\"msg\":\"Authorization: ApiKey api_key=\\\"APIKEY_ESC_99\\\"\"}",
            "APIKEY_ESC_99",
        ),
        (
            "{\"msg\":\"Authorization: Token token=\\\"TOKEN_ESC_99\\\"\"}",
            "TOKEN_ESC_99",
        ),
    ];
    for (input, secret) in cases {
        let out = redact_secrets(input);
        assert!(
            !out.contains(secret),
            "secret {secret} leaked from {input:?} -> {out:?}"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] for {input:?} -> {out:?}"
        );
    }
}

#[test]
fn r5_blocking_3_contextual_429_forms_and_file_line_rejection() {
    let mut norm = make_normaliser("claude");
    let retryable_cases = [
        "HTTP 429",
        "HTTP/1.1 429",
        "HTTP/2 429",
        "HTTP/2.0 429",
        "Error: 429",
        "error 429",
        "status 429",
        "status: 429",
        r#"{"status":429}"#,
        r#"{"error":{"code":429,"message":"slow down"}}"#,
        "Request failed with 429",
        "upstream failed (429)",
        "429 Too Many Requests",
    ];
    for (idx, msg) in retryable_cases.iter().enumerate() {
        let ev = norm.promote_jsonrpc_error(
            -32000,
            msg,
            None,
            Some(format!("t-r5-b3-{idx}")),
            "2027-01-01T10:00:00Z",
        );
        let fail = ev.failure.as_ref().unwrap();
        assert_eq!(
            fail.category,
            FailureCategory::RateLimit,
            "expected RateLimit for {msg:?}, got {:?}",
            fail.category
        );
        assert!(fail.retryable, "expected retryable for {msg:?}");
        assert_eq!(fail.http_status, Some(429), "expected 429 for {msg:?}");
    }

    // file:line:col must still be rejected
    let panic_ev = norm.promote_jsonrpc_error(
        -32000,
        "panic at src/main.rs:429:12",
        None,
        Some("t-r5-b3-panic".to_string()),
        "2027-01-01T10:00:00Z",
    );
    let panic_fail = panic_ev.failure.as_ref().unwrap();
    assert_eq!(panic_fail.category, FailureCategory::ProtocolError);
    assert_eq!(panic_fail.http_status, None);
    assert!(!panic_fail.retryable);
}

#[test]
fn r5_blocking_4_hard_quota_not_overridden_by_short_window_or_long_retry() {
    let hard_quota_cases = [
        "Monthly quota exhausted. Please retry in 12 days.",
        "Daily quota exceeded. Try again in 14 hours.",
        "insufficient_quota: out of credits. Limit 500 requests per minute.",
    ];
    for msg in hard_quota_cases {
        let env = classify_http_failure(429, false, None, msg, FailureStage::MidStream, true);
        assert_eq!(
            env.category,
            FailureCategory::QuotaExhausted,
            "expected QuotaExhausted for {msg:?}, got {:?}",
            env.category
        );
        assert!(
            !env.retryable,
            "hard quota must not be retryable for {msg:?}"
        );
    }

    // Generic Gemini boilerplate + short-window retry MUST still be retryable RateLimit.
    let gemini = "You exceeded your current quota, please check your plan and billing details. Limit: 15 requests per minute. Please retry in 23s.";
    let gemini_env = classify_http_failure(429, false, None, gemini, FailureStage::MidStream, true);
    assert_eq!(gemini_env.category, FailureCategory::RateLimit);
    assert!(gemini_env.retryable);
}

#[test]
fn r5_n1_and_n2_eof_drain_classification_and_split_markers() {
    use foundry_acp_normaliser::classify_process_exit_from_eof_drain;

    // Split SQLITE_BUSY marker across chunk boundaries inside an oversized line
    let mut busy_reader = StdioFrameReader::new(4096, 65_536);
    busy_reader.push_stderr("x".repeat(70 * 1024).as_bytes());
    busy_reader.push_stderr(b" SQLITE_");
    busy_reader.push_stderr(b"BUSY: database is lo");
    busy_reader.push_stderr(b"cked\n");
    let busy_drain = busy_reader.finish_eof();
    assert!(busy_drain.stderr_truncated);
    assert!(busy_drain.saw_sqlite_busy_marker);
    assert!(
        busy_drain
            .bounded_stderr
            .as_deref()
            .unwrap_or("")
            .is_empty(),
        "oversized line must be dropped from bounded_stderr"
    );
    let busy_env = classify_process_exit_from_eof_drain(Some(1), None, &busy_drain, false, false);
    assert_eq!(busy_env.category, FailureCategory::SqliteBusy);
    assert!(busy_env.retryable);

    // Split OOM marker across chunk boundaries inside an oversized line
    let mut oom_reader = StdioFrameReader::new(4096, 65_536);
    oom_reader.push_stderr("y".repeat(70 * 1024).as_bytes());
    oom_reader.push_stderr(b" process OOM");
    oom_reader.push_stderr(b"Killed by cgroup\n");
    let oom_drain = oom_reader.finish_eof();
    assert!(oom_drain.stderr_truncated);
    assert!(oom_drain.saw_oom_marker);
    let oom_env = classify_process_exit_from_eof_drain(Some(1), None, &oom_drain, false, false);
    assert_eq!(oom_env.category, FailureCategory::OomKill);
    assert!(!oom_env.retryable);
}

#[test]
fn r6_blocking_1_and_2_authorization_comma_params_doubly_escaped_and_non_eq_quotes() {
    let cases = [
        // R6-1: all 7 comma-parameter & non-Authorization key cases
        r#"Authorization: Bearer abc, sig="S3CRETX""#,
        r#"Authorization: Bearer abc, sig=S3CRETX"#,
        r#"{"msg":"Authorization: Bearer abc, sig=\"S3CRETX\""}"#,
        r#"Authorization: Basic dXNlcjpwYXNz, sig="S3CRETX""#,
        r#"Authorization: basic-hmac id, sig=S3CRETX"#,
        r#"x-api-key: Digest a="u", response="S3CRETX""#,
        r#"api_key = ApiKey id="u", sig="S3CRETX""#,
        // R6-2: doubly escaped quotes & quotes not preceded by `=`
        r#"ERROR body="{\"Authorization\":\"OAuth oauth_signature=\\\"S3CRETX\\\"\"}"#,
        r#"Authorization: HMAC id:"a", sig:"S3CRETX""#,
        r#"Authorization: Custom a "S3CRETX""#,
        // NB-3: Proxy-Authorization JSON key
        r#"{"Proxy-Authorization":"Digest username=\"u\", response=\"S3CRETX\""}"#,
    ];

    for input in cases {
        let out = foundry_acp_normaliser::redact_secrets(input);
        assert!(
            !out.contains("S3CRETX"),
            "secret leaked for input {input:?} -> {out:?}"
        );
        assert!(
            out.contains("[REDACTED]"),
            "expected [REDACTED] for input {input:?} -> {out:?}"
        );
    }

    // End-to-end stderr path for R6-1 case 1
    let mut reader = StdioFrameReader::new(4096, 65_536);
    reader.push_stderr(b"Authorization: Bearer abc, sig=\"S3CRETX\"\n");
    let drain = reader.finish_eof();
    let stderr = drain.bounded_stderr.expect("bounded stderr present");
    assert!(!stderr.contains("S3CRETX"), "stderr leaked: {stderr:?}");
}

#[test]
fn r7_blocking_1_to_3_doubly_escaped_keys_non_auth_escaped_params_and_rfc7616() {
    let cases = [
        // R7-1: doubly-escaped JSON key & value
        r#"ERROR body="{\"b\":\"{\\\"password\\\":\\\"S3CRETX\\\"}\"}""#,
        r#"ERROR body="{\"b\":\"{\\\"api key\\\":\\\"S3CRETX\\\"}\"}""#,
        // R7-2: escaped param quotes on sensitive keys other than Authorization
        r#"x-api-key: Digest a=\\\"u\\\", response=\\\"S3CRETX\\\""#,
        r#"x-api-key: AWS4-HMAC-SHA256 Credential=\"a\", Signature=\"S3CRETX\""#,
        r#"api_key: ApiKey id=\\\"u\\\", sig=\\\"S3CRETX\\\""#,
        // R7-3: RFC 7616 ext-value username*=UTF-8''J
        r#"Authorization: Digest username*=UTF-8''J, realm="r", response="S3CRETX""#,
        r#"Authorization: Digest username*=UTF-8'en'J, realm="r", response="S3CRETX""#,
        r#"x-api-key: Digest username*=UTF-8''J, realm="r", response="S3CRETX""#,
    ];

    for input in cases {
        let out = foundry_acp_normaliser::redact_secrets(input);
        assert!(
            !out.contains("S3CRETX"),
            "R7 secret leaked for input {input:?} -> {out:?}"
        );
        assert!(
            out.contains("[REDACTED]"),
            "R7 expected [REDACTED] for input {input:?} -> {out:?}"
        );
    }

    // Ensure enclosing JSON/Python dicts do not over-redact adjacent non-sensitive fields
    let json_dict = r#"{"Authorization": "Digest username*=UTF-8''J, realm=\"r\", response=\"S3CRETX\"", "status": 200}"#;
    let out_json = foundry_acp_normaliser::redact_secrets(json_dict);
    assert!(
        !out_json.contains("S3CRETX"),
        "leaked in json_dict: {out_json:?}"
    );
    assert!(
        out_json.contains("\"status\":200") || out_json.contains("\"status\": 200"),
        "over-redacted non-sensitive field: {out_json:?}"
    );

    let py_dict = r#"{'Authorization': 'Digest username*=UTF-8\'\'J, realm="r", response="S3CRETX"', 'status': 200}"#;
    let out_py = foundry_acp_normaliser::redact_secrets(py_dict);
    assert!(!out_py.contains("S3CRETX"), "leaked in py_dict: {out_py:?}");
    assert!(
        out_py.contains("'status': 200"),
        "over-redacted non-sensitive field: {out_py:?}"
    );
}

#[test]
fn r8_blocking_1_to_3_ext_value_percent_backslash_linear_time_and_doubly_escaped_bearer() {
    let cases = [
        // R8-1: RFC 5987/7616 ext-values starting with %, punctuation, language tag, or empty
        r#"Authorization: Digest username*=UTF-8''%C3%84, realm="r", response="S3CRETX""#,
        r#"Proxy-Authorization: Digest username*=UTF-8''%C3%84, realm="r", response="S3CRETX""#,
        r#"x-api-key: Digest username*=UTF-8''%C3%84, realm="r", response="S3CRETX""#,
        r#"Authorization: Digest username*=UTF-8'en'%C3%84, realm="r", response="S3CRETX""#,
        r#"Authorization: Digest username*=UTF-8''-user_1.~, realm="r", response="S3CRETX""#,
        r#"Authorization: Digest username*=UTF-8'', realm="r", response="S3CRETX""#,
        r#"{"msg":"Authorization: Digest username*=UTF-8''%C3%84, realm=\"r\", response=\"S3CRETX\""}"#,
        // R8-3: Authorization: Bearer with doubly-escaped quote
        r#"ERROR body="{\"b\":\"Authorization: Bearer \\\"S3CRETX\\\"\"}"#,
        // NB-1: RFC 6265 quoted cookie value
        r#"Cookie: sid="S3CRETX""#,
        r#"Set-Cookie: session="S3CRETX"; HttpOnly"#,
        // R9-1: mid-token apostrophe in unquoted auth/cookie params must not end redaction early
        r#"Authorization: Digest username=O'Brien, realm="r", response="S3CRETX""#,
        r#"Authorization: Custom ab'S3CRETX"#,
        r#"x-api-key: Digest username=O'Brien, response="S3CRETX""#,
        r#"Cookie: name=O'Brien; sid=S3CRETX"#,
    ];

    for input in cases {
        let out = foundry_acp_normaliser::redact_secrets(input);
        assert!(
            !out.contains("S3CRETX"),
            "R8 secret leaked for input {input:?} -> {out:?}"
        );
        assert!(
            out.contains("[REDACTED]"),
            "R8 expected [REDACTED] for input {input:?} -> {out:?}"
        );
    }

    // NB-4: doubly-escaped JSON field preserves matching closing `\\\"` so nested JSON stays balanced
    let nested = r#"ERROR body="{\"b\":\"{\\\"password\\\":\\\"S3CRETX\\\"}\"}""#;
    let nested_out = foundry_acp_normaliser::redact_secrets(nested);
    assert!(!nested_out.contains("S3CRETX"));
    assert!(
        nested_out.contains(r#"\\\"password\\\":\\\"[REDACTED]\\\""#),
        "expected matching closing escaped quote: {nested_out:?}"
    );

    // R8-2: linear-time check on 64 KiB backslash run (must complete well under 100ms even in debug)
    let backslash_run = "\\".repeat(65_536);
    let started = std::time::Instant::now();
    let redacted = foundry_acp_normaliser::redact_secrets(&backslash_run);
    let elapsed = started.elapsed();
    assert_eq!(redacted.len(), 65_536);
    assert!(
        elapsed.as_millis() < 250,
        "backslash run redaction took {elapsed:?} (expected linear time)"
    );
}

#[test]
fn mo_wmk4ri_pem_end_redaction_is_linear_time_and_redacts_truncated_body() {
    // 1. Orphaned/truncated PEM body without `-----BEGIN` is still redacted.
    let truncated = "MIIEowIBAAKCAQEA0123456789ABCDEF\n-----END PRIVATE KEY-----\n";
    let redacted_truncated = redact_secrets(truncated);
    assert!(
        !redacted_truncated.contains("MIIEowIBAAKCAQEA0123456789ABCDEF"),
        "truncated PEM body leaked: {redacted_truncated:?}"
    );
    assert!(
        redacted_truncated.contains("[REDACTED_PEM]"),
        "expected [REDACTED_PEM] marker: {redacted_truncated:?}"
    );

    // 2. Repeated truncated PEM blocks are each redacted cleanly.
    let repeated_blocks = concat!(
        "prefix line\n",
        "MIIEowIBAAKCAQEA0123456789SECRET1\n",
        "-----END PRIVATE KEY-----\n",
        "MIIEowIBAAKCAQEA0123456789SECRET2\n",
        "-----END PRIVATE KEY-----\n",
        "suffix line\n",
    );
    let redacted_blocks = redact_secrets(repeated_blocks);
    assert!(!redacted_blocks.contains("SECRET1"));
    assert!(!redacted_blocks.contains("SECRET2"));
    assert!(redacted_blocks.contains("prefix line\n"));
    assert!(redacted_blocks.contains("suffix line\n"));

    // 3. Repeated `-----END PRIVATE KEY-----\n` (~1 MiB) must complete in linear time.
    let line = "-----END PRIVATE KEY-----\n";
    let repeats = (1024 * 1024) / line.len();
    let payload = line.repeat(repeats);
    let started = Instant::now();
    let redacted = redact_secrets(&payload);
    let elapsed = started.elapsed();
    assert_eq!(redacted.matches("[REDACTED_PEM]").count(), repeats);
    assert!(
        elapsed.as_millis() < 100,
        "repeated PEM END markers took {elapsed:?} for {} bytes (expected linear time)",
        payload.len()
    );
}

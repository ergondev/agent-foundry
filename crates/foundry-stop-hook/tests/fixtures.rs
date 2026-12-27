use std::fs;
use std::path::{Path, PathBuf};

use foundry_stop_hook::{
    DecisionKind, MAX_ASSISTANT_OUTPUT_CHARS, MAX_PENDING_QUESTIONS, MAX_REQUEST_BYTES,
    MAX_TOOL_CALLS, ProviderFlavour, RuntimeKind, SCHEMA_VERSION, Severity, StopHookDecisionV1,
    StopHookRequestV1, ToolCallStatus, ToolCallSummaryV1, format_for_flavour,
    truncate_request_to_budget, validate_decision, validate_request,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/fixtures/stop-hook-v1")
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    entries.sort();
    entries
}

#[test]
fn all_valid_request_fixtures_pass() {
    let files = json_files(&fixtures_root().join("requests/valid"));
    assert!(files.len() >= 4);
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let req: StopHookRequestV1 = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        validate_request(&req)
            .unwrap_or_else(|e| panic!("expected valid request {}: {e}", path.display()));
    }
}

#[test]
fn all_invalid_request_fixtures_fail() {
    for sub in ["requests/invalid", "requests/invalid-crossfield"] {
        let files = json_files(&fixtures_root().join(sub));
        assert!(!files.is_empty(), "expected fixtures in {sub}");
        for path in files {
            let raw = fs::read_to_string(&path).expect("read fixture");
            let parsed: Result<StopHookRequestV1, _> = serde_json::from_str(&raw);
            let rejected = match parsed {
                Err(_) => true,
                Ok(req) => validate_request(&req).is_err(),
            };
            assert!(
                rejected,
                "expected invalid request fixture {} to be rejected",
                path.display()
            );
        }
    }
}

#[test]
fn all_valid_decision_fixtures_pass() {
    let files = json_files(&fixtures_root().join("decisions/valid"));
    assert!(files.len() >= 3);
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let dec: StopHookDecisionV1 = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        validate_decision(&dec)
            .unwrap_or_else(|e| panic!("expected valid decision {}: {e}", path.display()));
    }
}

#[test]
fn all_invalid_decision_fixtures_fail() {
    let files = json_files(&fixtures_root().join("decisions/invalid"));
    assert!(files.len() >= 4);
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let parsed: Result<StopHookDecisionV1, _> = serde_json::from_str(&raw);
        let rejected = match parsed {
            Err(_) => true,
            Ok(dec) => validate_decision(&dec).is_err(),
        };
        assert!(
            rejected,
            "expected invalid decision fixture {} to be rejected",
            path.display()
        );
    }
}

fn sample_request() -> StopHookRequestV1 {
    StopHookRequestV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        event: "stop".to_string(),
        runtime: RuntimeKind::ClaudeCode,
        session_id: "sess-1".to_string(),
        thread_id: "thr-1".to_string(),
        run_id: "run-1".to_string(),
        role: "orchestrator".to_string(),
        delegated: false,
        pinned_skills: vec!["orchestrator".to_string()],
        stop_hook_attempt: 0,
        max_stop_hook_attempts: 1,
        stop_hook_active: false,
        assistant_output: String::new(),
        tool_calls_in_turn: Vec::new(),
        transcript_path: None,
        pending_question_ids: Vec::new(),
        truncated: None,
    }
}

#[test]
fn truncate_enforces_steps_1_to_3_and_sets_flags() {
    let mut req = sample_request();
    req.assistant_output = format!("{}TAIL", "a".repeat(MAX_ASSISTANT_OUTPUT_CHARS + 50));
    req.tool_calls_in_turn = (0..MAX_TOOL_CALLS + 10)
        .map(|i| ToolCallSummaryV1 {
            tool_name: format!("tool-{i}"),
            status: ToolCallStatus::Ok,
            call_id: None,
        })
        .collect();
    req.pending_question_ids = (0..MAX_PENDING_QUESTIONS + 5)
        .map(|i| format!("q-{i}"))
        .collect();

    let flags = truncate_request_to_budget(&mut req).expect("truncate ok");
    assert!(flags.assistant_output);
    assert!(flags.tool_calls_in_turn);
    assert!(flags.pending_question_ids);
    assert_eq!(
        req.assistant_output.chars().count(),
        MAX_ASSISTANT_OUTPUT_CHARS
    );
    assert!(req.assistant_output.ends_with("TAIL"));
    assert_eq!(req.tool_calls_in_turn.len(), MAX_TOOL_CALLS);
    assert_eq!(req.tool_calls_in_turn[0].tool_name, "tool-10");
    assert_eq!(req.pending_question_ids.len(), MAX_PENDING_QUESTIONS);
    assert_eq!(req.pending_question_ids[0], "q-0");
    assert_eq!(req.truncated, Some(flags));
    validate_request(&req).expect("truncated request is valid");
}

#[test]
fn truncate_enforces_2mib_utf8_json_byte_budget() {
    let mut req = sample_request();
    // 262,144 quotes serialize to ~524 KiB; add 2048 large tool names to push well over 2 MiB.
    req.assistant_output = "😀".repeat(MAX_ASSISTANT_OUTPUT_CHARS); // 4 bytes/char -> ~1 MiB
    req.tool_calls_in_turn = (0..MAX_TOOL_CALLS)
        .map(|i| ToolCallSummaryV1 {
            tool_name: format!("{i}-{}", "é".repeat(120)),
            status: ToolCallStatus::Ok,
            call_id: Some("c".repeat(256)),
        })
        .collect();
    // Still add enough size to exceed 2 MiB after steps 1-3.
    let before = serde_json::to_vec(&req).expect("ser").len();
    assert!(before > 1_500_000);

    let flags = truncate_request_to_budget(&mut req).expect("truncate ok");
    let after = serde_json::to_vec(&req).expect("ser").len();
    assert!(
        after <= MAX_REQUEST_BYTES,
        "expected <= {MAX_REQUEST_BYTES}, got {after}"
    );
    validate_request(&req).expect("truncated request is valid");
    if before > MAX_REQUEST_BYTES {
        assert!(flags.tool_calls_in_turn || flags.assistant_output);
    }
}

#[test]
fn flavour_formatting_maps_warn_to_native_allow() {
    let allow = StopHookDecisionV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        decision: DecisionKind::Allow,
        gate_id: None,
        reason: None,
        severity: Severity::Enforce,
    };
    let warn = StopHookDecisionV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        decision: DecisionKind::Block,
        gate_id: Some("proof-before-signoff".to_string()),
        reason: Some("Run tests.".to_string()),
        severity: Severity::Warn,
    };
    let enforce = StopHookDecisionV1 {
        severity: Severity::Enforce,
        ..warn.clone()
    };

    for flavour in [
        ProviderFlavour::Claude,
        ProviderFlavour::Codex,
        ProviderFlavour::AgyStop,
        ProviderFlavour::Exit2,
    ] {
        let a = format_for_flavour(&allow, flavour).expect("allow");
        let w = format_for_flavour(&warn, flavour).expect("warn");
        assert_eq!(a.exit_code, 0);
        assert!(a.stdout.is_empty());
        assert!(a.stderr.is_empty());
        assert_eq!(w, a, "warn must map to native allow for {flavour}");
    }

    let c = format_for_flavour(&enforce, ProviderFlavour::Claude).expect("claude");
    assert_eq!(c.exit_code, 0);
    assert!(c.stdout.contains("\"decision\":\"block\""));

    let a = format_for_flavour(&enforce, ProviderFlavour::AgyStop).expect("agy");
    assert_eq!(a.exit_code, 0);
    assert!(a.stdout.contains("\"decision\":\"continue\""));

    let e2 = format_for_flavour(&enforce, ProviderFlavour::Exit2).expect("exit2");
    assert_eq!(e2.exit_code, 2);
    assert!(e2.stdout.is_empty());
    assert_eq!(e2.stderr, "Run tests.");

    let canon = format_for_flavour(&warn, ProviderFlavour::Canonical).expect("canonical");
    assert_eq!(canon.exit_code, 0);
    assert!(canon.stdout.contains("\"severity\":\"warn\""));
}

#[test]
fn strict_deserialization_rejects_missing_required_nullables_arrays_and_null_optionals() {
    // Missing `gateId` and `reason` on allow decision.
    let missing_decision = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "decision": "allow",
        "severity": "enforce"
    }"#;
    assert!(serde_json::from_str::<StopHookDecisionV1>(missing_decision).is_err());

    // Array instead of object.
    let array_decision = r#"["agent-foundry.stop-hook.v1","allow",null,null,"enforce"]"#;
    assert!(serde_json::from_str::<StopHookDecisionV1>(array_decision).is_err());

    // Missing `transcriptPath` on request.
    let missing_transcript = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "event": "stop",
        "runtime": "claude-code",
        "sessionId": "s",
        "threadId": "t",
        "runId": "r",
        "role": "orchestrator",
        "delegated": false,
        "pinnedSkills": [],
        "stopHookAttempt": 0,
        "maxStopHookAttempts": 1,
        "stopHookActive": false,
        "assistantOutput": "",
        "toolCallsInTurn": [],
        "pendingQuestionIds": []
    }"#;
    assert!(serde_json::from_str::<StopHookRequestV1>(missing_transcript).is_err());

    // Explicit `callId: null` and `truncated: null` are forbidden by schema.
    let null_call_id = r#"{"toolName":"x","status":"ok","callId":null}"#;
    assert!(serde_json::from_str::<ToolCallSummaryV1>(null_call_id).is_err());

    let null_truncated = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "event": "stop",
        "runtime": "claude-code",
        "sessionId": "s",
        "threadId": "t",
        "runId": "r",
        "role": "orchestrator",
        "delegated": false,
        "pinnedSkills": [],
        "stopHookAttempt": 0,
        "maxStopHookAttempts": 1,
        "stopHookActive": false,
        "assistantOutput": "",
        "toolCallsInTurn": [],
        "transcriptPath": null,
        "pendingQuestionIds": [],
        "truncated": null
    }"#;
    assert!(serde_json::from_str::<StopHookRequestV1>(null_truncated).is_err());

    // M1: object-form enum variants must be rejected for runtime, status, decision, severity.
    let obj_runtime = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "event": "stop",
        "runtime": {"codex": null},
        "sessionId": "s",
        "threadId": "t",
        "runId": "r",
        "role": "orchestrator",
        "delegated": false,
        "pinnedSkills": [],
        "stopHookAttempt": 0,
        "maxStopHookAttempts": 1,
        "stopHookActive": false,
        "assistantOutput": "",
        "toolCallsInTurn": [],
        "transcriptPath": null,
        "pendingQuestionIds": []
    }"#;
    assert!(serde_json::from_str::<StopHookRequestV1>(obj_runtime).is_err());

    let obj_status = r#"{"toolName":"x","status":{"ok":null}}"#;
    assert!(serde_json::from_str::<ToolCallSummaryV1>(obj_status).is_err());

    let obj_decision = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "decision": {"allow": null},
        "gateId": null,
        "reason": null,
        "severity": "enforce"
    }"#;
    assert!(serde_json::from_str::<StopHookDecisionV1>(obj_decision).is_err());

    let obj_severity = r#"{
        "schemaVersion": "agent-foundry.stop-hook.v1",
        "decision": "block",
        "gateId": "g1",
        "reason": "fix",
        "severity": {"warn": null}
    }"#;
    assert!(serde_json::from_str::<StopHookDecisionV1>(obj_severity).is_err());
}

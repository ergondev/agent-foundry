use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use foundry_delivery::{
    DeliveryState, DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, SCHEMA_VERSION,
    ThreadDeliveryCoordinator, validate_envelope, validate_transition_event,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/fixtures/message-delivery-v1")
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
fn all_valid_envelope_fixtures_pass() {
    let files = json_files(&fixtures_root().join("valid"));
    assert!(
        files.len() >= 5,
        "expected at least 5 valid envelope fixtures, got {}",
        files.len()
    );
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let env: MessageDeliveryEnvelopeV1 = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        validate_envelope(&env)
            .unwrap_or_else(|e| panic!("expected valid envelope {}: {e}", path.display()));
    }
}

#[test]
fn all_invalid_envelope_fixtures_fail() {
    let files = json_files(&fixtures_root().join("invalid"));
    assert!(
        files.len() >= 5,
        "expected at least 5 invalid envelope fixtures, got {}",
        files.len()
    );
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let parsed: Result<MessageDeliveryEnvelopeV1, _> = serde_json::from_str(&raw);
        let rejected = match parsed {
            Err(_) => true,
            Ok(env) => validate_envelope(&env).is_err(),
        };
        assert!(
            rejected,
            "expected invalid envelope fixture {} to be rejected",
            path.display()
        );
    }
}

#[test]
fn all_valid_event_fixtures_pass() {
    let files = json_files(&fixtures_root().join("events/valid"));
    assert!(
        files.len() >= 3,
        "expected at least 3 valid event fixtures, got {}",
        files.len()
    );
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let evt: DeliveryTransitionEventV1 = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        validate_transition_event(&evt)
            .unwrap_or_else(|e| panic!("expected valid event {}: {e}", path.display()));
    }
}

#[test]
fn all_invalid_event_fixtures_fail() {
    let files = json_files(&fixtures_root().join("events/invalid"));
    assert!(
        files.len() >= 3,
        "expected at least 3 invalid event fixtures, got {}",
        files.len()
    );
    for path in files {
        let raw = fs::read_to_string(&path).expect("read fixture");
        let parsed: Result<DeliveryTransitionEventV1, _> = serde_json::from_str(&raw);
        let rejected = match parsed {
            Err(_) => true,
            Ok(evt) => validate_transition_event(&evt).is_err(),
        };
        assert!(
            rejected,
            "expected invalid event fixture {} to be rejected",
            path.display()
        );
    }
}

#[test]
fn cross_field_event_mismatches_are_rejected() {
    let base = MessageDeliveryEnvelopeV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        client_message_id: "cmsg_1".to_string(),
        message_id: Some("msg_1".to_string()),
        delivery_state: DeliveryState::Committed,
        bound_run_id: Some("run_1".to_string()),
        sequence_ordinal: Some(0),
        queue_position: None,
        failure_reason: None,
        updated_at: "2026-12-26T00:00:00Z".to_string(),
        consumed_by_model_step: None,
    };

    let bad_cmsg = DeliveryTransitionEventV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        event_id: "evt_1".to_string(),
        client_message_id: "cmsg_other".to_string(),
        message_id: Some("msg_1".to_string()),
        from_state: Some(DeliveryState::Steering),
        to_state: DeliveryState::Committed,
        occurred_at: "2026-12-26T00:00:00Z".to_string(),
        envelope: base.clone(),
    };
    assert!(validate_transition_event(&bad_cmsg).is_err());

    let bad_msg_id = DeliveryTransitionEventV1 {
        client_message_id: "cmsg_1".to_string(),
        message_id: Some("msg_other".to_string()),
        ..bad_cmsg
    };
    assert!(validate_transition_event(&bad_msg_id).is_err());
}

#[test]
fn coordinator_handles_idempotency_queue_and_run_completion() {
    let coord = ThreadDeliveryCoordinator::new("thr_1");
    let ts = "2026-12-26T00:00:00Z";

    // Submit while no run is active -> ack queues in FIFO order.
    let (s1, e1) = coord.submit_local("c1", ts).expect("submit c1");
    assert_eq!(s1.delivery_state, DeliveryState::Sending);
    validate_transition_event(&e1.expect("event")).expect("valid event");

    // Idempotent retry of submit_local returns existing envelope, no new event.
    let (s1_dup, e1_dup) = coord.submit_local("c1", ts).expect("dup submit c1");
    assert_eq!(s1_dup, s1);
    assert!(e1_dup.is_none());

    let (q1, eq1) = coord.acknowledge("c1", "m1", None, ts).expect("ack c1");
    assert_eq!(q1.delivery_state, DeliveryState::Queued);
    assert_eq!(q1.queue_position, Some(1));
    validate_transition_event(&eq1.expect("event")).expect("valid event");

    // Idempotent acknowledge returns existing queued envelope.
    let (q1_dup, eq1_dup) = coord.acknowledge("c1", "m1", None, ts).expect("dup ack c1");
    assert_eq!(q1_dup, q1);
    assert!(eq1_dup.is_none());

    coord.submit_local("c2", ts).expect("submit c2");
    let (q2, _) = coord.acknowledge("c2", "m2", None, ts).expect("ack c2");
    assert_eq!(q2.queue_position, Some(2));

    // Begin run -> steer c3 directly and promote c1 from queue.
    coord.begin_run("run_1").expect("begin run_1");
    coord.submit_local("c3", ts).expect("submit c3");
    let (st3, est3) = coord
        .acknowledge("c3", "m3", Some("run_1"), ts)
        .expect("steer c3");
    assert_eq!(st3.delivery_state, DeliveryState::Steering);
    assert_eq!(st3.bound_run_id.as_deref(), Some("run_1"));
    assert_eq!(st3.sequence_ordinal, Some(0));
    validate_transition_event(&est3.expect("event")).expect("valid event");

    let prom_evt = coord
        .promote_queued_to_steering("c1", "run_1", ts)
        .expect("promote c1");
    validate_transition_event(&prom_evt).expect("valid promote event");
    assert_eq!(prom_evt.envelope.sequence_ordinal, Some(1));
    // c2 shifted to queuePosition 1.
    assert_eq!(coord.get_envelope("c2").unwrap().queue_position, Some(1));

    // Mark both steering messages as actually consumed by model steps before completing run_1.
    coord
        .mark_consumed_by_model_step("c3", "run_1", "step_1", ts)
        .expect("consume c3");
    coord
        .mark_consumed_by_model_step("c1", "run_1", "step_2", ts)
        .expect("consume c1");

    // Completing the run commits both steering messages preserving exact ordinals.
    let committed = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(committed.len(), 2);
    assert_eq!(committed[0].client_message_id, "c3");
    assert_eq!(
        committed[0].envelope.delivery_state,
        DeliveryState::Committed
    );
    assert_eq!(committed[0].envelope.sequence_ordinal, Some(0));
    assert_eq!(
        committed[0].envelope.consumed_by_model_step.as_deref(),
        Some("step_1")
    );
    assert_eq!(committed[1].client_message_id, "c1");
    assert_eq!(
        committed[1].envelope.delivery_state,
        DeliveryState::Committed
    );
    assert_eq!(committed[1].envelope.sequence_ordinal, Some(1));
    assert_eq!(
        committed[1].envelope.consumed_by_model_step.as_deref(),
        Some("step_2")
    );

    // Subsequent ack after completion must queue, never bind to closed run.
    coord.submit_local("c4", ts).expect("submit c4");
    let (q4, _) = coord
        .acknowledge("c4", "m4", Some("run_1"), ts)
        .expect("ack c4");
    assert_eq!(q4.delivery_state, DeliveryState::Queued);
    assert_eq!(q4.bound_run_id, None);
    assert_eq!(q4.queue_position, Some(2));

    // Failure & explicit retry path.
    let fail_evt = coord
        .fail_message("c4", "network reset", ts)
        .expect("fail c4");
    validate_transition_event(&fail_evt).expect("valid fail event");
    let retry_evt = coord.retry_failed("c4", ts).expect("retry c4");
    validate_transition_event(&retry_evt).expect("valid retry event");
    assert_eq!(retry_evt.envelope.delivery_state, DeliveryState::Sending);
    assert_eq!(retry_evt.envelope.message_id, None);
}

#[test]
fn coordinator_monotonic_ordinals_under_concurrency() {
    let coord = Arc::new(ThreadDeliveryCoordinator::new("thr_race"));
    let ts = "2026-12-26T00:00:00Z";
    coord.begin_run("run_race").expect("begin run");

    let mut handles = Vec::new();
    for i in 0..32 {
        let c = Arc::clone(&coord);
        handles.push(thread::spawn(move || {
            let cid = format!("c_{i}");
            let mid = format!("m_{i}");
            c.submit_local(&cid, ts).expect("submit");
            c.acknowledge(&cid, &mid, Some("run_race"), ts)
                .expect("ack")
                .0
        }));
    }

    let mut ordinals = Vec::new();
    for h in handles {
        let env = h.join().expect("thread join");
        assert_eq!(env.delivery_state, DeliveryState::Steering);
        ordinals.push(env.sequence_ordinal.expect("ordinal"));
    }
    ordinals.sort();
    let expected: Vec<u64> = (0..32).collect();
    assert_eq!(ordinals, expected);

    let transcript = coord.transcript_snapshot();
    assert_eq!(transcript.len(), 32);
    for (idx, env) in transcript.iter().enumerate() {
        assert_eq!(env.sequence_ordinal, Some(idx as u64));
    }
}

#[test]
fn strict_deserialization_rejects_missing_required_nullables_and_arrays() {
    // Missing the five nullable fields required in MessageDeliveryEnvelopeV1.
    let incomplete_env = r#"{
        "schemaVersion": "agent-foundry.message-delivery.v1",
        "clientMessageId": "c1",
        "deliveryState": "sending",
        "updatedAt": "2026-12-26T00:00:00Z"
    }"#;
    assert!(serde_json::from_str::<MessageDeliveryEnvelopeV1>(incomplete_env).is_err());

    // Array instead of object.
    let array_env = r#"["agent-foundry.message-delivery.v1","c1",null,"sending",null,null,null,null,"2026-12-26T00:00:00Z"]"#;
    assert!(serde_json::from_str::<MessageDeliveryEnvelopeV1>(array_env).is_err());

    // Event missing `fromState` and `messageId`.
    let incomplete_evt = r#"{
        "schemaVersion": "agent-foundry.message-delivery.v1",
        "eventId": "evt_1",
        "clientMessageId": "c1",
        "toState": "sending",
        "occurredAt": "2026-12-26T00:00:00Z",
        "envelope": {
            "schemaVersion": "agent-foundry.message-delivery.v1",
            "clientMessageId": "c1",
            "messageId": null,
            "deliveryState": "sending",
            "boundRunId": null,
            "sequenceOrdinal": null,
            "queuePosition": null,
            "failureReason": null,
            "updatedAt": "2026-12-26T00:00:00Z"
        }
    }"#;
    assert!(serde_json::from_str::<DeliveryTransitionEventV1>(incomplete_evt).is_err());

    // complete_run rejects invalid RFC 3339 timestamps.
    let coord = ThreadDeliveryCoordinator::new("thr_ts");
    coord.begin_run("run_1").expect("begin");
    assert!(coord.complete_run("run_1", "not-a-timestamp").is_err());

    // M1: object-form enum variants must be rejected for deliveryState, fromState, and toState.
    let obj_delivery_state = r#"{
        "schemaVersion": "agent-foundry.message-delivery.v1",
        "clientMessageId": "c1",
        "messageId": null,
        "deliveryState": {"sending": null},
        "boundRunId": null,
        "sequenceOrdinal": null,
        "queuePosition": null,
        "failureReason": null,
        "updatedAt": "2026-12-26T00:00:00Z"
    }"#;
    assert!(serde_json::from_str::<MessageDeliveryEnvelopeV1>(obj_delivery_state).is_err());

    let obj_to_state = r#"{
        "schemaVersion": "agent-foundry.message-delivery.v1",
        "eventId": "evt_1",
        "clientMessageId": "c1",
        "messageId": null,
        "fromState": null,
        "toState": {"sending": null},
        "occurredAt": "2026-12-26T00:00:00Z",
        "envelope": {
            "schemaVersion": "agent-foundry.message-delivery.v1",
            "clientMessageId": "c1",
            "messageId": null,
            "deliveryState": "sending",
            "boundRunId": null,
            "sequenceOrdinal": null,
            "queuePosition": null,
            "failureReason": null,
            "updatedAt": "2026-12-26T00:00:00Z"
        }
    }"#;
    assert!(serde_json::from_str::<DeliveryTransitionEventV1>(obj_to_state).is_err());

    let obj_from_state = r#"{
        "schemaVersion": "agent-foundry.message-delivery.v1",
        "eventId": "evt_2",
        "clientMessageId": "c1",
        "messageId": "m1",
        "fromState": {"sending": null},
        "toState": "queued",
        "occurredAt": "2026-12-26T00:00:00Z",
        "envelope": {
            "schemaVersion": "agent-foundry.message-delivery.v1",
            "clientMessageId": "c1",
            "messageId": "m1",
            "deliveryState": "queued",
            "boundRunId": null,
            "sequenceOrdinal": null,
            "queuePosition": 1,
            "failureReason": null,
            "updatedAt": "2026-12-26T00:00:00Z"
        }
    }"#;
    assert!(serde_json::from_str::<DeliveryTransitionEventV1>(obj_from_state).is_err());
}

#[test]
fn window_1_text_only_step_requeues_unconsumed_steer_for_follow_up() {
    let coord = ThreadDeliveryCoordinator::new("thr_w1");
    let ts = "2027-01-01T12:00:00Z";

    // Run 1 starts a text-only step (no next tool boundary).
    coord.begin_run("run_1").expect("begin run_1");

    // Steer arrives mid-text-only turn and is attached as steering.
    coord.submit_local("c_w1", ts).expect("submit");
    let (steered, _) = coord
        .acknowledge("c_w1", "m_w1", Some("run_1"), ts)
        .expect("ack");
    assert_eq!(steered.delivery_state, DeliveryState::Steering);
    assert_eq!(steered.consumed_by_model_step, None);

    // Run 1 finishes without advancing consumed_by_model_step.
    let events = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(events.len(), 1);
    let evt = &events[0];
    validate_transition_event(evt).expect("valid steering->queued event");
    assert_eq!(evt.from_state, Some(DeliveryState::Steering));
    assert_eq!(evt.to_state, DeliveryState::Queued);
    assert_eq!(evt.envelope.bound_run_id, None);
    assert_eq!(evt.envelope.sequence_ordinal, None);
    assert_eq!(evt.envelope.queue_position, Some(1));
    assert_eq!(evt.envelope.consumed_by_model_step, None);

    // Coordinator signals follow-up turn is required.
    assert!(coord.has_pending_follow_up());
    let next = coord.next_follow_up().expect("follow-up message");
    assert_eq!(next.client_message_id, "c_w1");

    // Follow-up run 2 promotes, consumes, and commits the steer.
    coord.begin_run("run_2").expect("begin run_2");
    let prom = coord
        .promote_queued_to_steering("c_w1", "run_2", ts)
        .expect("promote");
    validate_transition_event(&prom).expect("valid promote");
    coord
        .mark_consumed_by_model_step("c_w1", "run_2", "step_followup_1", ts)
        .expect("consume in run_2");
    let done = coord.complete_run("run_2", ts).expect("complete run_2");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].to_state, DeliveryState::Committed);
    assert_eq!(done[0].envelope.bound_run_id.as_deref(), Some("run_2"));
    assert_eq!(
        done[0].envelope.consumed_by_model_step.as_deref(),
        Some("step_followup_1")
    );
    assert!(!coord.has_pending_follow_up());
}

#[test]
fn window_2_final_output_before_hooks_requeues_unconsumed_steer_ahead_of_later_queue() {
    let coord = ThreadDeliveryCoordinator::new("thr_w2");
    let ts = "2027-01-01T12:01:00Z";

    coord.begin_run("run_1").expect("begin run_1");

    // Steer arrives after final text is emitted, before post-turn hooks finish.
    coord.submit_local("c_w2_steer", ts).expect("submit steer");
    let (steered, _) = coord
        .acknowledge("c_w2_steer", "m_w2_steer", Some("run_1"), ts)
        .expect("ack steer");
    assert_eq!(steered.delivery_state, DeliveryState::Steering);

    // Steering window closes while post-turn hooks run; another message queues behind.
    coord
        .close_steering_window("run_1")
        .expect("close steering window");
    coord.submit_local("c_w2_later", ts).expect("submit later");
    let (later_q, _) = coord
        .acknowledge("c_w2_later", "m_w2_later", Some("run_1"), ts)
        .expect("ack later");
    assert_eq!(later_q.delivery_state, DeliveryState::Queued);
    assert_eq!(later_q.queue_position, Some(1));

    // Run 1 finishes with c_w2_steer still unconsumed -> requeued at front (position 1).
    let events = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].client_message_id, "c_w2_steer");
    assert_eq!(events[0].to_state, DeliveryState::Queued);
    assert_eq!(events[0].envelope.queue_position, Some(1));

    let queue = coord.queue_snapshot();
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].client_message_id, "c_w2_steer");
    assert_eq!(queue[0].queue_position, Some(1));
    assert_eq!(queue[1].client_message_id, "c_w2_later");
    assert_eq!(queue[1].queue_position, Some(2));
}

#[test]
fn window_3_stop_hook_retry_consumes_without_duplicate_and_teardown_requeues_unconsumed() {
    let coord = ThreadDeliveryCoordinator::new("thr_w3");
    let ts = "2027-01-01T12:02:00Z";

    // Case A: Stop hook blocks and retries a new model step that consumes the steer.
    coord.begin_run("run_retry").expect("begin run_retry");
    coord.submit_local("c_w3_consumed", ts).expect("submit");
    coord
        .acknowledge("c_w3_consumed", "m_w3_consumed", Some("run_retry"), ts)
        .expect("ack");

    // Stop-hook retry step executes and consumes the steer.
    let consumed_env = coord
        .mark_consumed_by_model_step("c_w3_consumed", "run_retry", "stop_hook_retry_step_1", ts)
        .expect("consume on retry");
    assert_eq!(
        consumed_env.consumed_by_model_step.as_deref(),
        Some("stop_hook_retry_step_1")
    );

    let events = coord
        .complete_run("run_retry", ts)
        .expect("complete run_retry");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].to_state, DeliveryState::Committed);
    assert!(!coord.has_pending_follow_up());

    // Case B: Steer arrives during Stop-hook evaluation/teardown and is NOT consumed.
    coord.begin_run("run_teardown").expect("begin run_teardown");
    coord.submit_local("c_w3_late", ts).expect("submit late");
    coord
        .acknowledge("c_w3_late", "m_w3_late", Some("run_teardown"), ts)
        .expect("ack late");

    // Close window as teardown finishes without consuming c_w3_late.
    coord
        .close_steering_window("run_teardown")
        .expect("close window");
    let events = coord
        .complete_run("run_teardown", ts)
        .expect("complete run_teardown");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].to_state, DeliveryState::Queued);
    assert_eq!(events[0].envelope.queue_position, Some(1));
    assert!(coord.has_pending_follow_up());
    assert_eq!(
        coord.next_follow_up().unwrap().client_message_id,
        "c_w3_late"
    );
}

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use foundry_delivery::{
    CoordinatorError, DeliveryState, DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1,
    SCHEMA_VERSION, ThreadDeliveryCoordinator, validate_envelope, validate_transition_event,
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

    // Begin run -> c3 must queue behind already-queued c1 and c2 (FIFO barrier).
    coord.begin_run("run_1").expect("begin run_1");
    coord.submit_local("c3", ts).expect("submit c3");
    let (st3, est3) = coord
        .acknowledge("c3", "m3", Some("run_1"), ts)
        .expect("queue c3 behind c1/c2");
    assert_eq!(st3.delivery_state, DeliveryState::Queued);
    assert_eq!(st3.bound_run_id, None);
    assert_eq!(st3.sequence_ordinal, None);
    assert_eq!(st3.queue_position, Some(3));
    validate_transition_event(&est3.expect("event")).expect("valid event");

    // Promote c1 first (ordinal 0); c2 shifts to 1, c3 shifts to 2.
    let prom_evt = coord
        .promote_queued_to_steering("c1", "run_1", ts)
        .expect("promote c1");
    validate_transition_event(&prom_evt).expect("valid promote event");
    assert_eq!(prom_evt.envelope.sequence_ordinal, Some(0));
    assert_eq!(coord.get_envelope("c2").unwrap().queue_position, Some(1));
    assert_eq!(coord.get_envelope("c3").unwrap().queue_position, Some(2));

    // Promote c2 (ordinal 1) and c3 (ordinal 2) in FIFO order.
    let prom_c2 = coord
        .promote_queued_to_steering("c2", "run_1", ts)
        .expect("promote c2");
    assert_eq!(prom_c2.envelope.sequence_ordinal, Some(1));
    let prom_c3 = coord
        .promote_queued_to_steering("c3", "run_1", ts)
        .expect("promote c3");
    assert_eq!(prom_c3.envelope.sequence_ordinal, Some(2));

    // Mark c1 and c3 consumed; c2 stays unconsumed so it requeues on completion.
    coord
        .mark_consumed_by_model_step("c1", "run_1", "step_1", ts)
        .expect("consume c1");
    coord
        .mark_consumed_by_model_step("c3", "run_1", "step_2", ts)
        .expect("consume c3");

    // Completing the run commits c1 and c3 preserving exact ordinals, and requeues c2.
    let done = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(done.len(), 3);
    assert_eq!(done[0].client_message_id, "c1");
    assert_eq!(done[0].envelope.delivery_state, DeliveryState::Committed);
    assert_eq!(done[0].envelope.sequence_ordinal, Some(0));
    assert_eq!(
        done[0].envelope.consumed_by_model_step.as_deref(),
        Some("step_1")
    );
    assert_eq!(done[1].client_message_id, "c3");
    assert_eq!(done[1].envelope.delivery_state, DeliveryState::Committed);
    assert_eq!(done[1].envelope.sequence_ordinal, Some(2));
    assert_eq!(
        done[1].envelope.consumed_by_model_step.as_deref(),
        Some("step_2")
    );
    assert_eq!(done[2].client_message_id, "c2");
    assert_eq!(done[2].envelope.delivery_state, DeliveryState::Queued);
    assert_eq!(done[2].envelope.queue_position, Some(1));

    // Subsequent ack after completion must queue behind requeued c2, never bind to closed run.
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

#[test]
fn multiple_unconsumed_steers_requeue_in_original_order_ahead_of_queued() {
    let coord = ThreadDeliveryCoordinator::new("thr_multi_unconsumed");
    let ts = "2027-01-01T12:10:00Z";

    coord.begin_run("run_1").expect("begin run_1");
    for (c, m) in [("s1", "ms1"), ("s2", "ms2"), ("s3", "ms3")] {
        coord.submit_local(c, ts).expect("submit steer");
        coord
            .acknowledge(c, m, Some("run_1"), ts)
            .expect("ack steer");
    }

    coord.close_steering_window("run_1").expect("close window");
    coord.submit_local("q1", ts).expect("submit q1");
    coord
        .acknowledge("q1", "mq1", Some("run_1"), ts)
        .expect("ack q1");

    let events = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.to_state == DeliveryState::Queued));

    let queue_ids: Vec<_> = coord
        .queue_snapshot()
        .into_iter()
        .map(|e| (e.client_message_id, e.queue_position))
        .collect();
    assert_eq!(
        queue_ids,
        vec![
            ("s1".to_string(), Some(1)),
            ("s2".to_string(), Some(2)),
            ("s3".to_string(), Some(3)),
            ("q1".to_string(), Some(4)),
        ]
    );
}

#[test]
fn mixed_consumed_and_unconsumed_steers_preserve_order() {
    let coord = ThreadDeliveryCoordinator::new("thr_mixed");
    let ts = "2027-01-01T12:11:00Z";

    coord.begin_run("run_1").expect("begin run_1");
    for (c, m) in [("s1", "ms1"), ("s2", "ms2"), ("s3", "ms3"), ("s4", "ms4")] {
        coord.submit_local(c, ts).expect("submit");
        coord.acknowledge(c, m, Some("run_1"), ts).expect("ack");
    }
    coord
        .mark_consumed_by_model_step("s1", "run_1", "step_1", ts)
        .expect("consume s1");
    coord
        .mark_consumed_by_model_step("s3", "run_1", "step_2", ts)
        .expect("consume s3");

    coord.close_steering_window("run_1").expect("close window");
    coord.submit_local("q1", ts).expect("submit q1");
    coord
        .acknowledge("q1", "mq1", Some("run_1"), ts)
        .expect("ack q1");

    let events = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].client_message_id, "s1");
    assert_eq!(events[0].to_state, DeliveryState::Committed);
    assert_eq!(events[1].client_message_id, "s3");
    assert_eq!(events[1].to_state, DeliveryState::Committed);
    assert_eq!(events[2].client_message_id, "s2");
    assert_eq!(events[2].to_state, DeliveryState::Queued);
    assert_eq!(events[3].client_message_id, "s4");
    assert_eq!(events[3].to_state, DeliveryState::Queued);

    let queue_ids: Vec<_> = coord
        .queue_snapshot()
        .into_iter()
        .map(|e| (e.client_message_id, e.queue_position))
        .collect();
    assert_eq!(
        queue_ids,
        vec![
            ("s2".to_string(), Some(1)),
            ("s4".to_string(), Some(2)),
            ("q1".to_string(), Some(3)),
        ]
    );
}

#[test]
fn mark_consumed_by_model_step_guards_and_idempotency() {
    let coord = ThreadDeliveryCoordinator::new("thr_guards");
    let ts = "2027-01-01T12:12:00Z";

    // queued state rejected.
    coord.submit_local("c_queued", ts).expect("submit");
    coord
        .acknowledge("c_queued", "m_queued", None, ts)
        .expect("queue");
    assert!(matches!(
        coord.mark_consumed_by_model_step("c_queued", "run_1", "step_1", ts),
        Err(CoordinatorError::ForbiddenTransition { .. })
    ));
    // Clear c_queued so direct steering on c_steer is not held behind the FIFO queue.
    coord
        .fail_message("c_queued", "cleared before steering test", ts)
        .expect("fail c_queued");

    // failed state rejected.
    coord.submit_local("c_failed", ts).expect("submit");
    coord.fail_message("c_failed", "boom", ts).expect("fail");
    assert!(matches!(
        coord.mark_consumed_by_model_step("c_failed", "run_1", "step_1", ts),
        Err(CoordinatorError::ForbiddenTransition { .. })
    ));

    // steering guards: wrong run_id, blank step_id, idempotent repeat, immutable overwrite.
    coord.begin_run("run_1").expect("begin");
    coord.submit_local("c_steer", ts).expect("submit");
    coord
        .acknowledge("c_steer", "m_steer", Some("run_1"), ts)
        .expect("steer");

    assert!(matches!(
        coord.mark_consumed_by_model_step("c_steer", "wrong_run", "step_1", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));
    assert!(matches!(
        coord.mark_consumed_by_model_step("c_steer", "run_1", "   ", ts),
        Err(CoordinatorError::InvalidArgument(_))
    ));

    let first = coord
        .mark_consumed_by_model_step("c_steer", "run_1", "step_1", ts)
        .expect("first consume");
    assert_eq!(first.consumed_by_model_step.as_deref(), Some("step_1"));

    // Idempotent repeat with same step_id succeeds.
    let repeat = coord
        .mark_consumed_by_model_step("c_steer", "run_1", "step_1", ts)
        .expect("idempotent consume");
    assert_eq!(repeat.consumed_by_model_step.as_deref(), Some("step_1"));

    // Different step_id is rejected (watermark immutability).
    assert!(matches!(
        coord.mark_consumed_by_model_step("c_steer", "run_1", "step_2", ts),
        Err(CoordinatorError::WatermarkAlreadySet { .. })
    ));
    assert_eq!(
        coord
            .get_envelope("c_steer")
            .unwrap()
            .consumed_by_model_step
            .as_deref(),
        Some("step_1")
    );

    // committed state rejected.
    coord.complete_run("run_1", ts).expect("complete");
    assert!(matches!(
        coord.mark_consumed_by_model_step("c_steer", "run_1", "step_1", ts),
        Err(CoordinatorError::ForbiddenTransition { .. })
    ));
}

#[test]
fn commit_message_enforces_watermark_and_run_binding() {
    let coord = ThreadDeliveryCoordinator::new("thr_commit_guards");
    let ts = "2027-01-01T12:13:00Z";

    // Sending and queued cannot be committed without explicit step proof.
    coord.submit_local("c_send", ts).expect("submit");
    assert!(matches!(
        coord.commit_message("c_send", Some("m_send"), "run_1", ts),
        Err(CoordinatorError::UnconsumedSteerCannotCommit { .. })
    ));
    coord
        .acknowledge("c_send", "m_send", None, ts)
        .expect("queue");
    assert!(matches!(
        coord.commit_message("c_send", None, "run_1", ts),
        Err(CoordinatorError::UnconsumedSteerCannotCommit { .. })
    ));

    // Commit queued c_send with explicit step watermark first so the queue is clear
    // before testing direct steering guards on c_steer.
    coord.begin_run("run_1").expect("begin");
    let q_evt = coord
        .commit_message_with_step("c_send", None, "run_1", "step_10", ts)
        .expect("commit queued with step");
    validate_transition_event(&q_evt).expect("valid queued commit event");
    assert_eq!(
        q_evt.envelope.consumed_by_model_step.as_deref(),
        Some("step_10")
    );

    // Steering without watermark or with mismatched run_id cannot be committed.
    coord.submit_local("c_steer", ts).expect("submit");
    let (st_env, _) = coord
        .acknowledge("c_steer", "m_steer", Some("run_1"), ts)
        .expect("steer");
    assert_eq!(st_env.delivery_state, DeliveryState::Steering);
    assert!(matches!(
        coord.commit_message("c_steer", None, "run_other", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));
    assert!(matches!(
        coord.commit_message("c_steer", None, "run_1", ts),
        Err(CoordinatorError::UnconsumedSteerCannotCommit { .. })
    ));

    // After marking consumed, commit_message succeeds.
    coord
        .mark_consumed_by_model_step("c_steer", "run_1", "step_9", ts)
        .expect("mark consumed");
    let evt = coord
        .commit_message("c_steer", None, "run_1", ts)
        .expect("commit consumed steer");
    validate_transition_event(&evt).expect("valid event");
    assert_eq!(evt.to_state, DeliveryState::Committed);
    assert_eq!(
        evt.envelope.consumed_by_model_step.as_deref(),
        Some("step_9")
    );

    // commit_message_with_step succeeds for sending with explicit step watermark.
    coord.submit_local("c_direct", ts).expect("submit direct");
    let s_evt = coord
        .commit_message_with_step("c_direct", Some("m_direct"), "run_1", "step_11", ts)
        .expect("commit sending with step");
    validate_transition_event(&s_evt).expect("valid sending commit event");
    assert_eq!(
        s_evt.envelope.consumed_by_model_step.as_deref(),
        Some("step_11")
    );
}

#[test]
fn fail_run_and_cancel_run_requeue_unconsumed_steers_and_clear_active_run() {
    let coord = ThreadDeliveryCoordinator::new("thr_terminal_paths");
    let ts = "2027-01-01T12:14:00Z";

    // fail_run commits consumed steer, requeues unconsumed steer, and allows next run.
    coord.begin_run("run_fail").expect("begin run_fail");
    coord.submit_local("s_ok", ts).expect("submit");
    coord
        .acknowledge("s_ok", "m_ok", Some("run_fail"), ts)
        .expect("steer ok");
    coord
        .mark_consumed_by_model_step("s_ok", "run_fail", "step_1", ts)
        .expect("consume ok");
    coord.submit_local("s_lost", ts).expect("submit");
    coord
        .acknowledge("s_lost", "m_lost", Some("run_fail"), ts)
        .expect("steer lost");

    let fail_events = coord
        .fail_run("run_fail", "provider error", ts)
        .expect("fail_run");
    assert_eq!(fail_events.len(), 2);
    assert_eq!(fail_events[0].client_message_id, "s_ok");
    assert_eq!(fail_events[0].to_state, DeliveryState::Committed);
    assert_eq!(fail_events[1].client_message_id, "s_lost");
    assert_eq!(fail_events[1].to_state, DeliveryState::Queued);
    assert_eq!(fail_events[1].envelope.queue_position, Some(1));

    // cancel_run after atomic follow-up startup requeues again and clears active run.
    let prom = coord
        .begin_run_with_next_follow_up("run_cancel", ts)
        .expect("begin_run_with_next_follow_up")
        .expect("promoted event");
    assert_eq!(prom.client_message_id, "s_lost");
    assert_eq!(prom.envelope.bound_run_id.as_deref(), Some("run_cancel"));

    let cancel_events = coord
        .cancel_run("run_cancel", "user cancelled", ts)
        .expect("cancel_run");
    assert_eq!(cancel_events.len(), 1);
    assert_eq!(cancel_events[0].client_message_id, "s_lost");
    assert_eq!(cancel_events[0].to_state, DeliveryState::Queued);
    assert_eq!(cancel_events[0].envelope.queue_position, Some(1));

    // Active run is cleared so a new run can begin cleanly.
    coord.begin_run("run_after").expect("begin run_after");
}

#[test]
fn begin_run_with_next_follow_up_prevents_new_steer_overtaking_requeued_steer() {
    let coord = ThreadDeliveryCoordinator::new("thr_atomic_followup");
    let ts = "2027-01-01T12:15:00Z";

    coord.begin_run("run_1").expect("begin run_1");
    coord.submit_local("requeued", ts).expect("submit requeued");
    coord
        .acknowledge("requeued", "m_requeued", Some("run_1"), ts)
        .expect("steer requeued");
    coord.complete_run("run_1", ts).expect("complete run_1");

    // Atomic startup promotes the requeued steer BEFORE any newly arriving steer can bind.
    let prom = coord
        .begin_run_with_next_follow_up("run_2", ts)
        .expect("begin_run_with_next_follow_up")
        .expect("promoted requeued");
    assert_eq!(prom.client_message_id, "requeued");
    assert_eq!(prom.envelope.delivery_state, DeliveryState::Steering);
    assert_eq!(prom.envelope.sequence_ordinal, Some(1));

    coord.submit_local("new_steer", ts).expect("submit new");
    let (new_env, _) = coord
        .acknowledge("new_steer", "m_new", Some("run_2"), ts)
        .expect("ack new");
    assert_eq!(new_env.delivery_state, DeliveryState::Steering);
    assert_eq!(new_env.sequence_ordinal, Some(2));
    assert!(prom.envelope.sequence_ordinal < new_env.sequence_ordinal);
    // Promoted message must no longer remain in the FIFO queue.
    assert!(coord.queue_snapshot().is_empty());
    // Starting another run while active must fail with RunAlreadyActive.
    assert!(matches!(
        coord.begin_run_with_next_follow_up("run_3", ts),
        Err(CoordinatorError::RunAlreadyActive { .. })
    ));
}

#[test]
fn multiple_requeued_steers_cannot_be_overtaken_by_new_steer() {
    let coord = ThreadDeliveryCoordinator::new("thr_multi_requeue_order");
    let ts = "2027-01-01T12:16:00Z";

    coord.begin_run("r1").expect("begin r1");
    coord.submit_local("s1", ts).expect("submit s1");
    coord
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    coord.submit_local("s2", ts).expect("submit s2");
    coord
        .acknowledge("s2", "m2", Some("r1"), ts)
        .expect("ack s2");
    coord.complete_run("r1", ts).expect("complete r1");

    // Both s1 and s2 are queued in order [s1, s2].
    let prom1 = coord
        .begin_run_with_next_follow_up("r2", ts)
        .expect("begin r2")
        .expect("promoted s1");
    assert_eq!(prom1.client_message_id, "s1");
    assert_eq!(
        coord
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["s2"]
    );

    // New steer arrives while s2 is still queued -> MUST queue behind s2, not overtake it.
    coord.submit_local("new", ts).expect("submit new");
    let (new_env, _) = coord
        .acknowledge("new", "m_new", Some("r2"), ts)
        .expect("ack new");
    assert_eq!(new_env.delivery_state, DeliveryState::Queued);
    assert_eq!(new_env.queue_position, Some(2));
    assert_eq!(
        coord
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["s2", "new"]
    );

    // Promoting s2 then new yields strict FIFO order ["s1", "s2", "new"].
    coord
        .promote_queued_to_steering("s2", "r2", ts)
        .expect("promote s2");
    coord
        .promote_queued_to_steering("new", "r2", ts)
        .expect("promote new");
    assert_eq!(
        coord
            .transcript_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["s1", "s2", "new"]
    );
}

#[test]
fn commit_message_with_step_and_terminal_run_guards() {
    let coord = ThreadDeliveryCoordinator::new("thr_commit_step_guards");
    let ts = "2027-01-01T12:17:00Z";

    // Blank reason rejected on fail_run and cancel_run.
    coord.begin_run("r1").expect("begin r1");
    assert!(matches!(
        coord.fail_run("r1", "   ", ts),
        Err(CoordinatorError::InvalidArgument(_))
    ));
    assert!(matches!(
        coord.cancel_run("r1", "", ts),
        Err(CoordinatorError::InvalidArgument(_))
    ));

    // Steering guards in commit_message_with_step: blank step, wrong run, different watermark.
    coord.submit_local("s1", ts).expect("submit s1");
    coord
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    assert!(matches!(
        coord.commit_message_with_step("s1", None, "r1", "   ", ts),
        Err(CoordinatorError::InvalidArgument(_))
    ));
    assert!(matches!(
        coord.commit_message_with_step("s1", None, "r_other", "step_1", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));
    coord
        .mark_consumed_by_model_step("s1", "r1", "step_1", ts)
        .expect("mark step_1");
    assert!(matches!(
        coord.commit_message_with_step("s1", None, "r1", "step_2", ts),
        Err(CoordinatorError::WatermarkAlreadySet { .. })
    ));

    // Requeue an unconsumed steer s2 when r1 ends.
    coord.submit_local("s2", ts).expect("submit s2");
    coord
        .acknowledge("s2", "m2", Some("r1"), ts)
        .expect("ack s2");
    coord.complete_run("r1", ts).expect("complete r1");

    // R2-2: queued message cannot be committed to ended run r1.
    assert!(matches!(
        coord.commit_message_with_step("s2", None, "r1", "step_9", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));

    // R2-2: sending message cannot be committed to a ghost run that never started.
    coord.submit_local("s_ghost", ts).expect("submit ghost");
    assert!(matches!(
        coord.commit_message_with_step("s_ghost", Some("m_ghost"), "ghost", "step_9", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));

    // R2-2: queued message cannot be committed to r1 while r2 is active.
    coord.begin_run("r2").expect("begin r2");
    assert!(matches!(
        coord.commit_message_with_step("s2", None, "r1", "step_9", ts),
        Err(CoordinatorError::RunNotActive { .. })
    ));
    // Queued message remains safely queued for r2.
    assert!(coord.has_pending_follow_up());
}

#[test]
fn held_steer_behind_requeued_steer_cannot_be_overtaken_across_runs_or_promote() {
    let ts = "2027-01-01T12:18:00Z";

    // Case A: across r2 -> r3 via begin_run_with_next_follow_up.
    let coord = ThreadDeliveryCoordinator::new("thr_barrier_across_runs");
    coord.begin_run("r1").expect("begin r1");
    coord.submit_local("s1", ts).expect("submit s1");
    coord
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    coord.submit_local("s2", ts).expect("submit s2");
    coord
        .acknowledge("s2", "m2", Some("r1"), ts)
        .expect("ack s2");
    coord.complete_run("r1", ts).expect("complete r1");

    coord
        .begin_run_with_next_follow_up("r2", ts)
        .expect("begin r2")
        .expect("promote s1");
    coord.submit_local("n1", ts).expect("submit n1");
    let (n1_env, _) = coord
        .acknowledge("n1", "m_n1", Some("r2"), ts)
        .expect("ack n1");
    assert_eq!(n1_env.delivery_state, DeliveryState::Queued);

    coord
        .mark_consumed_by_model_step("s1", "r2", "step_1", ts)
        .expect("consume s1");
    coord.complete_run("r2", ts).expect("complete r2");

    // r3 promotes s2; n1 is still queued in the barrier so n2 MUST queue behind n1.
    coord
        .begin_run_with_next_follow_up("r3", ts)
        .expect("begin r3")
        .expect("promote s2");
    coord.submit_local("n2", ts).expect("submit n2");
    let (n2_env, _) = coord
        .acknowledge("n2", "m_n2", Some("r3"), ts)
        .expect("ack n2");
    assert_eq!(n2_env.delivery_state, DeliveryState::Queued);
    assert_eq!(
        coord
            .transcript_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["s1", "s2"]
    );
    assert_eq!(
        coord
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["n1", "n2"]
    );

    // Case B: within a single run when s2 is promoted via promote_queued_to_steering.
    let coord_b = ThreadDeliveryCoordinator::new("thr_barrier_single_run");
    coord_b.begin_run("r1").expect("begin r1");
    coord_b.submit_local("s1", ts).expect("submit s1");
    coord_b
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    coord_b.submit_local("s2", ts).expect("submit s2");
    coord_b
        .acknowledge("s2", "m2", Some("r1"), ts)
        .expect("ack s2");
    coord_b.complete_run("r1", ts).expect("complete r1");

    coord_b
        .begin_run_with_next_follow_up("r2", ts)
        .expect("begin r2")
        .expect("promote s1");
    coord_b.submit_local("n1", ts).expect("submit n1");
    coord_b
        .acknowledge("n1", "m_n1", Some("r2"), ts)
        .expect("ack n1");
    coord_b
        .promote_queued_to_steering("s2", "r2", ts)
        .expect("promote s2");
    coord_b.submit_local("n2", ts).expect("submit n2");
    let (n2_b, _) = coord_b
        .acknowledge("n2", "m_n2", Some("r2"), ts)
        .expect("ack n2");
    assert_eq!(n2_b.delivery_state, DeliveryState::Queued);
    assert_eq!(
        coord_b
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["n1", "n2"]
    );
}

#[test]
fn steer_barrier_clears_after_promote_fail_and_commit() {
    let ts = "2027-01-01T12:19:00Z";

    // Path 1: promote_queued_to_steering clears the barrier.
    let c1 = ThreadDeliveryCoordinator::new("thr_clear_promote");
    c1.begin_run("r1").expect("begin r1");
    c1.submit_local("s1", ts).expect("submit");
    c1.acknowledge("s1", "m1", Some("r1"), ts).expect("ack");
    c1.complete_run("r1", ts).expect("complete r1");
    c1.begin_run("r2").expect("begin r2");
    c1.promote_queued_to_steering("s1", "r2", ts)
        .expect("promote s1");
    c1.submit_local("after", ts).expect("submit after");
    let (env, _) = c1
        .acknowledge("after", "m_after", Some("r2"), ts)
        .expect("ack after");
    assert_eq!(env.delivery_state, DeliveryState::Steering);

    // Path 2: fail_message clears the barrier.
    let c2 = ThreadDeliveryCoordinator::new("thr_clear_fail");
    c2.begin_run("r1").expect("begin r1");
    c2.submit_local("s1", ts).expect("submit");
    c2.acknowledge("s1", "m1", Some("r1"), ts).expect("ack");
    c2.complete_run("r1", ts).expect("complete r1");
    c2.begin_run("r2").expect("begin r2");
    c2.fail_message("s1", "dropped by user", ts)
        .expect("fail s1");
    c2.submit_local("after", ts).expect("submit after");
    let (env, _) = c2
        .acknowledge("after", "m_after", Some("r2"), ts)
        .expect("ack after");
    assert_eq!(env.delivery_state, DeliveryState::Steering);

    // Path 3: commit_message_with_step clears the barrier.
    let c3 = ThreadDeliveryCoordinator::new("thr_clear_commit");
    c3.begin_run("r1").expect("begin r1");
    c3.submit_local("s1", ts).expect("submit");
    c3.acknowledge("s1", "m1", Some("r1"), ts).expect("ack");
    c3.complete_run("r1", ts).expect("complete r1");
    c3.begin_run("r2").expect("begin r2");
    c3.commit_message_with_step("s1", None, "r2", "step_1", ts)
        .expect("commit s1");
    c3.submit_local("after", ts).expect("submit after");
    let (env, _) = c3
        .acknowledge("after", "m_after", Some("r2"), ts)
        .expect("ack after");
    assert_eq!(env.delivery_state, DeliveryState::Steering);
}

#[test]
fn barrier_holds_messages_arriving_between_runs_and_while_window_closed() {
    let ts = "2027-01-01T12:20:00Z";

    // Case A: message arrives between runs while barrier holds requeued steer s1.
    let c_between = ThreadDeliveryCoordinator::new("thr_barrier_between_runs");
    c_between.begin_run("r1").expect("begin r1");
    c_between.submit_local("s1", ts).expect("submit s1");
    c_between
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    c_between.complete_run("r1", ts).expect("complete r1");

    // No active run: n_between must still join the steer barrier.
    c_between
        .submit_local("n_between", ts)
        .expect("submit n_between");
    let (nb_env, _) = c_between
        .acknowledge("n_between", "m_between", None, ts)
        .expect("ack n_between");
    assert_eq!(nb_env.delivery_state, DeliveryState::Queued);
    assert_eq!(nb_env.queue_position, Some(2));

    // r2 promotes s1; n_between is still queued in the barrier, so n_after must queue behind it.
    c_between
        .begin_run_with_next_follow_up("r2", ts)
        .expect("begin r2")
        .expect("promote s1");
    c_between
        .submit_local("n_after", ts)
        .expect("submit n_after");
    let (na_env, _) = c_between
        .acknowledge("n_after", "m_after", Some("r2"), ts)
        .expect("ack n_after");
    assert_eq!(na_env.delivery_state, DeliveryState::Queued);
    assert_eq!(na_env.queue_position, Some(2));
    assert_eq!(
        c_between
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["n_between", "n_after"]
    );

    // Case B: message arrives while steering window is closed and barrier is non-empty.
    let c_closed = ThreadDeliveryCoordinator::new("thr_barrier_closed_window");
    c_closed.begin_run("r1").expect("begin r1");
    c_closed.submit_local("s1", ts).expect("submit s1");
    c_closed
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    c_closed.complete_run("r1", ts).expect("complete r1");

    c_closed.begin_run("r2").expect("begin r2");
    c_closed
        .close_steering_window("r2")
        .expect("close r2 window");
    c_closed
        .submit_local("n_closed", ts)
        .expect("submit n_closed");
    let (nc_env, _) = c_closed
        .acknowledge("n_closed", "m_closed", Some("r2"), ts)
        .expect("ack n_closed");
    assert_eq!(nc_env.delivery_state, DeliveryState::Queued);
    assert_eq!(nc_env.queue_position, Some(2));
    c_closed.complete_run("r2", ts).expect("complete r2");

    // r3 promotes s1; n_closed must still block n_after from overtaking it.
    c_closed
        .begin_run_with_next_follow_up("r3", ts)
        .expect("begin r3")
        .expect("promote s1");
    c_closed
        .submit_local("n_after", ts)
        .expect("submit n_after");
    let (na_closed, _) = c_closed
        .acknowledge("n_after", "m_after", Some("r3"), ts)
        .expect("ack n_after");
    assert_eq!(na_closed.delivery_state, DeliveryState::Queued);
    assert_eq!(na_closed.queue_position, Some(2));
    assert_eq!(
        c_closed
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["n_closed", "n_after"]
    );
}

#[test]
fn non_empty_string_matches_json_schema_bom_and_nel_parity() {
    let ts = "2027-01-01T12:21:00Z";

    // Envelope validation: BOM (\u{FEFF}) is rejected as whitespace; NEL (\u{0085}) is accepted.
    let bom_env = MessageDeliveryEnvelopeV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        client_message_id: "c_bom".to_string(),
        message_id: Some("m_bom".to_string()),
        delivery_state: DeliveryState::Steering,
        bound_run_id: Some("r1".to_string()),
        sequence_ordinal: Some(0),
        queue_position: None,
        failure_reason: None,
        updated_at: ts.to_string(),
        consumed_by_model_step: Some("\u{FEFF}".to_string()),
    };
    assert!(validate_envelope(&bom_env).is_err());

    let nel_env = MessageDeliveryEnvelopeV1 {
        consumed_by_model_step: Some("\u{0085}".to_string()),
        ..bom_env
    };
    validate_envelope(&nel_env).expect("NEL should be treated as non-whitespace");

    // Coordinator method validation: BOM rejected, NEL accepted for model_step_id.
    let coord = ThreadDeliveryCoordinator::new("thr_bom_nel");
    coord.begin_run("r1").expect("begin r1");
    coord.submit_local("s1", ts).expect("submit s1");
    coord
        .acknowledge("s1", "m1", Some("r1"), ts)
        .expect("ack s1");
    assert!(matches!(
        coord.mark_consumed_by_model_step("s1", "r1", "\u{FEFF}", ts),
        Err(CoordinatorError::InvalidArgument(_))
    ));
    let marked = coord
        .mark_consumed_by_model_step("s1", "r1", "\u{0085}", ts)
        .expect("NEL model_step_id accepted");
    assert_eq!(marked.consumed_by_model_step.as_deref(), Some("\u{0085}"));
}

#[test]
fn promote_queued_to_steering_enforces_fifo_order() {
    let ts = "2027-01-01T12:22:00Z";
    let coord = ThreadDeliveryCoordinator::new("thr_promote_fifo");

    coord.submit_local("q1", ts).expect("submit q1");
    coord.acknowledge("q1", "m1", None, ts).expect("ack q1");
    coord.submit_local("q2", ts).expect("submit q2");
    coord.acknowledge("q2", "m2", None, ts).expect("ack q2");

    coord.begin_run("r1").expect("begin r1");

    // Promoting q2 past waiting q1 must fail without modifying queue state.
    assert!(matches!(
        coord.promote_queued_to_steering("q2", "r1", ts),
        Err(CoordinatorError::ForbiddenTransition {
            client_message_id,
            from: Some(DeliveryState::Queued),
            to: DeliveryState::Steering,
        }) if client_message_id == "q2"
    ));
    assert_eq!(
        coord
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["q1", "q2"]
    );

    // Promoting q1 then q2 yields strict FIFO order ["q1", "q2"].
    coord
        .promote_queued_to_steering("q1", "r1", ts)
        .expect("promote q1");
    coord
        .promote_queued_to_steering("q2", "r1", ts)
        .expect("promote q2");
    assert_eq!(
        coord
            .transcript_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["q1", "q2"]
    );
}

#[test]
fn steer_cannot_overtake_message_queued_while_barrier_was_empty() {
    let ts = "2027-01-01T12:23:00Z";

    // Case A: M1 queued between runs while steer_barrier is empty; then r1 begins
    // with steering window open and M2 arrives as a steer for r1.
    let c_between = ThreadDeliveryCoordinator::new("thr_b2_between_runs");
    c_between.submit_local("m1", ts).expect("submit m1");
    let (m1_env, _) = c_between
        .acknowledge("m1", "msg_1", None, ts)
        .expect("ack m1");
    assert_eq!(m1_env.delivery_state, DeliveryState::Queued);
    assert_eq!(m1_env.queue_position, Some(1));

    c_between.begin_run("r1").expect("begin r1");
    c_between.submit_local("m2", ts).expect("submit m2");
    let (m2_env, _) = c_between
        .acknowledge("m2", "msg_2", Some("r1"), ts)
        .expect("ack m2");
    assert_eq!(m2_env.delivery_state, DeliveryState::Queued);
    assert_eq!(m2_env.queue_position, Some(2));
    assert_eq!(
        c_between
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1", "m2"]
    );

    // Promote m1 then m2 -> strict FIFO transcript order ["m1", "m2"].
    c_between
        .promote_queued_to_steering("m1", "r1", ts)
        .expect("promote m1");
    c_between
        .promote_queued_to_steering("m2", "r1", ts)
        .expect("promote m2");
    c_between
        .mark_consumed_by_model_step("m1", "r1", "step_1", ts)
        .expect("consume m1");
    c_between
        .mark_consumed_by_model_step("m2", "r1", "step_2", ts)
        .expect("consume m2");
    c_between.complete_run("r1", ts).expect("complete r1");
    assert_eq!(
        c_between
            .transcript_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1", "m2"]
    );

    // Once queue and barrier are fully drained, direct steering resumes.
    c_between.begin_run("r2").expect("begin r2");
    c_between.submit_local("m3", ts).expect("submit m3");
    let (m3_env, _) = c_between
        .acknowledge("m3", "msg_3", Some("r2"), ts)
        .expect("ack m3");
    assert_eq!(m3_env.delivery_state, DeliveryState::Steering);

    // Case B: M1 queued while r1 steering window is closed and steer_barrier is empty;
    // then r1 completes, r2 starts with steering window open, and M2 arrives as a steer.
    let c_closed = ThreadDeliveryCoordinator::new("thr_b2_closed_window");
    c_closed.begin_run("r1").expect("begin r1");
    c_closed
        .close_steering_window("r1")
        .expect("close r1 window");
    c_closed.submit_local("m1", ts).expect("submit m1");
    let (m1_c, _) = c_closed
        .acknowledge("m1", "msg_1", Some("r1"), ts)
        .expect("ack m1");
    assert_eq!(m1_c.delivery_state, DeliveryState::Queued);
    assert_eq!(m1_c.queue_position, Some(1));
    c_closed.complete_run("r1", ts).expect("complete r1");

    // Even if caller uses begin_run instead of begin_run_with_next_follow_up,
    // m2 MUST NOT overtake m1.
    c_closed.begin_run("r2").expect("begin r2");
    c_closed.submit_local("m2", ts).expect("submit m2");
    let (m2_c, _) = c_closed
        .acknowledge("m2", "msg_2", Some("r2"), ts)
        .expect("ack m2");
    assert_eq!(m2_c.delivery_state, DeliveryState::Queued);
    assert_eq!(m2_c.queue_position, Some(2));
    assert_eq!(c_closed.next_follow_up().unwrap().client_message_id, "m1");

    // fail_run and cancel_run keep m1 ahead of m2 in strict FIFO order.
    c_closed
        .fail_run("r2", "provider error", ts)
        .expect("fail r2");
    let prom_m1 = c_closed
        .begin_run_with_next_follow_up("r3", ts)
        .expect("begin r3")
        .expect("promote m1");
    assert_eq!(prom_m1.client_message_id, "m1");
    assert_eq!(
        c_closed
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m2"]
    );
    c_closed
        .cancel_run("r3", "user cancelled", ts)
        .expect("cancel r3");
    assert_eq!(
        c_closed
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1", "m2"]
    );

    // Case C: begin_run_with_next_follow_up promotes m1; m2 still queues behind any
    // remaining queued message m1_b that was queued while barrier was empty.
    let c_atomic = ThreadDeliveryCoordinator::new("thr_b2_atomic_followup");
    c_atomic.submit_local("m1_a", ts).expect("submit m1_a");
    c_atomic
        .acknowledge("m1_a", "msg_1a", None, ts)
        .expect("ack m1_a");
    c_atomic.submit_local("m1_b", ts).expect("submit m1_b");
    c_atomic
        .acknowledge("m1_b", "msg_1b", None, ts)
        .expect("ack m1_b");

    let p_a = c_atomic
        .begin_run_with_next_follow_up("r1", ts)
        .expect("begin r1")
        .expect("promote m1_a");
    assert_eq!(p_a.client_message_id, "m1_a");

    c_atomic.submit_local("m2", ts).expect("submit m2");
    let (m2_a, _) = c_atomic
        .acknowledge("m2", "msg_2", Some("r1"), ts)
        .expect("ack m2");
    assert_eq!(m2_a.delivery_state, DeliveryState::Queued);
    assert_eq!(m2_a.queue_position, Some(2));
    assert_eq!(
        c_atomic
            .queue_snapshot()
            .iter()
            .map(|e| e.client_message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1_b", "m2"]
    );
}

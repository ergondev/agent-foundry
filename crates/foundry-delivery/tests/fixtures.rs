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

    // Completing the run commits both steering messages preserving exact ordinals.
    let committed = coord.complete_run("run_1", ts).expect("complete run_1");
    assert_eq!(committed.len(), 2);
    assert_eq!(committed[0].client_message_id, "c3");
    assert_eq!(committed[0].envelope.sequence_ordinal, Some(0));
    assert_eq!(committed[1].client_message_id, "c1");
    assert_eq!(committed[1].envelope.sequence_ordinal, Some(1));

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

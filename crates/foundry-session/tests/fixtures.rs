use std::fs;
use std::path::Path;

use foundry_session::{
    DryRunBackend, RuntimeBackend, RuntimeBackendKind, SessionLaunchSpecV1, SessionLifecycleState,
    SessionStatusV1, is_transition_allowed, validate_session_launch_spec, validate_session_status,
};

fn fixture_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/fixtures/session-launch-v1")
}

fn json_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .expect("fixture dir must exist")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    files
}

#[test]
fn valid_fixtures_parse_and_validate() {
    let valid_files = json_files(&fixture_dir().join("valid"));
    assert!(valid_files.len() >= 4);
    for path in valid_files {
        let raw = fs::read_to_string(&path).unwrap();
        let spec: SessionLaunchSpecV1 =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        validate_session_launch_spec(&spec).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

#[test]
fn invalid_and_crossfield_fixtures_are_rejected() {
    for sub in ["invalid", "invalid-crossfield"] {
        let files = json_files(&fixture_dir().join(sub));
        assert!(!files.is_empty());
        for path in files {
            let raw = fs::read_to_string(&path).unwrap();
            let accepted = serde_json::from_str::<SessionLaunchSpecV1>(&raw)
                .ok()
                .and_then(|spec| validate_session_launch_spec(&spec).ok())
                .is_some();
            assert!(
                !accepted,
                "invalid fixture unexpectedly passed: {}",
                path.display()
            );
        }
    }
}

#[test]
fn adversarial_enum_payloads_rejected() {
    for bad in [
        r#"{"container": null}"#,
        r#"["container"]"#,
        r#"0"#,
        r#"true"#,
        r#"null"#,
        r#""CONTAINER""#,
        r#"" container""#,
        r#""container ""#,
    ] {
        assert!(
            serde_json::from_str::<RuntimeBackendKind>(bad).is_err(),
            "RuntimeBackendKind must reject {bad}"
        );
    }
    for bad in [
        r#"{"running": null}"#,
        r#"["running"]"#,
        r#"1"#,
        r#"false"#,
        r#"null"#,
        r#""RUNNING""#,
        r#"" running ""#,
    ] {
        assert!(
            serde_json::from_str::<SessionLifecycleState>(bad).is_err(),
            "SessionLifecycleState must reject {bad}"
        );
    }
}

#[test]
fn duplicate_keys_rejected_in_structs_and_annotations() {
    let dup_struct = r#"{
        "schemaVersion": "agent-foundry.session-launch.v1",
        "sessionId": "s1",
        "sessionId": "s2",
        "threadId": "t1",
        "runId": "r1",
        "role": "worker",
        "delegated": true,
        "backend": { "kind": "custom" },
        "resources": { "timeoutSeconds": 60 },
        "gateway": { "provider": "p", "model": "m", "authRef": "secret://vault/key" }
    }"#;
    assert!(serde_json::from_str::<SessionLaunchSpecV1>(dup_struct).is_err());

    let dup_ann = r#"{
        "schemaVersion": "agent-foundry.session-launch.v1",
        "sessionId": "s1",
        "threadId": "t1",
        "runId": "r1",
        "role": "worker",
        "delegated": true,
        "backend": {
            "kind": "custom",
            "annotations": { "a": "1", "a": "2" }
        },
        "resources": { "timeoutSeconds": 60 },
        "gateway": { "provider": "p", "model": "m", "authRef": "secret://vault/key" }
    }"#;
    assert!(serde_json::from_str::<SessionLaunchSpecV1>(dup_ann).is_err());
}

#[test]
fn dry_run_backend_lifecycle_and_transitions() {
    let raw = fs::read_to_string(fixture_dir().join("valid/kubernetes-pod.json")).unwrap();
    let spec: SessionLaunchSpecV1 = serde_json::from_str(&raw).unwrap();
    let backend = DryRunBackend::new(RuntimeBackendKind::KubernetesPod);

    let plan = backend.plan_launch(&spec).unwrap();
    assert_eq!(plan.session_id, "sess-k8s-001");
    assert_eq!(plan.backend_kind, RuntimeBackendKind::KubernetesPod);
    assert!(plan.steps.len() >= 4);

    let status = backend.launch(&spec).unwrap();
    validate_session_status(&status).unwrap();
    assert_eq!(status.state, SessionLifecycleState::Running);

    // Duplicate launch rejected
    assert!(backend.launch(&spec).is_err());

    let fetched = backend.status("sess-k8s-001").unwrap();
    assert_eq!(fetched, status);

    let terminated = backend
        .terminate("sess-k8s-001", Some("owner stop"))
        .unwrap();
    validate_session_status(&terminated).unwrap();
    assert_eq!(terminated.state, SessionLifecycleState::Cancelled);
    assert!(terminated.state.is_terminal());

    // Cannot terminate again from terminal state
    assert!(backend.terminate("sess-k8s-001", None).is_err());

    // Transition matrix spot-checks
    assert!(is_transition_allowed(None, SessionLifecycleState::Pending));
    assert!(is_transition_allowed(
        Some(SessionLifecycleState::Pending),
        SessionLifecycleState::Provisioning
    ));
    assert!(!is_transition_allowed(
        Some(SessionLifecycleState::Completed),
        SessionLifecycleState::Running
    ));

    // Roundtrip SessionStatusV1
    let status_json = serde_json::to_string(&terminated).unwrap();
    let reparsed: SessionStatusV1 = serde_json::from_str(&status_json).unwrap();
    assert_eq!(reparsed, terminated);
}

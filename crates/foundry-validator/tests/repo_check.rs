use std::path::Path;

use foundry_validator::{ValidatorError, check_repo, read_bounded};

#[test]
fn check_repo_passes_on_workspace_root() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let summary = check_repo(&root).expect("check_repo should succeed");
    assert!(summary.valid_envelopes >= 5);
    assert!(summary.invalid_envelopes >= 5);
    assert!(summary.valid_events >= 3);
    assert!(summary.invalid_events >= 3);
    assert!(summary.valid_stop_requests >= 4);
    assert!(summary.invalid_stop_requests >= 7);
    assert!(summary.valid_stop_decisions >= 3);
    assert!(summary.invalid_stop_decisions >= 4);
    assert!(summary.compatibility_ok);
}

#[test]
fn read_bounded_rejects_oversized_input() {
    let data = vec![b'a'; foundry_validator::MAX_INPUT_BYTES + 1];
    let err = read_bounded(data.as_slice()).expect_err("must reject > 2 MiB");
    assert!(matches!(err, ValidatorError::InputTooLarge));
}

#[test]
fn compatibility_rejects_path_traversal_and_missing_spec_path() {
    assert!(!foundry_validator::is_safe_relative_path("/etc/passwd"));
    assert!(!foundry_validator::is_safe_relative_path("../secret.json"));
    assert!(!foundry_validator::is_safe_relative_path(
        "schemas/../../etc/passwd"
    ));
    assert!(!foundry_validator::is_safe_relative_path("schemas\\a.json"));
    assert!(foundry_validator::is_safe_relative_path(
        "schemas/compatibility-v1.schema.json"
    ));

    // Omitted `specPath` must fail deserialization.
    let missing_spec = r#"{
        "schemaVersion": "agent-foundry.compatibility.v1",
        "version": "1.0.0",
        "schemaPath": "schemas/compatibility-v1.schema.json"
    }"#;
    let parsed: Result<foundry_validator::ContractEntryV1, _> = serde_json::from_str(missing_spec);
    assert!(parsed.is_err(), "missing specPath must be rejected");
}

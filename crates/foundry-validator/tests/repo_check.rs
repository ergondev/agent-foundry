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
    assert!(summary.valid_session_launch_specs >= 4);
    assert!(summary.invalid_session_launch_specs >= 7);
    assert!(summary.valid_encrypted_sync_envelopes >= 3);
    assert!(summary.invalid_encrypted_sync_envelopes >= 7);
    assert!(summary.valid_approval_contracts >= 3);
    assert!(summary.invalid_approval_contracts >= 6);
    assert!(summary.valid_artifact_manifests >= 3);
    assert!(summary.invalid_artifact_manifests >= 10);
    assert!(summary.valid_artifact_references >= 2);
    assert!(summary.invalid_artifact_references >= 5);
    assert!(summary.valid_entity_profiles >= 5);
    assert!(summary.invalid_entity_profiles >= 10);
    assert!(summary.valid_connected_accounts >= 5);
    assert!(summary.invalid_connected_accounts >= 10);
    assert!(summary.valid_app_identities >= 4);
    assert!(summary.invalid_app_identities >= 10);
    assert!(summary.valid_project_secret_namespaces >= 3);
    assert!(summary.invalid_project_secret_namespaces >= 8);
    assert!(summary.valid_failure_envelopes >= 4);
    assert!(summary.invalid_failure_envelopes >= 8);
    assert!(summary.valid_acp_normalised_events >= 4);
    assert!(summary.invalid_acp_normalised_events >= 7);
    assert!(summary.valid_interaction_sinks >= 3);
    assert!(summary.invalid_interaction_sinks >= 7);
    assert!(summary.valid_vendor_extension_displays >= 3);
    assert!(summary.invalid_vendor_extension_displays >= 6);
    assert!(summary.compatibility_ok);
}

#[test]
fn compatibility_accepts_sibling_repo_manifest() {
    let sibling_manifest = r#"{
        "schemaVersion": "agent-foundry.compatibility.v1",
        "repository": "ergondev/agent-toolset",
        "version": "0.3.1",
        "nextVersion": "0.4.0",
        "contracts": {
            "message-delivery-v1": {
                "schemaVersion": "agent-foundry.message-delivery.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/message-delivery-v1.schema.json",
                "specPath": null
            },
            "stop-hook-v1": {
                "schemaVersion": "agent-foundry.stop-hook.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/stop-hook-v1.schema.json",
                "specPath": null
            },
            "agent-dots-v1": {
                "schemaVersion": "agent-foundry.agent-dots.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/agent-dots-v1.schema.json",
                "specPath": null
            },
            "session-launch-v1": {
                "schemaVersion": "agent-foundry.session-launch.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/session-launch-v1.schema.json",
                "specPath": null
            },
            "encrypted-sync-v1": {
                "schemaVersion": "agent-foundry.encrypted-sync.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/encrypted-sync-v1.schema.json",
                "specPath": null
            },
            "approval-contract-v1": {
                "schemaVersion": "agent-resource.approval-contract.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/approval-contract-v1.schema.json",
                "specPath": null
            },
            "artifact-manifest-v1": {
                "schemaVersion": "agent-foundry.artifact-manifest.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/artifact-manifest-v1.schema.json",
                "specPath": null
            },
            "artifact-reference-v1": {
                "schemaVersion": "agent-foundry.artifact-reference.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/artifact-reference-v1.schema.json",
                "specPath": null
            },
            "entity-profile-v1": {
                "schemaVersion": "agent-foundry.entity-profile.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/entity-profile-v1.schema.json",
                "specPath": null
            },
            "connected-account-v1": {
                "schemaVersion": "agent-foundry.connected-account.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/connected-account-v1.schema.json",
                "specPath": null
            },
            "app-identity-v1": {
                "schemaVersion": "agent-foundry.app-identity.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/app-identity-v1.schema.json",
                "specPath": null
            },
            "project-secret-namespace-v1": {
                "schemaVersion": "agent-foundry.project-secret-namespace.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/project-secret-namespace-v1.schema.json",
                "specPath": null
            },
            "failure-envelope-v1": {
                "schemaVersion": "agent-foundry.failure-envelope.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/failure-envelope-v1.schema.json",
                "specPath": null
            },
            "acp-normalised-event-v1": {
                "schemaVersion": "agent-foundry.acp-normalised-event.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/acp-normalised-event-v1.schema.json",
                "specPath": null
            },
            "interaction-sink-v1": {
                "schemaVersion": "agent-foundry.interaction-sink.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/interaction-sink-v1.schema.json",
                "specPath": null
            },
            "vendor-extension-display-v1": {
                "schemaVersion": "agent-foundry.vendor-extension-display.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/vendor-extension-display-v1.schema.json",
                "specPath": null
            },
            "compatibility-v1": {
                "schemaVersion": "agent-foundry.compatibility.v1",
                "version": "1.0.0",
                "schemaPath": "schemas/compatibility-v1.schema.json",
                "specPath": null
            }
        },
        "peers": {
            "agent-toolset": { "repository": "ergondev/agent-toolset", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-guard": { "repository": "ergondev/agent-guard", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-gateway": { "repository": "ergondev/agent-gateway", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-resource": { "repository": "ergondev/agent-resource", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-compaction": { "repository": "ergondev/agent-compaction", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-depot": { "repository": "ergondev/agent-depot", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-dots": { "repository": "ergondev/agent-dots", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-surfaces": { "repository": "ergondev/agent-surfaces", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["compatibility-v1"] },
            "agent-artifacts": { "repository": "ergondev/agent-artifacts", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["artifact-manifest-v1", "artifact-reference-v1", "compatibility-v1"] },
            "agent-broker": { "repository": "ergondev/agent-broker", "versionRange": ">=0.1.0, <1.0.0", "contracts": ["entity-profile-v1", "connected-account-v1", "approval-contract-v1", "encrypted-sync-v1", "compatibility-v1"] }
        }
    }"#;
    let parsed: foundry_validator::CompatibilityManifestV1 =
        serde_json::from_str(sibling_manifest).expect("sibling manifest must parse");
    foundry_validator::validate_compatibility(&parsed, None)
        .expect("sibling repo slug ergondev/agent-toolset must be valid");
    assert!(!foundry_validator::is_valid_repository_slug(
        "ergondev/../escape"
    ));
    assert!(!foundry_validator::is_valid_repository_slug("not-a-slug"));
    assert!(foundry_validator::is_valid_repository_slug(
        "ergondev/agent-toolset"
    ));
}

#[test]
fn read_bounded_rejects_oversized_input() {
    let data = vec![b'a'; foundry_validator::MAX_INPUT_BYTES + 1];
    let err = read_bounded(data.as_slice()).expect_err("must reject > 2 MiB");
    assert!(matches!(
        err,
        ValidatorError::InputTooLarge {
            max_bytes: foundry_validator::MAX_INPUT_BYTES
        }
    ));
    assert!(
        err.to_string()
            .contains(&foundry_validator::MAX_INPUT_BYTES.to_string())
    );
}

#[test]
fn compatibility_rejects_path_traversal_and_missing_spec_path() {
    assert!(!foundry_validator::is_safe_relative_path("/etc/passwd"));
    assert!(!foundry_validator::is_safe_relative_path("../secret.json"));
    assert!(!foundry_validator::is_safe_relative_path(
        "schemas/../../etc/passwd"
    ));
    assert!(!foundry_validator::is_safe_relative_path("schemas\\a.json"));
    assert!(!foundry_validator::is_safe_relative_path(
        "./schemas/a.json"
    ));
    assert!(!foundry_validator::is_safe_relative_path(
        "schemas/./a.json"
    ));
    assert!(!foundry_validator::is_safe_relative_path("schemas//a.json"));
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

    // M2: duplicate keys in `peers` or `contracts` must be rejected.
    let dup_peers = r#"{
        "schemaVersion": "agent-foundry.compatibility.v1",
        "repository": "ergondev/agent-foundry",
        "version": "0.1.0",
        "nextVersion": "0.2.0",
        "contracts": {},
        "peers": {
            "agent-guard": {"repository": "a/b", "versionRange": "^0.1.0", "contracts": []},
            "agent-guard": {"repository": "a/b", "versionRange": "^0.2.0", "contracts": []}
        }
    }"#;
    assert!(
        serde_json::from_str::<foundry_validator::CompatibilityManifestV1>(dup_peers).is_err(),
        "duplicate peer keys must be rejected"
    );

    // L4: StopHookDecision padded past 64 KiB must be rejected.
    let mut padded = b"{\"schemaVersion\":\"agent-foundry.stop-hook.v1\",\"decision\":\"allow\",\"gateId\":null,\"reason\":null,\"severity\":\"enforce\"}".to_vec();
    padded.resize(foundry_stop_hook::MAX_DECISION_BYTES + 16, b' ');
    let err = foundry_validator::validate_bytes(
        foundry_validator::ContractKind::StopHookDecision,
        &padded,
        None,
    )
    .expect_err("decision > 64 KiB must fail");
    assert!(matches!(
        err,
        ValidatorError::InputTooLarge {
            max_bytes: foundry_stop_hook::MAX_DECISION_BYTES
        }
    ));
    assert!(
        err.to_string()
            .contains(&foundry_stop_hook::MAX_DECISION_BYTES.to_string()),
        "error message must report the 64 KiB limit, got: {err}"
    );

    // Encrypted-sync envelopes allow > 2 MiB JSON up to MAX_ENCRYPTED_SYNC_JSON_BYTES (24 MiB).
    let mut padded_es =
        include_bytes!("../../../schemas/fixtures/encrypted-sync-v1/valid/genesis-seq1.json")
            .to_vec();
    padded_es.resize(foundry_validator::MAX_INPUT_BYTES + 1024, b' ');
    foundry_validator::validate_bytes(
        foundry_validator::ContractKind::EncryptedSyncEnvelope,
        &padded_es,
        None,
    )
    .expect("encrypted-sync > 2 MiB and <= 24 MiB must be accepted");

    let mut oversized_es = vec![b' '; foundry_validator::MAX_ENCRYPTED_SYNC_JSON_BYTES + 1];
    oversized_es[0] = b'{';
    let err = foundry_validator::validate_bytes(
        foundry_validator::ContractKind::EncryptedSyncEnvelope,
        &oversized_es,
        None,
    )
    .expect_err("encrypted-sync > 24 MiB must fail");
    assert!(matches!(
        err,
        ValidatorError::InputTooLarge {
            max_bytes: foundry_validator::MAX_ENCRYPTED_SYNC_JSON_BYTES
        }
    ));
    assert!(
        err.to_string()
            .contains(&foundry_validator::MAX_ENCRYPTED_SYNC_JSON_BYTES.to_string()),
        "error message must report the 24 MiB limit, got: {err}"
    );
}

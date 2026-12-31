use foundry_mcp::FoundryMcpServer;
use serde_json::{Value, json};

fn call(server: &FoundryMcpServer, req: Value) -> Value {
    server
        .handle_value(&req)
        .expect("expected JSON-RPC response")
}

#[test]
fn initialize_and_tools_list() {
    let server = FoundryMcpServer::new();

    let init = call(
        &server,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "foundry-mcp");

    let list = call(
        &server,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "foundry_validate_delivery",
            "foundry_validate_stop_hook",
            "foundry_validate_session_launch",
            "foundry_validate_encrypted_sync",
            "foundry_validate_approval_contract",
            "foundry_validate_artifact_manifest",
            "foundry_validate_artifact_reference",
            "foundry_validate_entity_profile",
            "foundry_validate_connected_account",
            "foundry_validate_app_identity",
            "foundry_validate_project_secret_namespace",
            "foundry_compatibility",
        ]
    );
}

#[test]
fn notifications_return_no_response() {
    let server = FoundryMcpServer::new();
    assert!(
        server
            .handle_value(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .is_none()
    );
}

#[test]
fn validate_delivery_and_stop_hook_tools() {
    let server = FoundryMcpServer::new();

    let valid_env: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/message-delivery-v1/valid/committed.json"
    ))
    .unwrap();
    let res = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_delivery",
                "arguments": { "kind": "envelope", "payload": valid_env }
            }
        }),
    );
    assert_eq!(res["result"]["isError"], false);

    let warn_dec: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/stop-hook-v1/decisions/valid/03-block-warn.json"
    ))
    .unwrap();
    let res = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_stop_hook",
                "arguments": { "kind": "decision", "flavour": "claude", "payload": warn_dec }
            }
        }),
    );
    assert_eq!(res["result"]["isError"], false);
    let inner: Value =
        serde_json::from_str(res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["rendered"]["exitCode"], 0);
    assert_eq!(inner["rendered"]["stdout"], "");
}

#[test]
fn compatibility_tool_returns_manifest_and_checks_peer_range() {
    let server = FoundryMcpServer::new();

    let full = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": "foundry_compatibility", "arguments": {} }
        }),
    );
    assert_eq!(full["result"]["isError"], false);
    let manifest: Value =
        serde_json::from_str(full["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(manifest["schemaVersion"], "agent-foundry.compatibility.v1");

    let ok_peer = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "foundry_compatibility",
                "arguments": { "peer": "agent-guard", "version": "0.2.0" }
            }
        }),
    );
    assert_eq!(ok_peer["result"]["isError"], false);

    let bad_peer = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "foundry_compatibility",
                "arguments": { "peer": "agent-guard", "version": "2.0.0" }
            }
        }),
    );
    assert_eq!(bad_peer["result"]["isError"], true);
}

#[test]
fn stdio_rejects_oversized_and_invalid_utf8_lines_and_recovers() {
    use std::io::Cursor;

    let server = FoundryMcpServer::new();
    let mut input = Vec::new();
    // Line 1: oversized (> MAX_LINE_BYTES)
    input.extend(std::iter::repeat_n(b'x', foundry_mcp::MAX_LINE_BYTES + 128));
    input.push(b'\n');
    // Line 2: invalid UTF-8
    input.extend_from_slice(&[0xff, 0xfe, b'\n']);
    // Line 3: valid ping request after recovery
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);
    input.push(b'\n');

    let mut reader = Cursor::new(input);
    let mut output = Vec::new();
    server
        .serve_stdio(&mut reader, &mut output)
        .expect("serve_stdio should handle errors gracefully");

    let text = String::from_utf8(output).expect("valid utf8 output");
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json response"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["id"], 99);
    assert_eq!(lines[2]["result"], json!({}));
}

#[test]
fn rejects_incomplete_decision_and_non_string_tool_args() {
    let server = FoundryMcpServer::new();

    // Missing required `gateId` and `reason` must fail validation.
    let res = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_stop_hook",
                "arguments": {
                    "kind": "decision",
                    "payload": {
                        "schemaVersion": "agent-foundry.stop-hook.v1",
                        "decision": "allow",
                        "severity": "enforce"
                    }
                }
            }
        }),
    );
    assert_eq!(res["result"]["isError"], true);

    // Non-string `kind` must return JSON-RPC -32602 instead of silently defaulting.
    let bad_kind = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_delivery",
                "arguments": { "kind": 123, "payload": {} }
            }
        }),
    );
    assert_eq!(bad_kind["error"]["code"], -32602);

    // M2: duplicate object keys in raw JSON-RPC line must be rejected with -32700.
    let dup_line = r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"foundry_validate_stop_hook","arguments":{"kind":"decision","flavour":"claude","payload":{"schemaVersion":"agent-foundry.stop-hook.v1","decision":"block","gateId":"g1","reason":"fix","severity":"enforce","severity":"warn"}}}}"#;
    let dup_reply: Value = serde_json::from_str(&server.handle_line(dup_line).expect("reply"))
        .expect("valid json error");
    assert_eq!(dup_reply["error"]["code"], -32700);

    // M1: object-form enum variant over MCP must fail validation.
    let obj_enum = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 33,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_stop_hook",
                "arguments": {
                    "kind": "decision",
                    "payload": {
                        "schemaVersion": "agent-foundry.stop-hook.v1",
                        "decision": {"allow": null},
                        "gateId": null,
                        "reason": null,
                        "severity": "enforce"
                    }
                }
            }
        }),
    );
    assert_eq!(obj_enum["result"]["isError"], true);
}

#[test]
fn validate_session_launch_and_caps_serde_errors() {
    let server = FoundryMcpServer::new();
    let valid_spec: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/session-launch-v1/valid/kubernetes-pod.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_session_launch",
                "arguments": { "kind": "spec", "payload": valid_spec }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    // Oversized string in a typed field must have its serde error message capped (<= 256 bytes).
    let huge = "a".repeat(4096);
    let oversized = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_session_launch",
                "arguments": {
                    "kind": "spec",
                    "payload": {
                        "schemaVersion": "agent-foundry.session-launch.v1",
                        "sessionId": "s1",
                        "threadId": "t1",
                        "runId": "r1",
                        "role": "worker",
                        "delegated": huge,
                        "backend": { "kind": "custom" },
                        "resources": { "timeoutSeconds": 60 },
                        "gateway": { "provider": "p", "model": "m", "authRef": "secret://vault/k" }
                    }
                }
            }
        }),
    );
    assert_eq!(oversized["result"]["isError"], true);
    let inner: Value =
        serde_json::from_str(oversized["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let err_msg = inner["errors"][0].as_str().unwrap();
    assert!(
        err_msg.len() <= 256,
        "expected capped error <= 256 bytes, got {}",
        err_msg.len()
    );
}

#[test]
fn validate_encrypted_sync_tool() {
    let server = FoundryMcpServer::new();
    let valid_env: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/encrypted-sync-v1/valid/genesis-seq1.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_encrypted_sync",
                "arguments": { "payload": valid_env }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    let invalid_env: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/encrypted-sync-v1/invalid/seq1-with-prev-hash.json"
    ))
    .unwrap();
    let err = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_encrypted_sync",
                "arguments": { "payload": invalid_env }
            }
        }),
    );
    assert_eq!(err["result"]["isError"], true);
}

#[test]
fn validate_approval_contract_tool() {
    let server = FoundryMcpServer::new();
    let valid_req: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/approval-contract-v1/valid/01-request-with-controls.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 60,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_approval_contract",
                "arguments": { "payload": valid_req }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    let invalid_req: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/approval-contract-v1/invalid/05-invalid-date-time.json"
    ))
    .unwrap();
    let err = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_approval_contract",
                "arguments": { "payload": invalid_req }
            }
        }),
    );
    assert_eq!(err["result"]["isError"], true);

    let dup_line = r#"{"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"foundry_validate_approval_contract","arguments":{"payload":{"schema_version":1,"approval_id":"apr_1","request_hash":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90","decision":"approved","decision":"declined","decided_by":"owner@example.com","actor_kind":"owner","decided_at":"2026-12-27T15:05:12Z","settled":true}}}}"#;
    let dup_reply: Value = serde_json::from_str(&server.handle_line(dup_line).expect("reply"))
        .expect("valid json error");
    assert_eq!(dup_reply["error"]["code"], -32700);

    // M1: large malformed controls array must not amplify error reply size.
    let many_bad_controls = vec![json!(0); 2000];
    let amp_res = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 63,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_approval_contract",
                "arguments": {
                    "payload": {
                        "schema_version": 1,
                        "approval_id": "apr_amp",
                        "request_hash": "",
                        "action": "pod_raise",
                        "grant_scope": "one_shot",
                        "title": "Amplification test",
                        "summary": "Verify bounded error reply.",
                        "expires_at": "2026-12-27T16:30:00Z",
                        "subject": { "node": "worker-01" },
                        "target": {},
                        "controls": many_bad_controls
                    }
                }
            }
        }),
    );
    assert_eq!(amp_res["result"]["isError"], true);
    let amp_text = amp_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        amp_text.len() <= 2048,
        "expected bounded error reply <= 2048 bytes, got {}",
        amp_text.len()
    );

    // M1: 2 KB unknown key must be truncated before echoing.
    let long_key = "k".repeat(2048);
    let mut payload_obj = json!({
        "schema_version": 1,
        "approval_id": "apr_key",
        "request_hash": "",
        "action": "pod_raise",
        "grant_scope": "one_shot",
        "title": "Long key test",
        "summary": "Verify unknown key truncation.",
        "expires_at": "2026-12-27T16:30:00Z",
        "subject": { "node": "worker-01" },
        "target": {}
    });
    payload_obj
        .as_object_mut()
        .unwrap()
        .insert(long_key.clone(), json!(true));
    let key_res = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 64,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_approval_contract",
                "arguments": { "payload": payload_obj }
            }
        }),
    );
    assert_eq!(key_res["result"]["isError"], true);
    let key_text = key_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !key_text.contains(&long_key),
        "expected 2 KB unknown key to be truncated"
    );
    assert!(
        key_text.len() <= 1024,
        "expected compact error reply <= 1024 bytes, got {}",
        key_text.len()
    );
}

#[test]
fn validate_entity_profile_tool() {
    let server = FoundryMcpServer::new();
    let valid_profile: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/entity-profile-v1/valid/01-organization.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 70,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_entity_profile",
                "arguments": { "payload": valid_profile }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    let invalid_profile: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/entity-profile-v1/invalid/02-plaintext-value-on-secret-ref.json"
    ))
    .unwrap();
    let bad = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_entity_profile",
                "arguments": { "payload": invalid_profile }
            }
        }),
    );
    assert_eq!(bad["result"]["isError"], true);
}

#[test]
fn validate_connected_account_tool_and_no_secret_echo() {
    let server = FoundryMcpServer::new();
    let valid_account: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/connected-account-v1/valid/01-oauth2-rotating-proxy.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 80,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_connected_account",
                "arguments": { "payload": valid_account }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    let invalid_account: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/connected-account-v1/invalid/01-plaintext-refresh-token.json"
    ))
    .unwrap();
    let bad = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_connected_account",
                "arguments": { "payload": invalid_account }
            }
        }),
    );
    assert_eq!(bad["result"]["isError"], true);
    let reply_text = bad["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!reply_text.contains("refreshToken"));
    assert!(!reply_text.contains("dummy-secret-value"));
}

#[test]
fn validate_app_identity_and_project_secret_namespace_tools() {
    let server = FoundryMcpServer::new();
    let valid_app: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/app-identity-v1/valid/01-apple-ios-macos-direct.json"
    ))
    .unwrap();
    let ok = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 90,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_app_identity",
                "arguments": { "payload": valid_app }
            }
        }),
    );
    assert_eq!(ok["result"]["isError"], false);

    let invalid_app: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/app-identity-v1/invalid/03-plaintext-secret-field.json"
    ))
    .unwrap();
    let bad = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_app_identity",
                "arguments": { "payload": invalid_app }
            }
        }),
    );
    assert_eq!(bad["result"]["isError"], true);
    let bad_text = bad["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!bad_text.contains("privateKey"));
    assert!(!bad_text.contains("dummy-secret-value"));

    let valid_ns: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/project-secret-namespace-v1/valid/01-standing-project-access.json"
    ))
    .unwrap();
    let ok_ns = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_project_secret_namespace",
                "arguments": { "payload": valid_ns }
            }
        }),
    );
    assert_eq!(ok_ns["result"]["isError"], false);

    let invalid_ns: Value = serde_json::from_str(include_str!(
        "../../../schemas/fixtures/project-secret-namespace-v1/invalid/03-plaintext-secret-field.json"
    ))
    .unwrap();
    let bad_ns = call(
        &server,
        json!({
            "jsonrpc": "2.0",
            "id": 93,
            "method": "tools/call",
            "params": {
                "name": "foundry_validate_project_secret_namespace",
                "arguments": { "payload": invalid_ns }
            }
        }),
    );
    assert_eq!(bad_ns["result"]["isError"], true);
    let bad_ns_text = bad_ns["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!bad_ns_text.contains("apiKey"));
    assert!(!bad_ns_text.contains("dummy-secret-value"));
}

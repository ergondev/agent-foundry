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

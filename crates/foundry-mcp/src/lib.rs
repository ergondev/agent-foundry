//! In-process JSON-RPC 2.0 handler for the `foundry-mcp` stdio server.

use foundry_delivery::{
    DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, validate_envelope,
    validate_transition_event,
};
use foundry_stop_hook::{
    ProviderFlavour, StopHookDecisionV1, StopHookRequestV1, format_for_flavour, validate_decision,
    validate_request,
};
use foundry_validator::{
    CompatibilityManifestV1, check_peer_compatibility, validate_compatibility,
};
use serde_json::{Value, json};

/// Embedded copy of the repository's canonical `compatibility.json`.
pub const DEFAULT_COMPATIBILITY_JSON: &str = include_str!("../../../compatibility.json");

/// Protocol version advertised during MCP `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// JSON-RPC 2.0 handler exposing Agent Foundry contract tools.
#[derive(Debug, Clone)]
pub struct FoundryMcpServer {
    manifest: CompatibilityManifestV1,
}

impl Default for FoundryMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl FoundryMcpServer {
    /// Creates a new server backed by the embedded `compatibility.json`.
    pub fn new() -> Self {
        let manifest: CompatibilityManifestV1 = serde_json::from_str(DEFAULT_COMPATIBILITY_JSON)
            .expect("embedded compatibility.json must parse");
        validate_compatibility(&manifest, None).expect("embedded compatibility.json must be valid");
        Self { manifest }
    }

    /// Creates a new server with a custom validated [`CompatibilityManifestV1`].
    pub fn with_manifest(manifest: CompatibilityManifestV1) -> Self {
        Self { manifest }
    }

    /// Handles a single raw JSON-RPC 2.0 line. Returns `None` for notifications.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(
                    json_rpc_error(Value::Null, -32700, &format!("parse error: {err}")).to_string(),
                );
            }
        };
        self.handle_value(&req).map(|v| v.to_string())
    }

    /// Handles a parsed JSON-RPC 2.0 message. Returns `None` for notifications.
    pub fn handle_value(&self, req: &Value) -> Option<Value> {
        let Some(obj) = req.as_object() else {
            return Some(json_rpc_error(
                Value::Null,
                -32600,
                "request must be an object",
            ));
        };

        let id = obj.get("id").cloned();
        let method = match obj.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return Some(json_rpc_error(
                    id.unwrap_or(Value::Null),
                    -32600,
                    "missing or invalid method",
                ));
            }
        };
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no `id`.
        let req_id = id?;

        let response = match method {
            "initialize" => json_rpc_result(
                req_id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "foundry-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            ),
            "ping" => json_rpc_result(req_id, json!({})),
            "tools/list" => json_rpc_result(req_id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tool_call(req_id, &params),
            other => json_rpc_error(req_id, -32601, &format!("method not found: {other}")),
        };

        Some(response)
    }

    fn handle_tool_call(&self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return json_rpc_error(id, -32602, "tools/call requires string parameter 'name'");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome = match name {
            "foundry_validate_delivery" => call_validate_delivery(&args),
            "foundry_validate_stop_hook" => call_validate_stop_hook(&args),
            "foundry_compatibility" => self.call_compatibility(&args),
            other => return json_rpc_error(id, -32602, &format!("unknown tool: {other}")),
        };

        match outcome {
            Ok((is_error, body)) => json_rpc_result(
                id,
                json!({
                    "content": [
                        {
                            "type": "text",
                            "text": body.to_string(),
                        }
                    ],
                    "isError": is_error,
                }),
            ),
            Err(msg) => json_rpc_error(id, -32602, &msg),
        }
    }

    fn call_compatibility(&self, args: &Value) -> Result<(bool, Value), String> {
        let peer = args.get("peer").and_then(Value::as_str);
        let version = args.get("version").and_then(Value::as_str);

        match (peer, version) {
            (None, None) => Ok((
                false,
                serde_json::to_value(&self.manifest).map_err(|e| e.to_string())?,
            )),
            (Some(peer_name), Some(ver)) => {
                match check_peer_compatibility(&self.manifest, peer_name, ver) {
                    Ok((compatible, range)) => Ok((
                        !compatible,
                        json!({
                            "peer": peer_name,
                            "version": ver,
                            "versionRange": range,
                            "compatible": compatible,
                        }),
                    )),
                    Err(err) => Ok((true, json!({ "valid": false, "error": err.to_string() }))),
                }
            }
            _ => Err(
                "provide both 'peer' and 'version', or neither to return the full manifest"
                    .to_string(),
            ),
        }
    }
}

fn call_validate_delivery(args: &Value) -> Result<(bool, Value), String> {
    let payload = args
        .get("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("envelope");

    match kind {
        "envelope" => {
            let parsed: Result<MessageDeliveryEnvelopeV1, _> =
                serde_json::from_value(payload.clone());
            match parsed {
                Err(err) => Ok((true, json!({ "valid": false, "errors": [err.to_string()] }))),
                Ok(env) => match validate_envelope(&env) {
                    Ok(()) => Ok((false, json!({ "valid": true, "kind": "envelope" }))),
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "envelope", "errors": err.violations }),
                    )),
                },
            }
        }
        "event" => {
            let parsed: Result<DeliveryTransitionEventV1, _> =
                serde_json::from_value(payload.clone());
            match parsed {
                Err(err) => Ok((true, json!({ "valid": false, "errors": [err.to_string()] }))),
                Ok(evt) => match validate_transition_event(&evt) {
                    Ok(()) => Ok((false, json!({ "valid": true, "kind": "event" }))),
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "event", "errors": err.violations }),
                    )),
                },
            }
        }
        other => Err(format!(
            "invalid kind '{other}' (expected 'envelope' or 'event')"
        )),
    }
}

fn call_validate_stop_hook(args: &Value) -> Result<(bool, Value), String> {
    let payload = args
        .get("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("request");

    match kind {
        "request" => {
            let parsed: Result<StopHookRequestV1, _> = serde_json::from_value(payload.clone());
            match parsed {
                Err(err) => Ok((true, json!({ "valid": false, "errors": [err.to_string()] }))),
                Ok(req) => match validate_request(&req) {
                    Ok(()) => Ok((false, json!({ "valid": true, "kind": "request" }))),
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "request", "errors": err.violations }),
                    )),
                },
            }
        }
        "decision" => {
            let parsed: Result<StopHookDecisionV1, _> = serde_json::from_value(payload.clone());
            match parsed {
                Err(err) => Ok((true, json!({ "valid": false, "errors": [err.to_string()] }))),
                Ok(dec) => match validate_decision(&dec) {
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "decision", "errors": err.violations }),
                    )),
                    Ok(()) => {
                        let mut body = json!({ "valid": true, "kind": "decision" });
                        if let Some(flavour_str) = args.get("flavour").and_then(Value::as_str) {
                            let flavour: ProviderFlavour = flavour_str.parse()?;
                            let rendered =
                                format_for_flavour(&dec, flavour).map_err(|e| e.to_string())?;
                            body["flavour"] = json!(flavour.to_string());
                            body["rendered"] =
                                serde_json::to_value(rendered).map_err(|e| e.to_string())?;
                        }
                        Ok((false, body))
                    }
                },
            }
        }
        other => Err(format!(
            "invalid kind '{other}' (expected 'request' or 'decision')"
        )),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "foundry_validate_delivery",
            "description": "Validate a MessageDeliveryEnvelopeV1 or DeliveryTransitionEventV1 JSON payload against agent-foundry.message-delivery.v1 invariants.",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["envelope", "event"],
                        "default": "envelope"
                    },
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_stop_hook",
            "description": "Validate a StopHookRequestV1 or StopHookDecisionV1 JSON payload, optionally translating a valid decision to a provider flavour.",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["request", "decision"],
                        "default": "request"
                    },
                    "flavour": {
                        "type": "string",
                        "enum": ["canonical", "claude", "codex", "agy-stop", "exit2"]
                    },
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_compatibility",
            "description": "Return the parsed compatibility.json manifest or check a peer repository version against its declared SemVer range.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peer": {
                        "type": "string"
                    },
                    "version": {
                        "type": "string"
                    }
                }
            }
        }
    ])
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

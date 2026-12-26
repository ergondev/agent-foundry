//! In-process JSON-RPC 2.0 handler for the `foundry-mcp` stdio server.

use std::io::{self, BufRead, Write};

use foundry_delivery::{
    DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, validate_envelope,
    validate_transition_event,
};
use foundry_stop_hook::{
    ProviderFlavour, StopHookDecisionV1, StopHookRequestV1, format_for_flavour, validate_decision,
    validate_request,
};
use foundry_validator::{
    CompatibilityManifestV1, MAX_INPUT_BYTES, check_peer_compatibility, validate_compatibility,
};
use serde_json::{Value, json};

/// Maximum bytes allowed for a single JSON-RPC line on stdio (2 MiB).
pub const MAX_LINE_BYTES: usize = MAX_INPUT_BYTES;

/// Result of reading one bounded newline-delimited frame from stdio.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    /// Complete UTF-8 line (with trailing `\r\n` or `\n` stripped).
    Line(String),
    /// Line exceeded the configured byte limit; remainder through `\n` was discarded.
    TooLarge,
    /// Line contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// Clean end-of-file with no remaining bytes.
    Eof,
}

/// Reads one newline-delimited line from `reader` without ever buffering more
/// than `max_bytes`. If a line exceeds `max_bytes`, the remaining bytes up to
/// the next `\n` (or EOF) are discarded in fixed-size buffer chunks.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut saw_any = false;
    let mut discarding = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(LineRead::Eof);
            }
            if discarding {
                return Ok(LineRead::TooLarge);
            }
            break;
        }
        saw_any = true;

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !discarding {
                let slice = &available[..nl_pos];
                if buf.len().saturating_add(slice.len()) > max_bytes {
                    discarding = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(slice);
                }
            }
            reader.consume(nl_pos + 1);
            if discarding {
                return Ok(LineRead::TooLarge);
            }
            break;
        } else {
            let chunk_len = available.len();
            if !discarding {
                if buf.len().saturating_add(chunk_len) > max_bytes {
                    discarding = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(available);
                }
            }
            reader.consume(chunk_len);
        }
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }

    match String::from_utf8(buf) {
        Ok(s) => Ok(LineRead::Line(s)),
        Err(_) => Ok(LineRead::InvalidUtf8),
    }
}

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

    /// Serves newline-delimited JSON-RPC 2.0 messages over bounded stdio streams.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        loop {
            match read_bounded_line(reader, MAX_LINE_BYTES)? {
                LineRead::Eof => break,
                LineRead::TooLarge => {
                    let err = json_rpc_error(
                        Value::Null,
                        -32600,
                        &format!("request exceeds maximum allowed size of {MAX_LINE_BYTES} bytes"),
                    );
                    writeln!(writer, "{err}")?;
                    writer.flush()?;
                }
                LineRead::InvalidUtf8 => {
                    let err = json_rpc_error(Value::Null, -32700, "parse error: invalid UTF-8");
                    writeln!(writer, "{err}")?;
                    writer.flush()?;
                }
                LineRead::Line(line) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if let Some(reply) = self.handle_line(&line) {
                        writeln!(writer, "{reply}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Handles a single raw JSON-RPC 2.0 line. Returns `None` for notifications.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        if line.len() > MAX_LINE_BYTES {
            return Some(
                json_rpc_error(
                    Value::Null,
                    -32600,
                    &format!("request exceeds maximum allowed size of {MAX_LINE_BYTES} bytes"),
                )
                .to_string(),
            );
        }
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

        let id = match obj.get("id") {
            None => None,
            Some(v @ (Value::Null | Value::Number(_) | Value::String(_))) => Some(v.clone()),
            Some(_) => {
                return Some(json_rpc_error(
                    Value::Null,
                    -32600,
                    "id must be a string, number, or null",
                ));
            }
        };

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(json_rpc_error(
                id.unwrap_or(Value::Null),
                -32600,
                "jsonrpc must equal '2.0'",
            ));
        }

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
        let Some(params_obj) = params.as_object() else {
            return json_rpc_error(id, -32602, "tools/call params must be an object");
        };
        let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
            return json_rpc_error(id, -32602, "tools/call requires string parameter 'name'");
        };
        let args = match params_obj.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return json_rpc_error(id, -32602, "tools/call 'arguments' must be an object");
            }
        };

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
        let peer = optional_str_arg(args, "peer")?;
        let version = optional_str_arg(args, "version")?;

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

fn optional_str_arg<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>, String> {
    match args.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("argument '{field}' must be a string")),
    }
}

fn call_validate_delivery(args: &Value) -> Result<(bool, Value), String> {
    let payload = args
        .get("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;
    let kind = optional_str_arg(args, "kind")?.unwrap_or("envelope");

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
    let kind = optional_str_arg(args, "kind")?.unwrap_or("request");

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
                        if let Some(flavour_str) = optional_str_arg(args, "flavour")? {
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

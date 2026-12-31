//! In-process JSON-RPC 2.0 handler for the `foundry-mcp` stdio server.

use std::fmt;
use std::io::{self, BufRead, Write};

use foundry_delivery::{
    DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, validate_envelope,
    validate_transition_event,
};
use foundry_encrypted_sync::{
    EncryptedEnvelopeV1, EncryptedSyncError, validate_envelope as validate_encrypted_sync_envelope,
};
use foundry_session::{
    SessionLaunchSpecV1, SessionStatusV1, validate_session_launch_spec, validate_session_status,
};
use foundry_stop_hook::{
    ProviderFlavour, StopHookDecisionV1, StopHookRequestV1, format_for_flavour, validate_decision,
    validate_request,
};
use foundry_validator::{
    CompatibilityManifestV1, MAX_INPUT_BYTES, check_peer_compatibility,
    validate_app_identity_value, validate_approval_contract_value,
    validate_artifact_manifest_value, validate_artifact_reference_value, validate_compatibility,
    validate_connected_account_value, validate_entity_profile_value,
    validate_project_secret_namespace_value,
};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

/// Maximum bytes allowed for a single JSON-RPC line on stdio (2 MiB).
///
/// Control-plane inline validation uses this bounded 2 MiB transport cap.
/// For full-size `encrypted-sync-v1` envelopes (up to 16 MiB ciphertext /
/// 24 MiB JSON), use `foundry-validate validate encrypted-sync <path|->`.
pub const MAX_LINE_BYTES: usize = MAX_INPUT_BYTES;

/// Maximum characters echoed from untrusted identifiers in error messages.
const MAX_ERR_LABEL_CHARS: usize = 64;
/// Maximum bytes echoed from serde parse/deserialization errors in MCP replies.
const MAX_SERDE_ERROR_BYTES: usize = 256;

fn sanitize_and_cap_error(msg: &str) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for ch in msg.chars() {
        let mut buf = [0u8; 16];
        let piece: &str = if ch.is_control() {
            let mut n = 0;
            for b in ch
                .escape_default()
                .flat_map(|c| c.encode_utf8(&mut [0; 4]).bytes().collect::<Vec<_>>())
            {
                if n < buf.len() {
                    buf[n] = b;
                    n += 1;
                }
            }
            std::str::from_utf8(&buf[..n]).unwrap_or("?")
        } else {
            ch.encode_utf8(&mut buf[..4])
        };
        if out.len() + piece.len() > MAX_SERDE_ERROR_BYTES.saturating_sub(3) {
            truncated = true;
            break;
        }
        out.push_str(piece);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn short_label(value: &str) -> String {
    let mut out = String::new();
    for (count, ch) in value.chars().enumerate() {
        if count >= MAX_ERR_LABEL_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// JSON value wrapper whose `Deserialize` implementation rejects duplicate object keys
/// anywhere in the parsed tree.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictValueVisitor;

        impl<'de> Visitor<'de> for StrictValueVisitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(|n| StrictValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                StrictValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<StrictValue>()? {
                    vec.push(elem.0);
                }
                Ok(StrictValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = Map::new();
                while let Some((k, v)) = map.next_entry::<String, StrictValue>()? {
                    if obj.contains_key(&k) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    obj.insert(k, v.0);
                }
                Ok(StrictValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(StrictValueVisitor)
    }
}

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
        let req: StrictValue = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                let capped = sanitize_and_cap_error(&err.to_string());
                return Some(
                    json_rpc_error(Value::Null, -32700, &format!("parse error: {capped}"))
                        .to_string(),
                );
            }
        };
        self.handle_owned_value(req.0).map(|v| v.to_string())
    }

    /// Handles a parsed JSON-RPC 2.0 message. Returns `None` for notifications.
    pub fn handle_value(&self, req: &Value) -> Option<Value> {
        self.handle_owned_value(req.clone())
    }

    fn handle_owned_value(&self, req: Value) -> Option<Value> {
        let Value::Object(mut obj) = req else {
            return Some(json_rpc_error(
                Value::Null,
                -32600,
                "request must be an object",
            ));
        };

        let id = match obj.remove("id") {
            None => None,
            Some(v @ (Value::Null | Value::Number(_) | Value::String(_))) => Some(v),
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

        let method = match obj.remove("method") {
            Some(Value::String(m)) => m,
            _ => {
                return Some(json_rpc_error(
                    id.unwrap_or(Value::Null),
                    -32600,
                    "missing or invalid method",
                ));
            }
        };
        let params = obj.remove("params").unwrap_or(Value::Null);

        // Notifications have no `id`.
        let req_id = id?;

        let response = match method.as_str() {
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
            "tools/call" => self.handle_tool_call(req_id, params),
            other => json_rpc_error(
                req_id,
                -32601,
                &format!("method not found: {}", short_label(other)),
            ),
        };

        Some(response)
    }

    fn handle_tool_call(&self, id: Value, params: Value) -> Value {
        let Value::Object(mut params_obj) = params else {
            return json_rpc_error(id, -32602, "tools/call params must be an object");
        };
        let Some(Value::String(name)) = params_obj.remove("name") else {
            return json_rpc_error(id, -32602, "tools/call requires string parameter 'name'");
        };
        let mut args = match params_obj.remove("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map,
            Some(_) => {
                return json_rpc_error(id, -32602, "tools/call 'arguments' must be an object");
            }
        };

        let outcome = match name.as_str() {
            "foundry_validate_delivery" => call_validate_delivery(&mut args),
            "foundry_validate_stop_hook" => call_validate_stop_hook(&mut args),
            "foundry_validate_session_launch" => call_validate_session_launch(&mut args),
            "foundry_validate_encrypted_sync" => call_validate_encrypted_sync(&mut args),
            "foundry_validate_approval_contract" => call_validate_approval_contract(&mut args),
            "foundry_validate_artifact_manifest" => call_validate_artifact_manifest(&mut args),
            "foundry_validate_artifact_reference" => call_validate_artifact_reference(&mut args),
            "foundry_validate_entity_profile" => call_validate_entity_profile(&mut args),
            "foundry_validate_connected_account" => call_validate_connected_account(&mut args),
            "foundry_validate_app_identity" => call_validate_app_identity(&mut args),
            "foundry_validate_project_secret_namespace" => {
                call_validate_project_secret_namespace(&mut args)
            }
            "foundry_compatibility" => self.call_compatibility(&args),
            other => {
                return json_rpc_error(
                    id,
                    -32602,
                    &format!("unknown tool: {}", short_label(other)),
                );
            }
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

    fn call_compatibility(&self, args: &Map<String, Value>) -> Result<(bool, Value), String> {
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

fn optional_str_arg<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match args.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("argument '{field}' must be a string")),
    }
}

fn call_validate_delivery(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    let kind = optional_str_arg(args, "kind")?
        .unwrap_or("envelope")
        .to_owned();
    let payload = args
        .remove("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;

    match kind.as_str() {
        "envelope" => {
            let parsed: Result<MessageDeliveryEnvelopeV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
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
            let parsed: Result<DeliveryTransitionEventV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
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
            "invalid kind '{}' (expected 'envelope' or 'event')",
            short_label(other)
        )),
    }
}

fn call_validate_stop_hook(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    let kind = optional_str_arg(args, "kind")?
        .unwrap_or("request")
        .to_owned();
    let flavour_opt = optional_str_arg(args, "flavour")?.map(str::to_owned);
    let payload = args
        .remove("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;

    match kind.as_str() {
        "request" => {
            let parsed: Result<StopHookRequestV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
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
            let parsed: Result<StopHookDecisionV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
                Ok(dec) => match validate_decision(&dec) {
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "decision", "errors": err.violations }),
                    )),
                    Ok(()) => {
                        let mut body = json!({ "valid": true, "kind": "decision" });
                        if let Some(flavour_str) = flavour_opt {
                            let flavour: ProviderFlavour = flavour_str.parse().map_err(|_| {
                                format!(
                                    "unknown provider flavour '{}' (expected canonical|claude|codex|agy-stop|exit2)",
                                    short_label(&flavour_str)
                                )
                            })?;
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
            "invalid kind '{}' (expected 'request' or 'decision')",
            short_label(other)
        )),
    }
}

fn call_validate_session_launch(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    let kind = optional_str_arg(args, "kind")?.unwrap_or("spec").to_owned();
    let payload = args
        .remove("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;

    match kind.as_str() {
        "spec" => {
            let parsed: Result<SessionLaunchSpecV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
                Ok(spec) => match validate_session_launch_spec(&spec) {
                    Ok(()) => Ok((false, json!({ "valid": true, "kind": "spec" }))),
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "spec", "errors": err.violations }),
                    )),
                },
            }
        }
        "status" => {
            let parsed: Result<SessionStatusV1, _> = serde_json::from_value(payload);
            match parsed {
                Err(err) => Ok((
                    true,
                    json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
                )),
                Ok(status) => match validate_session_status(&status) {
                    Ok(()) => Ok((false, json!({ "valid": true, "kind": "status" }))),
                    Err(err) => Ok((
                        true,
                        json!({ "valid": false, "kind": "status", "errors": err.violations }),
                    )),
                },
            }
        }
        other => Err(format!(
            "invalid kind '{}' (expected 'spec' or 'status')",
            short_label(other)
        )),
    }
}

fn call_validate_encrypted_sync(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    let payload = args
        .remove("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;
    let parsed: Result<EncryptedEnvelopeV1, _> = serde_json::from_value(payload);
    match parsed {
        Err(err) => Ok((
            true,
            json!({ "valid": false, "errors": [sanitize_and_cap_error(&err.to_string())] }),
        )),
        Ok(env) => match validate_encrypted_sync_envelope(&env) {
            Ok(()) => Ok((false, json!({ "valid": true, "kind": "envelope" }))),
            Err(EncryptedSyncError::ValidationFailed { violations }) => Ok((
                true,
                json!({ "valid": false, "kind": "envelope", "errors": violations }),
            )),
            Err(err) => Ok((
                true,
                json!({ "valid": false, "kind": "envelope", "errors": [err.to_string()] }),
            )),
        },
    }
}

fn call_validate_approval_contract(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    call_value_validator(args, "approval-contract", validate_approval_contract_value)
}

fn call_validate_artifact_manifest(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    call_value_validator(args, "artifact-manifest", validate_artifact_manifest_value)
}

fn call_validate_artifact_reference(
    args: &mut Map<String, Value>,
) -> Result<(bool, Value), String> {
    call_value_validator(
        args,
        "artifact-reference",
        validate_artifact_reference_value,
    )
}

fn call_validate_entity_profile(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    call_value_validator(args, "entity-profile", validate_entity_profile_value)
}

fn call_validate_connected_account(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    call_value_validator(args, "connected-account", validate_connected_account_value)
}

fn call_validate_app_identity(args: &mut Map<String, Value>) -> Result<(bool, Value), String> {
    call_value_validator(args, "app-identity", validate_app_identity_value)
}

fn call_validate_project_secret_namespace(
    args: &mut Map<String, Value>,
) -> Result<(bool, Value), String> {
    call_value_validator(
        args,
        "project-secret-namespace",
        validate_project_secret_namespace_value,
    )
}

fn call_value_validator(
    args: &mut Map<String, Value>,
    kind: &str,
    validator: fn(&Value) -> Result<(), Vec<String>>,
) -> Result<(bool, Value), String> {
    const MAX_MCP_ERRORS: usize = 32;
    let payload = args
        .remove("payload")
        .ok_or_else(|| "missing required argument 'payload'".to_string())?;
    match validator(&payload) {
        Ok(()) => Ok((false, json!({ "valid": true, "kind": kind }))),
        Err(errors) => {
            let truncated = errors.len() > MAX_MCP_ERRORS;
            let mut capped: Vec<String> = errors
                .iter()
                .take(MAX_MCP_ERRORS)
                .map(|e| sanitize_and_cap_error(e))
                .collect();
            if truncated {
                capped.push("additional validation errors omitted".to_string());
            }
            Ok((
                true,
                json!({ "valid": false, "kind": kind, "errors": capped }),
            ))
        }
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
            "name": "foundry_validate_session_launch",
            "description": "Validate a SessionLaunchSpecV1 or SessionStatusV1 JSON payload against agent-foundry.session-launch.v1 invariants.",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["spec", "status"],
                        "default": "spec"
                    },
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_encrypted_sync",
            "description": "Validate an EncryptedEnvelopeV1 JSON payload against agent-foundry.encrypted-sync.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit; use foundry-validate CLI for envelopes up to 24 MiB JSON / 16 MiB ciphertext).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_approval_contract",
            "description": "Validate a StructuredApprovalRequest or StructuredApprovalDecision JSON payload against agent-resource.approval-contract.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_artifact_manifest",
            "description": "Validate an ArtifactManifestV1 JSON payload against agent-foundry.artifact-manifest.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_artifact_reference",
            "description": "Validate an ArtifactReferenceV1 JSON payload against agent-foundry.artifact-reference.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_entity_profile",
            "description": "Validate an EntityProfileV1 JSON payload against agent-foundry.entity-profile.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_connected_account",
            "description": "Validate a ConnectedAccountV1 JSON payload against agent-foundry.connected-account.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_app_identity",
            "description": "Validate an AppIdentityV1 JSON payload against agent-foundry.app-identity.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "payload": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "foundry_validate_project_secret_namespace",
            "description": "Validate a ProjectSecretNamespaceV1 JSON payload against agent-foundry.project-secret-namespace.v1 invariants (subject to the 2 MiB MCP JSON-RPC line limit).",
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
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

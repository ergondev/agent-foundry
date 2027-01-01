//! Secret scrubbing for CLI arguments (`--mcp-config`) and environment variables.
//!
//! Ensures literal credentials never appear in Pod `args`, `command`, or plaintext
//! `env[].value` entries: every credential is extracted into a per-session Kubernetes
//! `Secret` and referenced via `valueFrom.secretKeyRef`.

use std::collections::BTreeMap;

use serde_json::Value;

const SECRET_PREFIX: &str = "T3_MCP_AUTH_";

const SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
];

/// Environment variables that must NEVER be forwarded into an agent Pod because they
/// inject code or redirect auth to host/vendor credentials.
const BLOCKED_ENV_VARS: &[&str] = &[
    "NODE_OPTIONS",
    "NODE_PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "CLOUD_SHELL",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// Baseline non-secret T3/session environment variables safe to pass through.
const DEFAULT_PLAIN_ALLOWLIST: &[&str] = &[
    "MCP_TOOL_TIMEOUT",
    "T3CODE_THREAD_ID",
    "T3CODE_LAN",
    "T3_MCP_URL",
    "T3_PI_RUNTIME_MODE",
    "T3_PI_MCP_EXTENSION_PATH",
    "TERM",
    "LANG",
    "LC_ALL",
    "NO_COLOR",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_HOME",
    "GEMINI_CLI_HOME",
    "KIMI_CODE_HOME",
    "GROK_HOME",
    "OPENCODE_CONFIG_DIR",
    "ZCODE_HOME",
    "PI_CODING_AGENT_DIR",
    "OPENAI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "AGY_LLM_GATEWAY_URL",
    "GOOGLE_GEMINI_BASE_URL",
    "ZCODE_GATEWAY_URL",
    "GROK_XAI_API_BASE_URL",
    "GROK_CLI_CHAT_PROXY_BASE_URL",
    "AGY_ACP_FORCE_FILE_STORAGE",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
];

/// Known provider credential environment variables that MUST be routed into a
/// Kubernetes `Secret` (never plaintext Pod env).
const PROVIDER_SECRET_ENV_VARS: &[&str] = &[
    "T3_MCP_BEARER_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "GEMINI_API_KEY",
    "AGY_LLM_GATEWAY_API_KEY",
    "XAI_API_KEY",
    "KIMI_API_KEY",
    "ZCODE_API_KEY",
];

/// Scrubs literal credentials from `--mcp-config` JSON arguments, replacing them
/// with `${T3_MCP_AUTH_<n>}` placeholders and returning `(scrubbed_args, secrets)`.
pub fn scrub_mcp_config_args(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut secrets = BTreeMap::new();
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if arg == "--mcp-config" {
            out.push(arg.clone());
            i += 1;
            while i < args.len() && !args[i].starts_with("--") {
                out.push(scrub_single_mcp_config(&args[i], &mut secrets));
                i += 1;
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--mcp-config=") {
            out.push(format!(
                "--mcp-config={}",
                scrub_single_mcp_config(rest, &mut secrets)
            ));
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }

    (out, secrets)
}

fn scrub_single_mcp_config(text: &str, secrets: &mut BTreeMap<String, String>) -> String {
    let Ok(mut cfg) = serde_json::from_str::<Value>(text) else {
        return text.to_string();
    };
    let Some(servers) = cfg.get_mut("mcpServers").and_then(Value::as_object_mut) else {
        return text.to_string();
    };

    for server in servers.values_mut() {
        let Some(headers) = server.get_mut("headers").and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, val) in headers.iter_mut() {
            let Some(raw) = val.as_str() else {
                continue;
            };
            if raw.contains("${") {
                continue;
            }

            let replacement = if let Some((prefix, token)) = split_bearer(raw) {
                let var = intern_secret(secrets, token);
                Some(format!("{prefix}${{{var}}}"))
            } else if SECRET_HEADER_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
                let var = intern_secret(secrets, raw);
                Some(format!("${{{var}}}"))
            } else {
                None
            };

            if let Some(next) = replacement {
                *val = Value::String(next);
            }
        }
    }

    serde_json::to_string(&cfg).unwrap_or_else(|_| text.to_string())
}

fn split_bearer(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim_start();
    let leading_ws = raw.len() - trimmed.len();
    if trimmed.len() <= 7 {
        return None;
    }
    let head = &trimmed[..7];
    if !head.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let after_bearer = &trimmed[7..];
    let token = after_bearer.trim_start();
    if token.is_empty() {
        return None;
    }
    let prefix_end = leading_ws + 7 + (after_bearer.len() - token.len());
    Some((&raw[..prefix_end], token))
}

fn intern_secret(secrets: &mut BTreeMap<String, String>, token: &str) -> String {
    if let Some((existing, _)) = secrets.iter().find(|(_, v)| v.as_str() == token) {
        return existing.clone();
    }
    let var = format!("{SECRET_PREFIX}{}", secrets.len() + 1);
    secrets.insert(var.clone(), token.to_string());
    var
}

/// Classifies caller environment variables into `(plain_env, secret_env)` for an agent Pod.
///
/// - Dangerous injection variables are always dropped.
/// - Any variable whose name indicates a secret (`*_API_KEY`, `*_TOKEN`, `*_SECRET`,
///   `*_PASSWORD`) or is in `PROVIDER_SECRET_ENV_VARS` is routed strictly to `secret_env`.
/// - For `gemini` / `agy`, `GOOGLE_GENAI_USE_VERTEXAI` is forced to `"false"` so calls
///   never bypass the configured gateway to Vertex AI.
pub fn classify_provider_env(
    provider: &str,
    caller_env: &BTreeMap<String, String>,
    extra_allowlist: &[String],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut plain = BTreeMap::new();
    let mut secret = BTreeMap::new();

    for (k, v) in caller_env {
        if BLOCKED_ENV_VARS.contains(&k.as_str()) {
            continue;
        }
        if v.is_empty() {
            continue;
        }
        if PROVIDER_SECRET_ENV_VARS.contains(&k.as_str()) || is_secret_var_name(k) {
            if PROVIDER_SECRET_ENV_VARS.contains(&k.as_str())
                || extra_allowlist.iter().any(|a| a == k)
            {
                secret.insert(k.clone(), v.clone());
            }
            continue;
        }
        if DEFAULT_PLAIN_ALLOWLIST.contains(&k.as_str()) || extra_allowlist.iter().any(|a| a == k) {
            plain.insert(k.clone(), v.clone());
        }
    }

    if matches!(provider, "gemini" | "agy") {
        plain.insert("GOOGLE_GENAI_USE_VERTEXAI".to_string(), "false".to_string());
    }

    (plain, secret)
}

fn is_secret_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.contains("BEARER")
        || upper.contains("PRIVATE_KEY")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_bearer_and_api_key_headers_and_deduplicates() {
        let cfg = r#"{"mcpServers":{"a":{"url":"http://10.0.0.1:3773/mcp","headers":{"Authorization":"Bearer tok-123","X-API-Key":"key-xyz"}},"b":{"url":"http://10.0.0.2:3773/mcp","headers":{"Authorization":"Bearer tok-123"}}}}"#;
        let args = vec![
            "--input-format".to_string(),
            "stream-json".to_string(),
            "--mcp-config".to_string(),
            cfg.to_string(),
        ];

        let (scrubbed, secrets) = scrub_mcp_config_args(&args);
        assert_eq!(secrets.len(), 2);
        assert_eq!(
            secrets.get("T3_MCP_AUTH_1").map(String::as_str),
            Some("tok-123")
        );
        assert_eq!(
            secrets.get("T3_MCP_AUTH_2").map(String::as_str),
            Some("key-xyz")
        );
        assert!(!scrubbed[3].contains("tok-123"));
        assert!(!scrubbed[3].contains("key-xyz"));
        assert!(scrubbed[3].contains("Bearer ${T3_MCP_AUTH_1}"));
        assert!(scrubbed[3].contains("${T3_MCP_AUTH_2}"));
    }

    #[test]
    fn classifies_env_dropping_injection_and_routing_secrets() {
        let mut caller = BTreeMap::new();
        caller.insert("NODE_OPTIONS".to_string(), "--require /evil.js".to_string());
        caller.insert("OPENAI_API_KEY".to_string(), "sk-test-secret".to_string());
        caller.insert(
            "OPENAI_BASE_URL".to_string(),
            "http://gateway.local/v1".to_string(),
        );
        caller.insert("T3CODE_THREAD_ID".to_string(), "thread-1".to_string());
        caller.insert("UNRELATED_HOST_VAR".to_string(), "ignored".to_string());

        let (plain, secret) = classify_provider_env("gemini", &caller, &[]);
        assert!(!plain.contains_key("NODE_OPTIONS"));
        assert!(!plain.contains_key("OPENAI_API_KEY"));
        assert!(!plain.contains_key("UNRELATED_HOST_VAR"));
        assert_eq!(
            plain.get("OPENAI_BASE_URL").map(String::as_str),
            Some("http://gateway.local/v1")
        );
        assert_eq!(
            plain.get("GOOGLE_GENAI_USE_VERTEXAI").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            secret.get("OPENAI_API_KEY").map(String::as_str),
            Some("sk-test-secret")
        );
    }
}

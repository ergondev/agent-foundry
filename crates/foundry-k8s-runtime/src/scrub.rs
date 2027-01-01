//! Secret scrubbing for CLI arguments (`--mcp-config`, `--settings`) and environment variables.
//!
//! Ensures literal credentials never appear in Pod `args`, `command`, or plaintext
//! `env[].value` entries: every credential is extracted into a per-session Kubernetes
//! `Secret` and referenced via `valueFrom.secretKeyRef`.

use std::collections::BTreeMap;

use serde_json::Value;
use url::Url;

const SECRET_PREFIX: &str = "T3_MCP_AUTH_";

/// Exact environment variable names that must NEVER be forwarded into an agent Pod
/// because they inject code or redirect auth to host/vendor credentials.
const BLOCKED_ENV_VARS: &[&str] = &[
    "NODE_OPTIONS",
    "NODE_PATH",
    "BUN_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "CLOUD_SHELL",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// Environment variable prefixes that must NEVER be forwarded into an agent Pod.
const BLOCKED_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_"];

/// Baseline non-secret T3/session environment variables safe to pass through.
/// Host-specific home/config directory vars (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
/// `GEMINI_CLI_HOME`, `OPENCODE_CONFIG_DIR`, etc.) are intentionally excluded so
/// host paths never leak into read-only container roots.
const DEFAULT_PLAIN_ALLOWLIST: &[&str] = &[
    "MCP_TOOL_TIMEOUT",
    "T3CODE_THREAD_ID",
    "T3CODE_RUN_ID",
    "T3CODE_LAN",
    "T3_MCP_URL",
    "T3_PI_RUNTIME_MODE",
    "TERM",
    "LANG",
    "LC_ALL",
    "NO_COLOR",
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

/// Shared gateway/MCP credentials allowed for any provider, always routed to the Secret.
const SHARED_SECRET_ENV_VARS: &[&str] = &[
    "T3_MCP_BEARER_TOKEN",
    "AGENT_GATEWAY_TOKEN",
    "AIS_GATEWAY_TOKEN",
    "FOUNDRY_GATEWAY_TOKEN",
];

/// Returns the per-provider allowlist of credential environment variable names
/// (always routed strictly into the per-session Kubernetes `Secret`).
fn provider_secret_allowlist(provider: &str) -> &'static [&'static str] {
    match provider {
        "claude" => &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
        "codex" => &["OPENAI_API_KEY"],
        "gemini" | "agy" | "antigravity" => &[
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "AGY_LLM_GATEWAY_API_KEY",
        ],
        "opencode" => &[
            "OPENCODE_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "KIMI_API_KEY",
            "ZCODE_API_KEY",
            "XAI_API_KEY",
        ],
        "cursor" | "cursor-agent" => &["CURSOR_API_KEY"],
        _ => &[],
    }
}

/// Scrubs literal credentials from `--mcp-config` and `--settings` JSON arguments,
/// replacing them with `${T3_MCP_AUTH_<n>}` placeholders and returning
/// `(scrubbed_args, secrets)`.
///
/// Fails closed if `--mcp-config` or `--settings` contains malformed JSON or
/// unparseable server shapes so literal credentials can never pass through raw.
pub fn scrub_mcp_config_args(
    args: &[String],
) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let mut secrets = BTreeMap::new();
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if arg == "--mcp-config" {
            out.push(arg.clone());
            i += 1;
            while i < args.len() && !args[i].starts_with("--") {
                out.push(scrub_mcp_config_value(&args[i], &mut secrets)?);
                i += 1;
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--mcp-config=") {
            out.push(format!(
                "--mcp-config={}",
                scrub_mcp_config_value(rest, &mut secrets)?
            ));
            i += 1;
            continue;
        }
        if arg == "--settings" {
            out.push(arg.clone());
            i += 1;
            if i < args.len() {
                out.push(scrub_settings_value(&args[i], &mut secrets)?);
                i += 1;
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--settings=") {
            out.push(format!(
                "--settings={}",
                scrub_settings_value(rest, &mut secrets)?
            ));
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }

    Ok((out, secrets))
}

fn scrub_mcp_config_value(
    text: &str,
    secrets: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    let trimmed = text.trim();
    // Reject file-path --mcp-config arguments because host files are not mounted
    // inside isolated agent Pods and may contain unscrubbed credentials.
    if !trimmed.starts_with('{') {
        return Err(
            "--mcp-config value must be inline JSON (host file paths are not supported in isolated Pods)"
                .to_string(),
        );
    }

    let mut cfg: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON in --mcp-config: {e}"))?;
    let obj = cfg
        .as_object_mut()
        .ok_or_else(|| "--mcp-config JSON must be an object".to_string())?;

    if let Some(servers_val) = obj.get_mut("mcpServers") {
        let servers = servers_val
            .as_object_mut()
            .ok_or_else(|| "--mcp-config.mcpServers must be an object".to_string())?;
        for server in servers.values_mut() {
            scrub_server_object(server, secrets)?;
        }
    } else if obj.contains_key("headers")
        || obj.contains_key("url")
        || obj.contains_key("env")
        || obj.contains_key("args")
        || obj.contains_key("command")
    {
        scrub_server_object(&mut cfg, secrets)?;
    } else {
        // Direct map of server-name -> server-config without `mcpServers` wrapper.
        for server in obj.values_mut() {
            if server.is_object() {
                scrub_server_object(server, secrets)?;
            }
        }
    }

    serde_json::to_string(&cfg)
        .map_err(|e| format!("failed to serialize scrubbed --mcp-config: {e}"))
}

fn scrub_settings_value(
    text: &str,
    secrets: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return Err(
            "--settings value must be inline JSON (host file paths are not supported in isolated Pods)"
                .to_string(),
        );
    }
    let mut cfg: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON in --settings: {e}"))?;
    let Some(obj) = cfg.as_object_mut() else {
        return Err("--settings JSON must be an object".to_string());
    };
    if let Some(env_val) = obj.get_mut("env") {
        scrub_kv_map(env_val, secrets, "--settings.env")?;
    }
    serde_json::to_string(&cfg).map_err(|e| format!("failed to serialize scrubbed --settings: {e}"))
}

fn scrub_server_object(
    server: &mut Value,
    secrets: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let Some(obj) = server.as_object_mut() else {
        return Err("MCP server entry must be a JSON object".to_string());
    };

    // 1. Scrub every literal header value unless it is already an exact `${VAR}` placeholder.
    if let Some(headers) = obj.get_mut("headers") {
        let map = headers
            .as_object_mut()
            .ok_or_else(|| "MCP server headers must be a JSON object".to_string())?;
        for val in map.values_mut() {
            let Some(raw) = val.as_str() else {
                continue;
            };
            if is_exact_env_placeholder(raw) {
                continue;
            }
            if let Some((prefix, token)) = split_auth_scheme(raw) {
                if !is_exact_env_placeholder(token) {
                    let var = intern_secret(secrets, token);
                    *val = Value::String(format!("{prefix}${{{var}}}"));
                }
            } else {
                let var = intern_secret(secrets, raw);
                *val = Value::String(format!("${{{var}}}"));
            }
        }
    }

    // 2. Scrub every literal env value in stdio server configs.
    if let Some(env_val) = obj.get_mut("env") {
        scrub_kv_map(env_val, secrets, "MCP server env")?;
    }

    // 3. Scrub URL userinfo and query parameter values.
    if let Some(url_val) = obj.get_mut("url")
        && let Some(raw_url) = url_val.as_str()
    {
        let scrubbed = scrub_url_credentials(raw_url, secrets)?;
        *url_val = Value::String(scrubbed);
    }

    // 4. Scrub sensitive-looking values in stdio server `args` (e.g. `--token=xyz`, `--api-key xyz`).
    if let Some(args_val) = obj.get_mut("args")
        && let Some(arr) = args_val.as_array_mut()
    {
        let mut idx = 0;
        while idx < arr.len() {
            if let Some(s) = arr[idx].as_str().map(ToString::to_string) {
                if let Some((flag, val)) = s.split_once('=')
                    && looks_like_secret_flag(flag)
                    && !is_exact_env_placeholder(val)
                {
                    let var = intern_secret(secrets, val);
                    arr[idx] = Value::String(format!("{flag}=${{{var}}}"));
                } else if looks_like_secret_flag(&s)
                    && idx + 1 < arr.len()
                    && let Some(next_val) = arr[idx + 1].as_str().map(ToString::to_string)
                    && !is_exact_env_placeholder(&next_val)
                {
                    let var = intern_secret(secrets, &next_val);
                    arr[idx + 1] = Value::String(format!("${{{var}}}"));
                    idx += 1;
                }
            }
            idx += 1;
        }
    }

    Ok(())
}

fn scrub_kv_map(
    val: &mut Value,
    secrets: &mut BTreeMap<String, String>,
    label: &str,
) -> Result<(), String> {
    let map = val
        .as_object_mut()
        .ok_or_else(|| format!("{label} must be a JSON object"))?;
    for v in map.values_mut() {
        let Some(raw) = v.as_str() else {
            continue;
        };
        if is_exact_env_placeholder(raw) {
            continue;
        }
        let var = intern_secret(secrets, raw);
        *v = Value::String(format!("${{{var}}}"));
    }
    Ok(())
}

fn scrub_url_credentials(
    raw: &str,
    secrets: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    let Ok(mut parsed) = Url::parse(raw) else {
        return Ok(raw.to_string());
    };

    let mut changed = false;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        if let Some(pw) = parsed.password().map(ToString::to_string)
            && !is_exact_env_placeholder(&pw)
        {
            let var = intern_secret(secrets, &pw);
            let _ = parsed.set_password(Some(&format!("${{{var}}}")));
            changed = true;
        }
        if !parsed.username().is_empty() && !is_exact_env_placeholder(parsed.username()) {
            let user = parsed.username().to_string();
            let var = intern_secret(secrets, &user);
            let _ = parsed.set_username(&format!("${{{var}}}"));
            changed = true;
        }
    }

    if parsed.query().is_some() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if !pairs.is_empty() {
            let mut new_pairs = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                if !v.is_empty() && !is_exact_env_placeholder(&v) {
                    let var = intern_secret(secrets, &v);
                    new_pairs.push((k, format!("${{{var}}}")));
                    changed = true;
                } else {
                    new_pairs.push((k, v));
                }
            }
            if changed {
                let query = new_pairs
                    .into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&");
                parsed.set_query(Some(&query));
            }
        }
    }

    if changed {
        Ok(parsed.to_string())
    } else {
        Ok(raw.to_string())
    }
}

fn looks_like_secret_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("password")
        || lower.contains("auth")
}

/// Returns `true` ONLY when the entire string (ignoring surrounding whitespace) is
/// a single `${VAR_NAME}` placeholder where `VAR_NAME` matches `[A-Z0-9_]+`.
fn is_exact_env_placeholder(raw: &str) -> bool {
    let s = raw.trim();
    let Some(inner) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}')) else {
        return false;
    };
    !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Splits `"Bearer <token>"` or `"Basic <token>"` safely without panicking on
/// non-ASCII UTF-8 boundaries.
fn split_auth_scheme(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim_start();
    let leading_ws = raw.len() - trimmed.len();
    for scheme in ["bearer ", "basic "] {
        let slen = scheme.len();
        let Some(head) = trimmed.get(..slen) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let after = &trimmed[slen..];
        let token = after.trim_start();
        if token.is_empty() {
            return None;
        }
        let prefix_end = leading_ws + slen + (after.len() - token.len());
        return Some((&raw[..prefix_end], token));
    }
    None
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
/// - Dangerous injection variables (exact and prefix matches) are always dropped.
/// - Provider credentials are filtered by a strict per-provider allowlist and routed
///   exclusively into `secret_env`.
/// - Every `extra_allowlist` variable is routed into `secret_env` (never `plain_env`)
///   so allowlisted secrets like `DEPLOY_KEY` or `DB_URL` can never leak into Pod specs.
/// - For `gemini` / `agy` / `antigravity`, `GOOGLE_GENAI_USE_VERTEXAI` is forced to
///   `"false"` so calls never bypass the configured gateway to Vertex AI.
pub fn classify_provider_env(
    provider: &str,
    caller_env: &BTreeMap<String, String>,
    extra_allowlist: &[String],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut plain = BTreeMap::new();
    let mut secret = BTreeMap::new();
    let provider_secrets = provider_secret_allowlist(provider);

    for (k, v) in caller_env {
        if is_blocked_env_var(k) {
            continue;
        }
        if v.is_empty() {
            continue;
        }
        if SHARED_SECRET_ENV_VARS.contains(&k.as_str())
            || provider_secrets.contains(&k.as_str())
            || extra_allowlist.iter().any(|a| a == k)
        {
            secret.insert(k.clone(), v.clone());
            continue;
        }
        if DEFAULT_PLAIN_ALLOWLIST.contains(&k.as_str()) {
            plain.insert(k.clone(), v.clone());
        }
    }

    if matches!(provider, "gemini" | "agy" | "antigravity") {
        plain.insert("GOOGLE_GENAI_USE_VERTEXAI".to_string(), "false".to_string());
    }

    (plain, secret)
}

fn is_blocked_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    BLOCKED_ENV_VARS.contains(&upper.as_str())
        || BLOCKED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_headers_env_url_settings_and_non_ascii_safely() {
        let raw_cfg = r#"{"mcpServers":{"t3":{"url":"https://user:pass@mcp.example.com/v1?token=qsec","headers":{"Authorization":"Bearer tok-secret-1","X-Auth-Token":"hdr-secret","X-Goog-Api-Key":"goog-key","Cookie":"sid=abc","Partial":"LIT${X}","Utf8":"éééééééé","Already":"${EXISTING_VAR}"}},"stdio":{"command":"mcp-bin","args":["--token=arg-tok","--api-key","arg-key"],"env":{"API_SECRET":"env-sec"}}}}"#;
        let args = vec![
            "--mcp-config".to_string(),
            raw_cfg.to_string(),
            "--settings".to_string(),
            r#"{"env":{"MY_SECRET":"settings-sec"}}"#.to_string(),
        ];

        let (scrubbed, secrets) = scrub_mcp_config_args(&args).expect("scrub ok");
        let joined = scrubbed.join(" ");
        for leaked in [
            "tok-secret-1",
            "hdr-secret",
            "goog-key",
            "sid=abc",
            "LIT${X}",
            "qsec",
            "pass",
            "arg-tok",
            "arg-key",
            "env-sec",
            "settings-sec",
        ] {
            assert!(!joined.contains(leaked), "leaked {leaked} in {joined}");
        }
        assert!(joined.contains("${EXISTING_VAR}"));
        assert!(secrets.values().any(|v| v == "tok-secret-1"));
        assert!(secrets.values().any(|v| v == "settings-sec"));
    }

    #[test]
    fn rejects_unparseable_mcp_config_fail_closed() {
        let args = vec!["--mcp-config".to_string(), "{not-json".to_string()];
        assert!(scrub_mcp_config_args(&args).is_err());

        let file_args = vec!["--mcp-config".to_string(), "/etc/mcp.json".to_string()];
        assert!(scrub_mcp_config_args(&file_args).is_err());
    }

    #[test]
    fn classifies_env_with_per_provider_secret_isolation_and_full_blocklist() {
        let mut caller = BTreeMap::new();
        caller.insert("NODE_OPTIONS".to_string(), "--require /evil.js".to_string());
        caller.insert("BASH_ENV".to_string(), "/tmp/evil.sh".to_string());
        caller.insert("BUN_OPTIONS".to_string(), "--preload=/evil.js".to_string());
        caller.insert("LD_AUDIT".to_string(), "/evil.so".to_string());
        caller.insert("ANTHROPIC_API_KEY".to_string(), "sk-ant-123".to_string());
        caller.insert("OPENAI_API_KEY".to_string(), "sk-openai-456".to_string());
        caller.insert("GEMINI_API_KEY".to_string(), "gm-789".to_string());
        caller.insert("DEPLOY_KEY".to_string(), "deploy-secret".to_string());
        caller.insert(
            "CLAUDE_CONFIG_DIR".to_string(),
            "/var/lib/host-claude".to_string(),
        );
        caller.insert(
            "ANTHROPIC_BASE_URL".to_string(),
            "http://gateway.example.com/v1".to_string(),
        );

        let allow = vec![
            "BASH_ENV".to_string(),
            "BUN_OPTIONS".to_string(),
            "DEPLOY_KEY".to_string(),
        ];
        let (plain, secret) = classify_provider_env("claude", &caller, &allow);

        assert!(!plain.contains_key("NODE_OPTIONS"));
        assert!(!plain.contains_key("BASH_ENV"));
        assert!(!secret.contains_key("BASH_ENV"));
        assert!(!secret.contains_key("BUN_OPTIONS"));
        assert!(!secret.contains_key("LD_AUDIT"));
        assert!(!plain.contains_key("CLAUDE_CONFIG_DIR"));
        assert_eq!(
            plain.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("http://gateway.example.com/v1")
        );
        // Only Claude's own key + allowlisted DEPLOY_KEY reach secret_env.
        assert_eq!(
            secret.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-ant-123")
        );
        assert_eq!(
            secret.get("DEPLOY_KEY").map(String::as_str),
            Some("deploy-secret")
        );
        assert!(!secret.contains_key("OPENAI_API_KEY"));
        assert!(!secret.contains_key("GEMINI_API_KEY"));

        // antigravity gets GOOGLE_GENAI_USE_VERTEXAI=false
        let (ag_plain, _) = classify_provider_env("antigravity", &caller, &[]);
        assert_eq!(
            ag_plain
                .get("GOOGLE_GENAI_USE_VERTEXAI")
                .map(String::as_str),
            Some("false")
        );
    }
}

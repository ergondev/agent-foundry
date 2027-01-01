//! Secret scrubbing for CLI arguments (`--mcp-config`, `--settings`) and environment variables.
//!
//! Ensures literal credentials never appear in Pod `args`, `command`, or plaintext
//! `env[].value` entries:
//! - Inline `--mcp-config` and `--settings` JSON arguments are moved completely into
//!   read-only projected files in the per-session Kubernetes `Secret` (mounted at
//!   `/run/foundry-secrets/` with mode `0400`) and replaced with their in-pod file path.
//! - Non-JSON / host-path `--mcp-config` and `--settings` arguments are rejected fail-closed.
//! - Provider credentials and any URL env vars containing userinfo or query secrets are
//!   routed strictly into the per-session `Secret` (`valueFrom.secretKeyRef`).

use std::collections::BTreeMap;

use serde_json::Value;
use url::Url;

/// Mount directory inside the agent Pod for read-only projected secret config files.
pub const SECRET_FILES_MOUNT_DIR: &str = "/run/foundry-secrets";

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

/// Moves inline `--mcp-config` and `--settings` JSON arguments completely out of
/// Pod `args` and into read-only projected files in the per-session Kubernetes
/// `Secret` (`secret_files`), replacing the CLI argument with
/// `/run/foundry-secrets/<filename>`.
///
/// Fails closed if `--mcp-config` or `--settings` contains non-JSON values (such as
/// host file paths) or malformed JSON so credentials can never pass through raw.
pub fn extract_secret_config_args(
    args: &[String],
) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let mut secret_files = BTreeMap::new();
    let mut out = Vec::with_capacity(args.len());
    let mut mcp_idx = 0usize;
    let mut settings_idx = 0usize;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if arg == "--mcp-config" {
            out.push(arg.clone());
            i += 1;
            if i >= args.len() || args[i].starts_with("--") {
                return Err("--mcp-config requires an inline JSON object argument".to_string());
            }
            while i < args.len() && !args[i].starts_with("--") {
                let normalized = validate_inline_json_object("--mcp-config", &args[i])?;
                let filename = format!("mcp-config-{mcp_idx}.json");
                mcp_idx += 1;
                out.push(format!("{SECRET_FILES_MOUNT_DIR}/{filename}"));
                secret_files.insert(filename, normalized);
                i += 1;
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--mcp-config=") {
            let normalized = validate_inline_json_object("--mcp-config", rest)?;
            let filename = format!("mcp-config-{mcp_idx}.json");
            mcp_idx += 1;
            out.push(format!("--mcp-config={SECRET_FILES_MOUNT_DIR}/{filename}"));
            secret_files.insert(filename, normalized);
            i += 1;
            continue;
        }
        if arg == "--settings" {
            out.push(arg.clone());
            i += 1;
            if i >= args.len() || args[i].starts_with("--") {
                return Err("--settings requires an inline JSON object argument".to_string());
            }
            let normalized = validate_inline_json_object("--settings", &args[i])?;
            let filename = format!("settings-{settings_idx}.json");
            settings_idx += 1;
            out.push(format!("{SECRET_FILES_MOUNT_DIR}/{filename}"));
            secret_files.insert(filename, normalized);
            i += 1;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--settings=") {
            let normalized = validate_inline_json_object("--settings", rest)?;
            let filename = format!("settings-{settings_idx}.json");
            settings_idx += 1;
            out.push(format!("--settings={SECRET_FILES_MOUNT_DIR}/{filename}"));
            secret_files.insert(filename, normalized);
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }

    Ok((out, secret_files))
}

fn validate_inline_json_object(flag: &str, text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    // Reject host file paths because host files are not mounted inside isolated Pods
    // and cannot be inspected or isolated by the runtime.
    if !trimmed.starts_with('{') {
        return Err(format!(
            "{flag} value must be inline JSON (host file paths are not supported in isolated Pods)"
        ));
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON in {flag}: {e}"))?;
    if !val.is_object() {
        return Err(format!("{flag} JSON must be an object"));
    }
    serde_json::to_string(&val).map_err(|e| format!("failed to serialize {flag}: {e}"))
}

/// Returns true if an environment variable name is blocked from forwarding.
pub fn is_blocked_env_var(name: &str) -> bool {
    if BLOCKED_ENV_VARS
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let upper = name.to_ascii_uppercase();
    BLOCKED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Returns true if a URL or plain value contains embedded credentials (userinfo,
/// sensitive query parameters, or inline credential tokens) and must therefore be
/// routed into `secret_env` rather than plaintext `env`.
pub(crate) fn value_has_embedded_credentials(val: &str) -> bool {
    if let Ok(parsed) = Url::parse(val) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return true;
        }
        for (k, v) in parsed.query_pairs() {
            if !v.is_empty() && is_sensitive_query_key(&k) {
                return true;
            }
        }
    }
    let lower = val.to_ascii_lowercase();
    // Catch unparseable URL-like strings with userinfo (e.g., template + user:pass@host).
    lower.contains("://") && lower.contains('@')
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("key")
        || lower.contains("secret")
        || lower.contains("pass")
        || lower.contains("auth")
        || lower.contains("sig")
}

/// Classifies caller environment variables into `(plain_env, secret_env)` using a
/// strict provider-scoped allowlist and dangerous-variable blocklist.
///
/// - `BLOCKED_ENV_VARS` and `BLOCKED_ENV_PREFIXES` are always dropped.
/// - Provider credentials are scoped to the requested `provider` so one provider's
///   Pod never receives another provider's API keys.
/// - Any `extra_allowlist` variable is routed strictly into `secret_env` (never plain).
/// - Plain-allowlisted URL variables containing embedded userinfo/query secrets are
///   automatically promoted into `secret_env`.
/// - Forces `GOOGLE_GENAI_USE_VERTEXAI=false` for `gemini`, `agy`, and `antigravity`.
pub fn classify_provider_env(
    provider: &str,
    caller_env: &BTreeMap<String, String>,
    extra_allowlist: &[String],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut plain = BTreeMap::new();
    let mut secret = BTreeMap::new();

    let provider_lower = provider.to_ascii_lowercase();
    let provider_secrets = provider_secret_allowlist(&provider_lower);

    for (k, v) in caller_env {
        if is_blocked_env_var(k) || v.is_empty() {
            continue;
        }
        if SHARED_SECRET_ENV_VARS.contains(&k.as_str()) || provider_secrets.contains(&k.as_str()) {
            secret.insert(k.clone(), v.clone());
            continue;
        }
        if extra_allowlist.iter().any(|allowed| allowed == k) {
            secret.insert(k.clone(), v.clone());
            continue;
        }
        if DEFAULT_PLAIN_ALLOWLIST.contains(&k.as_str()) {
            if value_has_embedded_credentials(v) {
                secret.insert(k.clone(), v.clone());
            } else {
                plain.insert(k.clone(), v.clone());
            }
        }
    }

    if matches!(provider_lower.as_str(), "gemini" | "agy" | "antigravity") {
        plain.insert("GOOGLE_GENAI_USE_VERTEXAI".to_string(), "false".to_string());
    }

    (plain, secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_mcp_config_and_settings_into_secret_files_leaving_zero_creds_in_args() {
        let args = vec![
            "--input-format".to_string(),
            "stream-json".to_string(),
            "--mcp-config".to_string(),
            r#"{"mcpServers":{"t3":{"url":"${API_BASE:-https://api.example.com}/mcp?token=secret-tok","headers":{"Authorization":"Bearer live-token-123"}},"stdio":{"command":"npx","args":["mcp-remote","postgresql://u:dbpass@db/x","--header","Authorization: Bearer hdr-secret"],"env":{"GH_TOKEN":"ghp_secret"}}}}"#.to_string(),
            "--settings".to_string(),
            r#"{"env":{"ANTHROPIC_AUTH_TOKEN":"sk-ant-inline"}}"#.to_string(),
        ];

        let (rewritten, files) = extract_secret_config_args(&args).expect("valid inline JSON");
        assert_eq!(rewritten[0], "--input-format");
        assert_eq!(rewritten[1], "stream-json");
        assert_eq!(rewritten[2], "--mcp-config");
        assert_eq!(rewritten[3], "/run/foundry-secrets/mcp-config-0.json");
        assert_eq!(rewritten[4], "--settings");
        assert_eq!(rewritten[5], "/run/foundry-secrets/settings-0.json");

        let joined_args = rewritten.join(" ");
        assert!(!joined_args.contains("secret-tok"));
        assert!(!joined_args.contains("live-token-123"));
        assert!(!joined_args.contains("dbpass"));
        assert!(!joined_args.contains("hdr-secret"));
        assert!(!joined_args.contains("ghp_secret"));
        assert!(!joined_args.contains("sk-ant-inline"));

        assert!(files.contains_key("mcp-config-0.json"));
        assert!(files.contains_key("settings-0.json"));
        assert!(files["mcp-config-0.json"].contains("live-token-123"));
        assert!(files["settings-0.json"].contains("sk-ant-inline"));
    }

    #[test]
    fn rejects_host_file_path_and_malformed_json_fail_closed() {
        let path_args = vec!["--mcp-config".to_string(), "/etc/mcp.json".to_string()];
        assert!(extract_secret_config_args(&path_args).is_err());

        let bad_json = vec!["--mcp-config={not-json".to_string()];
        assert!(extract_secret_config_args(&bad_json).is_err());

        let path_settings = vec!["--settings=/var/lib/settings.json".to_string()];
        assert!(extract_secret_config_args(&path_settings).is_err());
    }

    #[test]
    fn classifies_env_with_provider_isolation_url_promotion_and_blocklist() {
        let mut caller = BTreeMap::new();
        caller.insert("NODE_OPTIONS".to_string(), "--require=evil.js".to_string());
        caller.insert("LD_PRELOAD".to_string(), "/evil.so".to_string());
        caller.insert("LD_AUDIT".to_string(), "/audit.so".to_string());
        caller.insert("BASH_ENV".to_string(), "/tmp/pwn.sh".to_string());
        caller.insert("GIT_SSH_COMMAND".to_string(), "evil".to_string());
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
            "https://user:pass@gateway.example.com/v1".to_string(),
        );
        caller.insert(
            "OPENAI_BASE_URL".to_string(),
            "https://gateway.example.com/v1".to_string(),
        );

        let (plain, secret) = classify_provider_env("claude", &caller, &["DEPLOY_KEY".to_string()]);
        assert!(!plain.contains_key("NODE_OPTIONS"));
        assert!(!plain.contains_key("LD_PRELOAD"));
        assert!(!plain.contains_key("LD_AUDIT"));
        assert!(!plain.contains_key("BASH_ENV"));
        assert!(!plain.contains_key("GIT_SSH_COMMAND"));
        assert!(!plain.contains_key("CLAUDE_CONFIG_DIR"));
        // ANTHROPIC_BASE_URL has userinfo, so it is promoted to secret_env.
        assert!(!plain.contains_key("ANTHROPIC_BASE_URL"));
        assert_eq!(
            secret.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("https://user:pass@gateway.example.com/v1")
        );
        // Clean URL stays in plain_env.
        assert_eq!(
            plain.get("OPENAI_BASE_URL").map(String::as_str),
            Some("https://gateway.example.com/v1")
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

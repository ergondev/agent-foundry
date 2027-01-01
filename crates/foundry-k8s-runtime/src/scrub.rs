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

/// Secret key name for a projected Antigravity (`agy`) Google login mode OAuth token file.
pub const AGY_OAUTH_TOKEN_SECRET_KEY: &str = "antigravity-oauth-token";

/// Secret key name for a projected OpenCode configuration file (`opencode.json`).
pub const OPENCODE_CONFIG_SECRET_KEY: &str = "opencode.json";

/// In-pod managed config directory for OpenCode (loaded last; cannot be overridden by repo config).
pub const OPENCODE_CONFIG_MOUNT_DIR: &str = "/etc/opencode";

/// In-pod mount path for the projected read-only OpenCode configuration file.
pub const OPENCODE_CONFIG_MOUNT_PATH: &str = "/etc/opencode/opencode.json";

/// Secret key name for a projected git workspace token used only by `foundry-workspace-init`.
pub const WORKSPACE_GIT_TOKEN_SECRET_KEY: &str = "workspace-git-token";

/// Secret key name for the `GIT_ASKPASS` helper script used only by `foundry-workspace-init`.
pub const WORKSPACE_GIT_ASKPASS_SECRET_KEY: &str = "workspace-git-askpass.sh";

/// Mount directory inside `foundry-workspace-init` for git workspace init Secret files.
pub const WORKSPACE_GIT_SECRET_MOUNT_DIR: &str = "/run/foundry-git-secrets";

/// Mount directory inside `foundry-workspace-init` for an optional read-only git reference PVC.
pub const WORKSPACE_GIT_REFERENCE_MOUNT_DIR: &str = "/run/foundry-git-reference";

/// Default in-pod container HOME directory for agent Pods.
pub const DEFAULT_AGENT_HOME: &str = "/home/agent";

/// Default Antigravity (`agy`) Gemini directory name under container HOME.
pub const DEFAULT_AGY_GEMINI_SUBDIR: &str = ".gemini";

/// Default Antigravity (`agy`) application data subdirectory name.
pub const DEFAULT_AGY_APP_DATA_DIR: &str = "antigravity-cli";

/// Google API hostnames sinkholed to `127.0.0.1` via Pod `hostAliases` whenever a
/// gateway bearer token is projected into `agy`'s Google login file, preventing
/// `agy` from leaking the gateway token to Google userinfo/telemetry/API endpoints.
pub const AGY_BLOCKED_GOOGLE_HOSTS: &[&str] = &[
    "www.googleapis.com",
    "play.googleapis.com",
    "oauth2.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
];

/// Placeholder refresh token value used for gateway-backed Antigravity OAuth login files.
const AGY_PLACEHOLDER_REFRESH_TOKEN: &str = "foundry-gateway-placeholder";

/// Placeholder email used for gateway-backed Antigravity OAuth login files.
const AGY_PLACEHOLDER_EMAIL: &str = "agent@foundry-gateway.invalid";

/// Far-future RFC 3339 expiry so `agy` does not attempt an external OAuth refresh against Google.
const AGY_PLACEHOLDER_EXPIRY: &str = "2099-12-31T23:59:59Z";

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
    "FOUNDRY_WORKSPACE_GIT_TOKEN",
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
    "XAI_BASE_URL",
    "GROK_XAI_API_BASE_URL",
    "GROK_CLI_CHAT_PROXY_BASE_URL",
    "KIMI_BASE_URL",
    "KIMI_MODEL_NAME",
    "KIMI_MODEL_BASE_URL",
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
        "kimi" => &["KIMI_API_KEY", "KIMI_MODEL_API_KEY", "MOONSHOT_API_KEY"],
        "grok" => &["XAI_API_KEY", "GROK_API_KEY"],
        "zcode" => &["ZHIPU_API_KEY", "GLM_API_KEY", "ZCODE_API_KEY"],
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

/// Resolves an optional `opencode` JSON configuration payload from
/// `FOUNDRY_OPENCODE_CONFIG_JSON` or `OPENCODE_CONFIG_CONTENT`.
///
/// - When `provider` is not `opencode`, returns `Ok(None)`.
/// - When both variables are absent, empty, or whitespace-only, returns `Ok(None)`.
/// - If `FOUNDRY_OPENCODE_CONFIG_JSON` is non-blank, it takes precedence; if it is
///   empty or whitespace-only, falls through to `OPENCODE_CONFIG_CONTENT`.
/// - When a non-blank value is found, validates that it is a valid JSON object
///   (fail-closed on malformed JSON, arrays, primitives, or host paths).
pub fn resolve_opencode_config_projection(
    provider: &str,
    caller_env: &BTreeMap<String, String>,
) -> Result<Option<String>, String> {
    if !provider.eq_ignore_ascii_case("opencode") {
        return Ok(None);
    }

    let raw = ["FOUNDRY_OPENCODE_CONFIG_JSON", "OPENCODE_CONFIG_CONTENT"]
        .iter()
        .find_map(|key| {
            caller_env
                .get(*key)
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
        });
    let Some(text) = raw else {
        return Ok(None);
    };

    let normalized = validate_inline_json_object("OPENCODE_CONFIG_CONTENT", text)?;
    let parsed: Value = serde_json::from_str(&normalized)
        .map_err(|e| format!("invalid JSON in OPENCODE_CONFIG_CONTENT: {e}"))?;
    let providers = parsed
        .get("provider")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            "OPENCODE_CONFIG_CONTENT must define at least one provider with a valid non-upstream baseURL"
                .to_string()
        })?;
    let mut valid_provider_base_count = 0usize;
    for (provider_id, entry) in providers {
        if let Some(base_url) = entry
            .get("options")
            .and_then(|opts| opts.get("baseURL"))
            .and_then(Value::as_str)
        {
            let label = format!("OPENCODE_CONFIG_CONTENT provider.{provider_id}.options.baseURL");
            validate_provider_base_url(&label, base_url, OPENCODE_FORBIDDEN_DOMAINS)?;
            valid_provider_base_count += 1;
        }
    }
    if valid_provider_base_count == 0 {
        return Err(
            "OPENCODE_CONFIG_CONTENT must define at least one provider with options.baseURL pointing to a non-upstream gateway"
                .to_string(),
        );
    }
    Ok(Some(normalized))
}

/// Forbidden upstream vendor domains for `grok` base URLs.
const GROK_FORBIDDEN_DOMAINS: &[&str] = &["x.ai", "grok.com"];

/// Forbidden upstream vendor domains for `kimi` base URLs.
const KIMI_FORBIDDEN_DOMAINS: &[&str] = &["moonshot.cn", "moonshot.ai", "kimi.com", "kimi.ai"];

/// Forbidden upstream vendor domains for `opencode` provider `baseURL`s.
const OPENCODE_FORBIDDEN_DOMAINS: &[&str] = &["opencode.ai"];

/// Environment variables that configure `grok`'s API / proxy base URLs.
pub const GROK_BASE_URL_ENV_VARS: &[&str] = &[
    "XAI_BASE_URL",
    "GROK_XAI_API_BASE_URL",
    "GROK_CLI_CHAT_PROXY_BASE_URL",
];

/// Credential environment variables indicating a `grok` session will send an auth token.
const GROK_CREDENTIAL_ENV_VARS: &[&str] = &[
    "XAI_API_KEY",
    "GROK_API_KEY",
    "AIS_GATEWAY_TOKEN",
    "AGENT_GATEWAY_TOKEN",
    "FOUNDRY_GATEWAY_TOKEN",
];

/// Credential environment variables indicating a `kimi` session will send an auth token.
const KIMI_CREDENTIAL_ENV_VARS: &[&str] = &[
    "KIMI_API_KEY",
    "KIMI_MODEL_API_KEY",
    "MOONSHOT_API_KEY",
    "AIS_GATEWAY_TOKEN",
    "AGENT_GATEWAY_TOKEN",
    "FOUNDRY_GATEWAY_TOKEN",
];

/// Validates a provider base URL fail-closed:
/// - Non-empty valid `http://` or `https://` URL with a non-empty host.
/// - No embedded credentials (userinfo or sensitive query parameters).
/// - Host must not match any domain (exact or subdomain) in `forbidden_domains`.
pub fn validate_provider_base_url(
    var_name: &str,
    raw: &str,
    forbidden_domains: &[&str],
) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{var_name} must not be empty"));
    }
    if value_has_embedded_credentials(trimmed) {
        return Err(format!(
            "{var_name} must not contain embedded credentials or sensitive query parameters"
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("{var_name} is not a valid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "{var_name} must use http:// or https:// scheme (got '{}')",
            parsed.scheme()
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(format!("{var_name} must include a host"));
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(format!("{var_name} must include a non-empty host"));
    }
    for domain in forbidden_domains {
        let domain_lower = domain.trim_end_matches('.').to_ascii_lowercase();
        let suffix = format!(".{domain_lower}");
        if host_lower == domain_lower || host_lower.ends_with(&suffix) {
            return Err(format!(
                "{var_name} must not point to forbidden upstream host '{host_lower}'"
            ));
        }
    }
    Ok(())
}

/// Validates provider gateway base URL environment variables fail-closed so tokens
/// are never sent to direct upstream endpoints (`api.x.ai`, etc.) or malformed URLs.
///
/// Checks both `plain_env` and `secret_env` (because URLs containing embedded
/// credentials are promoted to `secret_env` by [`classify_provider_env`]).
pub fn validate_provider_gateway_envs(
    provider: &str,
    plain_env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, String>,
) -> Result<(), String> {
    let provider_lower = provider.to_ascii_lowercase();
    match provider_lower.as_str() {
        "grok" => {
            for &var in GROK_BASE_URL_ENV_VARS {
                if let Some(val) = plain_env.get(var).or_else(|| secret_env.get(var)) {
                    validate_provider_base_url(var, val, GROK_FORBIDDEN_DOMAINS)?;
                }
            }
            let has_valid_grok_api_base = plain_env
                .get("GROK_XAI_API_BASE_URL")
                .or_else(|| secret_env.get("GROK_XAI_API_BASE_URL"))
                .is_some();
            let has_token = GROK_CREDENTIAL_ENV_VARS
                .iter()
                .any(|k| secret_env.get(*k).is_some_and(|v| !v.trim().is_empty()));
            if has_token && !has_valid_grok_api_base {
                return Err(
                    "grok credentials require a valid GROK_XAI_API_BASE_URL (XAI_BASE_URL and GROK_CLI_CHAT_PROXY_BASE_URL alone are not sufficient)"
                        .to_string(),
                );
            }
        }
        "kimi" => {
            let has_valid_base = if let Some(val) = plain_env
                .get("KIMI_BASE_URL")
                .or_else(|| secret_env.get("KIMI_BASE_URL"))
            {
                validate_provider_base_url("KIMI_BASE_URL", val, KIMI_FORBIDDEN_DOMAINS)?;
                true
            } else {
                false
            };
            if let Some(val) = plain_env
                .get("KIMI_MODEL_BASE_URL")
                .or_else(|| secret_env.get("KIMI_MODEL_BASE_URL"))
            {
                validate_provider_base_url("KIMI_MODEL_BASE_URL", val, KIMI_FORBIDDEN_DOMAINS)?;
            }
            let has_token = KIMI_CREDENTIAL_ENV_VARS
                .iter()
                .any(|k| secret_env.get(*k).is_some_and(|v| !v.trim().is_empty()));
            if has_token && !has_valid_base {
                return Err("kimi credentials require a valid KIMI_BASE_URL".to_string());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Builds the JSON payload expected by `agy` in Google login mode
/// (`<gemini-dir>/<app-data-dir>/antigravity-oauth-token`) using a gateway bearer token.
pub fn build_agy_oauth_token_json(access_token: &str) -> String {
    serde_json::json!({
        "token": {
            "access_token": access_token,
            "token_type": "Bearer",
            "refresh_token": AGY_PLACEHOLDER_REFRESH_TOKEN,
            "expiry": AGY_PLACEHOLDER_EXPIRY,
            "expires_in": 2_280_000_000u64,
        },
        "auth_method": "consumer",
        "id_token_email": AGY_PLACEHOLDER_EMAIL,
    })
    .to_string()
}

/// Resolves the gateway bearer token and target in-pod file path for Antigravity (`agy`)
/// Google login mode (`--cloud_code_endpoint=<gateway>` without `AGY_LLM_GATEWAY_URL`).
///
/// Projection is enabled ONLY when ALL of the following hold:
/// - `provider` is `agy` or `antigravity` (never `gemini` CLI).
/// - `AGY_LLM_GATEWAY_URL` is absent or empty in `caller_env` (gateway mode does not use
///   the OAuth login file).
/// - A `--cloud_code_endpoint` (or `-cloud_code_endpoint` / `--cloud-code-endpoint` /
///   `-cloud-code-endpoint`) argument is present with a valid `http://` or `https://` URL
///   pointing to a non-Google host (never `googleapis.com` or `google.com`).
/// - A non-empty gateway bearer token is present in `secret_env` (`AGY_LLM_GATEWAY_API_KEY`,
///   `AIS_GATEWAY_TOKEN`, `AGENT_GATEWAY_TOKEN`, or `FOUNDRY_GATEWAY_TOKEN`).
///
/// Fails closed if `--gemini-dir` or `--app-data-dir` (including underscore and single-dash
/// Go-flag variants) contains traversal (`..`), NUL, `/run/foundry-secrets`, or an unsafe path.
pub fn resolve_agy_oauth_token_projection(
    provider: &str,
    args: &[String],
    caller_env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, String>,
) -> Result<Option<(String, String)>, String> {
    if !matches!(
        provider.to_ascii_lowercase().as_str(),
        "agy" | "antigravity"
    ) {
        return Ok(None);
    }

    // Do not project the OAuth login file when gateway mode (`AGY_LLM_GATEWAY_URL`) is active.
    if caller_env
        .get("AGY_LLM_GATEWAY_URL")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok(None);
    }

    // Require an explicit non-Google `--cloud_code_endpoint` before projecting a gateway token.
    let endpoint_raw = extract_any_flag_value(
        args,
        &[
            "--cloud_code_endpoint",
            "-cloud_code_endpoint",
            "--cloud-code-endpoint",
            "-cloud-code-endpoint",
        ],
    );
    let Some(endpoint) = endpoint_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if !is_non_google_http_endpoint(endpoint) {
        return Ok(None);
    }

    let token = [
        "AGY_LLM_GATEWAY_API_KEY",
        "AIS_GATEWAY_TOKEN",
        "AGENT_GATEWAY_TOKEN",
        "FOUNDRY_GATEWAY_TOKEN",
    ]
    .iter()
    .find_map(|key| {
        secret_env
            .get(*key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    });

    let Some(access_token) = token else {
        return Err(
            "agy Google login mode requires a non-empty gateway bearer token in AGY_LLM_GATEWAY_API_KEY, AIS_GATEWAY_TOKEN, AGENT_GATEWAY_TOKEN, or FOUNDRY_GATEWAY_TOKEN"
                .to_string(),
        );
    };

    let gemini_dir = extract_any_flag_value(
        args,
        &["--gemini-dir", "-gemini-dir", "--gemini_dir", "-gemini_dir"],
    )
    .map(|raw| validate_abs_mount_dir("--gemini-dir", &raw))
    .transpose()?
    .unwrap_or_else(|| format!("{DEFAULT_AGENT_HOME}/{DEFAULT_AGY_GEMINI_SUBDIR}"));

    let app_data_dir = extract_any_flag_value(
        args,
        &[
            "--app-data-dir",
            "-app-data-dir",
            "--app_data_dir",
            "-app_data_dir",
        ],
    )
    .map(|raw| validate_rel_subdir("--app-data-dir", &raw))
    .transpose()?
    .unwrap_or_else(|| DEFAULT_AGY_APP_DATA_DIR.to_string());

    let mount_path = format!(
        "{}/{}/{}",
        gemini_dir.trim_end_matches('/'),
        app_data_dir,
        AGY_OAUTH_TOKEN_SECRET_KEY
    );

    Ok(Some((mount_path, build_agy_oauth_token_json(access_token))))
}

fn is_non_google_http_endpoint(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    !(host_lower == "googleapis.com"
        || host_lower.ends_with(".googleapis.com")
        || host_lower == "google.com"
        || host_lower.ends_with(".google.com"))
}

/// Extracts the last value matching any of `flags` (`flag=value` or `flag value`),
/// stopping at `--`.
fn extract_any_flag_value(args: &[String], flags: &[&str]) -> Option<String> {
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        let mut matched = false;
        for &flag in flags {
            if let Some(rest) = arg.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
                found = Some(rest.to_string());
                matched = true;
                break;
            }
            if arg == flag {
                if i + 1 < args.len() {
                    found = Some(args[i + 1].clone());
                    i += 1;
                }
                matched = true;
                break;
            }
        }
        let _ = matched;
        i += 1;
    }
    found
}

fn validate_abs_mount_dir(flag: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(format!("{flag} must be a clean absolute path"));
    }
    for seg in trimmed.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "{flag} must not contain empty, '.' or '..' segments"
            ));
        }
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        return Err(format!("{flag} must not be '/'"));
    }
    let secret_dir_prefix = format!("{SECRET_FILES_MOUNT_DIR}/");
    if normalized == SECRET_FILES_MOUNT_DIR || normalized.starts_with(&secret_dir_prefix) {
        return Err(format!(
            "{flag} must not reside inside {SECRET_FILES_MOUNT_DIR}"
        ));
    }
    let home_prefix = format!("{DEFAULT_AGENT_HOME}/");
    if normalized != DEFAULT_AGENT_HOME
        && !normalized.starts_with(&home_prefix)
        && !normalized.starts_with("/tmp/")
        && !normalized.starts_with("/run/")
        && normalized != "/tmp"
    {
        return Err(format!(
            "{flag} must reside under {DEFAULT_AGENT_HOME}, /tmp, or a /run/<subdir>"
        ));
    }
    Ok(normalized.to_string())
}

fn validate_rel_subdir(flag: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty()
        || raw.trim().starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(format!("{flag} must be a clean relative directory name"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "{flag} must not contain empty, '.' or '..' segments"
            ));
        }
    }
    Ok(trimmed.to_string())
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

        caller.insert(
            "FOUNDRY_WORKSPACE_GIT_TOKEN".to_string(),
            "ghp_workspace_init_only".to_string(),
        );

        let (plain, secret) = classify_provider_env(
            "claude",
            &caller,
            &[
                "DEPLOY_KEY".to_string(),
                "FOUNDRY_WORKSPACE_GIT_TOKEN".to_string(),
            ],
        );
        assert!(!plain.contains_key("FOUNDRY_WORKSPACE_GIT_TOKEN"));
        assert!(!secret.contains_key("FOUNDRY_WORKSPACE_GIT_TOKEN"));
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

    #[test]
    fn projects_agy_oauth_token_with_strict_gating_and_rejects_unsafe_paths() {
        let caller = BTreeMap::new();
        let mut secret = BTreeMap::new();
        secret.insert(
            "AGY_LLM_GATEWAY_API_KEY".to_string(),
            "gw-tok-live-999".to_string(),
        );

        let args = vec![
            "acp".to_string(),
            "--cloud_code_endpoint=https://gateway.example.com/app".to_string(),
        ];
        let (path, body) = resolve_agy_oauth_token_projection("agy", &args, &caller, &secret)
            .expect("valid")
            .expect("should project");
        assert_eq!(
            path,
            format!(
                "{DEFAULT_AGENT_HOME}/{DEFAULT_AGY_GEMINI_SUBDIR}/{DEFAULT_AGY_APP_DATA_DIR}/{AGY_OAUTH_TOKEN_SECRET_KEY}"
            )
        );
        let parsed: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["token"]["access_token"], "gw-tok-live-999");
        assert_eq!(parsed["token"]["token_type"], "Bearer");
        assert_eq!(parsed["auth_method"], "consumer");

        // Single-dash and underscore Go-flag spellings are honoured
        let custom_args = vec![
            "acp".to_string(),
            "-cloud_code_endpoint".to_string(),
            "https://gateway.example.com/app".to_string(),
            "--gemini_dir".to_string(),
            "/run/agy-login".to_string(),
            "-app_data_dir=antigravity-acp".to_string(),
        ];
        let (custom_path, _) =
            resolve_agy_oauth_token_projection("antigravity", &custom_args, &caller, &secret)
                .expect("valid custom")
                .expect("should project");
        assert_eq!(
            custom_path,
            "/run/agy-login/antigravity-acp/antigravity-oauth-token"
        );

        // Fallback to AIS_GATEWAY_TOKEN when AGY_LLM_GATEWAY_API_KEY is absent or blank
        let mut fallback_secret = BTreeMap::new();
        fallback_secret.insert("AGY_LLM_GATEWAY_API_KEY".to_string(), "   ".to_string());
        fallback_secret.insert("AIS_GATEWAY_TOKEN".to_string(), "ais-tok-777".to_string());
        let (_, fb_body) =
            resolve_agy_oauth_token_projection("antigravity", &args, &caller, &fallback_secret)
                .expect("valid fallback")
                .expect("should project");
        assert!(fb_body.contains("ais-tok-777"));

        // Fail closed when Google login mode is detected but no usable gateway token is present
        let empty_secret = BTreeMap::new();
        assert!(
            resolve_agy_oauth_token_projection("agy", &args, &caller, &empty_secret).is_err(),
            "missing token in Google login mode must fail closed"
        );
        let mut blank_only_secret = BTreeMap::new();
        blank_only_secret.insert("AGY_LLM_GATEWAY_API_KEY".to_string(), "  \t ".to_string());
        blank_only_secret.insert("AIS_GATEWAY_TOKEN".to_string(), "".to_string());
        assert!(
            resolve_agy_oauth_token_projection("agy", &args, &caller, &blank_only_secret).is_err(),
            "blank-only tokens in Google login mode must fail closed"
        );

        // Must NOT project for gemini CLI, claude, missing endpoint, Google endpoint, or gateway URL mode
        assert!(
            resolve_agy_oauth_token_projection("gemini", &args, &caller, &secret)
                .expect("ok")
                .is_none()
        );
        assert!(
            resolve_agy_oauth_token_projection("claude", &args, &caller, &secret)
                .expect("ok")
                .is_none()
        );
        assert!(
            resolve_agy_oauth_token_projection("agy", &["acp".to_string()], &caller, &secret)
                .expect("ok")
                .is_none()
        );
        let google_ep = vec![
            "acp".to_string(),
            "--cloud_code_endpoint=https://cloudcode-pa.googleapis.com".to_string(),
        ];
        assert!(
            resolve_agy_oauth_token_projection("agy", &google_ep, &caller, &secret)
                .expect("ok")
                .is_none()
        );
        let mut gw_env = BTreeMap::new();
        gw_env.insert(
            "AGY_LLM_GATEWAY_URL".to_string(),
            "https://gateway.example.com".to_string(),
        );
        assert!(
            resolve_agy_oauth_token_projection("agy", &args, &gw_env, &secret)
                .expect("ok")
                .is_none()
        );

        // Traversal, disallowed roots, and /run/foundry-secrets are rejected fail-closed
        for bad_dir in [
            "--gemini-dir=/var/run/../../etc",
            "--gemini-dir=/etc/gemini",
            "--gemini-dir=/run/foundry-secrets",
            "--gemini-dir=/run/foundry-secrets/sub",
            "--gemini-dir=/run",
            "--gemini-dir=/tmp//double",
        ] {
            let mut bad_args = args.clone();
            bad_args.push(bad_dir.to_string());
            assert!(
                resolve_agy_oauth_token_projection("agy", &bad_args, &caller, &secret).is_err(),
                "expected error for {bad_dir}"
            );
        }
        let mut bad_app_dir = args.clone();
        bad_app_dir.push("--app-data-dir=../escape".to_string());
        assert!(resolve_agy_oauth_token_projection("agy", &bad_app_dir, &caller, &secret).is_err());
    }

    #[test]
    fn isolates_kimi_grok_and_zcode_provider_secrets() {
        let mut caller = BTreeMap::new();
        caller.insert("KIMI_API_KEY".to_string(), "kimi-secret".to_string());
        caller.insert(
            "KIMI_MODEL_API_KEY".to_string(),
            "kimi-model-secret".to_string(),
        );
        caller.insert(
            "MOONSHOT_API_KEY".to_string(),
            "moonshot-secret".to_string(),
        );
        caller.insert("XAI_API_KEY".to_string(), "xai-secret".to_string());
        caller.insert("GROK_API_KEY".to_string(), "grok-secret".to_string());
        caller.insert("ZHIPU_API_KEY".to_string(), "zhipu-secret".to_string());
        caller.insert("GLM_API_KEY".to_string(), "glm-secret".to_string());
        caller.insert("ZCODE_API_KEY".to_string(), "zcode-secret".to_string());
        caller.insert("OPENAI_API_KEY".to_string(), "openai-secret".to_string());
        caller.insert(
            "ANTHROPIC_API_KEY".to_string(),
            "anthropic-secret".to_string(),
        );
        caller.insert("AGENT_GATEWAY_TOKEN".to_string(), "gw-secret".to_string());

        let (_, kimi_sec) = classify_provider_env("kimi", &caller, &[]);
        assert!(kimi_sec.contains_key("KIMI_API_KEY"));
        assert!(kimi_sec.contains_key("KIMI_MODEL_API_KEY"));
        assert!(kimi_sec.contains_key("MOONSHOT_API_KEY"));
        assert!(kimi_sec.contains_key("AGENT_GATEWAY_TOKEN"));
        assert!(!kimi_sec.contains_key("OPENAI_API_KEY"));
        assert!(!kimi_sec.contains_key("XAI_API_KEY"));
        assert!(!kimi_sec.contains_key("ZCODE_API_KEY"));
        assert!(!kimi_sec.contains_key("ANTHROPIC_API_KEY"));

        let (_, grok_sec) = classify_provider_env("grok", &caller, &[]);
        assert!(grok_sec.contains_key("XAI_API_KEY"));
        assert!(grok_sec.contains_key("GROK_API_KEY"));
        assert!(grok_sec.contains_key("AGENT_GATEWAY_TOKEN"));
        assert!(!grok_sec.contains_key("OPENAI_API_KEY"));
        assert!(!grok_sec.contains_key("KIMI_API_KEY"));
        assert!(!grok_sec.contains_key("ZHIPU_API_KEY"));
        assert!(!grok_sec.contains_key("ANTHROPIC_API_KEY"));

        let (_, zcode_sec) = classify_provider_env("zcode", &caller, &[]);
        assert!(zcode_sec.contains_key("ZHIPU_API_KEY"));
        assert!(zcode_sec.contains_key("GLM_API_KEY"));
        assert!(zcode_sec.contains_key("ZCODE_API_KEY"));
        assert!(zcode_sec.contains_key("AGENT_GATEWAY_TOKEN"));
        assert!(!zcode_sec.contains_key("OPENAI_API_KEY"));
        assert!(!zcode_sec.contains_key("KIMI_API_KEY"));
        assert!(!zcode_sec.contains_key("XAI_API_KEY"));
        assert!(!zcode_sec.contains_key("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn resolves_opencode_config_projection_and_rejects_malformed_json() {
        let mut env = BTreeMap::new();
        env.insert(
            "OPENCODE_CONFIG_CONTENT".to_string(),
            r#"{"provider":{"gw":{"options":{"baseURL":"https://gateway.example.com/v1","apiKey":"secret-opencode-tok"}}}}"#.to_string(),
        );
        let projected = resolve_opencode_config_projection("opencode", &env)
            .expect("valid")
            .expect("should project");
        assert!(projected.contains("secret-opencode-tok"));

        // Non-opencode providers ignore OPENCODE_CONFIG_CONTENT
        assert!(
            resolve_opencode_config_projection("claude", &env)
                .expect("ok")
                .is_none()
        );

        // Blank FOUNDRY_OPENCODE_CONFIG_JSON falls through to valid OPENCODE_CONFIG_CONTENT
        env.insert(
            "FOUNDRY_OPENCODE_CONFIG_JSON".to_string(),
            "   \t\n ".to_string(),
        );
        let fallback_json = resolve_opencode_config_projection("opencode", &env)
            .expect("valid fallback")
            .expect("should fall through to OPENCODE_CONFIG_CONTENT");
        assert!(fallback_json.contains("secret-opencode-tok"));

        // Non-blank FOUNDRY_OPENCODE_CONFIG_JSON takes precedence
        env.insert(
            "FOUNDRY_OPENCODE_CONFIG_JSON".to_string(),
            r#"{"model":"override","provider":{"gw":{"options":{"baseURL":"https://gateway.example.com/oc"}}}}"#.to_string(),
        );
        let override_json = resolve_opencode_config_projection("opencode", &env)
            .expect("valid")
            .expect("should project");
        assert!(override_json.contains(r#""model":"override""#));
        assert!(override_json.contains("https://gateway.example.com/oc"));

        // Malformed JSON, non-objects, empty configs, missing baseURL, and upstream opencode.ai fail closed
        for bad in [
            "{not-json",
            "[1,2,3]",
            "\"string\"",
            "/etc/opencode.json",
            "{}",
            r#"{"provider":{}}"#,
            r#"{"model":"override"}"#,
            r#"{"provider":{"gw":{"options":{}}}}"#,
            r#"{"provider":{"gw":{"options":{"baseURL":"https://opencode.ai/v1"}}}}"#,
            r#"{"provider":{"gw":{"options":{"baseURL":"https://api.opencode.ai/v1"}}}}"#,
            r#"{"provider":{"gw":{"options":{"baseURL":"https://gateway.example.com/v1"}},"bad":{"options":{"baseURL":"https://opencode.ai/v1"}}}}"#,
        ] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert("OPENCODE_CONFIG_CONTENT".to_string(), bad.to_string());
            assert!(
                resolve_opencode_config_projection("opencode", &bad_env).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn allowlists_and_validates_grok_and_kimi_base_urls_fail_closed() {
        // Grok: all three base URLs are allowlisted and accepted when pointing at a gateway.
        let mut grok_caller = BTreeMap::new();
        grok_caller.insert("XAI_API_KEY".to_string(), "gw-grok-tok".to_string());
        grok_caller.insert(
            "XAI_BASE_URL".to_string(),
            "https://gateway.example.com/v1".to_string(),
        );
        grok_caller.insert(
            "GROK_XAI_API_BASE_URL".to_string(),
            "https://gateway.example.com/grok/v1".to_string(),
        );
        grok_caller.insert(
            "GROK_CLI_CHAT_PROXY_BASE_URL".to_string(),
            "https://gateway.example.com/grok/proxy".to_string(),
        );
        let (grok_plain, grok_secret) = classify_provider_env("grok", &grok_caller, &[]);
        for var in GROK_BASE_URL_ENV_VARS {
            assert!(grok_plain.contains_key(*var), "missing {var} in plain_env");
        }
        assert!(validate_provider_gateway_envs("grok", &grok_plain, &grok_secret).is_ok());

        // Grok: token without GROK_XAI_API_BASE_URL fails closed (including XAI_BASE_URL-only
        // and GROK_CLI_CHAT_PROXY_BASE_URL-only).
        let mut grok_no_base = BTreeMap::new();
        grok_no_base.insert("AIS_GATEWAY_TOKEN".to_string(), "gw-tok".to_string());
        let (p, s) = classify_provider_env("grok", &grok_no_base, &[]);
        assert!(validate_provider_gateway_envs("grok", &p, &s).is_err());

        for insufficient_var in ["XAI_BASE_URL", "GROK_CLI_CHAT_PROXY_BASE_URL"] {
            let mut env = BTreeMap::new();
            env.insert("XAI_API_KEY".to_string(), "gw-grok-tok".to_string());
            env.insert(
                insufficient_var.to_string(),
                "https://gateway.example.com/v1".to_string(),
            );
            let (p, s) = classify_provider_env("grok", &env, &[]);
            assert!(
                validate_provider_gateway_envs("grok", &p, &s).is_err(),
                "expected grok rejection when only {insufficient_var} is set"
            );
        }

        // Grok: reject direct x.ai and grok.com hosts, non-http(s) schemes, and embedded credentials.
        for bad_url in [
            "https://api.x.ai/v1",
            "https://API.X.AI./v1",
            "https://x.ai/v1",
            "https://sub.x.ai/v1",
            "https://grok.com/v1",
            "https://cli-chat-proxy.grok.com/v1",
            "https://CLI-CHAT-PROXY.GROK.COM./v1",
            "ftp://ais-gateway.internal/v1",
            "https://user:pass@ais-gateway.internal/v1",
            "https://gateway.example.com/v1?api_key=leak",
            "not-a-url",
        ] {
            for &var in GROK_BASE_URL_ENV_VARS {
                let mut env = BTreeMap::new();
                env.insert("XAI_API_KEY".to_string(), "gw-grok-tok".to_string());
                env.insert(
                    "GROK_XAI_API_BASE_URL".to_string(),
                    "https://gateway.example.com/v1".to_string(),
                );
                env.insert(var.to_string(), bad_url.to_string());
                let (p, s) = classify_provider_env("grok", &env, &[]);
                assert!(
                    validate_provider_gateway_envs("grok", &p, &s).is_err(),
                    "expected grok rejection for {var}={bad_url}"
                );
            }
        }

        // Kimi: KIMI_BASE_URL, KIMI_MODEL_NAME, KIMI_MODEL_BASE_URL, and KIMI_MODEL_API_KEY are handled.
        let mut kimi_caller = BTreeMap::new();
        kimi_caller.insert("KIMI_API_KEY".to_string(), "gw-kimi-tok".to_string());
        kimi_caller.insert(
            "KIMI_MODEL_API_KEY".to_string(),
            "gw-kimi-model-tok".to_string(),
        );
        kimi_caller.insert("KIMI_MODEL_NAME".to_string(), "kimi-k2".to_string());
        kimi_caller.insert(
            "KIMI_BASE_URL".to_string(),
            "https://gateway.example.com/kimi/v1".to_string(),
        );
        kimi_caller.insert(
            "KIMI_MODEL_BASE_URL".to_string(),
            "https://gateway.example.com/kimi/model/v1".to_string(),
        );
        let (kimi_plain, kimi_secret) = classify_provider_env("kimi", &kimi_caller, &[]);
        assert_eq!(
            kimi_plain.get("KIMI_BASE_URL").map(String::as_str),
            Some("https://gateway.example.com/kimi/v1")
        );
        assert_eq!(
            kimi_plain.get("KIMI_MODEL_BASE_URL").map(String::as_str),
            Some("https://gateway.example.com/kimi/model/v1")
        );
        assert_eq!(
            kimi_plain.get("KIMI_MODEL_NAME").map(String::as_str),
            Some("kimi-k2")
        );
        assert_eq!(
            kimi_secret.get("KIMI_MODEL_API_KEY").map(String::as_str),
            Some("gw-kimi-model-tok")
        );
        assert!(validate_provider_gateway_envs("kimi", &kimi_plain, &kimi_secret).is_ok());

        // Kimi: token (including KIMI_MODEL_API_KEY alone) without KIMI_BASE_URL fails closed.
        for cred_key in ["KIMI_API_KEY", "KIMI_MODEL_API_KEY"] {
            let mut kimi_no_base = BTreeMap::new();
            kimi_no_base.insert(cred_key.to_string(), "gw-kimi-tok".to_string());
            let (p, s) = classify_provider_env("kimi", &kimi_no_base, &[]);
            assert!(
                validate_provider_gateway_envs("kimi", &p, &s).is_err(),
                "expected kimi rejection for {cred_key} without KIMI_BASE_URL"
            );
        }

        // Kimi: upstream moonshot/kimi hosts and invalid URLs fail closed for both base URL vars.
        for bad_url in [
            "https://moonshot.cn/v1",
            "https://api.moonshot.cn/v1",
            "https://moonshot.ai/v1",
            "https://api.moonshot.ai/v1",
            "https://kimi.com/v1",
            "https://api.kimi.com/v1",
            "https://kimi.ai/v1",
            "https://api.kimi.ai/v1",
            "ftp://ais-gateway.internal/kimi",
            "https://user:pass@ais-gateway.internal/kimi",
            "not-a-url",
        ] {
            for var in ["KIMI_BASE_URL", "KIMI_MODEL_BASE_URL"] {
                let mut env = BTreeMap::new();
                env.insert("KIMI_API_KEY".to_string(), "gw-kimi-tok".to_string());
                env.insert(
                    "KIMI_BASE_URL".to_string(),
                    "https://gateway.example.com/kimi/v1".to_string(),
                );
                env.insert(var.to_string(), bad_url.to_string());
                let (p, s) = classify_provider_env("kimi", &env, &[]);
                assert!(
                    validate_provider_gateway_envs("kimi", &p, &s).is_err(),
                    "expected kimi rejection for {var}={bad_url}"
                );
            }
        }
    }
}

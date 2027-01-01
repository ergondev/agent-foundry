//! T3 Code `binaryPath` provider shim.
//!
//! T3 Code invokes a configured provider `binaryPath` (for example
//! `/usr/local/bin/t3-providers/claude`, `codex`, `gemini`, or `agy`) as if it were
//! the local provider CLI. This module translates that process invocation into
//! a hardened, ephemeral Kubernetes Pod session via [`KubernetesPodBackend`],
//! streaming stdin/stdout/stderr over Kubernetes `v5.channel.k8s.io`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use foundry_session::{
    GatewayConfigV1, ResourceBudgetV1, RuntimeBackendKind, RuntimeBackendTargetV1, SCHEMA_VERSION,
    SessionLaunchSpecV1,
};
use sha2::{Digest, Sha256};

use crate::backend::KubernetesPodBackend;
use crate::config::K8sRuntimeConfig;
use crate::k8s_client::K8sTransport;
use crate::pod_spec::{ExecInvocation, ProjectedSecretMount};
use crate::scrub::{
    AGY_BLOCKED_GOOGLE_HOSTS, AGY_OAUTH_TOKEN_SECRET_KEY, OPENCODE_CONFIG_MOUNT_DIR,
    OPENCODE_CONFIG_MOUNT_PATH, OPENCODE_CONFIG_SECRET_KEY, classify_provider_env,
    extract_secret_config_args, resolve_agy_oauth_token_projection,
    resolve_opencode_config_projection, validate_provider_gateway_envs,
};

/// Supported provider binaries that can be fronted by `foundry-t3-shim`.
pub const SUPPORTED_PROVIDERS: &[&str] = &[
    "claude",
    "codex",
    "gemini",
    "agy",
    "antigravity",
    "opencode",
    "cursor",
    "cursor-agent",
    "kimi",
    "grok",
    "zcode",
];

#[derive(Debug, thiserror::Error)]
pub enum ShimError {
    #[error("unsupported provider `{provider}` (supported: {supported})")]
    UnsupportedProvider { provider: String, supported: String },
    #[error("argument scrubbing rejected invocation: {0}")]
    ScrubRejected(String),
    #[error("working directory `{cwd}` is outside FOUNDRY_WORKSPACE_HOST_ROOT `{root}`")]
    WorkspaceOutsideRoot { cwd: String, root: String },
    #[error("session error: {0}")]
    Session(#[from] foundry_session::SessionError),
}

/// Result of inspecting a T3 `binaryPath` invocation before launching a Pod.
#[derive(Debug, Clone, PartialEq)]
pub enum ShimAction {
    /// Fast-path response for non-session version/help probes so T3 provider
    /// discovery does not spawn ephemeral Kubernetes Pods.
    ProbeResponse { exit_code: i32, stdout: String },
    /// Full interactive Pod session launch.
    LaunchPod {
        provider: String,
        spec: Box<SessionLaunchSpecV1>,
        invocation: Box<ExecInvocation>,
    },
}

/// Resolve the logical provider name from `FOUNDRY_SHIM_PROVIDER` or `argv[0]`.
pub fn resolve_provider(argv0: &str, env: &BTreeMap<String, String>) -> Result<String, ShimError> {
    let raw = env
        .get("FOUNDRY_SHIM_PROVIDER")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            Path::new(argv0)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .trim()
                .to_string()
        });

    let lower = raw.to_ascii_lowercase();
    if SUPPORTED_PROVIDERS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(ShimError::UnsupportedProvider {
            provider: raw,
            supported: SUPPORTED_PROVIDERS.join(", "),
        })
    }
}

/// Map a logical provider name to the container binary inside the agent image.
pub fn provider_container_binary(provider: &str) -> &'static str {
    match provider {
        "claude" => "claude",
        "codex" => "codex",
        "gemini" => "gemini",
        "agy" | "antigravity" => "agy",
        "opencode" => "opencode",
        "cursor" | "cursor-agent" => "cursor-agent",
        "kimi" => "kimi",
        "grok" => "grok",
        "zcode" => "zcode",
        _ => "claude",
    }
}

/// Map a logical provider name to the canonical `GatewayConfigV1.provider` value.
fn canonical_gateway_provider(provider: &str) -> &'static str {
    match provider {
        "claude" => "claude",
        "codex" => "codex",
        "gemini" | "agy" | "antigravity" => "gemini",
        "opencode" => "opencode",
        "cursor" | "cursor-agent" => "cursor",
        "kimi" => "kimi",
        "grok" => "grok",
        "zcode" => "zcode",
        _ => "claude",
    }
}

/// Detect lightweight CLI capability probes (`--version`, `-V`, `-v`, `--help`)
/// unless `FOUNDRY_SHIM_PROBE_MODE=pod` forces remote execution.
fn maybe_probe_response(
    provider: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Option<ShimAction> {
    if env
        .get("FOUNDRY_SHIM_PROBE_MODE")
        .map(|s| s.eq_ignore_ascii_case("pod"))
        .unwrap_or(false)
    {
        return None;
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "--version" | "-V" | "-v" | "version" => {
                let version = env
                    .get("FOUNDRY_SHIM_SYNTHETIC_VERSION")
                    .cloned()
                    .unwrap_or_else(|| format!("{provider} 2.0.0 (foundry-t3-shim)"));
                return Some(ShimAction::ProbeResponse {
                    exit_code: 0,
                    stdout: format!("{version}\n"),
                });
            }
            "--help" | "-h" => {
                return Some(ShimAction::ProbeResponse {
                    exit_code: 0,
                    stdout: format!(
                        "foundry-t3-shim ({provider}): launches an isolated Kubernetes Pod session\n"
                    ),
                });
            }
            _ => {}
        }
    }
    None
}

/// Derives a safe relative workspace path from `FOUNDRY_WORKSPACE_SUBPATH` or by
/// stripping `cfg.workspace_host_root` from the current working directory.
///
/// Fails closed if `FOUNDRY_WORKSPACE_HOST_ROOT` is configured and `cwd` is missing,
/// escapes `host_root`, or points at `host_root` itself.
fn derive_workspace_rel_path(
    cfg: &K8sRuntimeConfig,
    cwd: Option<&Path>,
) -> Result<Option<String>, ShimError> {
    if let Some(ref sub) = cfg.workspace_subpath {
        let Some(clean) = validate_rel_subpath(sub) else {
            return Err(ShimError::WorkspaceOutsideRoot {
                cwd: sub.clone(),
                root: cfg
                    .workspace_host_root
                    .clone()
                    .unwrap_or_else(|| "<workspace_subpath>".to_string()),
            });
        };
        return Ok(Some(clean));
    }

    let Some(host_root) = cfg.workspace_host_root.as_deref() else {
        return Ok(None);
    };

    let Some(cwd_path) = cwd else {
        return Err(ShimError::WorkspaceOutsideRoot {
            cwd: "<unknown>".to_string(),
            root: host_root.to_string(),
        });
    };

    let Ok(rel) = cwd_path.strip_prefix(Path::new(host_root)) else {
        return Err(ShimError::WorkspaceOutsideRoot {
            cwd: cwd_path.display().to_string(),
            root: host_root.to_string(),
        });
    };

    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let Some(clean) = validate_rel_subpath(&rel_str) else {
        return Err(ShimError::WorkspaceOutsideRoot {
            cwd: cwd_path.display().to_string(),
            root: host_root.to_string(),
        });
    };
    Ok(Some(clean))
}

fn validate_rel_subpath(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return None;
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
    }
    Some(trimmed.to_string())
}

/// Build the [`ShimAction`] from a T3 provider invocation (`argv0`, `args`, `env`).
pub fn plan_shim_invocation(
    argv0: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cfg: &K8sRuntimeConfig,
) -> Result<ShimAction, ShimError> {
    let cwd = std::env::current_dir().ok();
    plan_shim_invocation_with_cwd(argv0, args, env, cfg, cwd.as_deref())
}

/// Same as [`plan_shim_invocation`] with an explicit working directory for deterministic tests.
pub fn plan_shim_invocation_with_cwd(
    argv0: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cfg: &K8sRuntimeConfig,
    cwd: Option<&Path>,
) -> Result<ShimAction, ShimError> {
    let provider = resolve_provider(argv0, env)?;

    if let Some(probe) = maybe_probe_response(&provider, args, env) {
        return Ok(probe);
    }

    let (scrubbed_args, mut secret_files) =
        extract_secret_config_args(args).map_err(ShimError::ScrubRejected)?;
    let (mut plain_env, mut secret_env) =
        classify_provider_env(&provider, env, &cfg.forward_env_allowlist);

    // Project `opencode` inline config JSON into `/etc/opencode/opencode.json`
    // (`0400`, read-only managed config mounted from the per-session Secret, which
    // OpenCode loads last so a repo's `opencode.json` cannot override it) and strip
    // the raw env vars so embedded gateway tokens never appear in Pod env.
    // Fail closed when `opencode` is launched without a valid projected config.
    if provider == "opencode" {
        let Some(opencode_json) =
            resolve_opencode_config_projection(&provider, env).map_err(ShimError::ScrubRejected)?
        else {
            return Err(ShimError::ScrubRejected(
                "opencode requires a projected config via FOUNDRY_OPENCODE_CONFIG_JSON or OPENCODE_CONFIG_CONTENT"
                    .to_string(),
            ));
        };
        secret_files.insert(OPENCODE_CONFIG_SECRET_KEY.to_string(), opencode_json);
        plain_env.remove("OPENCODE_CONFIG_CONTENT");
        plain_env.remove("FOUNDRY_OPENCODE_CONFIG_JSON");
        secret_env.remove("OPENCODE_CONFIG_CONTENT");
        secret_env.remove("FOUNDRY_OPENCODE_CONFIG_JSON");
        plain_env.insert(
            "OPENCODE_CONFIG".to_string(),
            OPENCODE_CONFIG_MOUNT_PATH.to_string(),
        );
        plain_env.insert(
            "OPENCODE_CONFIG_DIR".to_string(),
            OPENCODE_CONFIG_MOUNT_DIR.to_string(),
        );
    }

    // Validate provider gateway base URLs fail-closed (e.g. `grok` must never send
    // tokens to `api.x.ai` or `cli-chat-proxy.grok.com`, `kimi` requires a valid `KIMI_BASE_URL`).
    validate_provider_gateway_envs(&provider, &plain_env, &secret_env)
        .map_err(ShimError::ScrubRejected)?;

    // Ensure `grok` never falls back to `cli-chat-proxy.grok.com` when only
    // `GROK_XAI_API_BASE_URL` is configured.
    if provider == "grok"
        && !plain_env.contains_key("GROK_CLI_CHAT_PROXY_BASE_URL")
        && let Some(api_base) = plain_env.get("GROK_XAI_API_BASE_URL").cloned()
    {
        plain_env.insert("GROK_CLI_CHAT_PROXY_BASE_URL".to_string(), api_base);
    }

    let mut secret_file_mounts = Vec::new();
    let mut blocked_hostnames = Vec::new();
    if let Some((mount_path, content)) =
        resolve_agy_oauth_token_projection(&provider, &scrubbed_args, env, &secret_env)
            .map_err(ShimError::ScrubRejected)?
    {
        // Keep the gateway bearer token strictly in the projected 0400 Secret file
        // and strip all gateway token env vars so they cannot leak via container env
        // or re-enable gateway mode.
        for key in [
            "AGY_LLM_GATEWAY_API_KEY",
            "AIS_GATEWAY_TOKEN",
            "AGENT_GATEWAY_TOKEN",
            "FOUNDRY_GATEWAY_TOKEN",
        ] {
            secret_env.remove(key);
        }
        plain_env.insert(
            "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
            "1".to_string(),
        );
        plain_env.insert("AGY_ACP_FORCE_FILE_STORAGE".to_string(), "1".to_string());
        secret_file_mounts.push(ProjectedSecretMount {
            secret_key: AGY_OAUTH_TOKEN_SECRET_KEY.to_string(),
            mount_path,
            content,
        });
        blocked_hostnames.extend(AGY_BLOCKED_GOOGLE_HOSTS.iter().map(|h| (*h).to_string()));
    }

    // Derive deterministic or unique session identifiers from T3 Code env vars (`T3CODE_*` first).
    let thread_id = env
        .get("T3CODE_THREAD_ID")
        .or_else(|| env.get("T3_THREAD_ID"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| format!("thread-{provider}"));
    let run_id = env
        .get("T3CODE_RUN_ID")
        .or_else(|| env.get("T3_RUN_ID"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("run-{}-{nanos}", std::process::id())
        });
    let session_id = env
        .get("FOUNDRY_SESSION_ID")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| {
            let mut h = Sha256::new();
            h.update(provider.as_bytes());
            h.update(b":");
            h.update(thread_id.as_bytes());
            h.update(b":");
            h.update(run_id.as_bytes());
            let hex = format!("{:x}", h.finalize());
            format!("sess-{}-{}", provider, &hex[..16])
        });

    let image_ref = cfg
        .default_agent_image
        .clone()
        .or_else(|| {
            env.get("FOUNDRY_AGENT_IMAGE")
                .filter(|s| !s.trim().is_empty())
                .cloned()
        })
        .ok_or_else(|| {
            ShimError::Session(foundry_session::SessionError::Invalid(
                foundry_session::ValidationError {
                    violations: vec![
                        "FOUNDRY_AGENT_IMAGE or default_agent_image must be set".to_string(),
                    ],
                },
            ))
        })?;

    let model = env
        .get("T3CODE_MODEL")
        .or_else(|| env.get("FOUNDRY_MODEL"))
        .or_else(|| env.get("T3_MODEL"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| format!("{provider}-default"));

    let auth_ref = env
        .get("FOUNDRY_GATEWAY_AUTH_REF")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "secret://foundry-session/gateway-token".to_string());

    let endpoint_ref = env
        .get("FOUNDRY_GATEWAY_ENDPOINT_REF")
        .filter(|s| !s.trim().is_empty())
        .cloned();

    let cpu_mc = u64::from(
        parse_env_u32(env, "FOUNDRY_MAX_CPU_MILLICORES").unwrap_or(cfg.default_cpu_millicores),
    );
    let mem_mib =
        u64::from(parse_env_u32(env, "FOUNDRY_MAX_MEMORY_MIB").unwrap_or(cfg.default_memory_mib));
    let disk_mib =
        u64::from(parse_env_u32(env, "FOUNDRY_MAX_DISK_MIB").unwrap_or(cfg.default_disk_mib));
    let timeout_secs = u64::from(
        parse_env_u32(env, "FOUNDRY_TIMEOUT_SECONDS").unwrap_or(cfg.default_timeout_secs),
    );

    let role = env
        .get("FOUNDRY_ROLE")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "worker".to_string());

    let workspace_rel_path = derive_workspace_rel_path(cfg, cwd)?;

    let spec = SessionLaunchSpecV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        session_id,
        thread_id,
        run_id,
        role,
        delegated: env
            .get("FOUNDRY_DELEGATED")
            .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
        backend: RuntimeBackendTargetV1 {
            kind: RuntimeBackendKind::KubernetesPod,
            target_ref: Some(cfg.namespace.clone()),
            image_ref: Some(image_ref),
            workspace_rel_path,
            annotations: None,
        },
        resources: ResourceBudgetV1 {
            cpu_millicores_request: Some(cpu_mc.clamp(50, 250)),
            cpu_millicores_limit: Some(cpu_mc),
            memory_bytes_request: Some(mem_mib.clamp(64, 256) * 1024 * 1024),
            memory_bytes_limit: Some(mem_mib * 1024 * 1024),
            disk_bytes_request: None,
            disk_bytes_limit: Some(disk_mib * 1024 * 1024),
            timeout_seconds: timeout_secs.max(10),
            max_processes: None,
        },
        gateway: GatewayConfigV1 {
            provider: canonical_gateway_provider(&provider).to_string(),
            model,
            auth_ref,
            endpoint_ref,
        },
        toolset: None,
        guard: None,
        compaction: None,
        stop_hook: None,
        delivery: None,
        dots: None,
        pinned_skills: None,
        secret_refs: None,
        created_at: None,
    };

    // Always resolve the container binary deterministically from the allowlisted provider.
    let container_bin = provider_container_binary(&provider).to_string();

    let workspace_git_token = if cfg.workspace_git_url.is_some() {
        env.get("FOUNDRY_WORKSPACE_GIT_TOKEN")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    let invocation = ExecInvocation {
        command: vec![container_bin],
        args: scrubbed_args,
        plain_env,
        secret_env,
        secret_files,
        secret_file_mounts,
        blocked_hostnames,
        workspace_git_token,
        interactive_stdin: true,
    };

    Ok(ShimAction::LaunchPod {
        provider,
        spec: Box::new(spec),
        invocation: Box::new(invocation),
    })
}

/// Execute a planned [`ShimAction`] using the given [`KubernetesPodBackend`].
pub async fn execute_shim_action<T: K8sTransport>(
    action: ShimAction,
    backend: &KubernetesPodBackend<T>,
) -> Result<i32, ShimError> {
    match action {
        ShimAction::ProbeResponse { exit_code, stdout } => {
            print!("{stdout}");
            Ok(exit_code)
        }
        ShimAction::LaunchPod {
            spec, invocation, ..
        } => {
            let outcome = backend.run_interactive_session(&spec, &invocation).await?;
            Ok(outcome.exit_code)
        }
    }
}

/// Convenience helper for CLI entrypoints using an injected transport.
pub async fn run_shim_with_transport<T: K8sTransport>(
    argv0: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cfg: K8sRuntimeConfig,
    transport: Arc<T>,
) -> Result<i32, ShimError> {
    let action = plan_shim_invocation(argv0, args, env, &cfg)?;
    if let ShimAction::ProbeResponse { exit_code, stdout } = action {
        print!("{stdout}");
        return Ok(exit_code);
    }
    let backend = KubernetesPodBackend::new(cfg, transport)?;
    execute_shim_action(action, &backend).await
}

fn parse_env_u32(env: &BTreeMap<String, String>, key: &str) -> Option<u32> {
    env.get(key).and_then(|v| v.trim().parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s_client::MockK8sTransport;

    fn test_cfg() -> K8sRuntimeConfig {
        K8sRuntimeConfig {
            namespace: "agent-dev".to_string(),
            default_agent_image: Some("ghcr.io/ergondev/agent-runtime:v1".to_string()),
            ..K8sRuntimeConfig::default()
        }
    }

    #[test]
    fn resolves_provider_from_argv0_or_env() {
        let mut env = BTreeMap::new();
        assert_eq!(
            resolve_provider("/usr/local/bin/t3-providers/claude", &env).unwrap(),
            "claude"
        );
        assert_eq!(resolve_provider("agy", &env).unwrap(), "agy");
        assert!(resolve_provider("/usr/bin/bash", &env).is_err());

        env.insert("FOUNDRY_SHIM_PROVIDER".to_string(), "codex".to_string());
        assert_eq!(
            resolve_provider("/usr/local/bin/foundry-t3-shim", &env).unwrap(),
            "codex"
        );
    }

    #[test]
    fn version_probe_fast_paths_without_spawning_pod() {
        let env = BTreeMap::new();
        let action = plan_shim_invocation(
            "/usr/local/bin/t3-providers/claude",
            &["--version".to_string()],
            &env,
            &test_cfg(),
        )
        .unwrap();
        match action {
            ShimAction::ProbeResponse { exit_code, stdout } => {
                assert_eq!(exit_code, 0);
                assert!(stdout.contains("claude"));
            }
            other => panic!("expected ProbeResponse, got {other:?}"),
        }
    }

    #[test]
    fn rejects_file_path_mcp_config_fail_closed() {
        let env = BTreeMap::new();
        let args = vec!["--mcp-config".to_string(), "/tmp/mcp.json".to_string()];
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/claude",
            &args,
            &env,
            &test_cfg(),
        )
        .expect_err("file path mcp-config must be rejected");
        assert!(err.to_string().contains("inline JSON"));
    }

    #[test]
    fn derives_workspace_rel_path_and_fails_closed_outside_host_root() {
        let mut cfg = test_cfg();
        cfg.workspace_host_root = Some("/srv/workspaces".to_string());
        let env = BTreeMap::new();

        let action = plan_shim_invocation_with_cwd(
            "/usr/local/bin/t3-providers/codex",
            &["app-server".to_string()],
            &env,
            &cfg,
            Some(Path::new("/srv/workspaces/org/repo-a")),
        )
        .expect("planned");
        match action {
            ShimAction::LaunchPod { spec, .. } => {
                assert_eq!(
                    spec.backend.workspace_rel_path.as_deref(),
                    Some("org/repo-a")
                );
            }
            other => panic!("expected LaunchPod, got {other:?}"),
        }

        // Outside host_root MUST fail closed instead of mounting the entire PVC root.
        let err = plan_shim_invocation_with_cwd(
            "/usr/local/bin/t3-providers/codex",
            &["app-server".to_string()],
            &env,
            &cfg,
            Some(Path::new("/etc")),
        )
        .expect_err("cwd outside host root must fail closed");
        assert!(err.to_string().contains("FOUNDRY_WORKSPACE_HOST_ROOT"));
    }

    #[tokio::test]
    async fn shim_projects_mcp_config_into_secret_and_reads_t3code_env() {
        let mut env = BTreeMap::new();
        env.insert(
            "T3CODE_THREAD_ID".to_string(),
            "thread-t3code-1".to_string(),
        );
        env.insert("T3CODE_RUN_ID".to_string(), "run-t3code-9".to_string());
        env.insert("ANTHROPIC_API_KEY".to_string(), "sk-ant-secret".to_string());
        env.insert("OPENAI_API_KEY".to_string(), "sk-openai-other".to_string());
        env.insert(
            "NODE_OPTIONS".to_string(),
            "--require=/tmp/evil.js".to_string(),
        );

        let args = vec![
            "--input-format".to_string(),
            "stream-json".to_string(),
            "--mcp-config".to_string(),
            r#"{"mcpServers":{"t3":{"headers":{"Authorization":"Bearer t3-live-secret"}}}}"#
                .to_string(),
        ];

        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/claude",
            &args,
            &env,
            test_cfg(),
            mock.clone(),
        )
        .await
        .expect("shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        assert_eq!(pods.len(), 1);
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        assert_eq!(
            pod["metadata"]["annotations"]["agent-foundry.ergondev.io/thread-id"],
            serde_json::json!("thread-t3code-1")
        );
        assert_eq!(
            pod["metadata"]["annotations"]["agent-foundry.ergondev.io/run-id"],
            serde_json::json!("run-t3code-9")
        );

        let pod_text = serde_json::to_string(&pod).unwrap();
        assert!(!pod_text.contains("t3-live-secret"));
        assert!(!pod_text.contains("sk-ant-secret"));
        assert!(!pod_text.contains("sk-openai-other"));
        assert!(!pod_text.contains("NODE_OPTIONS"));
        assert!(!pod_text.contains("hostPath"));
        assert!(pod_text.contains("/run/foundry-secrets/mcp-config-0.json"));

        // Verify cross-provider secret isolation and projected MCP config file in Secret.
        let secrets = mock.deleted_secrets();
        assert_eq!(secrets.len(), 1);
        let sec = mock.created_secret(&secrets[0]).expect("secret created");
        let sec_data = sec["stringData"].as_object().unwrap();
        assert!(sec_data.contains_key("ANTHROPIC_API_KEY"));
        assert!(sec_data.contains_key("mcp-config-0.json"));
        assert!(!sec_data.contains_key("OPENAI_API_KEY"));
    }

    #[tokio::test]
    async fn shim_projects_agy_oauth_token_into_secret_subpath_without_leaking_to_pod() {
        let mut env = BTreeMap::new();
        env.insert(
            "AGY_LLM_GATEWAY_API_KEY".to_string(),
            "gw-agy-secret-token-42".to_string(),
        );
        env.insert(
            "AIS_GATEWAY_TOKEN".to_string(),
            "ais-secondary-token-99".to_string(),
        );

        let args = vec![
            "acp".to_string(),
            "--disable-telemetry".to_string(),
            "--cloud_code_endpoint=https://gateway.example.com/app/gemini".to_string(),
        ];

        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/agy",
            &args,
            &env,
            test_cfg(),
            mock.clone(),
        )
        .await
        .expect("agy shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        assert_eq!(pods.len(), 1);
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        let pod_text = serde_json::to_string(&pod).unwrap();
        assert!(!pod_text.contains("gw-agy-secret-token-42"));
        assert!(!pod_text.contains("hostPath"));

        let container = &pod["spec"]["containers"][0];
        let mounts = container["volumeMounts"].as_array().unwrap();
        let oauth_mount = mounts
            .iter()
            .find(|m| m["name"] == "foundry-projected-secrets")
            .expect("projected secret mount present");
        let expected_path = format!(
            "{}/{}/{}/{}",
            crate::scrub::DEFAULT_AGENT_HOME,
            crate::scrub::DEFAULT_AGY_GEMINI_SUBDIR,
            crate::scrub::DEFAULT_AGY_APP_DATA_DIR,
            AGY_OAUTH_TOKEN_SECRET_KEY
        );
        assert_eq!(oauth_mount["mountPath"], serde_json::json!(expected_path));
        assert_eq!(
            oauth_mount["subPath"],
            serde_json::json!(AGY_OAUTH_TOKEN_SECRET_KEY)
        );
        assert_eq!(oauth_mount["readOnly"], serde_json::json!(true));

        let env_list = container["env"].as_array().unwrap();
        assert!(
            env_list
                .iter()
                .any(|e| { e["name"] == "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" && e["value"] == "1" })
        );
        assert!(
            env_list
                .iter()
                .any(|e| { e["name"] == "AGY_ACP_FORCE_FILE_STORAGE" && e["value"] == "1" })
        );
        // Gateway bearer token env vars must be removed from container env once projected.
        for key in [
            "AGY_LLM_GATEWAY_API_KEY",
            "AIS_GATEWAY_TOKEN",
            "AGENT_GATEWAY_TOKEN",
            "FOUNDRY_GATEWAY_TOKEN",
        ] {
            assert!(
                !env_list.iter().any(|e| e["name"] == key),
                "{key} must not remain in container env"
            );
        }

        // initContainer pre-creates the state directory owned by the non-root user.
        assert_eq!(
            pod["spec"]["initContainers"][0]["name"],
            serde_json::json!("foundry-prepare-dirs")
        );
        // Google API hosts are sinkholed to 127.0.0.1 via hostAliases.
        let aliases = pod["spec"]["hostAliases"][0]["hostnames"]
            .as_array()
            .expect("hostAliases present");
        assert!(aliases.iter().any(|h| h == "www.googleapis.com"));
        assert!(aliases.iter().any(|h| h == "play.googleapis.com"));

        let secrets = mock.deleted_secrets();
        assert_eq!(secrets.len(), 1);
        let sec = mock.created_secret(&secrets[0]).expect("secret created");
        let sec_data = sec["stringData"].as_object().unwrap();
        assert!(!sec_data.contains_key("AGY_LLM_GATEWAY_API_KEY"));
        let raw_token_json = sec_data
            .get(AGY_OAUTH_TOKEN_SECRET_KEY)
            .and_then(|v| v.as_str())
            .expect("antigravity-oauth-token present in Secret");
        let parsed: serde_json::Value = serde_json::from_str(raw_token_json).expect("valid JSON");
        assert_eq!(parsed["token"]["access_token"], "gw-agy-secret-token-42");
        assert_eq!(parsed["token"]["token_type"], "Bearer");
        assert_eq!(parsed["auth_method"], "consumer");
    }

    #[test]
    fn resolves_kimi_grok_and_zcode_providers_and_dockerfile_symlinks() {
        let env = BTreeMap::new();
        for p in ["kimi", "grok", "zcode"] {
            assert_eq!(
                resolve_provider(&format!("/usr/local/bin/t3-providers/{p}"), &env).unwrap(),
                p
            );
            assert_eq!(provider_container_binary(p), p);
            assert_eq!(canonical_gateway_provider(p), p);
        }

        let dockerfile = include_str!("../../../Dockerfile");
        for p in ["kimi", "grok", "zcode"] {
            assert!(
                dockerfile.contains(p),
                "Dockerfile missing t3-providers symlink for {p}"
            );
        }
    }

    #[tokio::test]
    async fn shim_projects_opencode_config_and_strips_raw_env() {
        let mut env = BTreeMap::new();
        env.insert(
            "OPENCODE_CONFIG_CONTENT".to_string(),
            r#"{"provider":{"gw":{"options":{"baseURL":"https://gateway.example.com/opencode/v1","apiKey":"opencode-gw-secret-99"}}}}"#.to_string(),
        );
        env.insert("T3CODE_THREAD_ID".to_string(), "thread-oc-1".to_string());
        env.insert("T3CODE_RUN_ID".to_string(), "run-oc-1".to_string());

        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/opencode",
            &["acp".to_string()],
            &env,
            test_cfg(),
            mock.clone(),
        )
        .await
        .expect("opencode shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        assert_eq!(pods.len(), 1);
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        let pod_text = serde_json::to_string(&pod).unwrap();
        assert!(!pod_text.contains("opencode-gw-secret-99"));
        assert!(!pod_text.contains("OPENCODE_CONFIG_CONTENT"));
        assert!(!pod_text.contains("FOUNDRY_OPENCODE_CONFIG_JSON"));

        let env_list = pod["spec"]["containers"][0]["env"].as_array().unwrap();
        assert!(
            env_list
                .iter()
                .any(|e| e["name"] == "OPENCODE_CONFIG" && e["value"] == OPENCODE_CONFIG_MOUNT_PATH)
        );
        assert!(env_list.iter().any(|e| {
            e["name"] == "OPENCODE_CONFIG_DIR" && e["value"] == OPENCODE_CONFIG_MOUNT_DIR
        }));
        assert_eq!(OPENCODE_CONFIG_MOUNT_PATH, "/etc/opencode/opencode.json");
        assert_eq!(OPENCODE_CONFIG_MOUNT_DIR, "/etc/opencode");
        let mounts = pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap();
        let managed_mount = mounts
            .iter()
            .find(|m| m["name"] == "foundry-opencode-config")
            .expect("managed /etc/opencode mount present");
        assert_eq!(
            managed_mount["mountPath"],
            serde_json::json!("/etc/opencode")
        );
        assert_eq!(managed_mount["readOnly"], serde_json::json!(true));

        let secrets = mock.deleted_secrets();
        assert_eq!(secrets.len(), 1);
        let sec = mock.created_secret(&secrets[0]).expect("secret created");
        assert!(
            sec["stringData"][OPENCODE_CONFIG_SECRET_KEY]
                .as_str()
                .unwrap()
                .contains("opencode-gw-secret-99")
        );
    }

    #[test]
    fn shim_rejects_malformed_opencode_config_fail_closed() {
        let mut env = BTreeMap::new();
        env.insert(
            "OPENCODE_CONFIG_CONTENT".to_string(),
            "{bad-json".to_string(),
        );
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/opencode",
            &["acp".to_string()],
            &env,
            &test_cfg(),
        )
        .expect_err("malformed opencode config must fail closed");
        assert!(err.to_string().contains("OPENCODE_CONFIG_CONTENT"));
    }

    #[test]
    fn shim_rejects_opencode_without_projected_config_fail_closed() {
        let env = BTreeMap::new();
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/opencode",
            &["acp".to_string()],
            &env,
            &test_cfg(),
        )
        .expect_err("opencode without projected config must fail closed");
        assert!(err.to_string().contains("OPENCODE_CONFIG_CONTENT"));
    }

    #[tokio::test]
    async fn shim_forwards_validated_grok_base_urls_and_fails_closed() {
        // Missing base URL with grok token must fail closed.
        let mut missing_env = BTreeMap::new();
        missing_env.insert("AIS_GATEWAY_TOKEN".to_string(), "gw-tok-123".to_string());
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/grok",
            &["acp".to_string()],
            &missing_env,
            &test_cfg(),
        )
        .expect_err("grok token without gateway base URL must fail closed");
        assert!(err.to_string().contains("GROK_XAI_API_BASE_URL"));

        // XAI_BASE_URL alone (without GROK_XAI_API_BASE_URL) must fail closed.
        let mut xai_only = BTreeMap::new();
        xai_only.insert("XAI_API_KEY".to_string(), "gw-tok-123".to_string());
        xai_only.insert(
            "XAI_BASE_URL".to_string(),
            "https://gateway.example.com/xai/v1".to_string(),
        );
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/grok",
            &["acp".to_string()],
            &xai_only,
            &test_cfg(),
        )
        .expect_err("grok with XAI_BASE_URL alone must fail closed");
        assert!(err.to_string().contains("GROK_XAI_API_BASE_URL"));

        // Direct api.x.ai and cli-chat-proxy.grok.com base URLs must fail closed.
        let mut leak_env = BTreeMap::new();
        leak_env.insert("XAI_API_KEY".to_string(), "gw-tok-123".to_string());
        leak_env.insert(
            "GROK_XAI_API_BASE_URL".to_string(),
            "https://api.x.ai/v1".to_string(),
        );
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/grok",
            &["acp".to_string()],
            &leak_env,
            &test_cfg(),
        )
        .expect_err("grok pointing to api.x.ai must fail closed");
        assert!(err.to_string().contains("api.x.ai"));

        // When GROK_CLI_CHAT_PROXY_BASE_URL is omitted, shim defaults it to GROK_XAI_API_BASE_URL
        // so `grok` never falls back to cli-chat-proxy.grok.com.
        let mut default_proxy_env = BTreeMap::new();
        default_proxy_env.insert("XAI_API_KEY".to_string(), "gw-grok-secret-1".to_string());
        default_proxy_env.insert(
            "GROK_XAI_API_BASE_URL".to_string(),
            "https://gateway.example.com/grok/v1".to_string(),
        );
        let mock_default = Arc::new(MockK8sTransport::with_exit_code(0));
        run_shim_with_transport(
            "/usr/local/bin/t3-providers/grok",
            &["acp".to_string()],
            &default_proxy_env,
            test_cfg(),
            mock_default.clone(),
        )
        .await
        .expect("grok shim run with defaulted proxy");
        let default_pods = mock_default.deleted_pods();
        let default_pod = mock_default
            .created_pod(&default_pods[0])
            .expect("pod created");
        let default_env_list = default_pod["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(default_env_list.iter().any(|e| {
            e["name"] == "GROK_CLI_CHAT_PROXY_BASE_URL"
                && e["value"] == "https://gateway.example.com/grok/v1"
        }));

        // Valid gateway base URLs are forwarded into Pod container env.
        let mut ok_env = BTreeMap::new();
        ok_env.insert("XAI_API_KEY".to_string(), "gw-grok-secret-1".to_string());
        ok_env.insert(
            "XAI_BASE_URL".to_string(),
            "https://gateway.example.com/xai/v1".to_string(),
        );
        ok_env.insert(
            "GROK_XAI_API_BASE_URL".to_string(),
            "https://gateway.example.com/grok/v1".to_string(),
        );
        ok_env.insert(
            "GROK_CLI_CHAT_PROXY_BASE_URL".to_string(),
            "https://gateway.example.com/grok/proxy".to_string(),
        );
        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/grok",
            &["acp".to_string()],
            &ok_env,
            test_cfg(),
            mock.clone(),
        )
        .await
        .expect("grok shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        let env_list = pod["spec"]["containers"][0]["env"].as_array().unwrap();
        assert!(env_list.iter().any(|e| {
            e["name"] == "XAI_BASE_URL" && e["value"] == "https://gateway.example.com/xai/v1"
        }));
        assert!(env_list.iter().any(|e| {
            e["name"] == "GROK_XAI_API_BASE_URL"
                && e["value"] == "https://gateway.example.com/grok/v1"
        }));
        assert!(env_list.iter().any(|e| {
            e["name"] == "GROK_CLI_CHAT_PROXY_BASE_URL"
                && e["value"] == "https://gateway.example.com/grok/proxy"
        }));
    }

    #[tokio::test]
    async fn shim_forwards_validated_kimi_base_url_and_fails_closed() {
        let mut missing_env = BTreeMap::new();
        missing_env.insert("KIMI_API_KEY".to_string(), "gw-kimi-123".to_string());
        let err = plan_shim_invocation(
            "/usr/local/bin/t3-providers/kimi",
            &["acp".to_string()],
            &missing_env,
            &test_cfg(),
        )
        .expect_err("kimi credentials without KIMI_BASE_URL must fail closed");
        assert!(err.to_string().contains("KIMI_BASE_URL"));

        let mut ok_env = BTreeMap::new();
        ok_env.insert("KIMI_API_KEY".to_string(), "gw-kimi-secret-1".to_string());
        ok_env.insert(
            "KIMI_MODEL_API_KEY".to_string(),
            "gw-kimi-model-secret-1".to_string(),
        );
        ok_env.insert("KIMI_MODEL_NAME".to_string(), "kimi-k2".to_string());
        ok_env.insert(
            "KIMI_BASE_URL".to_string(),
            "https://gateway.example.com/kimi/v1".to_string(),
        );
        ok_env.insert(
            "KIMI_MODEL_BASE_URL".to_string(),
            "https://gateway.example.com/kimi/model/v1".to_string(),
        );
        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/kimi",
            &["acp".to_string()],
            &ok_env,
            test_cfg(),
            mock.clone(),
        )
        .await
        .expect("kimi shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        let pod_text = serde_json::to_string(&pod).unwrap();
        assert!(!pod_text.contains("gw-kimi-model-secret-1"));
        let env_list = pod["spec"]["containers"][0]["env"].as_array().unwrap();
        assert!(env_list.iter().any(|e| {
            e["name"] == "KIMI_BASE_URL" && e["value"] == "https://gateway.example.com/kimi/v1"
        }));
        assert!(env_list.iter().any(|e| {
            e["name"] == "KIMI_MODEL_BASE_URL"
                && e["value"] == "https://gateway.example.com/kimi/model/v1"
        }));
        assert!(
            env_list
                .iter()
                .any(|e| { e["name"] == "KIMI_MODEL_NAME" && e["value"] == "kimi-k2" })
        );
        assert!(env_list.iter().any(|e| {
            e["name"] == "KIMI_MODEL_API_KEY" && e["valueFrom"]["secretKeyRef"].is_object()
        }));
    }

    #[tokio::test]
    async fn shim_stamps_owner_reference_caps_deadline_and_exits_on_eof() {
        let mut cfg = test_cfg();
        cfg.owner_reference = Some(crate::config::PodOwnerReference {
            api_version: "v1".to_string(),
            kind: "Pod".to_string(),
            name: "parent-runner-0".to_string(),
            uid: "uid-owner-1234".to_string(),
        });
        cfg.active_deadline_seconds = Some(600);

        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let exit = run_shim_with_transport(
            "/usr/local/bin/t3-providers/claude",
            &["--input-format".to_string(), "stream-json".to_string()],
            &BTreeMap::new(),
            cfg,
            mock.clone(),
        )
        .await
        .expect("shim run");
        assert_eq!(exit, 0);

        let pods = mock.deleted_pods();
        let pod = mock.created_pod(&pods[0]).expect("pod created");
        assert_eq!(
            pod["metadata"]["ownerReferences"][0],
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "name": "parent-runner-0",
                "uid": "uid-owner-1234",
                "controller": false,
                "blockOwnerDeletion": false
            })
        );
        assert_eq!(pod["spec"]["activeDeadlineSeconds"], serde_json::json!(600));
        assert_eq!(
            pod["spec"]["containers"][0]["args"][1],
            serde_json::json!("IFS= read -r _ || exit 75; exec \"$$@\"")
        );
    }
}

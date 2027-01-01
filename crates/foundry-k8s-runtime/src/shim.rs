//! T3 Code `binaryPath` provider shim.
//!
//! T3 Code invokes a configured provider `binaryPath` (for example
//! `/opt/foundry-providers/claude`, `codex`, `gemini`, or `agy`) as if it were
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
use crate::pod_spec::ExecInvocation;
use crate::scrub::{classify_provider_env, scrub_mcp_config_args};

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
];

#[derive(Debug, thiserror::Error)]
pub enum ShimError {
    #[error("unsupported provider `{provider}` (supported: {supported})")]
    UnsupportedProvider { provider: String, supported: String },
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
        invocation: ExecInvocation,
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

/// Build the [`ShimAction`] from a T3 provider invocation (`argv0`, `args`, `env`).
pub fn plan_shim_invocation(
    argv0: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cfg: &K8sRuntimeConfig,
) -> Result<ShimAction, ShimError> {
    let provider = resolve_provider(argv0, env)?;

    if let Some(probe) = maybe_probe_response(&provider, args, env) {
        return Ok(probe);
    }

    let (scrubbed_args, mcp_secrets) = scrub_mcp_config_args(args);
    let (plain_env, mut secret_env) =
        classify_provider_env(&provider, env, &cfg.forward_env_allowlist);
    for (k, v) in mcp_secrets {
        secret_env.insert(k, v);
    }

    // Derive deterministic or unique session identifiers from T3 env vars.
    let thread_id = env
        .get("T3_THREAD_ID")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| format!("thread-{provider}"));
    let run_id = env
        .get("T3_RUN_ID")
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

    let image_ref = env
        .get("FOUNDRY_AGENT_IMAGE")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .or_else(|| cfg.default_agent_image.clone())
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
        .get("FOUNDRY_MODEL")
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
            workspace_rel_path: None,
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

    let container_bin = env
        .get("FOUNDRY_CONTAINER_BIN")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| provider_container_binary(&provider).to_string());

    let invocation = ExecInvocation {
        command: vec![container_bin],
        args: scrubbed_args,
        plain_env,
        secret_env,
        interactive_stdin: true,
    };

    Ok(ShimAction::LaunchPod {
        provider,
        spec: Box::new(spec),
        invocation,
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
            resolve_provider("/opt/foundry-providers/claude", &env).unwrap(),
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
            "/opt/foundry-providers/claude",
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

    #[tokio::test]
    async fn shim_scrubs_mcp_headers_and_runs_hardened_pod() {
        let mut env = BTreeMap::new();
        env.insert("T3_THREAD_ID".to_string(), "thread-abc".to_string());
        env.insert("T3_RUN_ID".to_string(), "run-123".to_string());
        env.insert("ANTHROPIC_API_KEY".to_string(), "sk-ant-secret".to_string());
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
            "/opt/foundry-providers/claude",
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
        let pod_text = serde_json::to_string(&pod).unwrap();
        assert!(!pod_text.contains("t3-live-secret"));
        assert!(!pod_text.contains("sk-ant-secret"));
        assert!(!pod_text.contains("NODE_OPTIONS"));
        assert!(!pod_text.contains("hostPath"));
    }
}

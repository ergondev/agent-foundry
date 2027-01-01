//! Deterministic Kubernetes Pod and per-session Secret manifest builder.
//!
//! Enforces strict sandbox invariants by construction:
//! - Zero `hostPath` volumes.
//! - `automountServiceAccountToken: false`.
//! - `hostNetwork: false`, `hostPID: false`, `hostIPC: false`.
//! - Non-root UID/GID (`runAsNonRoot: true`), `seccompProfile: RuntimeDefault`,
//!   `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
//!   `capabilities.drop: ["ALL"]`.
//! - Plaintext secrets rejected from `command`, `args`, and non-secret `env`.

use std::collections::BTreeMap;

use foundry_session::{
    RuntimeBackendKind, SessionError, SessionLaunchSpecV1, ValidationError,
    validate_session_launch_spec,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::K8sRuntimeConfig;

const AGENT_CONTAINER_NAME: &str = "agent";

const PLAINTEXT_SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "AIza",
    "Bearer ",
    "Basic ",
    "-----BEGIN ",
];

/// Command, arguments, and classified environment to execute inside an agent Pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecInvocation {
    /// Executable command inside the agent container (for example `["codex"]` or `["claude"]`).
    pub command: Vec<String>,
    /// Scrubbed CLI arguments (zero literal credentials).
    pub args: Vec<String>,
    /// Non-secret environment variables (`env[].value`).
    pub plain_env: BTreeMap<String, String>,
    /// Secret environment variables placed into the per-session Kubernetes `Secret`.
    pub secret_env: BTreeMap<String, String>,
    /// Whether the container requires interactive stdin (`stdin: true, stdinOnce: true`).
    pub interactive_stdin: bool,
}

/// Rendered Kubernetes manifests for a single Agent Foundry session.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionManifests {
    pub namespace: String,
    pub pod_name: String,
    pub secret_name: Option<String>,
    pub pod: Value,
    pub secret: Option<Value>,
}

/// Computes a deterministic, collision-resistant DNS-1123 Pod name (`foundry-s-<24 hex>`).
pub fn deterministic_pod_name(session_id: &str) -> String {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("foundry-s-{hex}")
}

/// Computes a deterministic DNS-1123 per-session Secret name (`foundry-sec-<24 hex>`).
pub fn deterministic_secret_name(session_id: &str) -> String {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("foundry-sec-{hex}")
}

/// Builds validated Kubernetes `Pod` and optional per-session `Secret` manifests
/// from a canonical [`SessionLaunchSpecV1`], [`K8sRuntimeConfig`], and [`ExecInvocation`].
pub fn build_session_manifests(
    spec: &SessionLaunchSpecV1,
    cfg: &K8sRuntimeConfig,
    invocation: &ExecInvocation,
) -> Result<SessionManifests, SessionError> {
    validate_session_launch_spec(spec)?;
    cfg.validate()?;

    if spec.backend.kind != RuntimeBackendKind::KubernetesPod {
        return Err(SessionError::BackendMismatch {
            expected: RuntimeBackendKind::KubernetesPod,
            actual: spec.backend.kind,
        });
    }

    let image = spec
        .backend
        .image_ref
        .as_deref()
        .or(cfg.default_agent_image.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SessionError::Invalid(ValidationError {
                violations: vec![
                    "kubernetes_pod requires backend.imageRef or FOUNDRY_AGENT_IMAGE".to_string(),
                ],
            })
        })?;

    validate_no_plaintext_secrets(invocation)?;

    let pod_name = deterministic_pod_name(&spec.session_id);
    let secret_name = if invocation.secret_env.is_empty() {
        None
    } else {
        Some(deterministic_secret_name(&spec.session_id))
    };

    let cpu_limit_m = spec
        .resources
        .cpu_millicores_limit
        .unwrap_or(u64::from(cfg.default_cpu_millicores));
    let cpu_req_m = spec
        .resources
        .cpu_millicores_request
        .unwrap_or_else(|| cpu_limit_m.clamp(50, 250))
        .min(cpu_limit_m);

    let mem_limit_mi = spec
        .resources
        .memory_bytes_limit
        .map(|b| (b / (1024 * 1024)).max(1))
        .unwrap_or(u64::from(cfg.default_memory_mib));
    let mem_req_mi = spec
        .resources
        .memory_bytes_request
        .map(|b| (b / (1024 * 1024)).max(1))
        .unwrap_or_else(|| mem_limit_mi.clamp(64, 256))
        .min(mem_limit_mi);

    let disk_limit_mi = spec
        .resources
        .disk_bytes_limit
        .map(|b| (b / (1024 * 1024)).max(1))
        .unwrap_or(u64::from(cfg.default_disk_mib));

    let working_dir = match spec.backend.workspace_rel_path.as_deref() {
        Some(rel) if !rel.is_empty() => {
            format!(
                "{}/{}",
                cfg.workspace_mount_path.trim_end_matches('/'),
                rel.trim_start_matches('/')
            )
        }
        _ => cfg.workspace_mount_path.clone(),
    };

    // Assemble env list: plain_env + secretKeyRef entries + mandatory HOME/TMPDIR.
    let mut env_entries: Vec<Value> = Vec::new();
    let mut merged_plain = invocation.plain_env.clone();
    merged_plain
        .entry("HOME".to_string())
        .or_insert_with(|| "/home/agent".to_string());
    merged_plain
        .entry("TMPDIR".to_string())
        .or_insert_with(|| "/tmp".to_string());
    merged_plain.insert("FOUNDRY_SESSION_ID".to_string(), spec.session_id.clone());
    merged_plain.insert("FOUNDRY_THREAD_ID".to_string(), spec.thread_id.clone());
    merged_plain.insert("FOUNDRY_RUN_ID".to_string(), spec.run_id.clone());
    merged_plain.insert(
        "FOUNDRY_GATEWAY_PROVIDER".to_string(),
        spec.gateway.provider.clone(),
    );
    merged_plain.insert(
        "FOUNDRY_GATEWAY_MODEL".to_string(),
        spec.gateway.model.clone(),
    );
    if let Some(ref endpoint) = spec.gateway.endpoint_ref {
        merged_plain.insert("FOUNDRY_GATEWAY_ENDPOINT".to_string(), endpoint.clone());
    }

    for (k, v) in &merged_plain {
        env_entries.push(json!({ "name": k, "value": v }));
    }

    if let Some(ref sec_name) = secret_name {
        for k in invocation.secret_env.keys() {
            env_entries.push(json!({
                "name": k,
                "valueFrom": {
                    "secretKeyRef": {
                        "name": sec_name,
                        "key": k,
                        "optional": false
                    }
                }
            }));
        }
    }

    // Volumes: strictly emptyDir, optional PVC, and optional read-only OCI image volumes.
    // Zero hostPath volumes are ever emitted.
    let mut volumes = vec![
        json!({
            "name": "tmp",
            "emptyDir": { "sizeLimit": format!("{}Mi", disk_limit_mi.min(2048)) }
        }),
        json!({
            "name": "agent-home",
            "emptyDir": { "sizeLimit": "512Mi" }
        }),
    ];

    let mut volume_mounts = vec![
        json!({ "name": "tmp", "mountPath": "/tmp" }),
        json!({ "name": "agent-home", "mountPath": "/home/agent" }),
    ];

    if let Some(ref pvc) = cfg.workspace_pvc {
        volumes.push(json!({
            "name": "workspace",
            "persistentVolumeClaim": { "claimName": pvc }
        }));
    } else {
        volumes.push(json!({
            "name": "workspace",
            "emptyDir": { "sizeLimit": format!("{disk_limit_mi}Mi") }
        }));
    }
    volume_mounts.push(json!({
        "name": "workspace",
        "mountPath": cfg.workspace_mount_path
    }));

    // Mount read-only OCI image volumes from K8sRuntimeConfig.toolset_images.
    for mount in &cfg.toolset_images {
        let vol_name = format!("toolset-{}", mount.name);
        volumes.push(json!({
            "name": vol_name,
            "image": {
                "reference": mount.image_ref,
                "pullPolicy": cfg.image_pull_policy
            }
        }));
        volume_mounts.push(json!({
            "name": vol_name,
            "mountPath": format!("/opt/foundry-toolsets/{}", mount.name),
            "readOnly": true
        }));
    }

    let mut labels = serde_json::Map::new();
    labels.insert(
        "app.kubernetes.io/managed-by".to_string(),
        json!("agent-foundry"),
    );
    labels.insert(
        "app.kubernetes.io/component".to_string(),
        json!("agent-session"),
    );
    labels.insert(
        "agent-foundry.ergondev.io/provider".to_string(),
        json!(sanitize_label_value(&spec.gateway.provider)),
    );
    labels.insert(
        "agent-foundry.ergondev.io/role".to_string(),
        json!(sanitize_label_value(&spec.role)),
    );
    labels.insert(
        "agent-foundry.ergondev.io/delegated".to_string(),
        json!(if spec.delegated { "true" } else { "false" }),
    );

    let mut annotations = serde_json::Map::new();
    annotations.insert(
        "agent-foundry.ergondev.io/session-id".to_string(),
        json!(spec.session_id),
    );
    annotations.insert(
        "agent-foundry.ergondev.io/thread-id".to_string(),
        json!(spec.thread_id),
    );
    annotations.insert(
        "agent-foundry.ergondev.io/run-id".to_string(),
        json!(spec.run_id),
    );
    if let Some(ref extra) = spec.backend.annotations {
        for (k, v) in extra {
            annotations.insert(k.clone(), json!(v));
        }
    }

    let mut container = json!({
        "name": AGENT_CONTAINER_NAME,
        "image": image,
        "imagePullPolicy": cfg.image_pull_policy,
        "workingDir": working_dir,
        "stdin": invocation.interactive_stdin,
        "stdinOnce": invocation.interactive_stdin,
        "tty": false,
        "env": env_entries,
        "volumeMounts": volume_mounts,
        "resources": {
            "requests": {
                "cpu": format!("{cpu_req_m}m"),
                "memory": format!("{mem_req_mi}Mi")
            },
            "limits": {
                "cpu": format!("{cpu_limit_m}m"),
                "memory": format!("{mem_limit_mi}Mi"),
                "ephemeral-storage": format!("{disk_limit_mi}Mi")
            }
        },
        "securityContext": {
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "runAsNonRoot": true,
            "runAsUser": cfg.run_as_user,
            "runAsGroup": cfg.run_as_group,
            "capabilities": {
                "drop": ["ALL"]
            }
        }
    });

    if !invocation.command.is_empty() {
        container["command"] = json!(invocation.command);
    }
    if !invocation.args.is_empty() {
        container["args"] = json!(invocation.args);
    }

    let mut pod_spec = json!({
        "restartPolicy": "Never",
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "hostNetwork": false,
        "hostPID": false,
        "hostIPC": false,
        "activeDeadlineSeconds": i64::try_from(spec.resources.timeout_seconds).unwrap_or(i64::MAX),
        "terminationGracePeriodSeconds": cfg.termination_grace_period_secs,
        "securityContext": {
            "runAsNonRoot": true,
            "runAsUser": cfg.run_as_user,
            "runAsGroup": cfg.run_as_group,
            "fsGroup": cfg.run_as_group,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": {
                "type": "RuntimeDefault"
            }
        },
        "containers": [container],
        "volumes": volumes
    });

    if let Some(ref sa) = cfg.agent_service_account {
        pod_spec["serviceAccountName"] = json!(sa);
    }
    if let Some(ref rc) = cfg.runtime_class_name {
        pod_spec["runtimeClassName"] = json!(rc);
    }
    if !cfg.node_selector.is_empty() {
        pod_spec["nodeSelector"] = json!(cfg.node_selector);
    }

    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": cfg.namespace,
            "labels": labels,
            "annotations": annotations
        },
        "spec": pod_spec
    });

    let secret = secret_name.as_ref().map(|sec_name| {
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": sec_name,
                "namespace": cfg.namespace,
                "labels": {
                    "app.kubernetes.io/managed-by": "agent-foundry",
                    "app.kubernetes.io/component": "agent-session-secret"
                },
                "annotations": {
                    "agent-foundry.ergondev.io/session-id": spec.session_id
                }
            },
            "stringData": invocation.secret_env
        })
    });

    Ok(SessionManifests {
        namespace: cfg.namespace.clone(),
        pod_name,
        secret_name,
        pod,
        secret,
    })
}

fn validate_no_plaintext_secrets(invocation: &ExecInvocation) -> Result<(), SessionError> {
    let mut violations = Vec::new();
    for (idx, arg) in invocation.args.iter().enumerate() {
        if contains_plaintext_secret(arg) {
            violations.push(format!(
                "args[{idx}] contains a plaintext secret prefix; route credentials via secret_env"
            ));
        }
    }
    for (k, v) in &invocation.plain_env {
        if contains_plaintext_secret(v) {
            violations.push(format!(
                "plain_env['{k}'] contains a plaintext secret prefix; route credentials via secret_env"
            ));
        }
    }
    if !violations.is_empty() {
        return Err(SessionError::Invalid(ValidationError { violations }));
    }
    Ok(())
}

fn contains_plaintext_secret(value: &str) -> bool {
    for prefix in PLAINTEXT_SECRET_PREFIXES {
        if let Some(mut rest) = Some(value) {
            while let Some(idx) = rest.find(prefix) {
                let after = &rest[idx + prefix.len()..];
                if matches!(*prefix, "Bearer " | "Basic ") && starts_with_env_placeholder(after) {
                    rest = after;
                    continue;
                }
                return true;
            }
        }
    }
    false
}

/// Returns `true` when `s` starts with `${VAR_NAME}` where `VAR_NAME` is
/// `[A-Z0-9_]+` and the placeholder is terminated by `}` followed by end-of-string,
/// whitespace, or JSON delimiter (`"`, `,`, `}`).
fn starts_with_env_placeholder(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("${") else {
        return false;
    };
    let Some(close) = rest.find('}') else {
        return false;
    };
    let var_name = &rest[..close];
    if var_name.is_empty()
        || !var_name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    match rest[close + 1..].chars().next() {
        None | Some('"' | ',' | '}' | ' ' | '\t' | '\n') => true,
        Some(_) => false,
    }
}

fn sanitize_label_value(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foundry_session::{
        GatewayConfigV1, ResourceBudgetV1, RuntimeBackendTargetV1, SCHEMA_VERSION,
    };

    fn sample_spec() -> SessionLaunchSpecV1 {
        SessionLaunchSpecV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: "sess-01".to_string(),
            thread_id: "thread-01".to_string(),
            run_id: "run-01".to_string(),
            role: "worker".to_string(),
            delegated: false,
            backend: RuntimeBackendTargetV1 {
                kind: RuntimeBackendKind::KubernetesPod,
                target_ref: Some("ns-dev".to_string()),
                image_ref: Some("ghcr.io/ergondev/agent-runtime:latest".to_string()),
                workspace_rel_path: Some("project-a".to_string()),
                annotations: None,
            },
            resources: ResourceBudgetV1 {
                cpu_millicores_request: Some(250),
                cpu_millicores_limit: Some(1500),
                memory_bytes_request: Some(256 * 1024 * 1024),
                memory_bytes_limit: Some(1024 * 1024 * 1024),
                disk_bytes_request: Some(512 * 1024 * 1024),
                disk_bytes_limit: Some(2048 * 1024 * 1024),
                timeout_seconds: 600,
                max_processes: Some(128),
            },
            gateway: GatewayConfigV1 {
                provider: "codex".to_string(),
                model: "gpt-6.3-astra".to_string(),
                auth_ref: "secret://vault/gateway-token".to_string(),
                endpoint_ref: Some("http://gateway.svc.cluster.local:8080".to_string()),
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
        }
    }

    #[test]
    fn builds_hardened_zero_hostpath_pod_and_secret() {
        let spec = sample_spec();
        let cfg = K8sRuntimeConfig {
            namespace: "agent-sandbox".to_string(),
            ..K8sRuntimeConfig::default()
        };
        let mut secret_env = BTreeMap::new();
        secret_env.insert("T3_MCP_AUTH_1".to_string(), "opaque-token".to_string());
        let invocation = ExecInvocation {
            command: vec!["codex".to_string()],
            args: vec!["app-server".to_string()],
            plain_env: BTreeMap::new(),
            secret_env,
            interactive_stdin: true,
        };

        let manifests = build_session_manifests(&spec, &cfg, &invocation).expect("valid manifests");
        assert_eq!(manifests.namespace, "agent-sandbox");
        assert!(manifests.pod_name.starts_with("foundry-s-"));
        assert!(manifests.pod_name.len() <= 63);
        assert!(manifests.secret.is_some());

        let pod_str = manifests.pod.to_string();
        assert!(!pod_str.contains("hostPath"));
        assert!(!pod_str.contains("opaque-token"));
        assert_eq!(
            manifests.pod["spec"]["automountServiceAccountToken"],
            json!(false)
        );
        assert_eq!(manifests.pod["spec"]["hostNetwork"], json!(false));
        assert_eq!(manifests.pod["spec"]["hostPID"], json!(false));
        assert_eq!(manifests.pod["spec"]["hostIPC"], json!(false));
        assert_eq!(manifests.pod["spec"]["activeDeadlineSeconds"], json!(600));
        assert_eq!(
            manifests.pod["spec"]["securityContext"]["runAsNonRoot"],
            json!(true)
        );
        assert_eq!(
            manifests.pod["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
            json!(true)
        );
        assert_eq!(
            manifests.pod["spec"]["containers"][0]["workingDir"],
            json!("/workspace/project-a")
        );
    }

    #[test]
    fn rejects_plaintext_secret_in_args() {
        let spec = sample_spec();
        let cfg = K8sRuntimeConfig::default();
        let invocation = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec!["--header".to_string(), "Bearer leaked-secret".to_string()],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            interactive_stdin: true,
        };
        let err = build_session_manifests(&spec, &cfg, &invocation).unwrap_err();
        assert!(err.to_string().contains("plaintext secret"));
    }
}

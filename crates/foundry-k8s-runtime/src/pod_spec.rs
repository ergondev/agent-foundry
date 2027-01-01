//! Deterministic Kubernetes Pod and per-session Secret manifest builder.
//!
//! Enforces strict sandbox invariants by construction:
//! - Zero `hostPath` volumes.
//! - `automountServiceAccountToken: false` and `enableServiceLinks: false`.
//! - `hostNetwork: false`, `hostPID: false`, `hostIPC: false`.
//! - Non-root UID/GID (`runAsNonRoot: true`), `seccompProfile: RuntimeDefault`,
//!   `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
//!   `capabilities.drop: ["ALL"]`.
//! - Escapes `$` -> `$$` in `command`, `args`, and plain `env` values so Kubelet
//!   never expands `$(SECRET_VAR)` into process arguments.
//! - High-confidence plaintext secrets rejected from `command`, `args`, and plain `env`.
//! - Secret config files (`--mcp-config`, `--settings`) projected read-only (`0400`)
//!   at `/run/foundry-secrets/` from the per-session Secret.
//! - Spec annotations filtered strictly to `agent-foundry.ergondev.io/user-*`.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use foundry_session::{
    RuntimeBackendKind, SessionError, SessionLaunchSpecV1, ValidationError,
    validate_session_launch_spec,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::K8sRuntimeConfig;
use crate::scrub::{
    DEFAULT_AGENT_HOME, SECRET_FILES_MOUNT_DIR, WORKSPACE_GIT_ASKPASS_SECRET_KEY,
    WORKSPACE_GIT_REFERENCE_MOUNT_DIR, WORKSPACE_GIT_SECRET_MOUNT_DIR,
    WORKSPACE_GIT_TOKEN_SECRET_KEY, value_has_embedded_credentials,
};

const AGENT_CONTAINER_NAME: &str = "agent";
const ALLOWED_USER_ANNOTATION_PREFIX: &str = "agent-foundry.ergondev.io/user-";
pub(crate) const LAUNCH_ID_ANNOTATION: &str = "agent-foundry.ergondev.io/launch-id";

static LAUNCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Read-only single-file secret projection mounted via Kubernetes `subPath`
/// (`mode: 0400`, `readOnly: true`) from the per-session Kubernetes `Secret`.
///
/// Used for provider CLI credential files (for example Antigravity Google login mode
/// `antigravity-oauth-token`) that must live inside an otherwise writable state
/// directory without making the parent directory read-only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProjectedSecretMount {
    /// Key inside the per-session Kubernetes `Secret` (`stringData`).
    pub secret_key: String,
    /// Validated absolute in-pod file mount path (under container `$HOME`, `/tmp`, or `/run`).
    pub mount_path: String,
    /// Secret file contents stored strictly in the per-session Kubernetes `Secret`.
    pub content: String,
}

impl fmt::Debug for ProjectedSecretMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectedSecretMount")
            .field("secret_key", &self.secret_key)
            .field("mount_path", &self.mount_path)
            .finish()
    }
}

/// Command, arguments, and classified environment to execute inside an agent Pod.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecInvocation {
    /// Executable command inside the agent container (for example `["codex"]` or `["claude"]`).
    pub command: Vec<String>,
    /// Scrubbed CLI arguments (zero literal credentials).
    pub args: Vec<String>,
    /// Non-secret environment variables (`env[].value`).
    pub plain_env: BTreeMap<String, String>,
    /// Secret environment variables placed into the per-session Kubernetes `Secret`.
    pub secret_env: BTreeMap<String, String>,
    /// Read-only secret config files (filename -> content) projected into
    /// `/run/foundry-secrets/<filename>` with mode `0400` from the per-session `Secret`.
    pub secret_files: BTreeMap<String, String>,
    /// Read-only single-file secret projections mounted via `subPath` at validated
    /// in-pod paths (mode `0400`, `readOnly: true`) from the per-session `Secret`.
    pub secret_file_mounts: Vec<ProjectedSecretMount>,
    /// Optional DNS hostnames sinkholed to `127.0.0.1` via Kubernetes Pod `hostAliases`
    /// (for example blocking direct Google API/userinfo/telemetry egress when a gateway
    /// bearer token is projected into `agy`'s Google login file).
    pub blocked_hostnames: Vec<String>,
    /// Optional git token used strictly by the `foundry-workspace-init` `initContainer`
    /// via a `0400` Secret file and `GIT_ASKPASS` helper (never mounted in the main
    /// `agent` container and never placed in Pod `args` or plaintext `env`).
    pub workspace_git_token: Option<String>,
    /// Whether the container requires interactive stdin (`stdin: true, stdinOnce: true`).
    pub interactive_stdin: bool,
}

impl fmt::Debug for ExecInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_keys: Vec<&str> = self.secret_env.keys().map(String::as_str).collect();
        let file_keys: Vec<&str> = self.secret_files.keys().map(String::as_str).collect();
        let mount_targets: Vec<(&str, &str)> = self
            .secret_file_mounts
            .iter()
            .map(|m| (m.secret_key.as_str(), m.mount_path.as_str()))
            .collect();
        f.debug_struct("ExecInvocation")
            .field("command", &self.command)
            .field("args_len", &self.args.len())
            .field("plain_env_keys", &self.plain_env.keys().collect::<Vec<_>>())
            .field("secret_env_keys", &secret_keys)
            .field("secret_file_names", &file_keys)
            .field("secret_file_mounts", &mount_targets)
            .field("blocked_hostnames", &self.blocked_hostnames)
            .field(
                "has_workspace_git_token",
                &self.workspace_git_token.is_some(),
            )
            .field("interactive_stdin", &self.interactive_stdin)
            .finish()
    }
}

/// Rendered Kubernetes manifests for a single Agent Foundry session.
#[derive(Clone, PartialEq)]
pub struct SessionManifests {
    pub namespace: String,
    pub pod_name: String,
    pub secret_name: Option<String>,
    /// Unique per-launch identifier stamped on both Pod and Secret annotations so
    /// cleanup can verify ownership and never delete a colliding live session.
    pub launch_id: String,
    pub pod: Value,
    pub secret: Option<Value>,
}

impl fmt::Debug for SessionManifests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionManifests")
            .field("namespace", &self.namespace)
            .field("pod_name", &self.pod_name)
            .field("secret_name", &self.secret_name)
            .field("launch_id", &self.launch_id)
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

/// Generates a unique per-launch identifier mixing OS randomness (`/dev/urandom` on Unix),
/// `RandomState`, process ID, wall-clock nanos, and a monotonic counter.
fn generate_launch_id() -> String {
    let mut hasher = Sha256::new();
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 16];
            if f.read_exact(&mut buf).is_ok() {
                hasher.update(buf);
            }
        }
    }
    let rs = RandomState::new();
    let mut h1 = rs.build_hasher();
    h1.write_u64(LAUNCH_SEQ.fetch_add(1, Ordering::Relaxed));
    hasher.update(h1.finish().to_le_bytes());
    let rs2 = RandomState::new();
    let mut h2 = rs2.build_hasher();
    h2.write_u32(std::process::id());
    hasher.update(h2.finish().to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    let out = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &out[..16] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("launch-{hex}")
}

/// Deterministically derives a DNS-1123 Pod name (`<= 63` chars) from `session_id`.
pub fn deterministic_pod_name(session_id: &str) -> String {
    let digest = sha256_hex(session_id);
    format!("foundry-s-{}", &digest[..16])
}

/// Deterministically derives a DNS-1123 Secret name (`<= 63` chars) from `session_id`.
pub fn deterministic_secret_name(session_id: &str) -> String {
    let digest = sha256_hex(session_id);
    format!("foundry-sec-{}", &digest[..16])
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let out = hasher.finalize();
    let mut hex = String::with_capacity(out.len() * 2);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Escapes `$` as `$$` so Kubernetes `expansion.Expand` never interpolates
/// `$(ENV_VAR)` inside container `command`, `args`, or plain `env[].value`.
fn escape_k8s_var_expansion(s: &str) -> String {
    s.replace('$', "$$")
}

/// Builds a hardened Kubernetes Pod manifest and optional per-session Secret manifest.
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
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            SessionError::Invalid(ValidationError {
                violations: vec![
                    "kubernetes_pod backend requires spec.backend.imageRef or FOUNDRY_AGENT_IMAGE"
                        .to_string(),
                ],
            })
        })?;

    validate_no_plaintext_secrets(invocation)?;

    let pod_name = deterministic_pod_name(&spec.session_id);
    let launch_id = generate_launch_id();

    let mut effective_secret_env = invocation.secret_env.clone();
    let mut gateway_endpoint_plain: Option<String> = None;
    if let Some(ref endpoint) = spec.gateway.endpoint_ref {
        if value_has_embedded_credentials(endpoint) {
            effective_secret_env.insert("FOUNDRY_GATEWAY_ENDPOINT".to_string(), endpoint.clone());
        } else {
            gateway_endpoint_plain = Some(endpoint.clone());
        }
    }

    let workspace_git_token = if cfg.workspace_git_url.is_some() {
        invocation
            .workspace_git_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    let has_secret_data = !effective_secret_env.is_empty()
        || !invocation.secret_files.is_empty()
        || !invocation.secret_file_mounts.is_empty()
        || workspace_git_token.is_some();
    let secret_name = if has_secret_data {
        Some(deterministic_secret_name(&spec.session_id))
    } else {
        None
    };

    validate_projected_secret_mounts(
        &invocation.secret_file_mounts,
        &effective_secret_env,
        &invocation.secret_files,
    )?;
    if workspace_git_token.is_some() {
        for reserved in [
            WORKSPACE_GIT_TOKEN_SECRET_KEY,
            WORKSPACE_GIT_ASKPASS_SECRET_KEY,
        ] {
            if effective_secret_env.contains_key(reserved)
                || invocation.secret_files.contains_key(reserved)
                || invocation
                    .secret_file_mounts
                    .iter()
                    .any(|m| m.secret_key == reserved)
            {
                return Err(SessionError::Invalid(ValidationError {
                    violations: vec![format!(
                        "secret key `{reserved}` is reserved for foundry-workspace-init"
                    )],
                }));
            }
        }
    }
    validate_blocked_hostnames(&invocation.blocked_hostnames)?;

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

    // Apply workspace subpath AT MOST ONCE:
    // - When a workspace PVC is configured and either `cfg.workspace_subpath` or
    //   `spec.backend.workspace_rel_path` is set, mount that subPath directly at
    //   `cfg.workspace_mount_path` and keep `workingDir = cfg.workspace_mount_path`
    //   so the Pod is isolated to that subpath and never doubles it (`org/a/org/a`).
    // - When no PVC is configured (`emptyDir`), `subPath` does not apply and
    //   `workingDir` stays at `cfg.workspace_mount_path` (or nested rel path if set).
    let effective_pvc_subpath: Option<&str> = if cfg.workspace_pvc.is_some() {
        cfg.workspace_subpath
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                spec.backend
                    .workspace_rel_path
                    .as_deref()
                    .filter(|s| !s.is_empty())
            })
    } else {
        None
    };

    let working_dir = if effective_pvc_subpath.is_some() {
        cfg.workspace_mount_path.clone()
    } else if let Some(rel) = spec
        .backend
        .workspace_rel_path
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        format!(
            "{}/{}",
            cfg.workspace_mount_path.trim_end_matches('/'),
            rel.trim_start_matches('/')
        )
    } else {
        cfg.workspace_mount_path.clone()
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
    if let Some(endpoint) = gateway_endpoint_plain {
        merged_plain.insert("FOUNDRY_GATEWAY_ENDPOINT".to_string(), endpoint);
    }

    for (k, v) in &merged_plain {
        env_entries.push(json!({ "name": k, "value": escape_k8s_var_expansion(v) }));
    }

    if let Some(ref sec_name) = secret_name {
        for k in effective_secret_env.keys() {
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

    // Volumes: strictly emptyDir, optional PVC, per-session Secret files, and optional
    // read-only OCI image volumes. Zero hostPath volumes are ever emitted.
    let mut volumes = vec![json!({
        "name": "tmp",
        "emptyDir": { "sizeLimit": format!("{}Mi", disk_limit_mi.min(2048)) }
    })];

    if let Some(ref home_pvc) = cfg.home_pvc {
        volumes.push(json!({
            "name": "agent-home",
            "persistentVolumeClaim": { "claimName": home_pvc }
        }));
    } else {
        volumes.push(json!({
            "name": "agent-home",
            "emptyDir": { "sizeLimit": "512Mi" }
        }));
    }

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

    let mut ws_mount = json!({
        "name": "workspace",
        "mountPath": cfg.workspace_mount_path
    });
    if let Some(sub) = effective_pvc_subpath {
        ws_mount["subPath"] = json!(sub);
    }
    volume_mounts.push(ws_mount.clone());

    // Mount projected read-only secret config files (mode 0400) if present.
    if let Some(ref sec_name) = secret_name
        && !invocation.secret_files.is_empty()
    {
        let items: Vec<Value> = invocation
            .secret_files
            .keys()
            .map(|filename| {
                json!({
                    "key": filename,
                    "path": filename,
                    "mode": 256
                })
            })
            .collect();
        volumes.push(json!({
            "name": "foundry-secret-files",
            "secret": {
                "secretName": sec_name,
                "defaultMode": 256,
                "items": items
            }
        }));
        volume_mounts.push(json!({
            "name": "foundry-secret-files",
            "mountPath": SECRET_FILES_MOUNT_DIR,
            "readOnly": true
        }));
    }

    // Mount projected read-only single-file secret mounts via subPath (mode 0400) if present.
    // For any target under `/run/<subdir>/...`, mount a memory-backed `emptyDir` at `/run/<subdir>`
    // so `readOnlyRootFilesystem: true` still allows state files alongside the projected Secret.
    // Also record every parent directory so a non-root `initContainer` creates them owned by
    // `runAsUser:runAsGroup` (mode 0700) BEFORE kubelet mounts the `subPath` Secret file
    // (otherwise kubelet creates missing parent directories as `root:root 0755`).
    let mut init_prepare_dirs: BTreeSet<String> = BTreeSet::new();
    let mut init_volume_mounts = vec![
        json!({ "name": "tmp", "mountPath": "/tmp" }),
        json!({ "name": "agent-home", "mountPath": "/home/agent" }),
    ];
    if let Some(ref sec_name) = secret_name
        && !invocation.secret_file_mounts.is_empty()
    {
        let mut run_tmpfs_roots: BTreeSet<String> = BTreeSet::new();
        for mount in &invocation.secret_file_mounts {
            if let Some((parent, _)) = mount.mount_path.rsplit_once('/')
                && !parent.is_empty()
            {
                init_prepare_dirs.insert(parent.to_string());
            }
            if let Some(rest) = mount.mount_path.strip_prefix("/run/")
                && let Some((top_subdir, _)) = rest.split_once('/')
                && !top_subdir.is_empty()
            {
                run_tmpfs_roots.insert(format!("/run/{top_subdir}"));
            }
        }

        for (idx, run_root) in run_tmpfs_roots.iter().enumerate() {
            let vol_name = format!("foundry-run-tmpfs-{idx}");
            volumes.push(json!({
                "name": vol_name,
                "emptyDir": {
                    "medium": "Memory",
                    "sizeLimit": "64Mi"
                }
            }));
            let mount_entry = json!({
                "name": vol_name,
                "mountPath": run_root
            });
            volume_mounts.push(mount_entry.clone());
            init_volume_mounts.push(mount_entry);
        }

        let items: Vec<Value> = invocation
            .secret_file_mounts
            .iter()
            .map(|mount| {
                json!({
                    "key": mount.secret_key,
                    "path": mount.secret_key,
                    "mode": 256
                })
            })
            .collect();
        volumes.push(json!({
            "name": "foundry-projected-secrets",
            "secret": {
                "secretName": sec_name,
                "defaultMode": 256,
                "items": items
            }
        }));
        for mount in &invocation.secret_file_mounts {
            volume_mounts.push(json!({
                "name": "foundry-projected-secrets",
                "mountPath": mount.mount_path,
                "subPath": mount.secret_key,
                "readOnly": true
            }));
        }
    }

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

    // Strictly validate and merge only approved user annotations; never allow
    // sandbox-weakening annotations (such as AppArmor/seccomp) or overwriting
    // reserved agent-foundry identity keys.
    let mut annotations = serde_json::Map::new();
    if let Some(ref extra) = spec.backend.annotations {
        for (k, v) in extra {
            if !k.starts_with(ALLOWED_USER_ANNOTATION_PREFIX) {
                return Err(SessionError::Invalid(ValidationError {
                    violations: vec![format!(
                        "spec.backend.annotations['{k}'] is not permitted; only '{ALLOWED_USER_ANNOTATION_PREFIX}*' annotations are allowed"
                    )],
                }));
            }
            annotations.insert(k.clone(), json!(v));
        }
    }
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
    annotations.insert(LAUNCH_ID_ANNOTATION.to_string(), json!(launch_id));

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
                "memory": format!("{mem_req_mi}Mi"),
                "ephemeral-storage": format!("{}Mi", disk_limit_mi.min(512))
            },
            "limits": {
                "cpu": format!("{cpu_limit_m}m"),
                "memory": format!("{mem_limit_mi}Mi"),
                "ephemeral-storage": format!("{disk_limit_mi}Mi")
            }
        },
        "securityContext": {
            "runAsNonRoot": true,
            "runAsUser": cfg.run_as_user,
            "runAsGroup": cfg.run_as_group,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": {
                "drop": ["ALL"]
            },
            "seccompProfile": {
                "type": "RuntimeDefault"
            }
        }
    });

    if !invocation.command.is_empty() {
        if invocation.interactive_stdin && cfg.attach_sync_handshake {
            // Wait for the 1-byte newline handshake sent by `attach_stdio` after
            // the WebSocket attaches so early stdout/stderr is never lost.
            // Note: `$$@` escapes `$@` against Kubelet variable expansion.
            let mut wrapped_args: Vec<String> =
                Vec::with_capacity(invocation.command.len() + invocation.args.len() + 3);
            wrapped_args.push("-c".to_string());
            wrapped_args.push("IFS= read -r _ || true; exec \"$$@\"".to_string());
            wrapped_args.push("--".to_string());
            for c in &invocation.command {
                wrapped_args.push(escape_k8s_var_expansion(c));
            }
            for a in &invocation.args {
                wrapped_args.push(escape_k8s_var_expansion(a));
            }
            container["command"] = json!(["/bin/sh"]);
            container["args"] = json!(wrapped_args);
        } else {
            let escaped_cmd: Vec<String> = invocation
                .command
                .iter()
                .map(|s| escape_k8s_var_expansion(s))
                .collect();
            container["command"] = json!(escaped_cmd);
            if !invocation.args.is_empty() {
                let escaped_args: Vec<String> = invocation
                    .args
                    .iter()
                    .map(|s| escape_k8s_var_expansion(s))
                    .collect();
                container["args"] = json!(escaped_args);
            }
        }
    } else if !invocation.args.is_empty() {
        let escaped_args: Vec<String> = invocation
            .args
            .iter()
            .map(|s| escape_k8s_var_expansion(s))
            .collect();
        container["args"] = json!(escaped_args);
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

    let mut init_containers: Vec<Value> = Vec::new();
    if !init_prepare_dirs.is_empty() {
        let mut init_args = vec![
            "-c".to_string(),
            "mkdir -p -m 0700 -- \"$$@\"".to_string(),
            "--".to_string(),
        ];
        for dir in &init_prepare_dirs {
            init_args.push(escape_k8s_var_expansion(dir));
        }
        init_containers.push(json!({
            "name": "foundry-prepare-dirs",
            "image": image,
            "imagePullPolicy": cfg.image_pull_policy,
            "command": ["/bin/sh"],
            "args": init_args,
            "volumeMounts": init_volume_mounts,
            "resources": {
                "requests": {
                    "cpu": "25m",
                    "memory": "32Mi",
                    "ephemeral-storage": "16Mi"
                },
                "limits": {
                    "cpu": "100m",
                    "memory": "64Mi",
                    "ephemeral-storage": "32Mi"
                }
            },
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": cfg.run_as_user,
                "runAsGroup": cfg.run_as_group,
                "allowPrivilegeEscalation": false,
                "readOnlyRootFilesystem": true,
                "capabilities": {
                    "drop": ["ALL"]
                },
                "seccompProfile": {
                    "type": "RuntimeDefault"
                }
            }
        }));
    }

    // Optional hardened non-root git workspace materialization initContainer.
    // Runs idempotently (skips clone if `<workspace>/.git` already exists on a reused PVC),
    // supports an optional read-only reference PVC via `--reference-if-able`, and keeps any
    // git token strictly in a `0400` Secret file mounted ONLY into this initContainer.
    if let Some(ref git_url) = cfg.workspace_git_url {
        let mut git_init_mounts = vec![
            json!({ "name": "tmp", "mountPath": "/tmp" }),
            json!({ "name": "agent-home", "mountPath": "/home/agent" }),
            ws_mount.clone(),
        ];

        let mut git_init_env = vec![
            json!({ "name": "HOME", "value": DEFAULT_AGENT_HOME }),
            json!({ "name": "TMPDIR", "value": "/tmp" }),
            json!({ "name": "GIT_TERMINAL_PROMPT", "value": "0" }),
            json!({ "name": "FOUNDRY_WS_MOUNT", "value": escape_k8s_var_expansion(&cfg.workspace_mount_path) }),
            json!({ "name": "FOUNDRY_WS_GIT_URL", "value": escape_k8s_var_expansion(git_url) }),
        ];

        if let Some(ref git_ref) = cfg.workspace_git_ref {
            git_init_env.push(json!({
                "name": "FOUNDRY_WS_GIT_REF",
                "value": escape_k8s_var_expansion(git_ref)
            }));
        }

        if let Some(ref ref_pvc) = cfg.workspace_git_reference_pvc {
            volumes.push(json!({
                "name": "foundry-git-reference",
                "persistentVolumeClaim": { "claimName": ref_pvc, "readOnly": true }
            }));
            let mut ref_mount = json!({
                "name": "foundry-git-reference",
                "mountPath": WORKSPACE_GIT_REFERENCE_MOUNT_DIR,
                "readOnly": true
            });
            if let Some(ref sub) = cfg.workspace_git_reference_subpath {
                ref_mount["subPath"] = json!(sub);
            }
            git_init_mounts.push(ref_mount);
            git_init_env.push(json!({
                "name": "FOUNDRY_WS_GIT_REFERENCE",
                "value": WORKSPACE_GIT_REFERENCE_MOUNT_DIR
            }));
        }

        if workspace_git_token.is_some()
            && let Some(ref sec_name) = secret_name
        {
            volumes.push(json!({
                "name": "foundry-git-secrets",
                "secret": {
                    "secretName": sec_name,
                    "defaultMode": 256,
                    "items": [
                        {
                            "key": WORKSPACE_GIT_TOKEN_SECRET_KEY,
                            "path": WORKSPACE_GIT_TOKEN_SECRET_KEY,
                            "mode": 256
                        },
                        {
                            "key": WORKSPACE_GIT_ASKPASS_SECRET_KEY,
                            "path": WORKSPACE_GIT_ASKPASS_SECRET_KEY,
                            "mode": 320
                        }
                    ]
                }
            }));
            git_init_mounts.push(json!({
                "name": "foundry-git-secrets",
                "mountPath": WORKSPACE_GIT_SECRET_MOUNT_DIR,
                "readOnly": true
            }));
            git_init_env.push(json!({
                "name": "GIT_ASKPASS",
                "value": format!("{WORKSPACE_GIT_SECRET_MOUNT_DIR}/{WORKSPACE_GIT_ASKPASS_SECRET_KEY}")
            }));
        }

        let clone_script = r#"set -eu
if [ -d "$FOUNDRY_WS_MOUNT/.git" ] || [ -f "$FOUNDRY_WS_MOUNT/.git" ]; then
  exit 0
fi
mkdir -p -- "$FOUNDRY_WS_MOUNT"
set -- clone --no-checkout
if [ -n "${FOUNDRY_WS_GIT_REFERENCE:-}" ] && [ -d "$FOUNDRY_WS_GIT_REFERENCE" ]; then
  set -- "$@" --reference-if-able "$FOUNDRY_WS_GIT_REFERENCE"
fi
set -- "$@" -- "$FOUNDRY_WS_GIT_URL" "$FOUNDRY_WS_MOUNT"
git "$@"
if [ -n "${FOUNDRY_WS_GIT_REF:-}" ]; then
  git -C "$FOUNDRY_WS_MOUNT" checkout --detach -- "$FOUNDRY_WS_GIT_REF"
else
  git -C "$FOUNDRY_WS_MOUNT" checkout --
fi
"#;

        init_containers.push(json!({
            "name": "foundry-workspace-init",
            "image": image,
            "imagePullPolicy": cfg.image_pull_policy,
            "command": ["/bin/sh"],
            "args": ["-c", escape_k8s_var_expansion(clone_script)],
            "env": git_init_env,
            "volumeMounts": git_init_mounts,
            "resources": {
                "requests": {
                    "cpu": "100m",
                    "memory": "128Mi",
                    "ephemeral-storage": "64Mi"
                },
                "limits": {
                    "cpu": "1000m",
                    "memory": "512Mi",
                    "ephemeral-storage": "512Mi"
                }
            },
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": cfg.run_as_user,
                "runAsGroup": cfg.run_as_group,
                "allowPrivilegeEscalation": false,
                "readOnlyRootFilesystem": true,
                "capabilities": {
                    "drop": ["ALL"]
                },
                "seccompProfile": {
                    "type": "RuntimeDefault"
                }
            }
        }));
    }

    if !init_containers.is_empty() {
        pod_spec["initContainers"] = json!(init_containers);
    }
    pod_spec["volumes"] = json!(volumes);
    if !invocation.blocked_hostnames.is_empty() {
        let unique_hosts: BTreeSet<&str> = invocation
            .blocked_hostnames
            .iter()
            .map(String::as_str)
            .collect();
        let hosts_vec: Vec<&str> = unique_hosts.into_iter().collect();
        pod_spec["hostAliases"] = json!([{
            "ip": "127.0.0.1",
            "hostnames": hosts_vec
        }]);
    }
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
        let mut string_data = BTreeMap::new();
        for (k, v) in &effective_secret_env {
            string_data.insert(k.clone(), v.clone());
        }
        for (filename, content) in &invocation.secret_files {
            string_data.insert(filename.clone(), content.clone());
        }
        for mount in &invocation.secret_file_mounts {
            string_data.insert(mount.secret_key.clone(), mount.content.clone());
        }
        if let Some(ref git_token) = workspace_git_token {
            string_data.insert(WORKSPACE_GIT_TOKEN_SECRET_KEY.to_string(), git_token.clone());
            let askpass_script = format!(
                "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' 'x-access-token' ;;\n  *) cat '{WORKSPACE_GIT_SECRET_MOUNT_DIR}/{WORKSPACE_GIT_TOKEN_SECRET_KEY}' ;;\nesac\n"
            );
            string_data.insert(WORKSPACE_GIT_ASKPASS_SECRET_KEY.to_string(), askpass_script);
        }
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
                    "agent-foundry.ergondev.io/session-id": spec.session_id,
                    LAUNCH_ID_ANNOTATION: launch_id
                }
            },
            "stringData": string_data
        })
    });

    Ok(SessionManifests {
        namespace: cfg.namespace.clone(),
        pod_name,
        secret_name,
        launch_id,
        pod,
        secret,
    })
}

fn validate_projected_secret_mounts(
    mounts: &[ProjectedSecretMount],
    secret_env: &BTreeMap<String, String>,
    secret_files: &BTreeMap<String, String>,
) -> Result<(), SessionError> {
    let mut violations = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let home_prefix = format!("{DEFAULT_AGENT_HOME}/");

    for (idx, mount) in mounts.iter().enumerate() {
        let key = mount.secret_key.as_str();
        let valid_key = !key.is_empty()
            && key.len() <= 253
            && key != "."
            && key != ".."
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !valid_key {
            violations.push(format!(
                "secret_file_mounts[{idx}].secret_key `{key}` must be a valid Kubernetes Secret key"
            ));
        } else if secret_env.contains_key(key)
            || secret_files.contains_key(key)
            || !seen_keys.insert(key)
        {
            violations.push(format!(
                "secret_file_mounts[{idx}].secret_key `{key}` collides with another Secret entry"
            ));
        }

        let path = mount.mount_path.as_str();
        let secret_dir_prefix = format!("{SECRET_FILES_MOUNT_DIR}/");
        let under_secret_dir =
            path == SECRET_FILES_MOUNT_DIR || path.starts_with(&secret_dir_prefix);
        let under_allowed_root = path.starts_with(&home_prefix)
            || path.starts_with("/tmp/")
            || path.starts_with("/run/");
        let clean_segments = !path.ends_with('/')
            && !path.contains('\0')
            && !path.contains('\\')
            && path
                .split('/')
                .skip(1)
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
        // For `/run/...`, require at least `/run/<subdir>/<file>` so we never mount over `/run`.
        let valid_run_depth = !path.starts_with("/run/") || path.split('/').count() >= 4;
        if under_secret_dir || !under_allowed_root || !clean_segments || !valid_run_depth {
            violations.push(format!(
                "secret_file_mounts[{idx}].mount_path `{path}` must be a clean file path under {DEFAULT_AGENT_HOME}/, /tmp/, or /run/<subdir>/ (and never under {SECRET_FILES_MOUNT_DIR})"
            ));
        } else if !seen_paths.insert(path) {
            violations.push(format!(
                "secret_file_mounts[{idx}].mount_path `{path}` is duplicated"
            ));
        }
    }

    if !violations.is_empty() {
        return Err(SessionError::Invalid(ValidationError { violations }));
    }
    Ok(())
}

fn validate_blocked_hostnames(hostnames: &[String]) -> Result<(), SessionError> {
    let mut violations = Vec::new();
    for (idx, host) in hostnames.iter().enumerate() {
        let valid = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !valid {
            violations.push(format!(
                "blocked_hostnames[{idx}] `{host}` must be a valid DNS hostname"
            ));
        }
    }
    if !violations.is_empty() {
        return Err(SessionError::Invalid(ValidationError { violations }));
    }
    Ok(())
}

fn validate_no_plaintext_secrets(invocation: &ExecInvocation) -> Result<(), SessionError> {
    let mut violations = Vec::new();
    for (idx, cmd) in invocation.command.iter().enumerate() {
        if contains_high_confidence_secret(cmd) {
            violations.push(format!(
                "command[{idx}] contains a plaintext secret token; route credentials via secret_env"
            ));
        }
    }
    for (idx, arg) in invocation.args.iter().enumerate() {
        if contains_high_confidence_secret(arg) {
            violations.push(format!(
                "args[{idx}] contains a plaintext secret token; route credentials via secret_env"
            ));
        }
    }
    for (k, v) in &invocation.plain_env {
        if contains_high_confidence_secret(v) {
            violations.push(format!(
                "plain_env['{k}'] contains a plaintext secret token; route credentials via secret_env"
            ));
        }
    }
    if !violations.is_empty() {
        return Err(SessionError::Invalid(ValidationError { violations }));
    }
    Ok(())
}

/// Detects high-confidence plaintext secret tokens on token boundaries without
/// false-positiving on normal paths or prose (such as `/workspace/task-123` or
/// `"Basic rules apply"`).
fn contains_high_confidence_secret(value: &str) -> bool {
    if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        return true;
    }

    const PATTERNS: &[(&str, usize)] = &[
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-live-", 16),
        ("sk-", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghs_", 20),
        ("ghu_", 20),
        ("github_pat_", 20),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("xoxs-", 16),
        ("AKIA", 16),
        ("ASIA", 16),
        ("AIza", 20),
    ];

    let bytes = value.as_bytes();
    for (prefix, min_tail_len) in PATTERNS {
        let mut search_from = 0;
        while let Some(rel_idx) = value[search_from..].find(prefix) {
            let idx = search_from + rel_idx;
            let at_boundary = idx == 0 || is_token_boundary(bytes[idx - 1]);
            if at_boundary {
                let tail = &value[idx + prefix.len()..];
                let token_chars = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
                    .count();
                if token_chars >= *min_tail_len {
                    return true;
                }
            }
            search_from = idx + prefix.len();
        }
    }
    false
}

fn is_token_boundary(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
                endpoint_ref: Some("http://gateway.example.com:8080".to_string()),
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
    fn builds_hardened_zero_hostpath_pod_and_projected_secret_files() {
        let spec = sample_spec();
        let cfg = K8sRuntimeConfig {
            namespace: "agent-sandbox".to_string(),
            workspace_pvc: Some("ws-pvc".to_string()),
            workspace_subpath: Some("org/a".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let mut secret_env = BTreeMap::new();
        secret_env.insert("T3_MCP_AUTH_1".to_string(), "opaque-token".to_string());
        let mut secret_files = BTreeMap::new();
        secret_files.insert(
            "mcp-config-0.json".to_string(),
            r#"{"mcpServers":{"t3":{"headers":{"Authorization":"Bearer file-secret"}}}}"#
                .to_string(),
        );
        let invocation = ExecInvocation {
            command: vec!["codex".to_string()],
            args: vec![
                "app-server".to_string(),
                "--add-dir=/workspace/task-123".to_string(),
                "Basic rules apply".to_string(),
                "echo $(ANTHROPIC_API_KEY) $$".to_string(),
            ],
            plain_env: BTreeMap::new(),
            secret_env,
            secret_files,
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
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
        assert!(!pod_str.contains("file-secret"));
        // Kubelet $(VAR) expansion must be escaped as $$(VAR).
        assert!(pod_str.contains("echo $$(ANTHROPIC_API_KEY) $$$$"));
        // Subpath applied ONCE: subPath=org/a, workingDir=/workspace (NOT /workspace/org/a).
        assert_eq!(
            manifests.pod["spec"]["containers"][0]["workingDir"],
            json!("/workspace")
        );
        let ws_mount = manifests.pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == "workspace")
            .unwrap();
        assert_eq!(ws_mount["subPath"], json!("org/a"));
        // Secret files mounted read-only at /run/foundry-secrets.
        let sec_mount = manifests.pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == "foundry-secret-files")
            .unwrap();
        assert_eq!(sec_mount["mountPath"], json!("/run/foundry-secrets"));
        assert_eq!(sec_mount["readOnly"], json!(true));

        assert_eq!(
            manifests.pod["spec"]["automountServiceAccountToken"],
            json!(false)
        );
        assert_eq!(manifests.pod["spec"]["hostNetwork"], json!(false));
        assert_eq!(manifests.pod["spec"]["hostPID"], json!(false));
        assert_eq!(manifests.pod["spec"]["hostIPC"], json!(false));
        assert_eq!(
            manifests.pod["spec"]["securityContext"]["runAsNonRoot"],
            json!(true)
        );
        assert_eq!(
            manifests.pod["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
            json!(true)
        );

        // Debug representations must redact secret values.
        assert!(!format!("{invocation:?}").contains("opaque-token"));
        assert!(!format!("{invocation:?}").contains("file-secret"));
        assert!(!format!("{manifests:?}").contains("opaque-token"));
        assert!(!format!("{manifests:?}").contains("file-secret"));
    }

    #[test]
    fn rejects_plaintext_secret_in_args_and_unsafe_annotations() {
        let mut spec = sample_spec();
        let cfg = K8sRuntimeConfig::default();

        let invocation = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec![
                "--token".to_string(),
                "sk-ant-api03-1234567890abcdef1234567890".to_string(),
            ],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
            interactive_stdin: true,
        };
        assert!(build_session_manifests(&spec, &cfg, &invocation).is_err());

        // Unsafe AppArmor annotation must be rejected.
        let mut bad_ann = BTreeMap::new();
        bad_ann.insert(
            "container.apparmor.security.beta.kubernetes.io/agent".to_string(),
            "unconfined".to_string(),
        );
        spec.backend.annotations = Some(bad_ann);
        let ok_inv = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec![],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
            interactive_stdin: false,
        };
        assert!(build_session_manifests(&spec, &cfg, &ok_inv).is_err());
    }

    #[test]
    fn promotes_credentialed_gateway_endpoint_to_secret_and_stamps_unique_launch_ids() {
        let mut spec = sample_spec();
        spec.gateway.endpoint_ref =
            Some("https://svc:super-secret-pass@gateway.example.com:8443".to_string());
        let cfg = K8sRuntimeConfig::default();
        let inv = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec![],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
            interactive_stdin: false,
        };

        let m1 = build_session_manifests(&spec, &cfg, &inv).expect("manifests 1");
        let m2 = build_session_manifests(&spec, &cfg, &inv).expect("manifests 2");
        assert_ne!(m1.launch_id, m2.launch_id);
        assert_eq!(
            m1.pod["metadata"]["annotations"][LAUNCH_ID_ANNOTATION],
            json!(m1.launch_id)
        );
        let secret = m1.secret.expect("credentialed endpoint must create Secret");
        assert_eq!(
            secret["metadata"]["annotations"][LAUNCH_ID_ANNOTATION],
            json!(m1.launch_id)
        );
        assert!(!m1.pod.to_string().contains("super-secret-pass"));
        assert_eq!(
            secret["stringData"]["FOUNDRY_GATEWAY_ENDPOINT"],
            json!("https://svc:super-secret-pass@gateway.example.com:8443")
        );
    }

    #[test]
    fn validates_projected_secret_mounts_and_redacts_debug_content() {
        let spec = sample_spec();
        let cfg = K8sRuntimeConfig::default();

        let good_mount = ProjectedSecretMount {
            secret_key: "antigravity-oauth-token".to_string(),
            mount_path: format!(
                "{DEFAULT_AGENT_HOME}/.gemini/antigravity-cli/antigravity-oauth-token"
            ),
            content: r#"{"token":{"access_token":"ultra-secret-bearer"}}"#.to_string(),
        };
        assert!(!format!("{good_mount:?}").contains("ultra-secret-bearer"));

        let inv = ExecInvocation {
            command: vec!["agy".to_string()],
            args: vec!["acp".to_string()],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: vec![good_mount],
            blocked_hostnames: vec!["www.googleapis.com".to_string()],
            workspace_git_token: None,
            interactive_stdin: true,
        };
        let manifests = build_session_manifests(&spec, &cfg, &inv).expect("valid projected mount");
        assert!(!manifests.pod.to_string().contains("ultra-secret-bearer"));
        let secret = manifests.secret.expect("secret created");
        assert_eq!(
            secret["stringData"]["antigravity-oauth-token"],
            json!(r#"{"token":{"access_token":"ultra-secret-bearer"}}"#)
        );
        let vol = manifests.pod["spec"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "foundry-projected-secrets")
            .expect("projected secret volume");
        assert_eq!(vol["secret"]["defaultMode"], json!(256));
        // initContainer pre-creates parent dir owned by non-root user
        let init_c = &manifests.pod["spec"]["initContainers"][0];
        assert_eq!(init_c["name"], json!("foundry-prepare-dirs"));
        assert_eq!(init_c["securityContext"]["runAsNonRoot"], json!(true));
        assert!(
            init_c["args"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == &json!(format!("{DEFAULT_AGENT_HOME}/.gemini/antigravity-cli")))
        );
        // hostAliases sinkholes blocked hostnames to 127.0.0.1
        assert_eq!(
            manifests.pod["spec"]["hostAliases"],
            json!([{ "ip": "127.0.0.1", "hostnames": ["www.googleapis.com"] }])
        );

        // /run/<subdir> projected mounts get a memory-backed emptyDir on both initContainer and agent
        let run_inv = ExecInvocation {
            secret_file_mounts: vec![ProjectedSecretMount {
                secret_key: "antigravity-oauth-token".to_string(),
                mount_path: "/run/agy-login/antigravity-cli/antigravity-oauth-token".to_string(),
                content: "secret".to_string(),
            }],
            ..inv.clone()
        };
        let run_manifests = build_session_manifests(&spec, &cfg, &run_inv).expect("valid /run");
        assert!(
            run_manifests.pod["spec"]["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["name"] == "foundry-run-tmpfs-0"
                    && v["emptyDir"]["medium"] == json!("Memory"))
        );

        // Rejects disallowed mount root (e.g., /etc/shadow) and /run/foundry-secrets
        for bad_path in [
            "/etc/antigravity-oauth-token",
            "/run/foundry-secrets/antigravity-oauth-token",
            "/run/antigravity-oauth-token",
        ] {
            let bad_inv = ExecInvocation {
                secret_file_mounts: vec![ProjectedSecretMount {
                    secret_key: "antigravity-oauth-token".to_string(),
                    mount_path: bad_path.to_string(),
                    content: "secret".to_string(),
                }],
                ..inv.clone()
            };
            assert!(
                build_session_manifests(&spec, &cfg, &bad_inv).is_err(),
                "expected error for {bad_path}"
            );
        }

        // Rejects Secret key collision with secret_env
        let mut colliding_env = BTreeMap::new();
        colliding_env.insert("antigravity-oauth-token".to_string(), "dup".to_string());
        let dup_inv = ExecInvocation {
            secret_env: colliding_env,
            ..inv
        };
        assert!(build_session_manifests(&spec, &cfg, &dup_inv).is_err());
    }

    #[test]
    fn builds_hardened_workspace_init_container_with_reference_pvc_and_isolated_git_token() {
        let spec = sample_spec();
        let cfg = K8sRuntimeConfig {
            namespace: "agent-dev".to_string(),
            workspace_pvc: Some("ws-pvc".to_string()),
            workspace_git_url: Some("https://github.com/org/repo.git".to_string()),
            workspace_git_ref: Some("v1.2.3".to_string()),
            workspace_git_reference_pvc: Some("git-ref-pvc".to_string()),
            workspace_git_reference_subpath: Some("org/repo.git".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let inv = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec![],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: Some("git-init-super-secret-token".to_string()),
            interactive_stdin: true,
        };
        assert!(!format!("{inv:?}").contains("git-init-super-secret-token"));

        let manifests = build_session_manifests(&spec, &cfg, &inv).expect("valid manifests");
        let pod_str = manifests.pod.to_string();
        assert!(!pod_str.contains("hostPath"));
        assert!(!pod_str.contains("git-init-super-secret-token"));

        let init_c = manifests.pod["spec"]["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "foundry-workspace-init")
            .expect("foundry-workspace-init present");
        assert_eq!(init_c["securityContext"]["runAsNonRoot"], json!(true));
        assert_eq!(
            init_c["securityContext"]["readOnlyRootFilesystem"],
            json!(true)
        );
        assert_eq!(
            init_c["securityContext"]["allowPrivilegeEscalation"],
            json!(false)
        );
        assert_eq!(
            init_c["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
        assert_eq!(
            init_c["securityContext"]["seccompProfile"]["type"],
            json!("RuntimeDefault")
        );
        let init_mounts = init_c["volumeMounts"].as_array().unwrap();
        let ref_mount = init_mounts
            .iter()
            .find(|m| m["name"] == "foundry-git-reference")
            .expect("reference mount present on initContainer");
        assert_eq!(
            ref_mount["mountPath"],
            json!(WORKSPACE_GIT_REFERENCE_MOUNT_DIR)
        );
        assert_eq!(ref_mount["subPath"], json!("org/repo.git"));
        assert_eq!(ref_mount["readOnly"], json!(true));
        let git_sec_mount = init_mounts
            .iter()
            .find(|m| m["name"] == "foundry-git-secrets")
            .expect("git secret mount present on initContainer");
        assert_eq!(
            git_sec_mount["mountPath"],
            json!(WORKSPACE_GIT_SECRET_MOUNT_DIR)
        );
        assert_eq!(git_sec_mount["readOnly"], json!(true));

        let init_script = init_c["args"][1].as_str().unwrap();
        assert!(init_script.contains("--reference-if-able"));
        assert!(init_script.contains("clone --no-checkout"));
        assert!(init_script.contains("$$FOUNDRY_WS_MOUNT/.git"));

        // Main agent container must NOT receive the git token or reference PVC mounts.
        let agent_mounts = manifests.pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(
            !agent_mounts
                .iter()
                .any(|m| m["name"] == "foundry-git-secrets")
        );
        assert!(
            !agent_mounts
                .iter()
                .any(|m| m["name"] == "foundry-git-reference")
        );

        let sec = manifests.secret.expect("secret created for git token");
        assert_eq!(
            sec["stringData"][WORKSPACE_GIT_TOKEN_SECRET_KEY],
            json!("git-init-super-secret-token")
        );
        assert!(
            sec["stringData"][WORKSPACE_GIT_ASKPASS_SECRET_KEY]
                .as_str()
                .unwrap()
                .contains(WORKSPACE_GIT_TOKEN_SECRET_KEY)
        );
    }
}

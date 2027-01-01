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
    DEFAULT_AGENT_HOME, OPENCODE_CONFIG_MOUNT_DIR, OPENCODE_CONFIG_SECRET_KEY,
    SECRET_FILES_MOUNT_DIR, WORKSPACE_GIT_ASKPASS_SECRET_KEY, WORKSPACE_GIT_REFERENCE_MOUNT_DIR,
    WORKSPACE_GIT_SECRET_MOUNT_DIR, WORKSPACE_GIT_TOKEN_SECRET_KEY, value_has_embedded_credentials,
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
    if cfg.workspace_git_url.is_some() {
        merged_plain.insert("GIT_CONFIG_COUNT".to_string(), "1".to_string());
        merged_plain.insert("GIT_CONFIG_KEY_0".to_string(), "safe.directory".to_string());
        merged_plain.insert(
            "GIT_CONFIG_VALUE_0".to_string(),
            cfg.workspace_mount_path.clone(),
        );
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

    // Mount optional read-only git reference PVC in BOTH `foundry-workspace-init` and
    // the main `agent` container so `.git/objects/info/alternates` created by
    // `git clone --reference-if-able` remains valid at runtime without duplicating objects.
    let git_ref_mount: Option<Value> = if cfg.workspace_git_url.is_some()
        && let Some(ref ref_pvc) = cfg.workspace_git_reference_pvc
    {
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
        volume_mounts.push(ref_mount.clone());
        Some(ref_mount)
    } else {
        None
    };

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

        // Also mount OpenCode config at the managed `/etc/opencode/opencode.json` path
        // (readOnly: true, mode 0400) so OpenCode loads it last and a repo's `opencode.json`
        // cannot override the gateway URL, model, or permissions.
        if invocation
            .secret_files
            .contains_key(OPENCODE_CONFIG_SECRET_KEY)
        {
            volumes.push(json!({
                "name": "foundry-opencode-config",
                "secret": {
                    "secretName": sec_name,
                    "defaultMode": 256,
                    "items": [{
                        "key": OPENCODE_CONFIG_SECRET_KEY,
                        "path": OPENCODE_CONFIG_SECRET_KEY,
                        "mode": 256
                    }]
                }
            }));
            volume_mounts.push(json!({
                "name": "foundry-opencode-config",
                "mountPath": OPENCODE_CONFIG_MOUNT_DIR,
                "readOnly": true
            }));
        }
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
            wrapped_args.push("IFS= read -r _ || exit 75; exec \"$$@\"".to_string());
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
        "activeDeadlineSeconds": i64::try_from(match cfg.active_deadline_seconds {
            Some(cap) => spec.resources.timeout_seconds.min(u64::from(cap)),
            None => spec.resources.timeout_seconds,
        })
        .unwrap_or(i64::MAX),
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

    // Validate workspace_git_url host BEFORE building manifests when a git token is provided so
    // the GIT_ASKPASS host guard can never be silently dropped on an unsupported host shape
    // (for example a bracketed IPv6 literal or missing host).
    let git_askpass_host_guard = if workspace_git_token.is_some() {
        let Some(ref git_url) = cfg.workspace_git_url else {
            return Err(SessionError::Invalid(ValidationError {
                violations: vec![
                    "workspace_git_token requires workspace_git_url to be set".to_string(),
                ],
            }));
        };
        let parsed = url::Url::parse(git_url).map_err(|err| {
            SessionError::Invalid(ValidationError {
                violations: vec![format!(
                    "workspace_git_url is not a valid URL for GIT_ASKPASS host guard: {err}"
                )],
            })
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            SessionError::Invalid(ValidationError {
                violations: vec![
                    "workspace_git_url must include a host when workspace_git_token is set"
                        .to_string(),
                ],
            })
        })?;
        let host_lower = host.to_ascii_lowercase();
        if host_lower.is_empty()
            || !host_lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(SessionError::Invalid(ValidationError {
                violations: vec![
                    "workspace_git_url host contains unsupported characters for GIT_ASKPASS host guard"
                        .to_string(),
                ],
            }));
        }
        // Double-quoted shell `case` patterns match `[` and `]` literally (including IPv6 literals).
        Some(format!(
            "PROMPT_LC=\"$(printf '%s' \"$1\" | tr 'A-Z' 'a-z')\"\ncase \"$PROMPT_LC\" in\n  *\"//{host_lower}'\"*|*\"//{host_lower}:\"*|*\"//{host_lower}/\"*|*\"@{host_lower}'\"*|*\"@{host_lower}:\"*|*\"@{host_lower}/\"*) ;;\n  *) exit 1 ;;\nesac\n"
        ))
    } else {
        None
    };

    // Optional hardened non-root git workspace materialization initContainer.
    // Runs idempotently and safely on reused PVCs:
    // - Serialises concurrent inits via an atomic lock directory (`.foundry-workspace-init.lock`).
    // - Skips when `.git/.foundry-workspace-ready` exists (logging a notice if `FOUNDRY_WS_GIT_REF`
    //   is set, since existing workspaces are preserved untouched).
    // - Never wipes pre-existing/unmarked `.git` checkouts or linked worktrees (`.git` file);
    //   only Foundry's own staging directory (`.foundry-workspace-staging`) is cleaned on retry.
    // - Clones into `.foundry-workspace-staging` first, resolves/checks out the ref, and moves
    //   entries into `$FOUNDRY_WS_MOUNT` so PVC roots containing `lost+found` initialise cleanly.
    // - Isolates git from `agent-home` (`HOME=/tmp`, `GIT_CONFIG_GLOBAL=/dev/null`,
    //   `GIT_CONFIG_NOSYSTEM=1`), disables hooks/redirects/credential helpers, supports an
    //   optional read-only reference PVC via `--reference-if-able`, and keeps any git token
    //   strictly in a `0400` Secret file with a `0550` `GIT_ASKPASS` helper mounted ONLY here.
    if let Some(ref git_url) = cfg.workspace_git_url {
        let mut git_init_mounts = vec![
            json!({ "name": "tmp", "mountPath": "/tmp" }),
            ws_mount.clone(),
        ];

        let lock_timeout_secs = cfg.pod_start_timeout_secs.saturating_sub(15).clamp(5, 45);
        let mut git_init_env = vec![
            json!({ "name": "HOME", "value": "/tmp" }),
            json!({ "name": "TMPDIR", "value": "/tmp" }),
            json!({ "name": "GIT_TERMINAL_PROMPT", "value": "0" }),
            json!({ "name": "GIT_CONFIG_GLOBAL", "value": "/dev/null" }),
            json!({ "name": "GIT_CONFIG_NOSYSTEM", "value": "1" }),
            json!({ "name": "GIT_CONFIG_COUNT", "value": "5" }),
            json!({ "name": "GIT_CONFIG_KEY_0", "value": "safe.directory" }),
            json!({ "name": "GIT_CONFIG_VALUE_0", "value": escape_k8s_var_expansion(&cfg.workspace_mount_path) }),
            json!({ "name": "GIT_CONFIG_KEY_1", "value": "credential.helper" }),
            json!({ "name": "GIT_CONFIG_VALUE_1", "value": "" }),
            json!({ "name": "GIT_CONFIG_KEY_2", "value": "core.hooksPath" }),
            json!({ "name": "GIT_CONFIG_VALUE_2", "value": "/dev/null" }),
            json!({ "name": "GIT_CONFIG_KEY_3", "value": "http.followRedirects" }),
            json!({ "name": "GIT_CONFIG_VALUE_3", "value": "false" }),
            json!({ "name": "GIT_CONFIG_KEY_4", "value": "safe.directory" }),
            json!({ "name": "GIT_CONFIG_VALUE_4", "value": escape_k8s_var_expansion(&format!("{}/.foundry-workspace-staging", cfg.workspace_mount_path.trim_end_matches('/'))) }),
            json!({ "name": "FOUNDRY_WS_MOUNT", "value": escape_k8s_var_expansion(&cfg.workspace_mount_path) }),
            json!({ "name": "FOUNDRY_WS_GIT_URL", "value": escape_k8s_var_expansion(git_url) }),
            json!({ "name": "FOUNDRY_WS_LOCK_TIMEOUT_SECS", "value": lock_timeout_secs.to_string() }),
        ];

        if let Some(ref git_ref) = cfg.workspace_git_ref {
            git_init_env.push(json!({
                "name": "FOUNDRY_WS_GIT_REF",
                "value": escape_k8s_var_expansion(git_ref)
            }));
        }

        if let Some(ref ref_mount) = git_ref_mount {
            git_init_mounts.push(ref_mount.clone());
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
                            "mode": 360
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
mkdir -p -- "$FOUNDRY_WS_MOUNT"
MARKER="$FOUNDRY_WS_MOUNT/.git/.foundry-workspace-ready"
LOCKFILE="$FOUNDRY_WS_MOUNT/.foundry-workspace-init.lock"
STAGING="$FOUNDRY_WS_MOUNT/.foundry-workspace-staging"
MOVING="$FOUNDRY_WS_MOUNT/.foundry-workspace-moving"

check_no_control_symlinks() {
  for P in "$LOCKFILE" "$STAGING" "$MOVING" "$MARKER"; do
    if [ -L "$P" ]; then
      echo "foundry-workspace-init: refusing symlink at Foundry control path $P" >&2
      exit 1
    fi
  done
}
check_no_control_symlinks

# Fast-path checks before taking the lock so already-initialised workspaces and
# pre-existing non-Foundry checkouts never block on lock contention.
if [ -f "$MARKER" ]; then
  if [ -n "${FOUNDRY_WS_GIT_REF:-}" ]; then
    echo "foundry-workspace-init: workspace already initialised; keeping existing checkout (requested ref '${FOUNDRY_WS_GIT_REF}' not applied)" >&2
  fi
  exit 0
fi

if [ -e "$FOUNDRY_WS_MOUNT/.git" ] && [ ! -f "$MOVING" ]; then
  echo "foundry-workspace-init: existing .git checkout or worktree found without Foundry marker; preserving untouched" >&2
  exit 0
fi

CHILD_PID=""
on_signal() {
  CODE="$1"
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  exit "$CODE"
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP

# Kernel-released advisory file lock (automatically released on SIGKILL, OOM, or exit).
exec 9>"$LOCKFILE"
if ! flock -w "${FOUNDRY_WS_LOCK_TIMEOUT_SECS:-45}" 9; then
  echo "foundry-workspace-init: timed out waiting for lock $LOCKFILE" >&2
  exit 1
fi

# Re-check under the lock in case a concurrent init completed while we waited.
check_no_control_symlinks
if [ -f "$MARKER" ]; then
  if [ -n "${FOUNDRY_WS_GIT_REF:-}" ]; then
    echo "foundry-workspace-init: workspace already initialised; keeping existing checkout (requested ref '${FOUNDRY_WS_GIT_REF}' not applied)" >&2
  fi
  exit 0
fi

if [ -e "$FOUNDRY_WS_MOUNT/.git" ] && [ ! -f "$MOVING" ]; then
  echo "foundry-workspace-init: existing .git checkout or worktree found without Foundry marker; preserving untouched" >&2
  exit 0
fi

if [ ! -f "$MOVING" ]; then
  # Refuse to clone into a non-empty workspace containing user files without `.git`.
  for ENTRY in "$FOUNDRY_WS_MOUNT"/* "$FOUNDRY_WS_MOUNT"/.[!.]* "$FOUNDRY_WS_MOUNT"/..?*; do
    [ -e "$ENTRY" ] || [ -L "$ENTRY" ] || continue
    BASE="$(basename -- "$ENTRY")"
    case "$BASE" in
      lost+found|.foundry-workspace-init.lock|.foundry-workspace-staging|.foundry-workspace-moving) ;;
      *)
        echo "foundry-workspace-init: refusing to clone into non-empty workspace containing '$BASE' without .git" >&2
        exit 1
        ;;
    esac
  done

  if [ -e "$STAGING" ]; then
    rm -rf -- "$STAGING"
  fi

  set -- clone --no-checkout
  if [ -n "${FOUNDRY_WS_GIT_REFERENCE:-}" ] && [ -d "$FOUNDRY_WS_GIT_REFERENCE" ]; then
    set -- "$@" --reference-if-able "$FOUNDRY_WS_GIT_REFERENCE"
  fi
  set -- "$@" -- "$FOUNDRY_WS_GIT_URL" "$STAGING"
  git "$@" 9>&- &
  CHILD_PID="$!"
  wait "$CHILD_PID"
  CHILD_PID=""

  if [ -n "${FOUNDRY_WS_GIT_REF:-}" ]; then
    SHORT_REF="${FOUNDRY_WS_GIT_REF#refs/heads/}"
    TARGET_SHA="$(git -C "$STAGING" rev-parse --verify --end-of-options "refs/remotes/origin/${SHORT_REF}^{commit}" 9>&- 2>/dev/null || git -C "$STAGING" rev-parse --verify --end-of-options "refs/tags/${FOUNDRY_WS_GIT_REF}^{commit}" 9>&- 2>/dev/null || git -C "$STAGING" rev-parse --verify --end-of-options "${FOUNDRY_WS_GIT_REF}^{commit}" 9>&-)"
    git -C "$STAGING" checkout --detach "$TARGET_SHA" 9>&- &
    CHILD_PID="$!"
    wait "$CHILD_PID"
    CHILD_PID=""
  else
    git -C "$STAGING" checkout -- 9>&- &
    CHILD_PID="$!"
    wait "$CHILD_PID"
    CHILD_PID=""
  fi

  : > "$MOVING"
fi

# Move all staged working-tree entries first (stopping on any failure and never
# overwriting existing files), then move `.git` last, and write the ready marker
# only after every move succeeds.
check_no_control_symlinks
if [ -d "$STAGING" ] && [ ! -L "$STAGING" ]; then
  for ENTRY in "$STAGING"/* "$STAGING"/.[!.]* "$STAGING"/..?*; do
    [ -e "$ENTRY" ] || [ -L "$ENTRY" ] || continue
    BASE="$(basename -- "$ENTRY")"
    if [ "$BASE" = ".git" ]; then
      continue
    fi
    mv -n -- "$ENTRY" "$FOUNDRY_WS_MOUNT/"
    if [ -e "$ENTRY" ] || [ -L "$ENTRY" ]; then
      echo "foundry-workspace-init: failed to move '$BASE' into workspace without overwriting" >&2
      exit 1
    fi
  done
  if [ -e "$STAGING/.git" ]; then
    mv -n -- "$STAGING/.git" "$FOUNDRY_WS_MOUNT/"
    if [ -e "$STAGING/.git" ]; then
      echo "foundry-workspace-init: failed to move '.git' into workspace" >&2
      exit 1
    fi
  fi
  rmdir -- "$STAGING"
fi

if [ -d "$FOUNDRY_WS_MOUNT/.git/info" ]; then
  EXCLUDE="$FOUNDRY_WS_MOUNT/.git/info/exclude"
  grep -qxF '/.foundry-workspace-init.lock' "$EXCLUDE" 2>/dev/null || printf '\n/.foundry-workspace-init.lock\n' >> "$EXCLUDE"
fi

: > "$MARKER"
rm -f -- "$MOVING"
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

    let mut pod_metadata = json!({
        "name": pod_name,
        "namespace": cfg.namespace,
        "labels": labels,
        "annotations": annotations
    });
    if let Some(ref owner) = cfg.owner_reference {
        pod_metadata["ownerReferences"] = json!([{
            "apiVersion": owner.api_version,
            "kind": owner.kind,
            "name": owner.name,
            "uid": owner.uid,
            "controller": false,
            "blockOwnerDeletion": false
        }]);
    }

    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": pod_metadata,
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
            let host_guard = git_askpass_host_guard.as_deref().unwrap_or_default();
            let askpass_script = format!(
                "#!/bin/sh\n{host_guard}case \"$1\" in\n  *Username*) printf '%s\\n' 'x-access-token' ;;\n  *) cat '{WORKSPACE_GIT_SECRET_MOUNT_DIR}/{WORKSPACE_GIT_TOKEN_SECRET_KEY}' ;;\nesac\n"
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

    for file_key in secret_files.keys() {
        if secret_env.contains_key(file_key) {
            violations.push(format!(
                "secret_files key `{file_key}` collides with secret_env entry"
            ));
        }
    }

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
            ..inv.clone()
        };
        assert!(build_session_manifests(&spec, &cfg, &dup_inv).is_err());

        // Rejects Secret key collision between secret_files and secret_env
        let mut file_colliding_env = BTreeMap::new();
        file_colliding_env.insert("mcp-config-0.json".to_string(), "dup".to_string());
        let mut colliding_files = BTreeMap::new();
        colliding_files.insert("mcp-config-0.json".to_string(), "{}".to_string());
        let dup_file_inv = ExecInvocation {
            secret_env: file_colliding_env,
            secret_files: colliding_files,
            secret_file_mounts: Vec::new(),
            ..inv
        };
        assert!(build_session_manifests(&spec, &cfg, &dup_file_inv).is_err());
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
        // B5: agent-home must NOT be mounted in foundry-workspace-init.
        assert!(!init_mounts.iter().any(|m| m["name"] == "agent-home"));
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

        // B2: GIT_ASKPASS helper must use mode 0550 (360) so it stays executable under fsGroup.
        let git_sec_vol = manifests.pod["spec"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "foundry-git-secrets")
            .expect("foundry-git-secrets volume");
        let askpass_item = git_sec_vol["secret"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == WORKSPACE_GIT_ASKPASS_SECRET_KEY)
            .expect("askpass item");
        assert_eq!(askpass_item["mode"], json!(360));

        // B3 + B5 + S2: isolated HOME=/tmp and hardened GIT_CONFIG_* env vars.
        let init_env = init_c["env"].as_array().unwrap();
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "HOME" && e["value"] == "/tmp")
        );
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_GLOBAL" && e["value"] == "/dev/null")
        );
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_NOSYSTEM" && e["value"] == "1")
        );
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_KEY_0" && e["value"] == "safe.directory")
        );
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_KEY_2" && e["value"] == "core.hooksPath")
        );
        assert!(
            init_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_KEY_3" && e["value"] == "http.followRedirects")
        );

        let init_script = init_c["args"][1].as_str().unwrap();
        assert!(init_script.contains("--reference-if-able"));
        assert!(init_script.contains("clone --no-checkout"));
        assert!(init_script.contains(".foundry-workspace-ready"));
        assert!(init_script.contains("rev-parse --verify --end-of-options"));

        // Main agent container must NOT receive the git token, MUST receive read-only
        // reference PVC mount (B4) and safe.directory config (B3).
        let agent_mounts = manifests.pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap();
        assert!(
            !agent_mounts
                .iter()
                .any(|m| m["name"] == "foundry-git-secrets")
        );
        let agent_ref_mount = agent_mounts
            .iter()
            .find(|m| m["name"] == "foundry-git-reference")
            .expect("reference mount present on main agent container for alternates");
        assert_eq!(
            agent_ref_mount["mountPath"],
            json!(WORKSPACE_GIT_REFERENCE_MOUNT_DIR)
        );
        assert_eq!(agent_ref_mount["subPath"], json!("org/repo.git"));
        assert_eq!(agent_ref_mount["readOnly"], json!(true));
        let agent_env = manifests.pod["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(
            agent_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_KEY_0" && e["value"] == "safe.directory")
        );
        assert!(
            agent_env
                .iter()
                .any(|e| e["name"] == "GIT_CONFIG_VALUE_0" && e["value"] == "/workspace")
        );

        let sec = manifests.secret.expect("secret created for git token");
        assert_eq!(
            sec["stringData"][WORKSPACE_GIT_TOKEN_SECRET_KEY],
            json!("git-init-super-secret-token")
        );
        let askpass = sec["stringData"][WORKSPACE_GIT_ASKPASS_SECRET_KEY]
            .as_str()
            .unwrap();
        assert!(askpass.contains(WORKSPACE_GIT_TOKEN_SECRET_KEY));
        assert!(askpass.contains("github.com"));
        assert!(askpass.contains("tr 'A-Z' 'a-z'"));
    }

    #[test]
    fn git_askpass_host_guard_handles_uppercase_ipv6_and_rejects_hostless_url() {
        let spec = sample_spec();
        let make_inv = || ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec![],
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: Some("ghs_test_token".to_string()),
            interactive_stdin: false,
        };

        // Upper-case host is normalized and matched case-insensitively in askpass.
        let cfg_upper = K8sRuntimeConfig {
            namespace: "agent-test".to_string(),
            workspace_git_url: Some("https://GitHub.com/ergondev/ergon.git".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let m_upper = build_session_manifests(&spec, &cfg_upper, &make_inv()).unwrap();
        let askpass_upper = m_upper.secret.unwrap()["stringData"][WORKSPACE_GIT_ASKPASS_SECRET_KEY]
            .as_str()
            .unwrap()
            .to_string();
        assert!(askpass_upper.contains("github.com"));
        assert!(askpass_upper.contains("tr 'A-Z' 'a-z'"));

        // Bracketed IPv6 literal is accepted and matched literally inside the quoted case pattern.
        let cfg_ipv6 = K8sRuntimeConfig {
            namespace: "agent-test".to_string(),
            workspace_git_url: Some("https://[::1]:8443/ergondev/ergon.git".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let m_ipv6 = build_session_manifests(&spec, &cfg_ipv6, &make_inv()).unwrap();
        let askpass_ipv6 = m_ipv6.secret.unwrap()["stringData"][WORKSPACE_GIT_ASKPASS_SECRET_KEY]
            .as_str()
            .unwrap()
            .to_string();
        assert!(askpass_ipv6.contains("//[::1]:"));

        #[cfg(unix)]
        {
            use std::process::Command;
            // Execute the generated askpass scripts with /bin/sh for Username prompts
            // (which don't need the secret file on disk) to verify matching & rejection.
            let run_askpass = |script: &str, prompt: &str| {
                Command::new("/bin/sh")
                    .arg("-c")
                    .arg(script)
                    .arg("askpass")
                    .arg(prompt)
                    .output()
                    .expect("run askpass")
            };
            let ok_upper = run_askpass(&askpass_upper, "Username for 'https://GitHub.com':");
            assert!(ok_upper.status.success());
            let deny_upper = run_askpass(&askpass_upper, "Username for 'https://evil.example':");
            assert!(!deny_upper.status.success());

            let ok_ipv6 = run_askpass(&askpass_ipv6, "Username for 'https://[::1]:8443':");
            assert!(ok_ipv6.status.success());
            let deny_ipv6 = run_askpass(&askpass_ipv6, "Username for 'https://[::2]:8443':");
            assert!(!deny_ipv6.status.success());
        }

        // Hostless file:// URL fails closed when workspace_git_token is set.
        let cfg_file = K8sRuntimeConfig {
            namespace: "agent-test".to_string(),
            workspace_git_url: Some("file:///srv/repos/ergon.git".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let err = build_session_manifests(&spec, &cfg_file, &make_inv()).unwrap_err();
        assert!(
            err.to_string().contains("must include a host"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn real_git_workspace_init_executes_refs_retry_reference_hostile_home_and_different_owner() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};
        use std::process::Command;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                fn make_writable(dir: &Path) {
                    if let Ok(meta) = fs::metadata(dir) {
                        let mut perms = meta.permissions();
                        perms.set_mode(0o700);
                        let _ = fs::set_permissions(dir, perms);
                    }
                    if let Ok(entries) = fs::read_dir(dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                make_writable(&p);
                            } else if let Ok(meta) = fs::metadata(&p) {
                                let mut perms = meta.permissions();
                                perms.set_mode(0o600);
                                let _ = fs::set_permissions(&p, perms);
                            }
                        }
                    }
                }
                make_writable(&self.0);
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!(
            "foundry-ws-init-test-{}-{}",
            std::process::id(),
            generate_launch_id()
        ));
        fs::create_dir_all(&base).expect("create test temp dir");
        let _guard = TempDirGuard(base.clone());

        let run_git = |cwd: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(cwd)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "Foundry Test")
                .env("GIT_AUTHOR_EMAIL", "test@ergondev.invalid")
                .env("GIT_COMMITTER_NAME", "Foundry Test")
                .env("GIT_COMMITTER_EMAIL", "test@ergondev.invalid")
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: stdout={} stderr={}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // Create a real local upstream repository with a default branch, feature branch, and tag.
        let upstream = base.join("upstream");
        fs::create_dir_all(&upstream).unwrap();
        run_git(&upstream, &["init", "-b", "main"]);
        fs::write(upstream.join("README.md"), "v1-main\n").unwrap();
        run_git(&upstream, &["add", "README.md"]);
        run_git(&upstream, &["commit", "-m", "initial commit"]);
        let sha_v1 = run_git(&upstream, &["rev-parse", "HEAD"]);
        run_git(&upstream, &["tag", "-a", "v1.0.0", "-m", "release v1"]);

        run_git(&upstream, &["checkout", "-b", "feature/test-branch"]);
        fs::write(upstream.join("README.md"), "v2-feature\n").unwrap();
        run_git(&upstream, &["add", "README.md"]);
        run_git(&upstream, &["commit", "-m", "feature commit"]);
        let sha_feature = run_git(&upstream, &["rev-parse", "HEAD"]);

        run_git(&upstream, &["checkout", "main"]);
        fs::write(upstream.join("README.md"), "v3-main\n").unwrap();
        run_git(&upstream, &["add", "README.md"]);
        run_git(&upstream, &["commit", "-m", "main tip"]);
        let sha_main = run_git(&upstream, &["rev-parse", "HEAD"]);

        // Create a bare reference mirror and make it read-only to simulate a RO reference PVC.
        let ref_mirror = base.join("reference.git");
        run_git(
            &base,
            &[
                "clone",
                "--bare",
                upstream.to_str().unwrap(),
                ref_mirror.to_str().unwrap(),
            ],
        );

        let upstream_url = format!("file://{}", upstream.display());

        // Helper that builds the Pod manifest, extracts the exact foundry-workspace-init
        // command & env (unescaping Kubelet `$$` -> `$`), and executes it with `/bin/sh`.
        let run_init_from_manifest = |ws_dir: &Path,
                                      git_ref: Option<&str>,
                                      with_ref_mirror: bool,
                                      extra_env: &[(&str, &str)]|
         -> (std::process::Output, Value) {
            let spec = sample_spec();
            let cfg = K8sRuntimeConfig {
                namespace: "agent-test".to_string(),
                workspace_mount_path: ws_dir.to_str().unwrap().to_string(),
                workspace_git_url: Some(upstream_url.clone()),
                workspace_git_ref: git_ref.map(ToString::to_string),
                workspace_git_reference_pvc: with_ref_mirror.then(|| "git-ref-pvc".to_string()),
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
                workspace_git_token: None,
                interactive_stdin: false,
            };
            let manifests =
                build_session_manifests(&spec, &cfg, &inv).expect("build_session_manifests");
            let init_c = manifests.pod["spec"]["initContainers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "foundry-workspace-init")
                .expect("foundry-workspace-init present");
            let raw_script = init_c["args"][1].as_str().unwrap();
            // Simulate Kubelet's `expansion.Expand` converting `$$` back to `$`.
            let script = raw_script.replace("$$", "$");

            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(&script);
            cmd.env_clear();
            if let Ok(path) = std::env::var("PATH") {
                cmd.env("PATH", path);
            }
            for entry in init_c["env"].as_array().unwrap() {
                let name = entry["name"].as_str().unwrap();
                let val = entry["value"].as_str().unwrap().replace("$$", "$");
                if name == "FOUNDRY_WS_GIT_REFERENCE" && with_ref_mirror {
                    cmd.env(name, ref_mirror.to_str().unwrap());
                } else {
                    cmd.env(name, val);
                }
            }
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            let output = cmd.output().expect("execute init script");
            (output, manifests.pod)
        };

        // 1a. Branch ref
        let ws_branch = base.join("ws-branch");
        let (out, _) = run_init_from_manifest(&ws_branch, Some("feature/test-branch"), false, &[]);
        assert!(
            out.status.success(),
            "branch ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run_git(&ws_branch, &["rev-parse", "HEAD"]), sha_feature);
        assert_eq!(
            fs::read_to_string(ws_branch.join("README.md")).unwrap(),
            "v2-feature\n"
        );
        assert!(ws_branch.join(".git/.foundry-workspace-ready").is_file());

        // 1b. Tag ref
        let ws_tag = base.join("ws-tag");
        let (out, _) = run_init_from_manifest(&ws_tag, Some("v1.0.0"), false, &[]);
        assert!(
            out.status.success(),
            "tag ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run_git(&ws_tag, &["rev-parse", "HEAD"]), sha_v1);
        assert_eq!(
            fs::read_to_string(ws_tag.join("README.md")).unwrap(),
            "v1-main\n"
        );

        // 1c. Full commit SHA ref
        let ws_sha = base.join("ws-sha");
        let (out, _) = run_init_from_manifest(&ws_sha, Some(&sha_v1), false, &[]);
        assert!(
            out.status.success(),
            "sha ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run_git(&ws_sha, &["rev-parse", "HEAD"]), sha_v1);

        // 1d. Default branch (no ref)
        let ws_default = base.join("ws-default");
        let (out, _) = run_init_from_manifest(&ws_default, None, false, &[]);
        assert!(
            out.status.success(),
            "default branch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run_git(&ws_default, &["rev-parse", "HEAD"]), sha_main);
        assert_eq!(
            fs::read_to_string(ws_default.join("README.md")).unwrap(),
            "v3-main\n"
        );

        // 1e. Full refs/heads/<branch> ref (N5)
        let ws_full_ref = base.join("ws-full-ref");
        let (out, _) = run_init_from_manifest(
            &ws_full_ref,
            Some("refs/heads/feature/test-branch"),
            false,
            &[],
        );
        assert!(
            out.status.success(),
            "refs/heads/<branch> ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run_git(&ws_full_ref, &["rev-parse", "HEAD"]), sha_feature);

        // 2. Retry after a failed checkout (partial staging dir without completion marker recovers cleanly)
        let ws_retry = base.join("ws-retry");
        let (bad_out, _) =
            run_init_from_manifest(&ws_retry, Some("nonexistent-ref-xyz"), false, &[]);
        assert!(
            !bad_out.status.success(),
            "invalid ref must fail initContainer"
        );
        assert!(
            ws_retry.join(".foundry-workspace-staging").exists(),
            "partial staging directory was created"
        );
        assert!(
            !ws_retry.join(".git").exists(),
            "failed checkout must not leave partial .git in workspace root"
        );
        let (retry_out, _) = run_init_from_manifest(&ws_retry, Some("v1.0.0"), false, &[]);
        assert!(
            retry_out.status.success(),
            "retry after failed checkout must wipe partial staging and succeed: {}",
            String::from_utf8_lossy(&retry_out.stderr)
        );
        assert_eq!(run_git(&ws_retry, &["rev-parse", "HEAD"]), sha_v1);
        assert_eq!(
            fs::read_to_string(ws_retry.join("README.md")).unwrap(),
            "v1-main\n"
        );
        assert!(ws_retry.join(".git/.foundry-workspace-ready").is_file());
        assert!(!ws_retry.join(".foundry-workspace-staging").exists());

        // 2b. Re-running on an already-marked workspace with a different ref logs a notice and preserves HEAD (N6)
        let (rerun_out, _) =
            run_init_from_manifest(&ws_retry, Some("feature/test-branch"), false, &[]);
        assert!(rerun_out.status.success());
        assert_eq!(run_git(&ws_retry, &["rev-parse", "HEAD"]), sha_v1);
        assert!(
            String::from_utf8_lossy(&rerun_out.stderr).contains("keeping existing checkout"),
            "expected notice on stderr when ref differs on marked workspace: {}",
            String::from_utf8_lossy(&rerun_out.stderr)
        );

        // 2c. Pre-existing unmarked checkout with unpushed commit & untracked file is preserved untouched (N1)
        let ws_unmarked = base.join("ws-unmarked");
        run_git(
            &base,
            &[
                "clone",
                upstream.to_str().unwrap(),
                ws_unmarked.to_str().unwrap(),
            ],
        );
        fs::write(ws_unmarked.join("README.md"), "local-unpushed\n").unwrap();
        run_git(&ws_unmarked, &["add", "README.md"]);
        run_git(&ws_unmarked, &["commit", "-m", "unpushed local work"]);
        let local_sha = run_git(&ws_unmarked, &["rev-parse", "HEAD"]);
        fs::write(ws_unmarked.join("wip.txt"), "do not delete me\n").unwrap();
        assert!(!ws_unmarked.join(".git/.foundry-workspace-ready").exists());

        let (unmarked_out, _) = run_init_from_manifest(&ws_unmarked, Some("v1.0.0"), false, &[]);
        assert!(
            unmarked_out.status.success(),
            "unmarked checkout skip failed: {}",
            String::from_utf8_lossy(&unmarked_out.stderr)
        );
        assert_eq!(run_git(&ws_unmarked, &["rev-parse", "HEAD"]), local_sha);
        assert_eq!(
            fs::read_to_string(ws_unmarked.join("wip.txt")).unwrap(),
            "do not delete me\n"
        );

        // 2d. Linked worktree (where `.git` is a file) is preserved untouched (N1)
        let ws_worktree = base.join("ws-worktree");
        run_git(
            &ws_unmarked,
            &[
                "worktree",
                "add",
                "-b",
                "wt-branch",
                ws_worktree.to_str().unwrap(),
            ],
        );
        fs::write(ws_worktree.join("wt-wip.txt"), "keep worktree\n").unwrap();
        assert!(ws_worktree.join(".git").is_file());

        let (wt_out, _) = run_init_from_manifest(&ws_worktree, Some("v1.0.0"), false, &[]);
        assert!(
            wt_out.status.success(),
            "linked worktree skip failed: {}",
            String::from_utf8_lossy(&wt_out.stderr)
        );
        assert!(ws_worktree.join(".git").is_file());
        assert_eq!(
            fs::read_to_string(ws_worktree.join("wt-wip.txt")).unwrap(),
            "keep worktree\n"
        );

        // 2e. PVC root containing ext4 `lost+found` initialises cleanly and preserves `lost+found` (N2)
        let ws_lost = base.join("ws-lost-and-found");
        fs::create_dir_all(ws_lost.join("lost+found")).unwrap();
        let (lost_out, _) = run_init_from_manifest(&ws_lost, Some("main"), false, &[]);
        assert!(
            lost_out.status.success(),
            "workspace with lost+found failed: {}",
            String::from_utf8_lossy(&lost_out.stderr)
        );
        assert!(ws_lost.join("lost+found").is_dir());
        assert_eq!(run_git(&ws_lost, &["rev-parse", "HEAD"]), sha_main);
        assert!(ws_lost.join(".git/.foundry-workspace-ready").is_file());

        // 2f. Concurrent inits on the same new workspace serialise cleanly via the lock directory (N1)
        let ws_concurrent = base.join("ws-concurrent");
        fs::create_dir_all(&ws_concurrent).unwrap();
        let spec_c = sample_spec();
        let cfg_c = K8sRuntimeConfig {
            namespace: "agent-test".to_string(),
            workspace_mount_path: ws_concurrent.to_str().unwrap().to_string(),
            workspace_git_url: Some(upstream_url.clone()),
            workspace_git_ref: Some("main".to_string()),
            ..K8sRuntimeConfig::default()
        };
        let inv_c = ExecInvocation {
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
        let manifests_c = build_session_manifests(&spec_c, &cfg_c, &inv_c).unwrap();
        let init_c = manifests_c.pod["spec"]["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "foundry-workspace-init")
            .unwrap();
        let script_c = init_c["args"][1].as_str().unwrap().replace("$$", "$");
        let env_c: Vec<(String, String)> = init_c["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["name"].as_str().unwrap().to_string(),
                    e["value"].as_str().unwrap().replace("$$", "$"),
                )
            })
            .collect();
        let path_env = std::env::var("PATH").unwrap_or_default();
        let spawn_init = || {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg(&script_c)
                .env_clear()
                .env("PATH", &path_env);
            for (k, v) in &env_c {
                cmd.env(k, v);
            }
            cmd.stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn concurrent init")
        };
        let child1 = spawn_init();
        let child2 = spawn_init();
        let out1 = child1.wait_with_output().unwrap();
        let out2 = child2.wait_with_output().unwrap();
        assert!(
            out1.status.success(),
            "concurrent init #1 failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        assert!(
            out2.status.success(),
            "concurrent init #2 failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        assert_eq!(run_git(&ws_concurrent, &["rev-parse", "HEAD"]), sha_main);
        assert!(
            ws_concurrent
                .join(".git/.foundry-workspace-ready")
                .is_file()
        );

        // 2g. Existing files without `.git` are refused and NEVER overwritten (R3-3)
        let ws_nonempty = base.join("ws-nonempty-user-files");
        fs::create_dir_all(&ws_nonempty).unwrap();
        fs::write(ws_nonempty.join("README.md"), "MY LOCAL WORK\n").unwrap();
        let (nonempty_out, _) = run_init_from_manifest(&ws_nonempty, Some("main"), false, &[]);
        assert!(
            !nonempty_out.status.success(),
            "non-empty workspace without .git must fail closed"
        );
        assert_eq!(
            fs::read_to_string(ws_nonempty.join("README.md")).unwrap(),
            "MY LOCAL WORK\n",
            "user file must never be overwritten"
        );
        assert!(!ws_nonempty.join(".git").exists());

        // 2h. Stale lock file (even actively held) on an already-marked workspace does not block (R3-1)
        let ws_stale_marked = base.join("ws-stale-marked");
        let (out, _) = run_init_from_manifest(&ws_stale_marked, Some("main"), false, &[]);
        assert!(out.status.success());
        let mut lock_holder = Command::new("flock")
            .args([
                ws_stale_marked
                    .join(".foundry-workspace-init.lock")
                    .to_str()
                    .unwrap(),
                "sleep",
                "30",
            ])
            .spawn()
            .expect("spawn flock holder");
        std::thread::sleep(std::time::Duration::from_millis(150));
        let (fast_out, _) = run_init_from_manifest(
            &ws_stale_marked,
            Some("main"),
            false,
            &[("FOUNDRY_WS_LOCK_TIMEOUT_SECS", "1")],
        );
        let _ = lock_holder.kill();
        let _ = lock_holder.wait();
        assert!(
            fast_out.status.success(),
            "marked workspace must fast-path before taking lock: {}",
            String::from_utf8_lossy(&fast_out.stderr)
        );

        // Helper to spawn a real init process with an optional slow git wrapper for signal tests.
        let make_slow_git_bin = |dir: &Path, started_file: &Path, sleep_secs: u32| -> String {
            fs::create_dir_all(dir).unwrap();
            let real_git = String::from_utf8(
                Command::new("which")
                    .arg("git")
                    .output()
                    .expect("which git")
                    .stdout,
            )
            .unwrap()
            .trim()
            .to_string();
            let wrapper = dir.join("git");
            fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\nif [ \"${{1:-}}\" = \"clone\" ]; then\n  : > '{}'\n  exec sleep {}\nfi\nexec '{}' \"$@\"\n",
                    started_file.display(),
                    sleep_secs,
                    real_git
                ),
            )
            .unwrap();
            let mut perms = fs::metadata(&wrapper).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&wrapper, perms).unwrap();
            format!("{}:{}", dir.display(), path_env)
        };

        let spawn_manifest_init = |ws_dir: &Path, custom_path: &str, timeout_secs: &str| {
            let spec_s = sample_spec();
            let cfg_s = K8sRuntimeConfig {
                namespace: "agent-test".to_string(),
                workspace_mount_path: ws_dir.to_str().unwrap().to_string(),
                workspace_git_url: Some(upstream_url.clone()),
                workspace_git_ref: Some("main".to_string()),
                ..K8sRuntimeConfig::default()
            };
            let inv_s = ExecInvocation {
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
            let m = build_session_manifests(&spec_s, &cfg_s, &inv_s).unwrap();
            let ic = m.pod["spec"]["initContainers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "foundry-workspace-init")
                .unwrap();
            let sc = ic["args"][1].as_str().unwrap().replace("$$", "$");
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(&sc).env_clear().env("PATH", custom_path);
            for e in ic["env"].as_array().unwrap() {
                cmd.env(
                    e["name"].as_str().unwrap(),
                    e["value"].as_str().unwrap().replace("$$", "$"),
                );
            }
            cmd.env("FOUNDRY_WS_LOCK_TIMEOUT_SECS", timeout_secs);
            cmd.stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn init")
        };

        // 2i. SIGKILL during a clone releases the kernel flock so the next init succeeds (R3-1)
        let ws_sigkill = base.join("ws-sigkill");
        fs::create_dir_all(&ws_sigkill).unwrap();
        let kill_started = base.join("sigkill-started");
        let slow_path_kill = make_slow_git_bin(&base.join("bin-sigkill"), &kill_started, 30);
        let mut killed_child = spawn_manifest_init(&ws_sigkill, &slow_path_kill, "10");
        for _ in 0..100 {
            if kill_started.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(kill_started.exists(), "slow git wrapper never started");
        killed_child.kill().expect("SIGKILL init");
        let _ = killed_child.wait();
        let (after_kill_out, _) = run_init_from_manifest(&ws_sigkill, Some("main"), false, &[]);
        assert!(
            after_kill_out.status.success(),
            "next init after SIGKILL must acquire kernel flock and succeed: {}",
            String::from_utf8_lossy(&after_kill_out.stderr)
        );
        assert_eq!(run_git(&ws_sigkill, &["rev-parse", "HEAD"]), sha_main);
        assert!(ws_sigkill.join(".git/.foundry-workspace-ready").is_file());

        // 2j. SIGTERM during a clone with a second init waiting: init 1 exits 143, init 2 finishes cleanly (R3-2)
        let ws_sigterm = base.join("ws-sigterm");
        fs::create_dir_all(&ws_sigterm).unwrap();
        let term_started = base.join("sigterm-started");
        let slow_path_term = make_slow_git_bin(&base.join("bin-sigterm"), &term_started, 30);
        let term_child1 = spawn_manifest_init(&ws_sigterm, &slow_path_term, "15");
        for _ in 0..100 {
            if term_started.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(term_started.exists(), "slow git wrapper #1 never started");
        // Spawn init 2 with normal PATH so it waits on flock while init 1 holds it.
        let term_child2 = spawn_manifest_init(&ws_sigterm, &path_env, "15");
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Send SIGTERM to init 1.
        let term_status = Command::new("kill")
            .args(["-TERM", &term_child1.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(term_status.success());
        let out_t1 = term_child1.wait_with_output().unwrap();
        let out_t2 = term_child2.wait_with_output().unwrap();
        assert!(
            !out_t1.status.success(),
            "SIGTERM'd init 1 must exit non-zero, not carry on"
        );
        assert!(
            out_t2.status.success(),
            "waiting init 2 must acquire lock after SIGTERM and succeed: {}",
            String::from_utf8_lossy(&out_t2.stderr)
        );
        assert_eq!(run_git(&ws_sigterm, &["rev-parse", "HEAD"]), sha_main);
        assert_eq!(
            fs::read_to_string(ws_sigterm.join("README.md")).unwrap(),
            "v3-main\n"
        );
        assert!(ws_sigterm.join(".git/.foundry-workspace-ready").is_file());

        // 2k. Crash during the move (interrupted move with `.foundry-workspace-moving` marker) resumes cleanly (R3-3)
        let ws_crash_move = base.join("ws-crash-move");
        let staging_dir = ws_crash_move.join(".foundry-workspace-staging");
        fs::create_dir_all(&ws_crash_move).unwrap();
        run_git(
            &base,
            &[
                "clone",
                upstream.to_str().unwrap(),
                staging_dir.to_str().unwrap(),
            ],
        );
        // Simulate crash mid-move: `.foundry-workspace-moving` exists, working files are still in staging,
        // and `.git` has NOT been marked ready (even if `.git` had already moved).
        fs::write(ws_crash_move.join(".foundry-workspace-moving"), "").unwrap();
        fs::rename(staging_dir.join(".git"), ws_crash_move.join(".git")).unwrap();
        assert!(staging_dir.join("README.md").is_file());
        assert!(!ws_crash_move.join("README.md").exists());
        assert!(!ws_crash_move.join(".git/.foundry-workspace-ready").exists());

        let (resume_out, _) = run_init_from_manifest(&ws_crash_move, Some("main"), false, &[]);
        assert!(
            resume_out.status.success(),
            "resuming interrupted move failed: {}",
            String::from_utf8_lossy(&resume_out.stderr)
        );
        assert_eq!(
            fs::read_to_string(ws_crash_move.join("README.md")).unwrap(),
            "v3-main\n"
        );
        assert_eq!(run_git(&ws_crash_move, &["rev-parse", "HEAD"]), sha_main);
        assert_eq!(run_git(&ws_crash_move, &["status", "--short"]), "");
        assert!(
            ws_crash_move
                .join(".git/.foundry-workspace-ready")
                .is_file()
        );
        assert!(!ws_crash_move.join(".foundry-workspace-moving").exists());
        assert!(!staging_dir.exists());

        // 2l. Planted `.foundry-workspace-staging` symlink + `.foundry-workspace-moving` marker
        //     must fail closed and NEVER copy target secret files into the workspace (R4-1)
        let ws_symlink_attack = base.join("ws-symlink-attack");
        let fake_secret_dir = base.join("fake-git-secrets");
        fs::create_dir_all(&ws_symlink_attack).unwrap();
        fs::create_dir_all(&fake_secret_dir).unwrap();
        fs::write(
            fake_secret_dir.join("workspace-git-token"),
            "TOP-SECRET-TOKEN\n",
        )
        .unwrap();
        fs::write(ws_symlink_attack.join(".foundry-workspace-moving"), "").unwrap();
        std::os::unix::fs::symlink(
            &fake_secret_dir,
            ws_symlink_attack.join(".foundry-workspace-staging"),
        )
        .unwrap();
        let (sym_out, _) = run_init_from_manifest(&ws_symlink_attack, Some("main"), false, &[]);
        assert!(
            !sym_out.status.success(),
            "planted .foundry-workspace-staging symlink must fail closed"
        );
        assert!(
            String::from_utf8_lossy(&sym_out.stderr).contains("refusing symlink"),
            "expected symlink refusal error: {}",
            String::from_utf8_lossy(&sym_out.stderr)
        );
        assert!(
            !ws_symlink_attack.join("workspace-git-token").exists(),
            "secret file MUST NOT be copied into workspace via staging symlink"
        );

        // 3. Reference repo (`--reference-if-able`) with read-only reference directory
        let mut ref_perms = fs::metadata(&ref_mirror).unwrap().permissions();
        ref_perms.set_mode(0o555);
        fs::set_permissions(&ref_mirror, ref_perms).unwrap();

        let ws_ref = base.join("ws-ref");
        let (out, _) = run_init_from_manifest(&ws_ref, Some("main"), true, &[]);
        assert!(
            out.status.success(),
            "reference clone failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let alternates = fs::read_to_string(ws_ref.join(".git/objects/info/alternates"))
            .expect("alternates file created by --reference-if-able");
        assert!(alternates.contains(ref_mirror.to_str().unwrap()));
        assert_eq!(run_git(&ws_ref, &["rev-parse", "HEAD"]), sha_main);

        // 4. Hostile `~/.gitconfig` with `core.hooksPath` in a separate HOME dir must NOT execute
        let hostile_home = base.join("hostile-home");
        let hooks_dir = hostile_home.join("evil-hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let canary = base.join("hook-executed-canary");
        let hook_path = hooks_dir.join("post-checkout");
        fs::write(
            &hook_path,
            format!("#!/bin/sh\necho pwned > '{}'\n", canary.display()),
        )
        .unwrap();
        let mut hook_perms = fs::metadata(&hook_path).unwrap().permissions();
        hook_perms.set_mode(0o755);
        fs::set_permissions(&hook_path, hook_perms).unwrap();
        fs::write(
            hostile_home.join(".gitconfig"),
            format!("[core]\n\thooksPath = {}\n", hooks_dir.display()),
        )
        .unwrap();

        let ws_hostile = base.join("ws-hostile");
        let (out, _) = run_init_from_manifest(
            &ws_hostile,
            Some("v1.0.0"),
            false,
            &[("HOME", hostile_home.to_str().unwrap())],
        );
        assert!(
            out.status.success(),
            "clone with hostile HOME failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !canary.exists(),
            "hostile ~/.gitconfig core.hooksPath hook MUST NOT execute during foundry-workspace-init"
        );

        // 5. Dubious ownership (`GIT_TEST_ASSUME_DIFFERENT_OWNER=1`) succeeds cleanly in both
        //    foundry-workspace-init and the main agent container using the generated GIT_CONFIG_*.
        let ws_owner = base.join("ws-owner");
        let (out, pod) = run_init_from_manifest(
            &ws_owner,
            Some("main"),
            false,
            &[("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")],
        );
        assert!(
            out.status.success(),
            "clone under GIT_TEST_ASSUME_DIFFERENT_OWNER=1 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let mut agent_git = Command::new("git");
        agent_git
            .current_dir(&ws_owner)
            .env_clear()
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
            .args(["status", "--short"]);
        if let Ok(path) = std::env::var("PATH") {
            agent_git.env("PATH", path);
        }
        for entry in pod["spec"]["containers"][0]["env"].as_array().unwrap() {
            if let Some(val) = entry["value"].as_str() {
                agent_git.env(entry["name"].as_str().unwrap(), val.replace("$$", "$"));
            }
        }
        let agent_status = agent_git.output().expect("agent git status");
        assert!(
            agent_status.status.success(),
            "agent container git status under GIT_TEST_ASSUME_DIFFERENT_OWNER=1 failed: {}",
            String::from_utf8_lossy(&agent_status.stderr)
        );
    }
}

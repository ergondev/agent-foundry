//! Configuration for the Kubernetes Pod runtime backend and T3 provider shim.

use std::collections::BTreeMap;
use std::env;

use foundry_session::{SessionError, ValidationError};

/// Minimum permitted value for `FOUNDRY_ACTIVE_DEADLINE_SECONDS`.
pub const MIN_ACTIVE_DEADLINE_SECONDS: u32 = 60;

/// Maximum permitted value for `FOUNDRY_ACTIVE_DEADLINE_SECONDS`.
pub const MAX_ACTIVE_DEADLINE_SECONDS: u32 = 7200;

/// Optional Kubernetes `ownerReference` applied to spawned agent Pods so Kubernetes
/// garbage-collects orphaned session Pods (and their owned Secrets) when the owner dies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodOwnerReference {
    /// Owner API version (default `v1`).
    pub api_version: String,
    /// Owner resource kind (default `Pod`).
    pub kind: String,
    /// Owner resource name (must be a valid DNS-1123 subdomain).
    pub name: String,
    /// Owner resource UID.
    pub uid: String,
}

/// Toolset OCI image volume mount specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsetImageMount {
    /// Logical mount name (DNS-1123 label, mounted at `/opt/foundry-toolsets/<name>`).
    pub name: String,
    /// Full OCI image reference (preferably digest-pinned).
    pub image_ref: String,
}

/// Runtime configuration for spawning isolated agent Pods in Kubernetes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sRuntimeConfig {
    /// Target Kubernetes namespace for spawned agent Pods and per-session Secrets.
    pub namespace: String,
    /// Default OCI image for agent Pods when `spec.backend.image_ref` is omitted.
    pub default_agent_image: Option<String>,
    /// Optional Kubernetes ServiceAccount name for agent Pods (token automount is always false).
    pub agent_service_account: Option<String>,
    /// Image pull policy (`IfNotPresent`, `Always`, `Never`).
    pub image_pull_policy: String,
    /// Optional Kubernetes `runtimeClassName` (for example `gvisor` or `kata`).
    pub runtime_class_name: Option<String>,
    /// Optional `nodeSelector` labels for spawned agent Pods.
    pub node_selector: BTreeMap<String, String>,
    /// Optional PVC claim name for `/workspace`. When `None`, an isolated `emptyDir` is used.
    pub workspace_pvc: Option<String>,
    /// Optional `subPath` inside `workspace_pvc` to isolate sessions/projects.
    pub workspace_subpath: Option<String>,
    /// Container workspace mount path (default `/workspace`).
    pub workspace_mount_path: String,
    /// Optional host-side workspace root used by `foundry-t3-shim` to map caller `cwd`
    /// into `spec.backend.workspace_rel_path` (fail-closed if caller `cwd` escapes it).
    pub workspace_host_root: Option<String>,
    /// Optional git repository URL materialized into the workspace via a hardened
    /// non-root `foundry-workspace-init` `initContainer` (zero `hostPath`).
    pub workspace_git_url: Option<String>,
    /// Optional git ref (branch, tag, or commit SHA) checked out by `foundry-workspace-init`.
    pub workspace_git_ref: Option<String>,
    /// Optional PVC claim name holding a read-only git object reference repository
    /// mounted at `/run/foundry-git-reference` and passed via `--reference-if-able`.
    pub workspace_git_reference_pvc: Option<String>,
    /// Optional relative `subPath` inside `workspace_git_reference_pvc`.
    pub workspace_git_reference_subpath: Option<String>,
    /// Allow `http://` URLs for `workspace_git_url` (defaults to `false`; only `https://`
    /// and in-pod `file:///...` are allowed unless explicitly enabled).
    pub allow_insecure_http: bool,
    /// Optional PVC claim name for `/home/agent` so provider state and `--resume` persist.
    pub home_pvc: Option<String>,
    /// Read-only OCI image volumes mounted at `/opt/foundry-toolsets/<name>`.
    pub toolset_images: Vec<ToolsetImageMount>,
    /// Non-root UID for spawned agent Pods (default `1000`).
    pub run_as_user: i64,
    /// Non-root GID for spawned agent Pods (default `1000`).
    pub run_as_group: i64,
    /// Maximum seconds to wait for a newly created Pod to reach `Running` (default `60`).
    pub pod_start_timeout_secs: u64,
    /// Grace period in seconds when terminating a Pod (default `15`).
    pub termination_grace_period_secs: i64,
    /// Default CPU limit in millicores for T3 shim sessions (default `2000`).
    pub default_cpu_millicores: u32,
    /// Default memory limit in MiB for T3 shim sessions (default `2048`).
    pub default_memory_mib: u32,
    /// Default ephemeral storage limit in MiB for T3 shim sessions (default `4096`).
    pub default_disk_mib: u32,
    /// Default session timeout in seconds for T3 shim sessions (default `7200`).
    pub default_timeout_secs: u32,
    /// When true, interactive Pods wait for a 1-byte newline handshake on stdin
    /// after WebSocket attach connects so early stdout/stderr is never lost.
    pub attach_sync_handshake: bool,
    /// Extra environment variable names allowed to pass through to agent Pods
    /// (always routed into the per-session Kubernetes Secret).
    pub forward_env_allowlist: Vec<String>,
    /// Optional Kubernetes `ownerReference` stamped on spawned agent Pods for
    /// automatic garbage collection when the parent workload restarts.
    pub owner_reference: Option<PodOwnerReference>,
    /// Optional upper bound in seconds for Pod `activeDeadlineSeconds`
    /// (`60..=7200`). When set, caps `spec.resources.timeout_seconds`.
    pub active_deadline_seconds: Option<u32>,
}

impl Default for K8sRuntimeConfig {
    fn default() -> Self {
        Self {
            namespace: "default".to_string(),
            default_agent_image: None,
            agent_service_account: None,
            image_pull_policy: "IfNotPresent".to_string(),
            runtime_class_name: None,
            node_selector: BTreeMap::new(),
            workspace_pvc: None,
            workspace_subpath: None,
            workspace_mount_path: "/workspace".to_string(),
            workspace_host_root: None,
            workspace_git_url: None,
            workspace_git_ref: None,
            workspace_git_reference_pvc: None,
            workspace_git_reference_subpath: None,
            allow_insecure_http: false,
            home_pvc: None,
            toolset_images: Vec::new(),
            run_as_user: 1000,
            run_as_group: 1000,
            pod_start_timeout_secs: 60,
            termination_grace_period_secs: 15,
            default_cpu_millicores: 2000,
            default_memory_mib: 2048,
            default_disk_mib: 4096,
            default_timeout_secs: 7200,
            attach_sync_handshake: true,
            forward_env_allowlist: Vec::new(),
            owner_reference: None,
            active_deadline_seconds: None,
        }
    }
}

impl K8sRuntimeConfig {
    /// Loads configuration from `FOUNDRY_*` environment variables.
    pub fn from_env() -> Result<Self, SessionError> {
        let mut cfg = Self::default();

        if let Ok(ns) = env::var("FOUNDRY_K8S_NAMESPACE")
            && !ns.trim().is_empty()
        {
            cfg.namespace = ns.trim().to_string();
        } else if let Ok(ns) = env::var("POD_NAMESPACE")
            && !ns.trim().is_empty()
        {
            cfg.namespace = ns.trim().to_string();
        }

        if let Ok(img) = env::var("FOUNDRY_AGENT_IMAGE")
            && !img.trim().is_empty()
        {
            cfg.default_agent_image = Some(img.trim().to_string());
        }

        if let Ok(sa) = env::var("FOUNDRY_AGENT_SERVICE_ACCOUNT")
            && !sa.trim().is_empty()
        {
            cfg.agent_service_account = Some(sa.trim().to_string());
        }

        if let Ok(policy) = env::var("FOUNDRY_IMAGE_PULL_POLICY")
            && !policy.trim().is_empty()
        {
            cfg.image_pull_policy = policy.trim().to_string();
        }

        if let Ok(rc) = env::var("FOUNDRY_RUNTIME_CLASS")
            && !rc.trim().is_empty()
        {
            cfg.runtime_class_name = Some(rc.trim().to_string());
        }

        if let Ok(pvc) = env::var("FOUNDRY_WORKSPACE_PVC")
            && !pvc.trim().is_empty()
        {
            cfg.workspace_pvc = Some(pvc.trim().to_string());
        }

        if let Ok(sub) = env::var("FOUNDRY_WORKSPACE_SUBPATH")
            && !sub.trim().is_empty()
        {
            cfg.workspace_subpath = Some(sub.trim().to_string());
        }

        if let Ok(mp) = env::var("FOUNDRY_WORKSPACE_MOUNT_PATH")
            && !mp.trim().is_empty()
        {
            cfg.workspace_mount_path = mp.trim().to_string();
        }

        if let Ok(root) = env::var("FOUNDRY_WORKSPACE_HOST_ROOT")
            && !root.trim().is_empty()
        {
            cfg.workspace_host_root = Some(root.trim().to_string());
        }

        if let Ok(url) = env::var("FOUNDRY_WORKSPACE_GIT_URL")
            && !url.trim().is_empty()
        {
            cfg.workspace_git_url = Some(url.trim().to_string());
        }

        if let Ok(git_ref) = env::var("FOUNDRY_WORKSPACE_GIT_REF")
            && !git_ref.trim().is_empty()
        {
            cfg.workspace_git_ref = Some(git_ref.trim().to_string());
        }

        if let Ok(pvc) = env::var("FOUNDRY_WORKSPACE_GIT_REFERENCE_PVC")
            && !pvc.trim().is_empty()
        {
            cfg.workspace_git_reference_pvc = Some(pvc.trim().to_string());
        }

        if let Ok(sub) = env::var("FOUNDRY_WORKSPACE_GIT_REFERENCE_SUBPATH")
            && !sub.trim().is_empty()
        {
            cfg.workspace_git_reference_subpath = Some(sub.trim().to_string());
        }

        if let Ok(flag) = env::var("FOUNDRY_K8S_ALLOW_INSECURE_HTTP") {
            cfg.allow_insecure_http = matches!(
                flag.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            );
        }

        if let Ok(pvc) = env::var("FOUNDRY_HOME_PVC")
            && !pvc.trim().is_empty()
        {
            cfg.home_pvc = Some(pvc.trim().to_string());
        }

        if let Ok(raw) = env::var("FOUNDRY_NODE_SELECTOR") {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Some((k, v)) = entry.split_once('=') else {
                    return Err(invalid_cfg(
                        "FOUNDRY_NODE_SELECTOR entries must be key=value pairs",
                    ));
                };
                cfg.node_selector
                    .insert(k.trim().to_string(), v.trim().to_string());
            }
        }

        if let Ok(raw) = env::var("FOUNDRY_TOOLSET_IMAGES") {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Some((name, image_ref)) = entry.split_once('=') else {
                    return Err(invalid_cfg(
                        "FOUNDRY_TOOLSET_IMAGES entries must be name=oci_ref pairs",
                    ));
                };
                cfg.toolset_images.push(ToolsetImageMount {
                    name: name.trim().to_string(),
                    image_ref: image_ref.trim().to_string(),
                });
            }
        }

        if let Ok(v) = env::var("FOUNDRY_RUN_AS_USER") {
            cfg.run_as_user = parse_positive_i64("FOUNDRY_RUN_AS_USER", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_RUN_AS_GROUP") {
            cfg.run_as_group = parse_positive_i64("FOUNDRY_RUN_AS_GROUP", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_POD_START_TIMEOUT_SECS") {
            cfg.pod_start_timeout_secs = parse_u64("FOUNDRY_POD_START_TIMEOUT_SECS", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_TERMINATION_GRACE_SECS") {
            cfg.termination_grace_period_secs =
                parse_positive_i64("FOUNDRY_TERMINATION_GRACE_SECS", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_DEFAULT_CPU_MILLICORES") {
            cfg.default_cpu_millicores = parse_u32("FOUNDRY_DEFAULT_CPU_MILLICORES", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_DEFAULT_MEMORY_MIB") {
            cfg.default_memory_mib = parse_u32("FOUNDRY_DEFAULT_MEMORY_MIB", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_DEFAULT_DISK_MIB") {
            cfg.default_disk_mib = parse_u32("FOUNDRY_DEFAULT_DISK_MIB", &v)?;
        }
        if let Ok(v) = env::var("FOUNDRY_DEFAULT_TIMEOUT_SECS") {
            cfg.default_timeout_secs = parse_u32("FOUNDRY_DEFAULT_TIMEOUT_SECS", &v)?;
        }
        if let Ok(flag) = env::var("FOUNDRY_ATTACH_SYNC_HANDSHAKE") {
            cfg.attach_sync_handshake = !matches!(
                flag.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no"
            );
        }
        if let Ok(raw) = env::var("FOUNDRY_FORWARD_ENV_ALLOWLIST") {
            cfg.forward_env_allowlist = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
        }
        cfg.owner_reference = parse_owner_reference_from_env()?;
        if let Ok(raw) = env::var("FOUNDRY_ACTIVE_DEADLINE_SECONDS")
            && !raw.trim().is_empty()
        {
            cfg.active_deadline_seconds = Some(parse_u32("FOUNDRY_ACTIVE_DEADLINE_SECONDS", &raw)?);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates configuration invariants (fail-closed on unsafe values).
    pub fn validate(&self) -> Result<(), SessionError> {
        let mut violations = Vec::new();
        if !is_dns1123_label(&self.namespace) {
            violations.push("namespace must be a valid DNS-1123 label".to_string());
        }
        if self.run_as_user <= 0 {
            violations.push("runAsUser must be > 0 (root execution is forbidden)".to_string());
        }
        if self.run_as_group <= 0 {
            violations.push("runAsGroup must be > 0 (root group is forbidden)".to_string());
        }
        if !matches!(
            self.image_pull_policy.as_str(),
            "IfNotPresent" | "Always" | "Never"
        ) {
            violations.push("imagePullPolicy must be IfNotPresent, Always, or Never".to_string());
        }
        if !self.workspace_mount_path.starts_with('/')
            || self.workspace_mount_path.contains("..")
            || self.workspace_mount_path.contains('\0')
        {
            violations.push("workspaceMountPath must be a clean absolute path".to_string());
        }
        if let Some(ref pvc) = self.workspace_pvc
            && !is_dns1123_subdomain(pvc)
        {
            violations.push("workspacePvc must be a valid DNS-1123 subdomain".to_string());
        }
        if let Some(ref sub) = self.workspace_subpath
            && (sub.starts_with('/') || sub.contains("..") || sub.contains('\0'))
        {
            violations.push("workspaceSubpath must be a clean relative path".to_string());
        }
        if let Some(ref pvc) = self.home_pvc
            && !is_dns1123_subdomain(pvc)
        {
            violations.push("homePvc must be a valid DNS-1123 subdomain".to_string());
        }
        if let Some(ref git_url) = self.workspace_git_url
            && let Err(msg) = validate_workspace_git_url(git_url, self.allow_insecure_http)
        {
            violations.push(msg);
        }
        if let Some(ref git_ref) = self.workspace_git_ref
            && let Err(msg) = validate_workspace_git_ref(git_ref)
        {
            violations.push(msg);
        }
        if let Some(ref pvc) = self.workspace_git_reference_pvc
            && !is_dns1123_subdomain(pvc)
        {
            violations
                .push("workspaceGitReferencePvc must be a valid DNS-1123 subdomain".to_string());
        }
        if let Some(ref sub) = self.workspace_git_reference_subpath {
            if self.workspace_git_reference_pvc.is_none() {
                violations.push(
                    "workspaceGitReferenceSubpath requires workspaceGitReferencePvc".to_string(),
                );
            }
            if sub.starts_with('/') || sub.contains("..") || sub.contains('\0') {
                violations
                    .push("workspaceGitReferenceSubpath must be a clean relative path".to_string());
            }
        }
        for mount in &self.toolset_images {
            if !is_dns1123_label(&mount.name) {
                violations.push(format!(
                    "toolset image mount name '{}' must be a valid DNS-1123 label",
                    mount.name
                ));
            }
            if mount.image_ref.trim().is_empty() || mount.image_ref.chars().any(char::is_whitespace)
            {
                violations.push(format!(
                    "toolset image ref for '{}' must be non-empty without whitespace",
                    mount.name
                ));
            }
        }
        if self.pod_start_timeout_secs == 0 || self.pod_start_timeout_secs > 600 {
            violations.push("podStartTimeoutSecs must be in 1..=600".to_string());
        }
        if self.termination_grace_period_secs < 0 || self.termination_grace_period_secs > 300 {
            violations.push("terminationGracePeriodSecs must be in 0..=300".to_string());
        }
        if let Some(secs) = self.active_deadline_seconds
            && !(MIN_ACTIVE_DEADLINE_SECONDS..=MAX_ACTIVE_DEADLINE_SECONDS).contains(&secs)
        {
            violations.push(format!(
                "FOUNDRY_ACTIVE_DEADLINE_SECONDS must be in {MIN_ACTIVE_DEADLINE_SECONDS}..={MAX_ACTIVE_DEADLINE_SECONDS}"
            ));
        }
        if let Some(ref owner) = self.owner_reference {
            validate_owner_reference(owner, &mut violations);
        }
        if !violations.is_empty() {
            return Err(SessionError::Invalid(ValidationError { violations }));
        }
        Ok(())
    }
}

pub(crate) fn is_dns1123_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn is_dns1123_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(is_dns1123_label)
}

/// Validates a `FOUNDRY_WORKSPACE_GIT_URL` value (fail-closed):
/// - Must not start with `-` (prevents git option injection).
/// - Must not contain whitespace, NUL, or shell metacharacters.
/// - Must use `https://`, `http://` (only when `allow_insecure_http` is `true`),
///   or `file:///...` (for an in-pod mounted path).
/// - Must not embed plaintext credentials (userinfo `user:pass@host` or secret query parameters) in the URL.
pub fn validate_workspace_git_url(raw: &str, allow_insecure_http: bool) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("workspaceGitUrl must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("workspaceGitUrl must not start with '-'".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || c == '\0'
            || matches!(
                c,
                ';' | '&'
                    | '|'
                    | '`'
                    | '$'
                    | '\''
                    | '"'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\\'
                    | '\n'
                    | '\r'
            )
    }) {
        return Err("workspaceGitUrl contains forbidden shell or control characters".to_string());
    }
    if crate::scrub::value_has_embedded_credentials(trimmed) {
        return Err(
            "workspaceGitUrl must not embed plaintext credentials or secret query parameters; use FOUNDRY_WORKSPACE_GIT_TOKEN"
                .to_string(),
        );
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("workspaceGitUrl must be a valid URL: {e}"))?;
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err("workspaceGitUrl https:// URL must include a host".to_string());
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(
                    "workspaceGitUrl must not embed plaintext credentials; use FOUNDRY_WORKSPACE_GIT_TOKEN"
                        .to_string(),
                );
            }
        }
        "http" => {
            if !allow_insecure_http {
                return Err(
                    "workspaceGitUrl http:// requires FOUNDRY_K8S_ALLOW_INSECURE_HTTP=true"
                        .to_string(),
                );
            }
            if parsed.host_str().is_none() {
                return Err("workspaceGitUrl http:// URL must include a host".to_string());
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(
                    "workspaceGitUrl must not embed plaintext credentials; use FOUNDRY_WORKSPACE_GIT_TOKEN"
                        .to_string(),
                );
            }
        }
        "file" => {
            let path = parsed.path();
            if !path.starts_with('/') || trimmed.contains("..") || path.contains("..") {
                return Err(
                    "workspaceGitUrl file:// URL must be a clean absolute in-pod path".to_string(),
                );
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err("workspaceGitUrl file:// URL must not contain credentials".to_string());
            }
        }
        other => {
            return Err(format!(
                "workspaceGitUrl scheme '{other}' is not allowed (use https://, file:///..., or http:// with FOUNDRY_K8S_ALLOW_INSECURE_HTTP=true)"
            ));
        }
    }
    Ok(())
}

/// Validates a `FOUNDRY_WORKSPACE_GIT_REF` value (branch, tag, or commit SHA):
/// - Must be non-empty, <= 255 chars, no leading `-` or `/`.
/// - Must not contain `..`, `@{`, trailing `.` or `/`, or `.lock`.
/// - Allowed characters: ASCII alphanumeric, `-`, `_`, `.`, `/`.
pub fn validate_workspace_git_ref(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("workspaceGitRef must be 1..=255 characters".to_string());
    }
    if trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.ends_with(".lock")
    {
        return Err("workspaceGitRef contains forbidden git ref syntax".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(
            "workspaceGitRef must contain only ASCII alphanumeric, '-', '_', '.', or '/' characters"
                .to_string(),
        );
    }
    Ok(())
}

fn invalid_cfg(msg: &str) -> SessionError {
    SessionError::Invalid(ValidationError {
        violations: vec![msg.to_string()],
    })
}

fn parse_positive_i64(name: &str, raw: &str) -> Result<i64, SessionError> {
    let val = raw
        .trim()
        .parse::<i64>()
        .map_err(|_| invalid_cfg(&format!("{name} must be a positive integer")))?;
    if val <= 0 {
        return Err(invalid_cfg(&format!("{name} must be > 0")));
    }
    Ok(val)
}

fn parse_u64(name: &str, raw: &str) -> Result<u64, SessionError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| invalid_cfg(&format!("{name} must be an unsigned integer")))
}

fn parse_owner_reference_from_env() -> Result<Option<PodOwnerReference>, SessionError> {
    let read_non_empty = |key: &str| {
        env::var(key)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    parse_owner_reference_values(
        read_non_empty("FOUNDRY_OWNER_UID"),
        read_non_empty("FOUNDRY_OWNER_NAME"),
        read_non_empty("FOUNDRY_OWNER_KIND"),
        read_non_empty("FOUNDRY_OWNER_API_VERSION"),
    )
}

fn parse_owner_reference_values(
    uid: Option<String>,
    name: Option<String>,
    kind: Option<String>,
    api_version: Option<String>,
) -> Result<Option<PodOwnerReference>, SessionError> {
    if uid.is_none() && name.is_none() && kind.is_none() && api_version.is_none() {
        return Ok(None);
    }
    let Some(uid) = uid else {
        return Err(invalid_cfg(
            "FOUNDRY_OWNER_UID is required when owner reference env vars are set",
        ));
    };
    let Some(name) = name else {
        return Err(invalid_cfg(
            "FOUNDRY_OWNER_NAME is required when owner reference env vars are set",
        ));
    };
    let kind = kind.unwrap_or_else(|| "Pod".to_string());
    let api_version = match api_version {
        Some(v) => v,
        None if kind == "Pod" => "v1".to_string(),
        None => {
            return Err(invalid_cfg(
                "FOUNDRY_OWNER_API_VERSION is required when FOUNDRY_OWNER_KIND is not Pod",
            ));
        }
    };
    Ok(Some(PodOwnerReference {
        api_version,
        kind,
        name,
        uid,
    }))
}

fn validate_owner_reference(owner: &PodOwnerReference, violations: &mut Vec<String>) {
    if !is_dns1123_subdomain(&owner.name) {
        violations.push("FOUNDRY_OWNER_NAME must be a valid DNS-1123 subdomain".to_string());
    }
    if owner.uid.is_empty()
        || owner.uid.len() > 128
        || !owner
            .uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        violations.push(
            "FOUNDRY_OWNER_UID must be 1..=128 ASCII alphanumeric or '-' characters".to_string(),
        );
    }
    if owner.kind.is_empty()
        || owner.kind.len() > 63
        || !owner.kind.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        violations
            .push("FOUNDRY_OWNER_KIND must be 1..=63 ASCII alphanumeric characters".to_string());
    }
    if owner.api_version.is_empty()
        || owner.api_version.len() > 128
        || !owner
            .api_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'-'))
    {
        violations.push(
            "FOUNDRY_OWNER_API_VERSION must be 1..=128 ASCII alphanumeric, '.', '/', or '-' characters"
                .to_string(),
        );
    }
}

fn parse_u32(name: &str, raw: &str) -> Result<u32, SessionError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| invalid_cfg(&format!("{name} must be an unsigned 32-bit integer")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(K8sRuntimeConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_root_uid() {
        let cfg = K8sRuntimeConfig {
            run_as_user: 0,
            ..K8sRuntimeConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_namespace_and_traversal_mount() {
        let cfg = K8sRuntimeConfig {
            namespace: "Bad_Namespace".to_string(),
            workspace_mount_path: "/workspace/../etc".to_string(),
            ..K8sRuntimeConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validates_workspace_git_url_and_ref_strictly() {
        assert!(validate_workspace_git_url("https://github.com/org/repo.git", false).is_ok());
        assert!(validate_workspace_git_url("file:///run/foundry-git-reference", false).is_ok());
        assert!(validate_workspace_git_url("http://git.example.com/repo.git", false).is_err());
        assert!(validate_workspace_git_url("http://git.example.com/repo.git", true).is_ok());

        for bad in [
            "-u/bin/sh",
            "https://user:pass@github.com/org/repo.git",
            "https://gitlab.example.com/org/repo.git?private_token=glpat-secret",
            "https://github.com/org/repo.git?access_token=ghp_1234567890",
            "http://git.example.com/repo.git?api_key=secret",
            "https://github.com/org/repo.git;id",
            "ssh://git@github.com/org/repo.git",
            "file:///run/../etc/passwd",
            "",
        ] {
            assert!(
                validate_workspace_git_url(bad, true).is_err(),
                "expected url rejection for {bad}"
            );
        }

        assert!(validate_workspace_git_ref("main").is_ok());
        assert!(validate_workspace_git_ref("refs/tags/v1.2.3").is_ok());
        assert!(validate_workspace_git_ref("0123456789abcdef").is_ok());
        for bad in [
            "-c",
            "main..dev",
            "HEAD@{1}",
            "/leading",
            "trailing/",
            "bad.lock",
            "bad ref",
            "",
        ] {
            assert!(
                validate_workspace_git_ref(bad).is_err(),
                "expected ref rejection for {bad}"
            );
        }
    }

    #[test]
    fn rejects_git_reference_subpath_without_pvc_and_traversal() {
        let missing_pvc = K8sRuntimeConfig {
            workspace_git_reference_subpath: Some("org/repo".to_string()),
            ..K8sRuntimeConfig::default()
        };
        assert!(missing_pvc.validate().is_err());

        let bad_sub = K8sRuntimeConfig {
            workspace_git_reference_pvc: Some("git-ref-pvc".to_string()),
            workspace_git_reference_subpath: Some("../escape".to_string()),
            ..K8sRuntimeConfig::default()
        };
        assert!(bad_sub.validate().is_err());

        let ok = K8sRuntimeConfig {
            workspace_git_url: Some("https://github.com/org/repo.git".to_string()),
            workspace_git_ref: Some("main".to_string()),
            workspace_git_reference_pvc: Some("git-ref-pvc".to_string()),
            workspace_git_reference_subpath: Some("org/repo".to_string()),
            ..K8sRuntimeConfig::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn validates_owner_reference_and_active_deadline_seconds() {
        let valid = K8sRuntimeConfig {
            owner_reference: Some(PodOwnerReference {
                api_version: "v1".to_string(),
                kind: "Pod".to_string(),
                name: "parent-runner-0".to_string(),
                uid: "11111111-2222-3333-4444-555555555555".to_string(),
            }),
            active_deadline_seconds: Some(900),
            ..K8sRuntimeConfig::default()
        };
        assert!(valid.validate().is_ok());

        for secs in [0, 59, 7201, 86400] {
            let bad = K8sRuntimeConfig {
                active_deadline_seconds: Some(secs),
                ..K8sRuntimeConfig::default()
            };
            assert!(
                bad.validate().is_err(),
                "expected active_deadline_seconds={secs} to be rejected"
            );
        }

        for secs in [60, 7200] {
            let ok = K8sRuntimeConfig {
                active_deadline_seconds: Some(secs),
                ..K8sRuntimeConfig::default()
            };
            assert!(
                ok.validate().is_ok(),
                "expected active_deadline_seconds={secs} to be accepted"
            );
        }

        let bad_owners = [
            PodOwnerReference {
                api_version: "v1".to_string(),
                kind: "Pod".to_string(),
                name: "Bad_Name".to_string(),
                uid: "abc-123".to_string(),
            },
            PodOwnerReference {
                api_version: "v1".to_string(),
                kind: "Pod".to_string(),
                name: "good-name".to_string(),
                uid: "bad uid!".to_string(),
            },
            PodOwnerReference {
                api_version: "v1".to_string(),
                kind: "Pod/Bad".to_string(),
                name: "good-name".to_string(),
                uid: "abc-123".to_string(),
            },
            PodOwnerReference {
                api_version: "v1;evil".to_string(),
                kind: "Pod".to_string(),
                name: "good-name".to_string(),
                uid: "abc-123".to_string(),
            },
        ];
        for owner in bad_owners {
            let bad = K8sRuntimeConfig {
                owner_reference: Some(owner),
                ..K8sRuntimeConfig::default()
            };
            assert!(bad.validate().is_err());
        }

        // Default Pod kind allows omitted FOUNDRY_OWNER_API_VERSION (defaults to v1).
        let pod_owner = parse_owner_reference_values(
            Some("uid-123".to_string()),
            Some("parent-pod".to_string()),
            None,
            None,
        )
        .expect("default pod owner valid")
        .expect("some");
        assert_eq!(pod_owner.kind, "Pod");
        assert_eq!(pod_owner.api_version, "v1");

        // Non-Pod kind requires explicit FOUNDRY_OWNER_API_VERSION.
        assert!(
            parse_owner_reference_values(
                Some("uid-123".to_string()),
                Some("parent-deploy".to_string()),
                Some("Deployment".to_string()),
                None,
            )
            .is_err(),
            "Deployment owner without FOUNDRY_OWNER_API_VERSION must be rejected"
        );
        let deploy_owner = parse_owner_reference_values(
            Some("uid-123".to_string()),
            Some("parent-deploy".to_string()),
            Some("Deployment".to_string()),
            Some("apps/v1".to_string()),
        )
        .expect("explicit api_version valid")
        .expect("some");
        assert_eq!(deploy_owner.kind, "Deployment");
        assert_eq!(deploy_owner.api_version, "apps/v1");
    }
}

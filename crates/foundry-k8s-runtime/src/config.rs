//! Configuration for the Kubernetes Pod runtime backend and T3 provider shim.

use std::collections::BTreeMap;
use std::env;

use foundry_session::{SessionError, ValidationError};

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
    /// Container workspace mount path (default `/workspace`).
    pub workspace_mount_path: String,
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
    /// Default session timeout in seconds for T3 shim sessions (default `1800`).
    pub default_timeout_secs: u32,
    /// Optional local CLI directory for fast `--version` / lightweight probes.
    pub local_bin_dir: Option<String>,
    /// Whether lightweight non-session probes may run locally when `local_bin_dir` has the binary.
    pub allow_local_probes: bool,
    /// Extra environment variable names allowed to pass through to agent Pods.
    pub forward_env_allowlist: Vec<String>,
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
            workspace_mount_path: "/workspace".to_string(),
            toolset_images: Vec::new(),
            run_as_user: 1000,
            run_as_group: 1000,
            pod_start_timeout_secs: 60,
            termination_grace_period_secs: 15,
            default_cpu_millicores: 2000,
            default_memory_mib: 2048,
            default_disk_mib: 4096,
            default_timeout_secs: 1800,
            local_bin_dir: None,
            allow_local_probes: false,
            forward_env_allowlist: Vec::new(),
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

        if let Ok(mp) = env::var("FOUNDRY_WORKSPACE_MOUNT_PATH")
            && !mp.trim().is_empty()
        {
            cfg.workspace_mount_path = mp.trim().to_string();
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
        if let Ok(dir) = env::var("FOUNDRY_LOCAL_BIN_DIR")
            && !dir.trim().is_empty()
        {
            cfg.local_bin_dir = Some(dir.trim().to_string());
        }
        if let Ok(flag) = env::var("FOUNDRY_ALLOW_LOCAL_PROBES") {
            cfg.allow_local_probes = matches!(
                flag.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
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
        if self.termination_grace_period_secs <= 0 || self.termination_grace_period_secs > 300 {
            violations.push("terminationGracePeriodSecs must be in 1..=300".to_string());
        }
        if !violations.is_empty() {
            return Err(SessionError::Invalid(ValidationError { violations }));
        }
        Ok(())
    }
}

pub(crate) fn is_dns1123_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

pub(crate) fn is_dns1123_subdomain(value: &str) -> bool {
    !value.is_empty() && value.len() <= 253 && value.split('.').all(is_dns1123_label)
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
        .map_err(|_| invalid_cfg(&format!("{name} must be an integer")))?;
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
        let cfg = K8sRuntimeConfig::default();
        assert!(cfg.validate().is_ok());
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
}

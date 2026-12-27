//! Canonical `agent-foundry.session-launch.v1` types, strict deserializers,
//! validators, host-agnostic [`RuntimeBackend`] trait, and deterministic
//! in-memory [`DryRunBackend`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path};
use std::sync::Mutex;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical schema version identifier for session-launch v1.
pub const SCHEMA_VERSION: &str = "agent-foundry.session-launch.v1";

/// Maximum validation errors collected before truncating.
const MAX_VIOLATIONS: usize = 64;

/// Maximum allowed CPU millicores (1,000 vCPUs).
pub const MAX_CPU_MILLICORES: u64 = 1_000_000;
/// Maximum allowed wall-clock timeout in seconds (7 days).
pub const MAX_TIMEOUT_SECONDS: u64 = 604_800;
/// Maximum allowed process count limit.
pub const MAX_PROCESSES: u64 = 1_000_000;
/// Maximum allowed annotations entries.
pub const MAX_ANNOTATIONS: usize = 64;
/// Maximum allowed toolset layers.
pub const MAX_TOOLSET_LAYERS: usize = 64;
/// Maximum allowed pinned skills.
pub const MAX_PINNED_SKILLS: usize = 128;
/// Maximum allowed named secret references.
pub const MAX_SECRET_REFS: usize = 64;
/// Maximum allowed stop-hook continuation attempts.
pub const MAX_STOP_HOOK_ATTEMPTS: u32 = 10;

/// Canonical session lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionLifecycleState {
    Pending,
    Provisioning,
    Running,
    Draining,
    Completed,
    Failed,
    Cancelled,
}

impl SessionLifecycleState {
    /// Returns the canonical wire string for this lifecycle state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Provisioning => "provisioning",
            Self::Running => "running",
            Self::Draining => "draining",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Returns `true` when this state is terminal.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

impl fmt::Display for SessionLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SessionLifecycleState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LifecycleVisitor;

        impl Visitor<'_> for LifecycleVisitor {
            type Value = SessionLifecycleState;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a SessionLifecycleState string (pending|provisioning|running|draining|completed|failed|cancelled)",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "pending" => Ok(SessionLifecycleState::Pending),
                    "provisioning" => Ok(SessionLifecycleState::Provisioning),
                    "running" => Ok(SessionLifecycleState::Running),
                    "draining" => Ok(SessionLifecycleState::Draining),
                    "completed" => Ok(SessionLifecycleState::Completed),
                    "failed" => Ok(SessionLifecycleState::Failed),
                    "cancelled" => Ok(SessionLifecycleState::Cancelled),
                    _ => Err(E::custom(
                        "invalid SessionLifecycleState (expected pending|provisioning|running|draining|completed|failed|cancelled)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(LifecycleVisitor)
    }
}

/// Returns `true` if transitioning from `from` to `to` is allowed by the v1 spec.
pub const fn is_transition_allowed(
    from: Option<SessionLifecycleState>,
    to: SessionLifecycleState,
) -> bool {
    matches!(
        (from, to),
        (None, SessionLifecycleState::Pending)
            | (
                Some(SessionLifecycleState::Pending),
                SessionLifecycleState::Provisioning
                    | SessionLifecycleState::Failed
                    | SessionLifecycleState::Cancelled,
            )
            | (
                Some(SessionLifecycleState::Provisioning),
                SessionLifecycleState::Running
                    | SessionLifecycleState::Failed
                    | SessionLifecycleState::Cancelled,
            )
            | (
                Some(SessionLifecycleState::Running),
                SessionLifecycleState::Draining
                    | SessionLifecycleState::Completed
                    | SessionLifecycleState::Failed
                    | SessionLifecycleState::Cancelled,
            )
            | (
                Some(SessionLifecycleState::Draining),
                SessionLifecycleState::Completed
                    | SessionLifecycleState::Failed
                    | SessionLifecycleState::Cancelled,
            )
    )
}

/// Supported host-agnostic runtime backend kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeBackendKind {
    KubernetesPod,
    Container,
    HostProcess,
    SandboxVm,
    Custom,
}

impl RuntimeBackendKind {
    /// Returns the canonical wire string for this backend kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KubernetesPod => "kubernetes_pod",
            Self::Container => "container",
            Self::HostProcess => "host_process",
            Self::SandboxVm => "sandbox_vm",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for RuntimeBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RuntimeBackendKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BackendKindVisitor;

        impl Visitor<'_> for BackendKindVisitor {
            type Value = RuntimeBackendKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a RuntimeBackendKind string (kubernetes_pod|container|host_process|sandbox_vm|custom)",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "kubernetes_pod" => Ok(RuntimeBackendKind::KubernetesPod),
                    "container" => Ok(RuntimeBackendKind::Container),
                    "host_process" => Ok(RuntimeBackendKind::HostProcess),
                    "sandbox_vm" => Ok(RuntimeBackendKind::SandboxVm),
                    "custom" => Ok(RuntimeBackendKind::Custom),
                    _ => Err(E::custom(
                        "invalid RuntimeBackendKind (expected kubernetes_pod|container|host_process|sandbox_vm|custom)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(BackendKindVisitor)
    }
}

/// Wrapper around `BTreeMap<String, String>` whose `Deserialize` rejects duplicate keys.
struct StrictStringMap(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for StrictStringMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictMapVisitor;

        impl<'de> Visitor<'de> for StrictMapVisitor {
            type Value = StrictStringMap;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object with unique string keys and string values")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, String>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom("duplicate key in annotations"));
                    }
                    out.insert(k, v);
                }
                Ok(StrictStringMap(out))
            }
        }

        deserializer.deserialize_map(StrictMapVisitor)
    }
}

/// Opaque, host-agnostic target specification for a runtime backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeBackendTargetV1 {
    pub kind: RuntimeBackendKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_rel_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

impl<'de> Deserialize<'de> for RuntimeBackendTargetV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TargetVisitor;

        impl<'de> Visitor<'de> for TargetVisitor {
            type Value = RuntimeBackendTargetV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a RuntimeBackendTargetV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut kind = None;
                let mut target_ref = None;
                let mut image_ref = None;
                let mut workspace_rel_path = None;
                let mut annotations = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "targetRef" => {
                            if target_ref.is_some() {
                                return Err(de::Error::duplicate_field("targetRef"));
                            }
                            target_ref = Some(map.next_value::<String>()?);
                        }
                        "imageRef" => {
                            if image_ref.is_some() {
                                return Err(de::Error::duplicate_field("imageRef"));
                            }
                            image_ref = Some(map.next_value::<String>()?);
                        }
                        "workspaceRelPath" => {
                            if workspace_rel_path.is_some() {
                                return Err(de::Error::duplicate_field("workspaceRelPath"));
                            }
                            workspace_rel_path = Some(map.next_value::<String>()?);
                        }
                        "annotations" => {
                            if annotations.is_some() {
                                return Err(de::Error::duplicate_field("annotations"));
                            }
                            let parsed: StrictStringMap = map.next_value()?;
                            annotations = Some(parsed.0);
                        }
                        _ => {
                            return Err(de::Error::custom(
                                "unexpected field in RuntimeBackendTargetV1",
                            ));
                        }
                    }
                }

                Ok(RuntimeBackendTargetV1 {
                    kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
                    target_ref,
                    image_ref,
                    workspace_rel_path,
                    annotations,
                })
            }
        }

        deserializer.deserialize_map(TargetVisitor)
    }
}

/// Resource ceilings and timeout budget (`agent-resource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceBudgetV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_millicores_request: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_millicores_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes_request: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_bytes_request: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_bytes_limit: Option<u64>,
    pub timeout_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
}

impl<'de> Deserialize<'de> for ResourceBudgetV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BudgetVisitor;

        impl<'de> Visitor<'de> for BudgetVisitor {
            type Value = ResourceBudgetV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ResourceBudgetV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut cpu_millicores_request = None;
                let mut cpu_millicores_limit = None;
                let mut memory_bytes_request = None;
                let mut memory_bytes_limit = None;
                let mut disk_bytes_request = None;
                let mut disk_bytes_limit = None;
                let mut timeout_seconds = None;
                let mut max_processes = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "cpuMillicoresRequest" => {
                            if cpu_millicores_request.is_some() {
                                return Err(de::Error::duplicate_field("cpuMillicoresRequest"));
                            }
                            cpu_millicores_request = Some(map.next_value::<u64>()?);
                        }
                        "cpuMillicoresLimit" => {
                            if cpu_millicores_limit.is_some() {
                                return Err(de::Error::duplicate_field("cpuMillicoresLimit"));
                            }
                            cpu_millicores_limit = Some(map.next_value::<u64>()?);
                        }
                        "memoryBytesRequest" => {
                            if memory_bytes_request.is_some() {
                                return Err(de::Error::duplicate_field("memoryBytesRequest"));
                            }
                            memory_bytes_request = Some(map.next_value::<u64>()?);
                        }
                        "memoryBytesLimit" => {
                            if memory_bytes_limit.is_some() {
                                return Err(de::Error::duplicate_field("memoryBytesLimit"));
                            }
                            memory_bytes_limit = Some(map.next_value::<u64>()?);
                        }
                        "diskBytesRequest" => {
                            if disk_bytes_request.is_some() {
                                return Err(de::Error::duplicate_field("diskBytesRequest"));
                            }
                            disk_bytes_request = Some(map.next_value::<u64>()?);
                        }
                        "diskBytesLimit" => {
                            if disk_bytes_limit.is_some() {
                                return Err(de::Error::duplicate_field("diskBytesLimit"));
                            }
                            disk_bytes_limit = Some(map.next_value::<u64>()?);
                        }
                        "timeoutSeconds" => {
                            if timeout_seconds.is_some() {
                                return Err(de::Error::duplicate_field("timeoutSeconds"));
                            }
                            timeout_seconds = Some(map.next_value::<u64>()?);
                        }
                        "maxProcesses" => {
                            if max_processes.is_some() {
                                return Err(de::Error::duplicate_field("maxProcesses"));
                            }
                            max_processes = Some(map.next_value::<u64>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in ResourceBudgetV1"));
                        }
                    }
                }

                Ok(ResourceBudgetV1 {
                    cpu_millicores_request,
                    cpu_millicores_limit,
                    memory_bytes_request,
                    memory_bytes_limit,
                    disk_bytes_request,
                    disk_bytes_limit,
                    timeout_seconds: timeout_seconds
                        .ok_or_else(|| de::Error::missing_field("timeoutSeconds"))?,
                    max_processes,
                })
            }
        }

        deserializer.deserialize_map(BudgetVisitor)
    }
}

/// Gateway routing configuration (`agent-gateway`). Never holds inline secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayConfigV1 {
    pub provider: String,
    pub model: String,
    pub auth_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_ref: Option<String>,
}

impl<'de> Deserialize<'de> for GatewayConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GatewayVisitor;

        impl<'de> Visitor<'de> for GatewayVisitor {
            type Value = GatewayConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GatewayConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut provider = None;
                let mut model = None;
                let mut auth_ref = None;
                let mut endpoint_ref = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "provider" => {
                            if provider.is_some() {
                                return Err(de::Error::duplicate_field("provider"));
                            }
                            provider = Some(map.next_value::<String>()?);
                        }
                        "model" => {
                            if model.is_some() {
                                return Err(de::Error::duplicate_field("model"));
                            }
                            model = Some(map.next_value::<String>()?);
                        }
                        "authRef" => {
                            if auth_ref.is_some() {
                                return Err(de::Error::duplicate_field("authRef"));
                            }
                            auth_ref = Some(map.next_value::<String>()?);
                        }
                        "endpointRef" => {
                            if endpoint_ref.is_some() {
                                return Err(de::Error::duplicate_field("endpointRef"));
                            }
                            endpoint_ref = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in GatewayConfigV1"));
                        }
                    }
                }

                Ok(GatewayConfigV1 {
                    provider: provider.ok_or_else(|| de::Error::missing_field("provider"))?,
                    model: model.ok_or_else(|| de::Error::missing_field("model"))?,
                    auth_ref: auth_ref.ok_or_else(|| de::Error::missing_field("authRef"))?,
                    endpoint_ref,
                })
            }
        }

        deserializer.deserialize_map(GatewayVisitor)
    }
}

/// Toolset mountspec and layer configuration (`agent-toolset`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsetConfigV1 {
    pub mount_spec_ref: String,
    pub layers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_rel_path: Option<String>,
}

impl<'de> Deserialize<'de> for ToolsetConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ToolsetVisitor;

        impl<'de> Visitor<'de> for ToolsetVisitor {
            type Value = ToolsetConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ToolsetConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut mount_spec_ref = None;
                let mut layers = None;
                let mut manifest_rel_path = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "mountSpecRef" => {
                            if mount_spec_ref.is_some() {
                                return Err(de::Error::duplicate_field("mountSpecRef"));
                            }
                            mount_spec_ref = Some(map.next_value::<String>()?);
                        }
                        "layers" => {
                            if layers.is_some() {
                                return Err(de::Error::duplicate_field("layers"));
                            }
                            layers = Some(map.next_value::<Vec<String>>()?);
                        }
                        "manifestRelPath" => {
                            if manifest_rel_path.is_some() {
                                return Err(de::Error::duplicate_field("manifestRelPath"));
                            }
                            manifest_rel_path = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in ToolsetConfigV1"));
                        }
                    }
                }

                Ok(ToolsetConfigV1 {
                    mount_spec_ref: mount_spec_ref
                        .ok_or_else(|| de::Error::missing_field("mountSpecRef"))?,
                    layers: layers.ok_or_else(|| de::Error::missing_field("layers"))?,
                    manifest_rel_path,
                })
            }
        }

        deserializer.deserialize_map(ToolsetVisitor)
    }
}

/// Guard policy configuration (`agent-guard`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardConfigV1 {
    pub profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_config_rel_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforce: Option<bool>,
}

impl<'de> Deserialize<'de> for GuardConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GuardVisitor;

        impl<'de> Visitor<'de> for GuardVisitor {
            type Value = GuardConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GuardConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut profile = None;
                let mut hook_config_rel_path = None;
                let mut enforce = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "profile" => {
                            if profile.is_some() {
                                return Err(de::Error::duplicate_field("profile"));
                            }
                            profile = Some(map.next_value::<String>()?);
                        }
                        "hookConfigRelPath" => {
                            if hook_config_rel_path.is_some() {
                                return Err(de::Error::duplicate_field("hookConfigRelPath"));
                            }
                            hook_config_rel_path = Some(map.next_value::<String>()?);
                        }
                        "enforce" => {
                            if enforce.is_some() {
                                return Err(de::Error::duplicate_field("enforce"));
                            }
                            enforce = Some(map.next_value::<bool>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in GuardConfigV1"));
                        }
                    }
                }

                Ok(GuardConfigV1 {
                    profile: profile.ok_or_else(|| de::Error::missing_field("profile"))?,
                    hook_config_rel_path,
                    enforce,
                })
            }
        }

        deserializer.deserialize_map(GuardVisitor)
    }
}

/// Context compaction configuration (`agent-compaction`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionConfigV1 {
    pub context_budget_tokens: u64,
    pub threshold_ratio: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
}

impl<'de> Deserialize<'de> for CompactionConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CompactionVisitor;

        impl<'de> Visitor<'de> for CompactionVisitor {
            type Value = CompactionConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a CompactionConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut context_budget_tokens = None;
                let mut threshold_ratio = None;
                let mut strategy = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "contextBudgetTokens" => {
                            if context_budget_tokens.is_some() {
                                return Err(de::Error::duplicate_field("contextBudgetTokens"));
                            }
                            context_budget_tokens = Some(map.next_value::<u64>()?);
                        }
                        "thresholdRatio" => {
                            if threshold_ratio.is_some() {
                                return Err(de::Error::duplicate_field("thresholdRatio"));
                            }
                            let val = map.next_value::<f64>()?;
                            if !val.is_finite() {
                                return Err(de::Error::custom(
                                    "thresholdRatio must be a finite number",
                                ));
                            }
                            threshold_ratio = Some(val);
                        }
                        "strategy" => {
                            if strategy.is_some() {
                                return Err(de::Error::duplicate_field("strategy"));
                            }
                            strategy = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom(
                                "unexpected field in CompactionConfigV1",
                            ));
                        }
                    }
                }

                Ok(CompactionConfigV1 {
                    context_budget_tokens: context_budget_tokens
                        .ok_or_else(|| de::Error::missing_field("contextBudgetTokens"))?,
                    threshold_ratio: threshold_ratio
                        .ok_or_else(|| de::Error::missing_field("thresholdRatio"))?,
                    strategy,
                })
            }
        }

        deserializer.deserialize_map(CompactionVisitor)
    }
}

/// Turn-end stop-hook gate configuration (`stop-hook-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StopHookConfigV1 {
    pub enabled: bool,
    pub max_attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavour: Option<String>,
}

impl<'de> Deserialize<'de> for StopHookConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StopHookVisitor;

        impl<'de> Visitor<'de> for StopHookVisitor {
            type Value = StopHookConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a StopHookConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut enabled = None;
                let mut max_attempts = None;
                let mut policy_profile = None;
                let mut flavour = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "enabled" => {
                            if enabled.is_some() {
                                return Err(de::Error::duplicate_field("enabled"));
                            }
                            enabled = Some(map.next_value::<bool>()?);
                        }
                        "maxAttempts" => {
                            if max_attempts.is_some() {
                                return Err(de::Error::duplicate_field("maxAttempts"));
                            }
                            max_attempts = Some(map.next_value::<u32>()?);
                        }
                        "policyProfile" => {
                            if policy_profile.is_some() {
                                return Err(de::Error::duplicate_field("policyProfile"));
                            }
                            policy_profile = Some(map.next_value::<String>()?);
                        }
                        "flavour" => {
                            if flavour.is_some() {
                                return Err(de::Error::duplicate_field("flavour"));
                            }
                            flavour = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in StopHookConfigV1"));
                        }
                    }
                }

                Ok(StopHookConfigV1 {
                    enabled: enabled.ok_or_else(|| de::Error::missing_field("enabled"))?,
                    max_attempts: max_attempts
                        .ok_or_else(|| de::Error::missing_field("maxAttempts"))?,
                    policy_profile,
                    flavour,
                })
            }
        }

        deserializer.deserialize_map(StopHookVisitor)
    }
}

/// Message delivery channel configuration (`message-delivery-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryConfigV1 {
    pub channel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steering_enabled: Option<bool>,
}

impl<'de> Deserialize<'de> for DeliveryConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DeliveryVisitor;

        impl<'de> Visitor<'de> for DeliveryVisitor {
            type Value = DeliveryConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DeliveryConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut channel = None;
                let mut queue_enabled = None;
                let mut steering_enabled = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "channel" => {
                            if channel.is_some() {
                                return Err(de::Error::duplicate_field("channel"));
                            }
                            channel = Some(map.next_value::<String>()?);
                        }
                        "queueEnabled" => {
                            if queue_enabled.is_some() {
                                return Err(de::Error::duplicate_field("queueEnabled"));
                            }
                            queue_enabled = Some(map.next_value::<bool>()?);
                        }
                        "steeringEnabled" => {
                            if steering_enabled.is_some() {
                                return Err(de::Error::duplicate_field("steeringEnabled"));
                            }
                            steering_enabled = Some(map.next_value::<bool>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in DeliveryConfigV1"));
                        }
                    }
                }

                Ok(DeliveryConfigV1 {
                    channel: channel.ok_or_else(|| de::Error::missing_field("channel"))?,
                    queue_enabled,
                    steering_enabled,
                })
            }
        }

        deserializer.deserialize_map(DeliveryVisitor)
    }
}

/// Dotfile/overlay profile configuration (`agent-dots-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DotsConfigV1 {
    pub profile_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_rel_path: Option<String>,
}

impl<'de> Deserialize<'de> for DotsConfigV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DotsVisitor;

        impl<'de> Visitor<'de> for DotsVisitor {
            type Value = DotsConfigV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a DotsConfigV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut profile_ref = None;
                let mut overlay_rel_path = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "profileRef" => {
                            if profile_ref.is_some() {
                                return Err(de::Error::duplicate_field("profileRef"));
                            }
                            profile_ref = Some(map.next_value::<String>()?);
                        }
                        "overlayRelPath" => {
                            if overlay_rel_path.is_some() {
                                return Err(de::Error::duplicate_field("overlayRelPath"));
                            }
                            overlay_rel_path = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in DotsConfigV1"));
                        }
                    }
                }

                Ok(DotsConfigV1 {
                    profile_ref: profile_ref
                        .ok_or_else(|| de::Error::missing_field("profileRef"))?,
                    overlay_rel_path,
                })
            }
        }

        deserializer.deserialize_map(DotsVisitor)
    }
}

/// Named binding pointing to an external secret reference (`secret://<store>/<key>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NamedSecretRefV1 {
    pub name: String,
    #[serde(rename = "ref")]
    pub secret_ref: String,
}

impl<'de> Deserialize<'de> for NamedSecretRefV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretRefVisitor;

        impl<'de> Visitor<'de> for SecretRefVisitor {
            type Value = NamedSecretRefV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a NamedSecretRefV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut name = None;
                let mut secret_ref = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value::<String>()?);
                        }
                        "ref" => {
                            if secret_ref.is_some() {
                                return Err(de::Error::duplicate_field("ref"));
                            }
                            secret_ref = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in NamedSecretRefV1"));
                        }
                    }
                }

                Ok(NamedSecretRefV1 {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    secret_ref: secret_ref.ok_or_else(|| de::Error::missing_field("ref"))?,
                })
            }
        }

        deserializer.deserialize_map(SecretRefVisitor)
    }
}

/// Canonical v1 session launch specification (`agent-foundry.session-launch.v1`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLaunchSpecV1 {
    pub schema_version: String,
    pub session_id: String,
    pub thread_id: String,
    pub run_id: String,
    pub role: String,
    pub delegated: bool,
    pub backend: RuntimeBackendTargetV1,
    pub resources: ResourceBudgetV1,
    pub gateway: GatewayConfigV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toolset: Option<ToolsetConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_hook: Option<StopHookConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliveryConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dots: Option<DotsConfigV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_skills: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_refs: Option<Vec<NamedSecretRefV1>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl<'de> Deserialize<'de> for SessionLaunchSpecV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SpecVisitor;

        impl<'de> Visitor<'de> for SpecVisitor {
            type Value = SessionLaunchSpecV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SessionLaunchSpecV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version = None;
                let mut session_id = None;
                let mut thread_id = None;
                let mut run_id = None;
                let mut role = None;
                let mut delegated = None;
                let mut backend = None;
                let mut resources = None;
                let mut gateway = None;
                let mut toolset = None;
                let mut guard = None;
                let mut compaction = None;
                let mut stop_hook = None;
                let mut delivery = None;
                let mut dots = None;
                let mut pinned_skills = None;
                let mut secret_refs = None;
                let mut created_at = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "sessionId" => {
                            if session_id.is_some() {
                                return Err(de::Error::duplicate_field("sessionId"));
                            }
                            session_id = Some(map.next_value()?);
                        }
                        "threadId" => {
                            if thread_id.is_some() {
                                return Err(de::Error::duplicate_field("threadId"));
                            }
                            thread_id = Some(map.next_value()?);
                        }
                        "runId" => {
                            if run_id.is_some() {
                                return Err(de::Error::duplicate_field("runId"));
                            }
                            run_id = Some(map.next_value()?);
                        }
                        "role" => {
                            if role.is_some() {
                                return Err(de::Error::duplicate_field("role"));
                            }
                            role = Some(map.next_value()?);
                        }
                        "delegated" => {
                            if delegated.is_some() {
                                return Err(de::Error::duplicate_field("delegated"));
                            }
                            delegated = Some(map.next_value()?);
                        }
                        "backend" => {
                            if backend.is_some() {
                                return Err(de::Error::duplicate_field("backend"));
                            }
                            backend = Some(map.next_value()?);
                        }
                        "resources" => {
                            if resources.is_some() {
                                return Err(de::Error::duplicate_field("resources"));
                            }
                            resources = Some(map.next_value()?);
                        }
                        "gateway" => {
                            if gateway.is_some() {
                                return Err(de::Error::duplicate_field("gateway"));
                            }
                            gateway = Some(map.next_value()?);
                        }
                        "toolset" => {
                            if toolset.is_some() {
                                return Err(de::Error::duplicate_field("toolset"));
                            }
                            toolset = Some(map.next_value()?);
                        }
                        "guard" => {
                            if guard.is_some() {
                                return Err(de::Error::duplicate_field("guard"));
                            }
                            guard = Some(map.next_value()?);
                        }
                        "compaction" => {
                            if compaction.is_some() {
                                return Err(de::Error::duplicate_field("compaction"));
                            }
                            compaction = Some(map.next_value()?);
                        }
                        "stopHook" => {
                            if stop_hook.is_some() {
                                return Err(de::Error::duplicate_field("stopHook"));
                            }
                            stop_hook = Some(map.next_value()?);
                        }
                        "delivery" => {
                            if delivery.is_some() {
                                return Err(de::Error::duplicate_field("delivery"));
                            }
                            delivery = Some(map.next_value()?);
                        }
                        "dots" => {
                            if dots.is_some() {
                                return Err(de::Error::duplicate_field("dots"));
                            }
                            dots = Some(map.next_value()?);
                        }
                        "pinnedSkills" => {
                            if pinned_skills.is_some() {
                                return Err(de::Error::duplicate_field("pinnedSkills"));
                            }
                            pinned_skills = Some(map.next_value()?);
                        }
                        "secretRefs" => {
                            if secret_refs.is_some() {
                                return Err(de::Error::duplicate_field("secretRefs"));
                            }
                            secret_refs = Some(map.next_value()?);
                        }
                        "createdAt" => {
                            if created_at.is_some() {
                                return Err(de::Error::duplicate_field("createdAt"));
                            }
                            created_at = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom(
                                "unexpected field in SessionLaunchSpecV1",
                            ));
                        }
                    }
                }

                Ok(SessionLaunchSpecV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    session_id: session_id.ok_or_else(|| de::Error::missing_field("sessionId"))?,
                    thread_id: thread_id.ok_or_else(|| de::Error::missing_field("threadId"))?,
                    run_id: run_id.ok_or_else(|| de::Error::missing_field("runId"))?,
                    role: role.ok_or_else(|| de::Error::missing_field("role"))?,
                    delegated: delegated.ok_or_else(|| de::Error::missing_field("delegated"))?,
                    backend: backend.ok_or_else(|| de::Error::missing_field("backend"))?,
                    resources: resources.ok_or_else(|| de::Error::missing_field("resources"))?,
                    gateway: gateway.ok_or_else(|| de::Error::missing_field("gateway"))?,
                    toolset,
                    guard,
                    compaction,
                    stop_hook,
                    delivery,
                    dots,
                    pinned_skills,
                    secret_refs,
                    created_at,
                })
            }
        }

        deserializer.deserialize_map(SpecVisitor)
    }
}

/// Canonical v1 session status snapshot (`agent-foundry.session-launch.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatusV1 {
    pub schema_version: String,
    pub session_id: String,
    pub thread_id: String,
    pub run_id: String,
    pub state: SessionLifecycleState,
    pub backend_kind: RuntimeBackendKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    pub updated_at: String,
}

impl<'de> Deserialize<'de> for SessionStatusV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StatusVisitor;

        impl<'de> Visitor<'de> for StatusVisitor {
            type Value = SessionStatusV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SessionStatusV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version = None;
                let mut session_id = None;
                let mut thread_id = None;
                let mut run_id = None;
                let mut state = None;
                let mut backend_kind = None;
                let mut backend_handle = None;
                let mut exit_code = None;
                let mut failure_reason = None;
                let mut updated_at = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "sessionId" => {
                            if session_id.is_some() {
                                return Err(de::Error::duplicate_field("sessionId"));
                            }
                            session_id = Some(map.next_value()?);
                        }
                        "threadId" => {
                            if thread_id.is_some() {
                                return Err(de::Error::duplicate_field("threadId"));
                            }
                            thread_id = Some(map.next_value()?);
                        }
                        "runId" => {
                            if run_id.is_some() {
                                return Err(de::Error::duplicate_field("runId"));
                            }
                            run_id = Some(map.next_value()?);
                        }
                        "state" => {
                            if state.is_some() {
                                return Err(de::Error::duplicate_field("state"));
                            }
                            state = Some(map.next_value()?);
                        }
                        "backendKind" => {
                            if backend_kind.is_some() {
                                return Err(de::Error::duplicate_field("backendKind"));
                            }
                            backend_kind = Some(map.next_value()?);
                        }
                        "backendHandle" => {
                            if backend_handle.is_some() {
                                return Err(de::Error::duplicate_field("backendHandle"));
                            }
                            backend_handle = map.next_value::<Option<String>>()?;
                        }
                        "exitCode" => {
                            if exit_code.is_some() {
                                return Err(de::Error::duplicate_field("exitCode"));
                            }
                            exit_code = map.next_value::<Option<i32>>()?;
                        }
                        "failureReason" => {
                            if failure_reason.is_some() {
                                return Err(de::Error::duplicate_field("failureReason"));
                            }
                            failure_reason = map.next_value::<Option<String>>()?;
                        }
                        "updatedAt" => {
                            if updated_at.is_some() {
                                return Err(de::Error::duplicate_field("updatedAt"));
                            }
                            updated_at = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in SessionStatusV1"));
                        }
                    }
                }

                Ok(SessionStatusV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    session_id: session_id.ok_or_else(|| de::Error::missing_field("sessionId"))?,
                    thread_id: thread_id.ok_or_else(|| de::Error::missing_field("threadId"))?,
                    run_id: run_id.ok_or_else(|| de::Error::missing_field("runId"))?,
                    state: state.ok_or_else(|| de::Error::missing_field("state"))?,
                    backend_kind: backend_kind
                        .ok_or_else(|| de::Error::missing_field("backendKind"))?,
                    backend_handle,
                    exit_code,
                    failure_reason,
                    updated_at: updated_at.ok_or_else(|| de::Error::missing_field("updatedAt"))?,
                })
            }
        }

        deserializer.deserialize_map(StatusVisitor)
    }
}

/// Collection of contract violations returned by validators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("session launch validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
}

/// Errors produced by [`RuntimeBackend`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    #[error("backend kind mismatch: expected {expected}, got {actual}")]
    BackendMismatch {
        expected: RuntimeBackendKind,
        actual: RuntimeBackendKind,
    },
    #[error("session not found: {0}")]
    NotFound(String),
    #[error("session already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid lifecycle transition: {from} -> {to}")]
    InvalidTransition {
        from: SessionLifecycleState,
        to: SessionLifecycleState,
    },
    #[error("backend error: {0}")]
    Backend(String),
}

/// Deterministic launch plan emitted by [`RuntimeBackend::plan_launch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchPlanV1 {
    pub session_id: String,
    pub backend_kind: RuntimeBackendKind,
    pub summary: String,
    pub steps: Vec<String>,
}

/// Host-agnostic runtime backend interface.
pub trait RuntimeBackend {
    fn kind(&self) -> RuntimeBackendKind;
    fn validate_target(&self, target: &RuntimeBackendTargetV1) -> Result<(), SessionError>;
    fn plan_launch(&self, spec: &SessionLaunchSpecV1) -> Result<LaunchPlanV1, SessionError>;
    fn launch(&self, spec: &SessionLaunchSpecV1) -> Result<SessionStatusV1, SessionError>;
    fn status(&self, session_id: &str) -> Result<SessionStatusV1, SessionError>;
    fn terminate(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<SessionStatusV1, SessionError>;
}

/// Deterministic in-memory [`RuntimeBackend`] for testing and dry-run planning.
pub struct DryRunBackend {
    kind: RuntimeBackendKind,
    clock_timestamp: String,
    sessions: Mutex<BTreeMap<String, SessionStatusV1>>,
}

impl DryRunBackend {
    /// Creates a new in-memory dry-run backend for the given backend kind.
    pub fn new(kind: RuntimeBackendKind) -> Self {
        Self {
            kind,
            clock_timestamp: "2026-01-01T00:00:00Z".to_string(),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Sets the deterministic timestamp used for status snapshots.
    pub fn with_timestamp(mut self, timestamp: impl Into<String>) -> Self {
        self.clock_timestamp = timestamp.into();
        self
    }
}

impl RuntimeBackend for DryRunBackend {
    fn kind(&self) -> RuntimeBackendKind {
        self.kind
    }

    fn validate_target(&self, target: &RuntimeBackendTargetV1) -> Result<(), SessionError> {
        if target.kind != self.kind {
            return Err(SessionError::BackendMismatch {
                expected: self.kind,
                actual: target.kind,
            });
        }
        if let Some(ref rel) = target.workspace_rel_path
            && !is_safe_relative_path(rel)
        {
            return Err(SessionError::Invalid(ValidationError {
                violations: vec!["backend.workspaceRelPath must be a safe relative path".into()],
            }));
        }
        Ok(())
    }

    fn plan_launch(&self, spec: &SessionLaunchSpecV1) -> Result<LaunchPlanV1, SessionError> {
        validate_session_launch_spec(spec)?;
        self.validate_target(&spec.backend)?;

        let mut steps = vec![
            format!("validate-spec:{}", spec.session_id),
            format!(
                "allocate-resources:timeout={}s",
                spec.resources.timeout_seconds
            ),
            format!("bind-gateway-auth:{}", spec.gateway.provider),
        ];
        if spec.toolset.is_some() {
            steps.push("mount-toolset".to_string());
        }
        if spec.guard.is_some() {
            steps.push("attach-guard".to_string());
        }
        if spec.dots.is_some() {
            steps.push("apply-dots-overlay".to_string());
        }
        steps.push(format!("start-backend:{}", self.kind));

        Ok(LaunchPlanV1 {
            session_id: spec.session_id.clone(),
            backend_kind: self.kind,
            summary: format!("dry-run plan for {} on {}", spec.session_id, self.kind),
            steps,
        })
    }

    fn launch(&self, spec: &SessionLaunchSpecV1) -> Result<SessionStatusV1, SessionError> {
        let _plan = self.plan_launch(spec)?;
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SessionError::Backend("session store lock poisoned".into()))?;
        if guard.contains_key(&spec.session_id) {
            return Err(SessionError::AlreadyExists(spec.session_id.clone()));
        }
        let handle = bounded_backend_handle(self.kind, &spec.session_id);
        let status = SessionStatusV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: spec.session_id.clone(),
            thread_id: spec.thread_id.clone(),
            run_id: spec.run_id.clone(),
            state: SessionLifecycleState::Running,
            backend_kind: self.kind,
            backend_handle: Some(handle),
            exit_code: None,
            failure_reason: None,
            updated_at: self.clock_timestamp.clone(),
        };
        validate_session_status(&status)?;
        guard.insert(spec.session_id.clone(), status.clone());
        Ok(status)
    }

    fn status(&self, session_id: &str) -> Result<SessionStatusV1, SessionError> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| SessionError::Backend("session store lock poisoned".into()))?;
        guard
            .get(session_id)
            .cloned()
            .ok_or_else(|| SessionError::NotFound(session_id.to_string()))
    }

    fn terminate(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<SessionStatusV1, SessionError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SessionError::Backend("session store lock poisoned".into()))?;
        let current = guard
            .get_mut(session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.to_string()))?;
        if !is_transition_allowed(Some(current.state), SessionLifecycleState::Cancelled) {
            return Err(SessionError::InvalidTransition {
                from: current.state,
                to: SessionLifecycleState::Cancelled,
            });
        }
        let mut updated = current.clone();
        updated.state = SessionLifecycleState::Cancelled;
        updated.exit_code = Some(130);
        updated.failure_reason = reason.map(str::to_string);
        updated.updated_at = self.clock_timestamp.clone();
        validate_session_status(&updated)?;
        *current = updated.clone();
        Ok(updated)
    }
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

fn push_violation(v: &mut Vec<String>, msg: impl Into<String>) {
    if v.len() < MAX_VIOLATIONS {
        v.push(msg.into());
    }
}

fn check_non_empty_len(v: &mut Vec<String>, field: &str, value: &str, max_len: usize) {
    if !is_non_empty(value) || value.chars().count() > max_len {
        push_violation(
            v,
            format!("{field} must be a non-empty string <= {max_len} chars"),
        );
    }
}

/// Returns `true` when `rel` is a safe relative path with only normal components.
pub fn is_safe_relative_path(rel: &str) -> bool {
    if !is_non_empty(rel)
        || rel.chars().count() > 512
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return false;
    }
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let mut has_component = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => has_component = true,
            _ => return false,
        }
    }
    has_component
}

/// Returns `true` when `value` is a valid `secret://<store>/<key>` URI.
pub fn is_valid_secret_ref(value: &str) -> bool {
    if value.len() < 12 || value.chars().count() > 512 || value.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some(rest) = value.strip_prefix("secret://") else {
        return false;
    };
    let Some((store, key)) = rest.split_once('/') else {
        return false;
    };
    !store.is_empty() && !key.is_empty() && !store.contains('\0') && !key.contains('\0')
}

fn bounded_backend_handle(kind: RuntimeBackendKind, session_id: &str) -> String {
    const MAX_HANDLE_CHARS: usize = 256;
    let raw = format!("dry-run:{kind}:{session_id}");
    if raw.chars().count() <= MAX_HANDLE_CHARS {
        return raw;
    }
    // Deterministic 64-bit FNV-1a digest suffix keeps truncated handles unique and <= 256 chars.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in raw.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let suffix = format!("-{hash:016x}");
    let keep = MAX_HANDLE_CHARS - suffix.len();
    let mut out: String = raw.chars().take(keep).collect();
    out.push_str(&suffix);
    out
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_u32(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() || !slice.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
}

fn is_basic_rfc3339(value: &str) -> bool {
    // Full RFC 3339 check: YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_u32(&bytes[0..4]),
        parse_ascii_u32(&bytes[5..7]),
        parse_ascii_u32(&bytes[8..10]),
        parse_ascii_u32(&bytes[11..13]),
        parse_ascii_u32(&bytes[14..16]),
        parse_ascii_u32(&bytes[17..19]),
    ) else {
        return false;
    };
    if year == 0
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }
    let mut idx = 19;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return false;
        }
    }
    let tz = &bytes[idx..];
    if tz == b"Z" {
        return true;
    }
    if tz.len() != 6 || (tz[0] != b'+' && tz[0] != b'-') || tz[3] != b':' {
        return false;
    }
    let (Some(tz_hour), Some(tz_minute)) = (parse_ascii_u32(&tz[1..3]), parse_ascii_u32(&tz[4..6]))
    else {
        return false;
    };
    tz_hour <= 23 && tz_minute <= 59
}

/// Validates all structural, security, and cross-field invariants of a [`SessionLaunchSpecV1`].
pub fn validate_session_launch_spec(spec: &SessionLaunchSpecV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();

    if spec.schema_version != SCHEMA_VERSION {
        push_violation(
            &mut v,
            format!("schemaVersion must equal '{SCHEMA_VERSION}'"),
        );
    }
    check_non_empty_len(&mut v, "sessionId", &spec.session_id, 256);
    check_non_empty_len(&mut v, "threadId", &spec.thread_id, 256);
    check_non_empty_len(&mut v, "runId", &spec.run_id, 256);
    check_non_empty_len(&mut v, "role", &spec.role, 128);

    // backend
    if let Some(ref tr) = spec.backend.target_ref {
        check_non_empty_len(&mut v, "backend.targetRef", tr, 256);
    }
    if let Some(ref ir) = spec.backend.image_ref {
        check_non_empty_len(&mut v, "backend.imageRef", ir, 512);
    }
    if let Some(ref wp) = spec.backend.workspace_rel_path
        && !is_safe_relative_path(wp)
    {
        push_violation(
            &mut v,
            "backend.workspaceRelPath must be a safe relative path",
        );
    }
    if let Some(ref ann) = spec.backend.annotations {
        if ann.len() > MAX_ANNOTATIONS {
            push_violation(
                &mut v,
                format!("backend.annotations must have at most {MAX_ANNOTATIONS} entries"),
            );
        }
        for (k, val) in ann {
            check_non_empty_len(&mut v, "backend.annotations key", k, 128);
            if val.chars().count() > 512 || val.contains('\0') {
                push_violation(
                    &mut v,
                    "backend.annotations value must be <= 512 chars without NUL bytes",
                );
            }
        }
    }

    // resources
    let r = &spec.resources;
    if r.timeout_seconds == 0 || r.timeout_seconds > MAX_TIMEOUT_SECONDS {
        push_violation(
            &mut v,
            format!("resources.timeoutSeconds must be between 1 and {MAX_TIMEOUT_SECONDS}"),
        );
    }
    if let Some(req) = r.cpu_millicores_request
        && (req == 0 || req > MAX_CPU_MILLICORES)
    {
        push_violation(
            &mut v,
            format!("resources.cpuMillicoresRequest must be between 1 and {MAX_CPU_MILLICORES}"),
        );
    }
    if let Some(lim) = r.cpu_millicores_limit
        && (lim == 0 || lim > MAX_CPU_MILLICORES)
    {
        push_violation(
            &mut v,
            format!("resources.cpuMillicoresLimit must be between 1 and {MAX_CPU_MILLICORES}"),
        );
    }
    if let (Some(req), Some(lim)) = (r.cpu_millicores_request, r.cpu_millicores_limit)
        && lim < req
    {
        push_violation(
            &mut v,
            "resources.cpuMillicoresLimit must be >= cpuMillicoresRequest",
        );
    }
    if r.memory_bytes_request == Some(0) {
        push_violation(&mut v, "resources.memoryBytesRequest must be >= 1");
    }
    if r.memory_bytes_limit == Some(0) {
        push_violation(&mut v, "resources.memoryBytesLimit must be >= 1");
    }
    if let (Some(req), Some(lim)) = (r.memory_bytes_request, r.memory_bytes_limit)
        && lim < req
    {
        push_violation(
            &mut v,
            "resources.memoryBytesLimit must be >= memoryBytesRequest",
        );
    }
    if r.disk_bytes_request == Some(0) {
        push_violation(&mut v, "resources.diskBytesRequest must be >= 1");
    }
    if r.disk_bytes_limit == Some(0) {
        push_violation(&mut v, "resources.diskBytesLimit must be >= 1");
    }
    if let (Some(req), Some(lim)) = (r.disk_bytes_request, r.disk_bytes_limit)
        && lim < req
    {
        push_violation(
            &mut v,
            "resources.diskBytesLimit must be >= diskBytesRequest",
        );
    }
    if let Some(mp) = r.max_processes
        && (mp == 0 || mp > MAX_PROCESSES)
    {
        push_violation(
            &mut v,
            format!("resources.maxProcesses must be between 1 and {MAX_PROCESSES}"),
        );
    }

    // gateway
    check_non_empty_len(&mut v, "gateway.provider", &spec.gateway.provider, 128);
    check_non_empty_len(&mut v, "gateway.model", &spec.gateway.model, 256);
    if !is_valid_secret_ref(&spec.gateway.auth_ref) {
        push_violation(
            &mut v,
            "gateway.authRef must be a valid secret://<store>/<key> URI",
        );
    }
    if let Some(ref ep) = spec.gateway.endpoint_ref {
        check_non_empty_len(&mut v, "gateway.endpointRef", ep, 512);
    }

    // optional composed blocks
    if let Some(ref ts) = spec.toolset {
        check_non_empty_len(&mut v, "toolset.mountSpecRef", &ts.mount_spec_ref, 256);
        if ts.layers.len() > MAX_TOOLSET_LAYERS {
            push_violation(
                &mut v,
                format!("toolset.layers must have at most {MAX_TOOLSET_LAYERS} items"),
            );
        }
        for (idx, layer) in ts.layers.iter().enumerate() {
            check_non_empty_len(&mut v, &format!("toolset.layers[{idx}]"), layer, 128);
        }
        if let Some(ref mp) = ts.manifest_rel_path
            && !is_safe_relative_path(mp)
        {
            push_violation(
                &mut v,
                "toolset.manifestRelPath must be a safe relative path",
            );
        }
    }
    if let Some(ref g) = spec.guard {
        check_non_empty_len(&mut v, "guard.profile", &g.profile, 128);
        if let Some(ref hp) = g.hook_config_rel_path
            && !is_safe_relative_path(hp)
        {
            push_violation(
                &mut v,
                "guard.hookConfigRelPath must be a safe relative path",
            );
        }
    }
    if let Some(ref c) = spec.compaction {
        if c.context_budget_tokens == 0 {
            push_violation(&mut v, "compaction.contextBudgetTokens must be >= 1");
        }
        if !c.threshold_ratio.is_finite() || c.threshold_ratio <= 0.0 || c.threshold_ratio > 1.0 {
            push_violation(
                &mut v,
                "compaction.thresholdRatio must be a finite number in (0.0, 1.0]",
            );
        }
        if let Some(ref s) = c.strategy {
            check_non_empty_len(&mut v, "compaction.strategy", s, 128);
        }
    }
    if let Some(ref sh) = spec.stop_hook {
        if sh.max_attempts == 0 || sh.max_attempts > MAX_STOP_HOOK_ATTEMPTS {
            push_violation(
                &mut v,
                format!("stopHook.maxAttempts must be between 1 and {MAX_STOP_HOOK_ATTEMPTS}"),
            );
        }
        if let Some(ref pp) = sh.policy_profile {
            check_non_empty_len(&mut v, "stopHook.policyProfile", pp, 128);
        }
        if let Some(ref fl) = sh.flavour {
            check_non_empty_len(&mut v, "stopHook.flavour", fl, 64);
        }
    }
    if let Some(ref d) = spec.delivery {
        check_non_empty_len(&mut v, "delivery.channel", &d.channel, 128);
    }
    if let Some(ref dots) = spec.dots {
        check_non_empty_len(&mut v, "dots.profileRef", &dots.profile_ref, 256);
        if let Some(ref op) = dots.overlay_rel_path
            && !is_safe_relative_path(op)
        {
            push_violation(&mut v, "dots.overlayRelPath must be a safe relative path");
        }
    }
    if let Some(ref skills) = spec.pinned_skills {
        if skills.len() > MAX_PINNED_SKILLS {
            push_violation(
                &mut v,
                format!("pinnedSkills must have at most {MAX_PINNED_SKILLS} items"),
            );
        }
        for (idx, skill) in skills.iter().enumerate() {
            check_non_empty_len(&mut v, &format!("pinnedSkills[{idx}]"), skill, 128);
            if skill.contains(',') {
                push_violation(
                    &mut v,
                    format!("pinnedSkills[{idx}] must not contain commas"),
                );
            }
        }
    }
    if let Some(ref srefs) = spec.secret_refs {
        if srefs.len() > MAX_SECRET_REFS {
            push_violation(
                &mut v,
                format!("secretRefs must have at most {MAX_SECRET_REFS} items"),
            );
        }
        for (idx, sr) in srefs.iter().enumerate() {
            check_non_empty_len(&mut v, &format!("secretRefs[{idx}].name"), &sr.name, 128);
            if !is_valid_secret_ref(&sr.secret_ref) {
                push_violation(
                    &mut v,
                    format!("secretRefs[{idx}].ref must be a valid secret://<store>/<key> URI"),
                );
            }
        }
    }
    if let Some(ref ts) = spec.created_at
        && !is_basic_rfc3339(ts)
    {
        push_violation(
            &mut v,
            "createdAt must be a valid RFC 3339 date-time string",
        );
    }

    if v.is_empty() {
        Ok(())
    } else {
        Err(ValidationError { violations: v })
    }
}

/// Validates a [`SessionStatusV1`] snapshot.
pub fn validate_session_status(status: &SessionStatusV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if status.schema_version != SCHEMA_VERSION {
        push_violation(
            &mut v,
            format!("schemaVersion must equal '{SCHEMA_VERSION}'"),
        );
    }
    check_non_empty_len(&mut v, "sessionId", &status.session_id, 256);
    check_non_empty_len(&mut v, "threadId", &status.thread_id, 256);
    check_non_empty_len(&mut v, "runId", &status.run_id, 256);
    if let Some(ref handle) = status.backend_handle {
        check_non_empty_len(&mut v, "backendHandle", handle, 256);
    }
    if let Some(ref reason) = status.failure_reason {
        check_non_empty_len(&mut v, "failureReason", reason, 4096);
    }
    if !is_basic_rfc3339(&status.updated_at) {
        push_violation(
            &mut v,
            "updatedAt must be a valid RFC 3339 date-time string",
        );
    }
    if v.is_empty() {
        Ok(())
    } else {
        Err(ValidationError { violations: v })
    }
}

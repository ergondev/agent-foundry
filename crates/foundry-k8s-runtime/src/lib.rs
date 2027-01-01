//! Concrete `kubernetes_pod` [`foundry_session::RuntimeBackend`] and T3 Code
//! `binaryPath` provider shim for Agent Foundry.
//!
//! Security invariants enforced across every spawned Pod:
//! - Zero `hostPath` volumes.
//! - `automountServiceAccountToken: false` on agent Pods.
//! - Non-root execution (`runAsNonRoot: true`, `seccompProfile: RuntimeDefault`,
//!   `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`).
//! - Per-session Kubernetes `Secret` isolation for scrubbed `--mcp-config`
//!   headers and secret environment variables (never in Pod args or plaintext env).
//! - Deterministic `ResourceBudgetV1` CPU/memory/ephemeral-storage/timeout limits.

#![forbid(unsafe_code)]

pub mod backend;
pub mod config;
pub mod k8s_client;
pub mod pod_spec;
pub mod scrub;
pub mod shim;

pub use backend::KubernetesPodBackend;
pub use config::{
    K8sRuntimeConfig, MAX_ACTIVE_DEADLINE_SECONDS, MIN_ACTIVE_DEADLINE_SECONDS, PodOwnerReference,
};
pub use k8s_client::{ExecOutcome, K8sTransport, LiveK8sTransport, MockK8sTransport};
pub use pod_spec::{
    ProjectedSecretMount, SessionManifests, build_session_manifests, deterministic_pod_name,
    deterministic_secret_name,
};

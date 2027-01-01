//! Concrete [`foundry_session::RuntimeBackend`] implementation for `kubernetes_pod`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use foundry_session::{
    LaunchPlanV1, RuntimeBackend, RuntimeBackendKind, RuntimeBackendTargetV1, SCHEMA_VERSION,
    SessionError, SessionLaunchSpecV1, SessionLifecycleState, SessionStatusV1, ValidationError,
    validate_session_launch_spec, validate_session_status,
};

use crate::config::K8sRuntimeConfig;
use crate::k8s_client::{ExecOutcome, K8sTransport, PodStatusSnapshot};
use crate::pod_spec::{
    ExecInvocation, build_session_manifests, deterministic_pod_name, deterministic_secret_name,
};

#[derive(Debug, Clone)]
struct TrackedSession {
    thread_id: String,
    run_id: String,
    pod_name: String,
    secret_name: Option<String>,
}

/// Concrete Kubernetes Pod [`RuntimeBackend`] for Agent Foundry.
pub struct KubernetesPodBackend<T: K8sTransport> {
    config: K8sRuntimeConfig,
    transport: Arc<T>,
    sessions: Mutex<BTreeMap<String, TrackedSession>>,
}

impl<T: K8sTransport> KubernetesPodBackend<T> {
    pub fn new(config: K8sRuntimeConfig, transport: Arc<T>) -> Result<Self, SessionError> {
        config.validate()?;
        Ok(Self {
            config,
            transport,
            sessions: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn config(&self) -> &K8sRuntimeConfig {
        &self.config
    }

    /// Launches a Pod and optional per-session Secret asynchronously.
    pub async fn launch_async(
        &self,
        spec: &SessionLaunchSpecV1,
        invocation: &ExecInvocation,
    ) -> Result<SessionStatusV1, SessionError> {
        let manifests = build_session_manifests(spec, &self.config, invocation)?;

        if let Some(ref secret) = manifests.secret {
            self.transport
                .create_secret(&manifests.namespace, secret)
                .await?;
        }

        let created = match self
            .transport
            .create_pod(&manifests.namespace, &manifests.pod)
            .await
        {
            Ok(snap) => snap,
            Err(err) => {
                if let Some(ref sec_name) = manifests.secret_name {
                    let _ = self
                        .transport
                        .delete_secret(&manifests.namespace, sec_name)
                        .await;
                }
                return Err(err);
            }
        };

        if let (Some(sec_name), Some(pod_uid)) = (&manifests.secret_name, &created.uid) {
            let _ = self
                .transport
                .patch_secret_owner(&manifests.namespace, sec_name, &manifests.pod_name, pod_uid)
                .await;
        }

        {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SessionError::Backend("session registry lock poisoned".to_string()))?;
            guard.insert(
                spec.session_id.clone(),
                TrackedSession {
                    thread_id: spec.thread_id.clone(),
                    run_id: spec.run_id.clone(),
                    pod_name: manifests.pod_name.clone(),
                    secret_name: manifests.secret_name.clone(),
                },
            );
        }

        let status = snapshot_to_status(
            spec.session_id.clone(),
            spec.thread_id.clone(),
            spec.run_id.clone(),
            &manifests.pod_name,
            &created,
        )?;
        Ok(status)
    }

    /// Runs a full interactive session lifecycle:
    /// 1. Creates per-session Secret + isolated Pod (patching ownerReference).
    /// 2. Waits until the Pod reaches `Running` (or terminal state).
    /// 3. Attaches stdio via Kubernetes `v5.channel.k8s.io` WebSocket until completion.
    /// 4. Always cleans up the Pod and per-session Secret before returning the exit code.
    pub async fn run_interactive_session(
        &self,
        spec: &SessionLaunchSpecV1,
        invocation: &ExecInvocation,
    ) -> Result<ExecOutcome, SessionError> {
        let manifests = build_session_manifests(spec, &self.config, invocation)?;

        if let Some(ref secret) = manifests.secret {
            self.transport
                .create_secret(&manifests.namespace, secret)
                .await?;
        }

        let created = match self
            .transport
            .create_pod(&manifests.namespace, &manifests.pod)
            .await
        {
            Ok(snap) => snap,
            Err(err) => {
                if let Some(ref sec_name) = manifests.secret_name {
                    let _ = self
                        .transport
                        .delete_secret(&manifests.namespace, sec_name)
                        .await;
                }
                return Err(err);
            }
        };

        if let (Some(sec_name), Some(pod_uid)) = (&manifests.secret_name, &created.uid) {
            let _ = self
                .transport
                .patch_secret_owner(&manifests.namespace, sec_name, &manifests.pod_name, pod_uid)
                .await;
        }

        let outcome = self
            .wait_and_attach(&manifests.namespace, &manifests.pod_name, created)
            .await;

        // Always clean up Pod and Secret on exit (fail-safe zero-leak cleanup).
        let _ = self
            .transport
            .delete_pod(
                &manifests.namespace,
                &manifests.pod_name,
                self.config.termination_grace_period_secs,
            )
            .await;
        if let Some(ref sec_name) = manifests.secret_name {
            let _ = self
                .transport
                .delete_secret(&manifests.namespace, sec_name)
                .await;
        }

        outcome
    }

    async fn wait_and_attach(
        &self,
        namespace: &str,
        pod_name: &str,
        initial: PodStatusSnapshot,
    ) -> Result<ExecOutcome, SessionError> {
        let deadline = Instant::now() + Duration::from_secs(self.config.pod_start_timeout_secs);
        let mut snap = initial;

        loop {
            match snap.phase.as_str() {
                "Running" => break,
                "Succeeded" => {
                    return Ok(ExecOutcome {
                        exit_code: snap.container_exit_code.unwrap_or(0),
                        failure_reason: None,
                    });
                }
                "Failed" => {
                    return Ok(ExecOutcome {
                        exit_code: snap.container_exit_code.unwrap_or(1),
                        failure_reason: snap.reason,
                    });
                }
                _ => {
                    if let Some(ref r) = snap.reason
                        && matches!(
                            r.as_str(),
                            "ErrImagePull" | "ImagePullBackOff" | "CreateContainerConfigError"
                        )
                    {
                        return Err(SessionError::Backend(format!(
                            "agent pod {pod_name} failed to start: {r}"
                        )));
                    }
                    if Instant::now() >= deadline {
                        return Err(SessionError::Backend(format!(
                            "timed out after {}s waiting for agent pod {pod_name} to start (phase={})",
                            self.config.pod_start_timeout_secs, snap.phase
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    snap = self.transport.get_pod(namespace, pod_name).await?;
                }
            }
        }

        self.transport
            .attach_stdio(namespace, pod_name, "agent")
            .await
    }

    /// Queries live Pod status asynchronously.
    pub async fn status_async(&self, session_id: &str) -> Result<SessionStatusV1, SessionError> {
        let tracked = {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| SessionError::Backend("session registry lock poisoned".to_string()))?;
            guard.get(session_id).cloned()
        };

        let (thread_id, run_id, pod_name) = match tracked {
            Some(t) => (t.thread_id, t.run_id, t.pod_name),
            None => (
                "unknown".to_string(),
                "unknown".to_string(),
                deterministic_pod_name(session_id),
            ),
        };

        let snap = self
            .transport
            .get_pod(&self.config.namespace, &pod_name)
            .await?;
        snapshot_to_status(session_id.to_string(), thread_id, run_id, &pod_name, &snap)
    }

    /// Terminates a running Pod and removes its per-session Secret.
    pub async fn terminate_async(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<SessionStatusV1, SessionError> {
        let tracked = {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| SessionError::Backend("session registry lock poisoned".to_string()))?;
            guard.get(session_id).cloned()
        };

        let (thread_id, run_id, pod_name, secret_name) = match tracked {
            Some(t) => (t.thread_id, t.run_id, t.pod_name, t.secret_name),
            None => (
                "unknown".to_string(),
                "unknown".to_string(),
                deterministic_pod_name(session_id),
                Some(deterministic_secret_name(session_id)),
            ),
        };

        self.transport
            .delete_pod(
                &self.config.namespace,
                &pod_name,
                self.config.termination_grace_period_secs,
            )
            .await?;
        if let Some(sec_name) = secret_name {
            let _ = self
                .transport
                .delete_secret(&self.config.namespace, &sec_name)
                .await;
        }

        let status = SessionStatusV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: session_id.to_string(),
            thread_id,
            run_id,
            state: SessionLifecycleState::Cancelled,
            backend_kind: RuntimeBackendKind::KubernetesPod,
            backend_handle: Some(format!("kubernetes_pod:{pod_name}")),
            exit_code: None,
            failure_reason: reason.map(ToString::to_string),
            updated_at: "2027-01-01T00:00:00Z".to_string(),
        };
        validate_session_status(&status)?;
        Ok(status)
    }
}

impl<T: K8sTransport + 'static> RuntimeBackend for KubernetesPodBackend<T> {
    fn kind(&self) -> RuntimeBackendKind {
        RuntimeBackendKind::KubernetesPod
    }

    fn validate_target(&self, target: &RuntimeBackendTargetV1) -> Result<(), SessionError> {
        if target.kind != RuntimeBackendKind::KubernetesPod {
            return Err(SessionError::BackendMismatch {
                expected: RuntimeBackendKind::KubernetesPod,
                actual: target.kind,
            });
        }
        if target.image_ref.is_none() && self.config.default_agent_image.is_none() {
            return Err(SessionError::Invalid(ValidationError {
                violations: vec![
                    "kubernetes_pod target requires backend.imageRef or default_agent_image"
                        .to_string(),
                ],
            }));
        }
        Ok(())
    }

    fn plan_launch(&self, spec: &SessionLaunchSpecV1) -> Result<LaunchPlanV1, SessionError> {
        validate_session_launch_spec(spec)?;
        self.validate_target(&spec.backend)?;
        let pod_name = deterministic_pod_name(&spec.session_id);
        let mut steps = vec![
            format!("validate-spec:{}", spec.session_id),
            format!(
                "create-session-secret:{}",
                deterministic_secret_name(&spec.session_id)
            ),
            format!("create-k8s-pod:{}/{}", self.config.namespace, pod_name),
            format!("bind-gateway-auth:{}", spec.gateway.provider),
        ];
        if !self.config.toolset_images.is_empty() || spec.toolset.is_some() {
            steps.push("mount-readonly-toolset-oci-volumes".to_string());
        }
        steps.push("attach-stdio-v5-channel".to_string());
        Ok(LaunchPlanV1 {
            session_id: spec.session_id.clone(),
            backend_kind: RuntimeBackendKind::KubernetesPod,
            summary: format!(
                "kubernetes_pod plan for {} in namespace {}",
                spec.session_id, self.config.namespace
            ),
            steps,
        })
    }

    fn launch(&self, spec: &SessionLaunchSpecV1) -> Result<SessionStatusV1, SessionError> {
        let invocation = ExecInvocation {
            command: Vec::new(),
            args: Vec::new(),
            plain_env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            interactive_stdin: false,
        };
        block_on_future(self.launch_async(spec, &invocation))
    }

    fn status(&self, session_id: &str) -> Result<SessionStatusV1, SessionError> {
        block_on_future(self.status_async(session_id))
    }

    fn terminate(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<SessionStatusV1, SessionError> {
        block_on_future(self.terminate_async(session_id, reason))
    }
}

fn block_on_future<F: std::future::Future<Output = T>, T>(fut: F) -> T {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(fut)
    }
}

fn snapshot_to_status(
    session_id: String,
    thread_id: String,
    run_id: String,
    pod_name: &str,
    snap: &PodStatusSnapshot,
) -> Result<SessionStatusV1, SessionError> {
    let state = match snap.phase.as_str() {
        "Pending" => SessionLifecycleState::Provisioning,
        "Running" => SessionLifecycleState::Running,
        "Succeeded" => SessionLifecycleState::Completed,
        "Failed" => SessionLifecycleState::Failed,
        _ => SessionLifecycleState::Provisioning,
    };
    let status = SessionStatusV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        session_id,
        thread_id,
        run_id,
        state,
        backend_kind: RuntimeBackendKind::KubernetesPod,
        backend_handle: Some(format!("kubernetes_pod:{pod_name}")),
        exit_code: snap.container_exit_code,
        failure_reason: snap.reason.clone(),
        updated_at: "2027-01-01T00:00:00Z".to_string(),
    };
    validate_session_status(&status)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s_client::MockK8sTransport;
    use foundry_session::{GatewayConfigV1, ResourceBudgetV1};

    fn sample_spec() -> SessionLaunchSpecV1 {
        SessionLaunchSpecV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: "sess-backend-1".to_string(),
            thread_id: "thread-backend-1".to_string(),
            run_id: "run-backend-1".to_string(),
            role: "orchestrator".to_string(),
            delegated: false,
            backend: RuntimeBackendTargetV1 {
                kind: RuntimeBackendKind::KubernetesPod,
                target_ref: Some("example-dev".to_string()),
                image_ref: Some("ghcr.io/ergondev/agent-runtime:latest".to_string()),
                workspace_rel_path: None,
                annotations: None,
            },
            resources: ResourceBudgetV1 {
                cpu_millicores_request: Some(250),
                cpu_millicores_limit: Some(2000),
                memory_bytes_request: Some(256 * 1024 * 1024),
                memory_bytes_limit: Some(2048 * 1024 * 1024),
                disk_bytes_request: Some(512 * 1024 * 1024),
                disk_bytes_limit: Some(4096 * 1024 * 1024),
                timeout_seconds: 900,
                max_processes: None,
            },
            gateway: GatewayConfigV1 {
                provider: "claude".to_string(),
                model: "claude-opus-5-6".to_string(),
                auth_ref: "secret://vault/gateway-token".to_string(),
                endpoint_ref: None,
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

    #[tokio::test]
    async fn interactive_session_creates_patches_attaches_and_cleans_up() {
        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        let cfg = K8sRuntimeConfig {
            namespace: "agent-dev".to_string(),
            ..K8sRuntimeConfig::default()
        };
        let backend = KubernetesPodBackend::new(cfg, mock.clone()).expect("backend");
        let spec = sample_spec();

        let mut secret_env = BTreeMap::new();
        secret_env.insert("ANTHROPIC_API_KEY".to_string(), "test-key-val".to_string());
        let inv = ExecInvocation {
            command: vec!["claude".to_string()],
            args: vec!["--input-format".to_string(), "stream-json".to_string()],
            plain_env: BTreeMap::new(),
            secret_env,
            interactive_stdin: true,
        };

        let outcome = backend
            .run_interactive_session(&spec, &inv)
            .await
            .expect("interactive run");
        assert_eq!(outcome.exit_code, 0);

        let pod_name = deterministic_pod_name(&spec.session_id);
        let sec_name = deterministic_secret_name(&spec.session_id);

        assert!(mock.created_pod(&pod_name).is_some());
        assert!(mock.created_secret(&sec_name).is_some());
        assert_eq!(mock.owner_patches().len(), 1);
        assert_eq!(mock.deleted_pods(), vec![pod_name]);
        assert_eq!(mock.deleted_secrets(), vec![sec_name]);
    }
}

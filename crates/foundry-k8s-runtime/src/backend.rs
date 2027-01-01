//! Concrete [`foundry_session::RuntimeBackend`] implementation for `kubernetes_pod`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foundry_session::{
    LaunchPlanV1, RuntimeBackend, RuntimeBackendKind, RuntimeBackendTargetV1, SCHEMA_VERSION,
    SessionError, SessionLaunchSpecV1, SessionLifecycleState, SessionStatusV1, ValidationError,
    validate_session_launch_spec, validate_session_status,
};

use crate::config::K8sRuntimeConfig;
use crate::k8s_client::{ExecOutcome, K8sTransport, PodStatusSnapshot};
use crate::pod_spec::{
    ExecInvocation, SessionManifests, build_session_manifests, deterministic_pod_name,
    deterministic_secret_name,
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

    /// Cleans up Pod and Secret resources safely using per-launch ownership
    /// verification and Kubernetes `DeleteOptions.preconditions.uid`.
    ///
    /// - If creation was confirmed (`confirmed_*_uid` is `Some`), deletes directly
    ///   with that exact UID precondition.
    /// - If creation was unconfirmed (ambiguous error, 409 conflict, timeout, or
    ///   signal during create), fetches the live object and deletes it ONLY if its
    ///   `agent-foundry.ergondev.io/launch-id` annotation matches `launch_id`, using
    ///   the fetched UID as a delete precondition. A colliding live session's Pod or
    ///   Secret is never touched.
    async fn cleanup_owned_resources(
        &self,
        namespace: &str,
        pod_name: &str,
        secret_name: Option<&str>,
        launch_id: &str,
        confirmed_pod_uid: Option<&str>,
        confirmed_secret_uid: Option<&str>,
    ) {
        let pod_uid_to_delete: Option<String> = match confirmed_pod_uid {
            Some(uid) => Some(uid.to_string()),
            None => match self.transport.get_pod(namespace, pod_name).await {
                Ok(snap) if snap.launch_id_annotation.as_deref() == Some(launch_id) => snap.uid,
                _ => None,
            },
        };

        if let Some(ref uid) = pod_uid_to_delete {
            let _ = self
                .transport
                .delete_pod(
                    namespace,
                    pod_name,
                    self.config.termination_grace_period_secs,
                    Some(uid),
                )
                .await;
        }

        if let Some(sec) = secret_name {
            let sec_uid_to_delete: Option<String> = match confirmed_secret_uid {
                Some(uid) => Some(uid.to_string()),
                None => match self.transport.get_secret(namespace, sec).await {
                    Ok(meta) if meta.launch_id_annotation.as_deref() == Some(launch_id) => meta.uid,
                    _ => None,
                },
            };
            if let Some(ref uid) = sec_uid_to_delete {
                let _ = self
                    .transport
                    .delete_secret(namespace, sec, Some(uid))
                    .await;
            }
        }
    }

    /// Creates Secret + Pod and patches Pod `ownerReferences` onto the Secret.
    /// Records confirmed UIDs in `progress` as each object is created so signal
    /// interruption or rollback knows the exact UIDs owned by this launch.
    async fn provision_session_resources(
        &self,
        manifests: &SessionManifests,
        cancelled: &AtomicBool,
        progress: &Mutex<ProvisionProgress>,
    ) -> Result<PodStatusSnapshot, SessionError> {
        if let Some(ref secret) = manifests.secret {
            let sec_meta = self
                .transport
                .create_secret(&manifests.namespace, secret)
                .await?;
            if let Ok(mut p) = progress.lock() {
                p.confirmed_secret_uid = sec_meta.uid;
            }
        }

        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Backend(
                "session launch cancelled before Pod creation".to_string(),
            ));
        }

        let created = self
            .transport
            .create_pod(&manifests.namespace, &manifests.pod)
            .await?;
        if let Ok(mut p) = progress.lock() {
            p.confirmed_pod_uid = created.uid.clone();
        }

        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Backend(
                "session launch cancelled after Pod creation".to_string(),
            ));
        }

        if let Some(ref sec_name) = manifests.secret_name {
            let Some(ref pod_uid) = created.uid else {
                return Err(SessionError::Backend(
                    "created Pod response missing metadata.uid; refusing to leave orphaned session Secret".to_string(),
                ));
            };
            self.transport
                .patch_secret_owner(&manifests.namespace, sec_name, &manifests.pod_name, pod_uid)
                .await?;
        }

        Ok(created)
    }

    /// Launches a Pod and optional per-session Secret asynchronously.
    /// Fails closed and rolls back only resources owned by this launch.
    pub async fn launch_async(
        &self,
        spec: &SessionLaunchSpecV1,
        invocation: &ExecInvocation,
    ) -> Result<SessionStatusV1, SessionError> {
        let manifests = build_session_manifests(spec, &self.config, invocation)?;
        let cancelled = AtomicBool::new(false);
        let progress = Mutex::new(ProvisionProgress::default());

        let created = match self
            .provision_session_resources(&manifests, &cancelled, &progress)
            .await
        {
            Ok(snap) => snap,
            Err(err) => {
                let (pod_uid, sec_uid) = progress
                    .lock()
                    .map(|p| (p.confirmed_pod_uid.clone(), p.confirmed_secret_uid.clone()))
                    .unwrap_or((None, None));
                self.cleanup_owned_resources(
                    &manifests.namespace,
                    &manifests.pod_name,
                    manifests.secret_name.as_deref(),
                    &manifests.launch_id,
                    pod_uid.as_deref(),
                    sec_uid.as_deref(),
                )
                .await;
                return Err(err);
            }
        };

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

    /// Runs a full interactive session lifecycle with signal handlers installed BEFORE
    /// any Kubernetes resources are created:
    /// 1. Installs `SIGTERM`, `SIGINT`, and `SIGHUP` handlers.
    /// 2. Creates per-session Secret + isolated Pod (patching `ownerReferences`).
    ///    If a signal arrives while a create request is in flight, allows a bounded
    ///    drain window so a late API commit is caught and cleaned up.
    /// 3. Waits until the Pod reaches `Running` (or terminal state) and attaches stdio.
    /// 4. Always cleans up only Pod/Secret owned by this launch (verified by `launch-id`
    ///    and UID delete precondition) before returning.
    pub async fn run_interactive_session(
        &self,
        spec: &SessionLaunchSpecV1,
        invocation: &ExecInvocation,
    ) -> Result<ExecOutcome, SessionError> {
        let manifests = build_session_manifests(spec, &self.config, invocation)?;
        let send_sync_handshake = invocation.interactive_stdin && self.config.attach_sync_handshake;
        let hard_timeout = Duration::from_secs(spec.resources.timeout_seconds.saturating_add(30));

        let (outcome, pod_uid, sec_uid) = self
            .run_lifecycle_with_signals(&manifests, send_sync_handshake, hard_timeout)
            .await;

        // Always clean up owned Pod and Secret on normal exit, error, timeout, or signal.
        self.cleanup_owned_resources(
            &manifests.namespace,
            &manifests.pod_name,
            manifests.secret_name.as_deref(),
            &manifests.launch_id,
            pod_uid.as_deref(),
            sec_uid.as_deref(),
        )
        .await;

        outcome
    }

    async fn run_lifecycle_with_signals(
        &self,
        manifests: &SessionManifests,
        send_sync_handshake: bool,
        hard_timeout: Duration,
    ) -> (
        Result<ExecOutcome, SessionError>,
        Option<String>,
        Option<String>,
    ) {
        // Bounded grace window to let an in-flight create_secret/create_pod finish
        // committing on the API server after a signal arrives, preventing leaked objects.
        const IN_FLIGHT_CREATE_DRAIN: Duration = Duration::from_secs(2);

        let start = Instant::now();
        let cancelled = AtomicBool::new(false);
        let progress = Mutex::new(ProvisionProgress::default());

        let extract_uids = || {
            progress
                .lock()
                .map(|p| (p.confirmed_pod_uid.clone(), p.confirmed_secret_uid.clone()))
                .unwrap_or((None, None))
        };

        let sig_fut = wait_for_termination_signal();
        tokio::pin!(sig_fut);

        // Phase 1: Provision resources (Secret + Pod + ownerReferences).
        let provision_fut = self.provision_session_resources(manifests, &cancelled, &progress);
        tokio::pin!(provision_fut);

        let created = tokio::select! {
            res = tokio::time::timeout(hard_timeout, &mut provision_fut) => {
                match res {
                    Ok(Ok(snap)) => snap,
                    Ok(Err(err)) => {
                        let (pod_uid, sec_uid) = extract_uids();
                        return (Err(err), pod_uid, sec_uid);
                    }
                    Err(_) => {
                        cancelled.store(true, Ordering::Release);
                        let _ = tokio::time::timeout(IN_FLIGHT_CREATE_DRAIN, &mut provision_fut).await;
                        let (pod_uid, sec_uid) = extract_uids();
                        return (
                            Ok(ExecOutcome {
                                exit_code: 124,
                                failure_reason: Some("session exceeded activeDeadlineSeconds".to_string()),
                            }),
                            pod_uid,
                            sec_uid,
                        );
                    }
                }
            }
            sig_outcome = &mut sig_fut => {
                cancelled.store(true, Ordering::Release);
                // Let the current in-flight HTTP create settle briefly so a late commit
                // records its UID and is cleaned up deterministically.
                let _ = tokio::time::timeout(IN_FLIGHT_CREATE_DRAIN, &mut provision_fut).await;
                let (pod_uid, sec_uid) = extract_uids();
                return (Ok(sig_outcome), pod_uid, sec_uid);
            }
        };

        // Phase 2: Wait for Running and attach stdio.
        let remaining = hard_timeout.saturating_sub(start.elapsed());
        let attach_fut = self.wait_and_attach(
            &manifests.namespace,
            &manifests.pod_name,
            created,
            send_sync_handshake,
        );

        let outcome = tokio::select! {
            res = tokio::time::timeout(remaining, attach_fut) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => Ok(ExecOutcome {
                        exit_code: 124,
                        failure_reason: Some("session exceeded activeDeadlineSeconds".to_string()),
                    }),
                }
            }
            sig_outcome = &mut sig_fut => Ok(sig_outcome),
        };

        let (pod_uid, sec_uid) = extract_uids();
        (outcome, pod_uid, sec_uid)
    }

    async fn wait_and_attach(
        &self,
        namespace: &str,
        pod_name: &str,
        initial: PodStatusSnapshot,
        send_sync_handshake: bool,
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
                    let code = snap.container_exit_code.filter(|&c| c != 0).unwrap_or(1);
                    return Ok(ExecOutcome {
                        exit_code: code,
                        failure_reason: snap.reason,
                    });
                }
                _ => {
                    if let Some(ref r) = snap.reason
                        && matches!(
                            r.as_str(),
                            "ErrImagePull"
                                | "ImagePullBackOff"
                                | "CreateContainerConfigError"
                                | "InvalidImageName"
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

        match self
            .transport
            .attach_stdio(namespace, pod_name, "agent", send_sync_handshake)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(attach_err) => {
                // If the container terminated between `Running` and WebSocket attach,
                // surface its real exit code rather than masking it as an attach error.
                if let Ok(final_snap) = self.transport.get_pod(namespace, pod_name).await
                    && matches!(final_snap.phase.as_str(), "Succeeded" | "Failed")
                {
                    let code = if final_snap.phase == "Failed" {
                        final_snap
                            .container_exit_code
                            .filter(|&c| c != 0)
                            .unwrap_or(1)
                    } else {
                        final_snap.container_exit_code.unwrap_or(0)
                    };
                    return Ok(ExecOutcome {
                        exit_code: code,
                        failure_reason: if code == 0 { None } else { final_snap.reason },
                    });
                }
                Err(attach_err)
            }
        }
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
                None,
            )
            .await?;
        if let Some(sec_name) = secret_name {
            let _ = self
                .transport
                .delete_secret(&self.config.namespace, &sec_name, None)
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
            updated_at: now_rfc3339_utc(),
        };
        validate_session_status(&status)?;
        Ok(status)
    }
}

#[derive(Default)]
struct ProvisionProgress {
    confirmed_pod_uid: Option<String>,
    confirmed_secret_uid: Option<String>,
}

async fn wait_for_termination_signal() -> ExecOutcome {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();

        let term_fut = async {
            match sigterm.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let int_fut = async {
            match sigint.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let hup_fut = async {
            match sighup.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = term_fut => ExecOutcome {
                exit_code: 143,
                failure_reason: Some("terminated by SIGTERM".to_string()),
            },
            _ = int_fut => ExecOutcome {
                exit_code: 130,
                failure_reason: Some("interrupted by SIGINT".to_string()),
            },
            _ = hup_fut => ExecOutcome {
                exit_code: 129,
                failure_reason: Some("terminated by SIGHUP".to_string()),
            },
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        ExecOutcome {
            exit_code: 130,
            failure_reason: Some("interrupted by Ctrl-C".to_string()),
        }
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
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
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

fn now_rfc3339_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date conversion (Howard Hinnant algorithm) to avoid pulling in chrono/time.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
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
        updated_at: now_rfc3339_utc(),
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
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
            interactive_stdin: true,
        };

        let outcome = backend
            .run_interactive_session(&spec, &inv)
            .await
            .expect("interactive run");
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(mock.last_handshake_flag(), Some(true));

        let pod_name = deterministic_pod_name(&spec.session_id);
        let sec_name = deterministic_secret_name(&spec.session_id);

        assert!(mock.created_pod(&pod_name).is_some());
        assert!(mock.created_secret(&sec_name).is_some());
        assert_eq!(mock.owner_patches().len(), 1);
        assert_eq!(mock.deleted_pods(), vec![pod_name]);
        assert_eq!(mock.deleted_secrets(), vec![sec_name]);
    }

    #[tokio::test]
    async fn rolls_back_pod_and_secret_when_owner_patch_fails() {
        let mock = Arc::new(MockK8sTransport::with_exit_code(0));
        mock.set_fail_patch_secret_owner(true);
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
            args: vec![],
            plain_env: BTreeMap::new(),
            secret_env,
            secret_files: BTreeMap::new(),
            secret_file_mounts: Vec::new(),
            blocked_hostnames: Vec::new(),
            workspace_git_token: None,
            interactive_stdin: true,
        };

        let err = backend
            .run_interactive_session(&spec, &inv)
            .await
            .expect_err("must fail closed when owner patch fails");
        assert!(err.to_string().contains("patch_secret_owner"));

        let pod_name = deterministic_pod_name(&spec.session_id);
        let sec_name = deterministic_secret_name(&spec.session_id);
        assert_eq!(mock.deleted_pods(), vec![pod_name]);
        assert_eq!(mock.deleted_secrets(), vec![sec_name]);
    }
}

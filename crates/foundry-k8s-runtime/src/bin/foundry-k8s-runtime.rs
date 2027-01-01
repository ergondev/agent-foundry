//! `foundry-k8s-runtime` CLI entrypoint for planning, rendering manifests,
//! launching, inspecting, and terminating `kubernetes_pod` sessions.

use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;
use std::sync::Arc;

use foundry_k8s_runtime::backend::KubernetesPodBackend;
use foundry_k8s_runtime::config::K8sRuntimeConfig;
use foundry_k8s_runtime::k8s_client::LiveK8sTransport;
use foundry_k8s_runtime::pod_spec::{ExecInvocation, build_session_manifests};
use foundry_session::{RuntimeBackend, SessionLaunchSpecV1};

fn usage() {
    eprintln!(
        "Usage:\n  \
         foundry-k8s-runtime plan <spec.json>\n  \
         foundry-k8s-runtime manifest <spec.json>\n  \
         foundry-k8s-runtime launch <spec.json>\n  \
         foundry-k8s-runtime status <session-id>\n  \
         foundry-k8s-runtime terminate <session-id> [reason]"
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }

    let cfg = match K8sRuntimeConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("foundry-k8s-runtime: config error: {e}");
            return ExitCode::from(2);
        }
    };

    match args[0].as_str() {
        "manifest" => {
            let Some(path) = args.get(1) else {
                usage();
                return ExitCode::from(2);
            };
            let spec: SessionLaunchSpecV1 = match read_spec(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            let inv = ExecInvocation {
                command: Vec::new(),
                args: Vec::new(),
                plain_env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                secret_files: BTreeMap::new(),
                secret_file_mounts: Vec::new(),
                blocked_hostnames: Vec::new(),
                workspace_git_token: resolve_workspace_git_token(&cfg),
                interactive_stdin: false,
            };
            match build_session_manifests(&spec, &cfg, &inv) {
                Ok(manifests) => {
                    let out = serde_json::json!({
                        "podName": manifests.pod_name,
                        "secretName": manifests.secret_name,
                        "pod": manifests.pod,
                        "secret": manifests.secret,
                    });
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: manifest error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "plan" => {
            let Some(path) = args.get(1) else {
                usage();
                return ExitCode::from(2);
            };
            let spec: SessionLaunchSpecV1 = match read_spec(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            let mock = Arc::new(foundry_k8s_runtime::MockK8sTransport::with_exit_code(0));
            let backend = match KubernetesPodBackend::new(cfg, mock) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            match backend.plan_launch(&spec) {
                Ok(plan) => {
                    println!("{}", serde_json::to_string_pretty(&plan).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: plan error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "launch" => {
            let Some(path) = args.get(1) else {
                usage();
                return ExitCode::from(2);
            };
            let spec: SessionLaunchSpecV1 = match read_spec(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: {e}");
                    return ExitCode::from(1);
                }
            };
            let workspace_git_token = resolve_workspace_git_token(&cfg);
            let Some(backend) = live_backend(cfg) else {
                return ExitCode::from(3);
            };
            let inv = ExecInvocation {
                command: Vec::new(),
                args: Vec::new(),
                plain_env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                secret_files: BTreeMap::new(),
                secret_file_mounts: Vec::new(),
                blocked_hostnames: Vec::new(),
                workspace_git_token,
                interactive_stdin: false,
            };
            match backend.launch_async(&spec, &inv).await {
                Ok(status) => {
                    println!("{}", serde_json::to_string_pretty(&status).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: launch error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "status" => {
            let Some(session_id) = args.get(1) else {
                usage();
                return ExitCode::from(2);
            };
            let Some(backend) = live_backend(cfg) else {
                return ExitCode::from(3);
            };
            match backend.status_async(session_id).await {
                Ok(status) => {
                    println!("{}", serde_json::to_string_pretty(&status).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: status error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "terminate" => {
            let Some(session_id) = args.get(1) else {
                usage();
                return ExitCode::from(2);
            };
            let reason = args.get(2).map(String::as_str);
            let Some(backend) = live_backend(cfg) else {
                return ExitCode::from(3);
            };
            match backend.terminate_async(session_id, reason).await {
                Ok(status) => {
                    println!("{}", serde_json::to_string_pretty(&status).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("foundry-k8s-runtime: terminate error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}

fn resolve_workspace_git_token(cfg: &K8sRuntimeConfig) -> Option<String> {
    cfg.workspace_git_url.as_ref()?;
    std::env::var("FOUNDRY_WORKSPACE_GIT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_spec(path: &str) -> Result<SessionLaunchSpecV1, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid SessionLaunchSpecV1 JSON: {e}"))
}

fn live_backend(cfg: K8sRuntimeConfig) -> Option<KubernetesPodBackend<LiveK8sTransport>> {
    let transport = match LiveK8sTransport::from_in_cluster_env() {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("foundry-k8s-runtime: kubernetes transport error: {e}");
            return None;
        }
    };
    match KubernetesPodBackend::new(cfg, transport) {
        Ok(b) => Some(b),
        Err(e) => {
            eprintln!("foundry-k8s-runtime: backend init error: {e}");
            None
        }
    }
}

//! `foundry-t3-shim` binary entrypoint.
//!
//! Invoked by T3 Code as a provider `binaryPath` (for example via symlinks
//! named `claude`, `codex`, `gemini`, `agy`, `opencode`, or `cursor-agent`).
//! Translates the invocation into an isolated Kubernetes Pod session via
//! `foundry-k8s-runtime` and streams stdin/stdout/stderr transparently.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;

use foundry_k8s_runtime::backend::KubernetesPodBackend;
use foundry_k8s_runtime::config::K8sRuntimeConfig;
use foundry_k8s_runtime::k8s_client::LiveK8sTransport;
use foundry_k8s_runtime::shim::{ShimAction, execute_shim_action, plan_shim_invocation};

#[tokio::main]
async fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let argv0 = raw_args
        .next()
        .unwrap_or_else(|| "foundry-t3-shim".to_string());
    let args: Vec<String> = raw_args.collect();
    let env: BTreeMap<String, String> = std::env::vars().collect();

    let cfg = match K8sRuntimeConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("foundry-t3-shim: config error: {e}");
            return ExitCode::from(2);
        }
    };

    let action = match plan_shim_invocation(&argv0, &args, &env, &cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("foundry-t3-shim: {e}");
            return ExitCode::from(2);
        }
    };

    if let ShimAction::ProbeResponse { exit_code, stdout } = action {
        print!("{stdout}");
        return ExitCode::from(u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1));
    }

    let transport = match LiveK8sTransport::from_in_cluster_env() {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("foundry-t3-shim: kubernetes transport error: {e}");
            return ExitCode::from(3);
        }
    };

    let backend = match KubernetesPodBackend::new(cfg, transport) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("foundry-t3-shim: backend init error: {e}");
            return ExitCode::from(3);
        }
    };

    match execute_shim_action(action, &backend).await {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(e) => {
            eprintln!("foundry-t3-shim: {e}");
            ExitCode::from(1)
        }
    }
}

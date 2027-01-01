//! `foundry-t3-shim` binary entrypoint.
//!
//! Invoked by T3 Code as a provider `binaryPath` (for example via symlinks
//! named `claude`, `codex`, `gemini`, `agy`, `opencode`, or `cursor-agent`).
//! Translates the invocation into an isolated Kubernetes Pod session via
//! `foundry-k8s-runtime` and streams stdin/stdout/stderr transparently.
//!
//! Uses a manual Tokio runtime with `shutdown_background()` + explicit flush +
//! `std::process::exit(code)` so an idle blocking stdin reader thread never
//! hangs process termination when the parent keeps stdin open.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

use foundry_k8s_runtime::backend::KubernetesPodBackend;
use foundry_k8s_runtime::config::K8sRuntimeConfig;
use foundry_k8s_runtime::k8s_client::LiveK8sTransport;
use foundry_k8s_runtime::shim::{ShimAction, execute_shim_action, plan_shim_invocation};

fn exit_cleanly(code: i32) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code.clamp(0, 255));
}

fn main() {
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
            exit_cleanly(2);
        }
    };

    let action = match plan_shim_invocation(&argv0, &args, &env, &cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("foundry-t3-shim: {e}");
            exit_cleanly(2);
        }
    };

    if let ShimAction::ProbeResponse { exit_code, stdout } = action {
        print!("{stdout}");
        exit_cleanly(exit_code);
    }

    let transport = match LiveK8sTransport::from_in_cluster_env() {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("foundry-t3-shim: kubernetes transport error: {e}");
            exit_cleanly(3);
        }
    };

    let backend = match KubernetesPodBackend::new(cfg, transport) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("foundry-t3-shim: backend init error: {e}");
            exit_cleanly(3);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("foundry-t3-shim: tokio runtime init error: {e}");
            exit_cleanly(3);
        }
    };

    let code = rt.block_on(async {
        match execute_shim_action(action, &backend).await {
            Ok(code) => code,
            Err(e) => {
                eprintln!("foundry-t3-shim: {e}");
                1
            }
        }
    });

    // Do not wait on Tokio's blocking stdin thread if the caller keeps stdin open.
    rt.shutdown_background();
    exit_cleanly(code);
}

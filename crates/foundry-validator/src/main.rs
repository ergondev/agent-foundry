use std::env;
use std::path::Path;
use std::process::ExitCode;

use foundry_validator::{
    ContractKind, MAX_ENCRYPTED_SYNC_JSON_BYTES, MAX_INPUT_BYTES, check_repo,
    read_path_or_stdin_with_limit, validate_bytes,
};

fn print_usage() {
    eprintln!(
        "Usage:\n  foundry-validate validate <kind> <path|->\n  foundry-validate check-repo <root>\n\nKinds: delivery-envelope, delivery-event, stop-hook-request, stop-hook-decision, session-launch-spec, session-status, encrypted-sync, approval-contract, artifact-manifest, artifact-reference, entity-profile, connected-account, app-identity, project-secret-namespace, compatibility"
    );
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, kind_str, path] if cmd == "validate" => {
            let kind: ContractKind = kind_str.parse()?;
            let max_bytes = match kind {
                ContractKind::EncryptedSyncEnvelope => MAX_ENCRYPTED_SYNC_JSON_BYTES,
                _ => MAX_INPUT_BYTES,
            };
            let bytes =
                read_path_or_stdin_with_limit(path, max_bytes).map_err(|e| e.to_string())?;
            let repo_root = if path != "-" && kind == ContractKind::Compatibility {
                match Path::new(path).parent() {
                    Some(p) if !p.as_os_str().is_empty() => Some(p),
                    _ => Some(Path::new(".")),
                }
            } else {
                None
            };
            validate_bytes(kind, &bytes, repo_root).map_err(|e| e.to_string())?;
            println!(
                "OK: {} ({})",
                sanitize_terminal_output(kind_str),
                sanitize_terminal_output(path)
            );
            Ok(())
        }
        [cmd, root] if cmd == "check-repo" => {
            let summary = check_repo(Path::new(root)).map_err(|e| e.to_string())?;
            println!(
                "OK: {} valid / {} invalid envelopes, {} valid / {} invalid events, {} valid / {} invalid stop requests, {} valid / {} invalid stop decisions, {} valid / {} invalid session launch specs, {} valid / {} invalid encrypted sync envelopes, {} valid / {} invalid approval contracts, {} valid / {} invalid artifact manifests, {} valid / {} invalid artifact references, {} valid / {} invalid entity profiles, {} valid / {} invalid connected accounts, {} valid / {} invalid app identities, {} valid / {} invalid project secret namespaces, compatibility.json={}",
                summary.valid_envelopes,
                summary.invalid_envelopes,
                summary.valid_events,
                summary.invalid_events,
                summary.valid_stop_requests,
                summary.invalid_stop_requests,
                summary.valid_stop_decisions,
                summary.invalid_stop_decisions,
                summary.valid_session_launch_specs,
                summary.invalid_session_launch_specs,
                summary.valid_encrypted_sync_envelopes,
                summary.invalid_encrypted_sync_envelopes,
                summary.valid_approval_contracts,
                summary.invalid_approval_contracts,
                summary.valid_artifact_manifests,
                summary.invalid_artifact_manifests,
                summary.valid_artifact_references,
                summary.invalid_artifact_references,
                summary.valid_entity_profiles,
                summary.invalid_entity_profiles,
                summary.valid_connected_accounts,
                summary.invalid_connected_accounts,
                summary.valid_app_identities,
                summary.invalid_app_identities,
                summary.valid_project_secret_namespaces,
                summary.invalid_project_secret_namespaces,
                summary.compatibility_ok,
            );
            Ok(())
        }
        _ => {
            print_usage();
            Err("invalid arguments".to_string())
        }
    }
}

fn sanitize_terminal_output(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for ch in msg.chars() {
        if ch.is_control() && ch != '\n' && ch != '\t' {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {}", sanitize_terminal_output(&msg));
            ExitCode::FAILURE
        }
    }
}

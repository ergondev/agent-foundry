use std::env;
use std::path::Path;
use std::process::ExitCode;

use foundry_validator::{ContractKind, check_repo, read_path_or_stdin, validate_bytes};

fn print_usage() {
    eprintln!(
        "Usage:\n  foundry-validate validate <kind> <path|->\n  foundry-validate check-repo <root>\n\nKinds: delivery-envelope, delivery-event, stop-hook-request, stop-hook-decision, compatibility"
    );
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, kind_str, path] if cmd == "validate" => {
            let kind: ContractKind = kind_str.parse()?;
            let bytes = read_path_or_stdin(path).map_err(|e| e.to_string())?;
            let repo_root = if path != "-" && kind == ContractKind::Compatibility {
                match Path::new(path).parent() {
                    Some(p) if !p.as_os_str().is_empty() => Some(p),
                    _ => Some(Path::new(".")),
                }
            } else {
                None
            };
            validate_bytes(kind, &bytes, repo_root).map_err(|e| e.to_string())?;
            println!("OK: {kind_str} ({path})");
            Ok(())
        }
        [cmd, root] if cmd == "check-repo" => {
            let summary = check_repo(Path::new(root)).map_err(|e| e.to_string())?;
            println!(
                "OK: {} valid / {} invalid envelopes, {} valid / {} invalid events, {} valid / {} invalid stop requests, {} valid / {} invalid stop decisions, compatibility.json={}",
                summary.valid_envelopes,
                summary.invalid_envelopes,
                summary.valid_events,
                summary.invalid_events,
                summary.valid_stop_requests,
                summary.invalid_stop_requests,
                summary.valid_stop_decisions,
                summary.invalid_stop_decisions,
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

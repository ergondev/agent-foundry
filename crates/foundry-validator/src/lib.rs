//! Bounded-read validator library for Agent Foundry wire contracts and
//! `compatibility.json`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use foundry_delivery::{
    DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, validate_envelope,
    validate_transition_event,
};
use foundry_stop_hook::{
    StopHookDecisionV1, StopHookRequestV1, validate_decision, validate_request,
};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum bytes read from any input file or stdin stream (2 MiB).
pub const MAX_INPUT_BYTES: usize = 2_097_152;

/// Canonical schema version for `compatibility.json`.
pub const COMPATIBILITY_SCHEMA_VERSION: &str = "agent-foundry.compatibility.v1";

/// Canonical repository identifier for `compatibility.json`.
pub const COMPATIBILITY_REPOSITORY: &str = "ergondev/agent-foundry";

/// Required contract keys in `compatibility.json`.
pub const REQUIRED_CONTRACTS: &[&str] = &[
    "message-delivery-v1",
    "stop-hook-v1",
    "agent-dots-v1",
    "compatibility-v1",
];

/// Required ecosystem peer keys in `compatibility.json`.
pub const REQUIRED_PEERS: &[&str] = &[
    "agent-toolset",
    "agent-guard",
    "agent-gateway",
    "agent-resource",
    "agent-compaction",
    "agent-depot",
    "agent-dots",
    "agent-surfaces",
];

/// Supported contract kinds accepted by `foundry-validate validate <kind> <path|->`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractKind {
    DeliveryEnvelope,
    DeliveryEvent,
    StopHookRequest,
    StopHookDecision,
    Compatibility,
}

impl std::str::FromStr for ContractKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "delivery-envelope" | "envelope" => Ok(Self::DeliveryEnvelope),
            "delivery-event" | "event" => Ok(Self::DeliveryEvent),
            "stop-hook-request" | "stop-request" => Ok(Self::StopHookRequest),
            "stop-hook-decision" | "stop-decision" => Ok(Self::StopHookDecision),
            "compatibility" => Ok(Self::Compatibility),
            other => Err(format!(
                "unknown kind '{other}' (expected delivery-envelope|delivery-event|stop-hook-request|stop-hook-decision|compatibility)"
            )),
        }
    }
}

/// Entry describing a single contract inside `compatibility.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContractEntryV1 {
    pub schema_version: String,
    pub version: String,
    pub schema_path: String,
    pub spec_path: Option<String>,
}

/// Entry describing a sibling Agent Foundry peer repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerEntryV1 {
    pub repository: String,
    pub version_range: String,
    pub contracts: Vec<String>,
}

/// Parsed `compatibility.json` manifest (`agent-foundry.compatibility.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompatibilityManifestV1 {
    pub schema_version: String,
    pub repository: String,
    pub version: String,
    pub next_version: String,
    pub contracts: BTreeMap<String, ContractEntryV1>,
    pub peers: BTreeMap<String, PeerEntryV1>,
}

/// Errors produced during bounded reading, parsing, or validation.
#[derive(Debug, Error)]
pub enum ValidatorError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("input exceeds maximum allowed size of {MAX_INPUT_BYTES} bytes")]
    InputTooLarge,
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("contract validation failed: {0:?}")]
    Invalid(Vec<String>),
}

/// Summary returned by [`check_repo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoCheckSummary {
    pub valid_envelopes: usize,
    pub invalid_envelopes: usize,
    pub valid_events: usize,
    pub invalid_events: usize,
    pub valid_stop_requests: usize,
    pub invalid_stop_requests: usize,
    pub valid_stop_decisions: usize,
    pub invalid_stop_decisions: usize,
    pub compatibility_ok: bool,
}

/// Reads at most `MAX_INPUT_BYTES` from `reader`, returning `InputTooLarge` if
/// more bytes are available.
pub fn read_bounded(reader: impl Read) -> Result<Vec<u8>, ValidatorError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_INPUT_BYTES as u64) + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err(ValidatorError::InputTooLarge);
    }
    Ok(buf)
}

/// Reads at most `MAX_INPUT_BYTES` from `path` (or stdin when `path == "-"`).
pub fn read_path_or_stdin(path: &str) -> Result<Vec<u8>, ValidatorError> {
    if path == "-" {
        read_bounded(io::stdin().lock())
    } else {
        let file = File::open(path)?;
        read_bounded(file)
    }
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

/// Validates a parsed [`CompatibilityManifestV1`]. If `repo_root` is provided,
/// also verifies that every declared `schemaPath` and non-null `specPath` exists.
pub fn validate_compatibility(
    manifest: &CompatibilityManifestV1,
    repo_root: Option<&Path>,
) -> Result<(), ValidatorError> {
    let mut v = Vec::new();

    if manifest.schema_version != COMPATIBILITY_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{COMPATIBILITY_SCHEMA_VERSION}'"
        ));
    }
    if manifest.repository != COMPATIBILITY_REPOSITORY {
        v.push(format!(
            "repository must equal '{COMPATIBILITY_REPOSITORY}'"
        ));
    }
    if Version::parse(&manifest.version).is_err() {
        v.push(format!(
            "version is not valid SemVer: '{}'",
            manifest.version
        ));
    }
    if Version::parse(&manifest.next_version).is_err() {
        v.push(format!(
            "nextVersion is not valid SemVer: '{}'",
            manifest.next_version
        ));
    }

    for &required in REQUIRED_CONTRACTS {
        if !manifest.contracts.contains_key(required) {
            v.push(format!("contracts missing required entry '{required}'"));
        }
    }
    for (name, entry) in &manifest.contracts {
        if !is_non_empty(&entry.schema_version) {
            v.push(format!("contracts.{name}.schemaVersion must be non-empty"));
        }
        if Version::parse(&entry.version).is_err() {
            v.push(format!(
                "contracts.{name}.version is not valid SemVer: '{}'",
                entry.version
            ));
        }
        if !is_non_empty(&entry.schema_path) {
            v.push(format!("contracts.{name}.schemaPath must be non-empty"));
        } else if let Some(root) = repo_root
            && !root.join(&entry.schema_path).is_file()
        {
            v.push(format!(
                "contracts.{name}.schemaPath does not exist: '{}'",
                entry.schema_path
            ));
        }
        if let Some(spec_path) = &entry.spec_path {
            if !is_non_empty(spec_path) {
                v.push(format!(
                    "contracts.{name}.specPath must be null or non-empty"
                ));
            } else if let Some(root) = repo_root
                && !root.join(spec_path).is_file()
            {
                v.push(format!(
                    "contracts.{name}.specPath does not exist: '{spec_path}'"
                ));
            }
        }
    }

    for &required in REQUIRED_PEERS {
        if !manifest.peers.contains_key(required) {
            v.push(format!("peers missing required entry '{required}'"));
        }
    }
    for (name, entry) in &manifest.peers {
        if !is_non_empty(&entry.repository) {
            v.push(format!("peers.{name}.repository must be non-empty"));
        }
        if VersionReq::parse(&entry.version_range).is_err() {
            v.push(format!(
                "peers.{name}.versionRange is not valid SemVer range: '{}'",
                entry.version_range
            ));
        }
        for (idx, contract) in entry.contracts.iter().enumerate() {
            if !manifest.contracts.contains_key(contract) {
                v.push(format!(
                    "peers.{name}.contracts[{idx}] references unknown contract '{contract}'"
                ));
            }
        }
    }

    if v.is_empty() {
        Ok(())
    } else {
        Err(ValidatorError::Invalid(v))
    }
}

/// Checks whether a peer version satisfies the declared SemVer range in `manifest`.
pub fn check_peer_compatibility(
    manifest: &CompatibilityManifestV1,
    peer: &str,
    version_str: &str,
) -> Result<(bool, String), ValidatorError> {
    let entry = manifest.peers.get(peer).ok_or_else(|| {
        ValidatorError::Invalid(vec![format!("unknown peer repository '{peer}'")])
    })?;
    let req = VersionReq::parse(&entry.version_range).map_err(|e| {
        ValidatorError::Invalid(vec![format!(
            "invalid declared versionRange for '{peer}': {e}"
        )])
    })?;
    let ver = Version::parse(version_str).map_err(|e| {
        ValidatorError::Invalid(vec![format!("invalid peer version '{version_str}': {e}")])
    })?;
    Ok((req.matches(&ver), entry.version_range.clone()))
}

/// Validates raw UTF-8 JSON bytes as the specified [`ContractKind`].
pub fn validate_bytes(
    kind: ContractKind,
    bytes: &[u8],
    repo_root: Option<&Path>,
) -> Result<(), ValidatorError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(ValidatorError::InputTooLarge);
    }
    match kind {
        ContractKind::DeliveryEnvelope => {
            let env: MessageDeliveryEnvelopeV1 = serde_json::from_slice(bytes)?;
            validate_envelope(&env).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::DeliveryEvent => {
            let evt: DeliveryTransitionEventV1 = serde_json::from_slice(bytes)?;
            validate_transition_event(&evt).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::StopHookRequest => {
            let req: StopHookRequestV1 = serde_json::from_slice(bytes)?;
            validate_request(&req).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::StopHookDecision => {
            let dec: StopHookDecisionV1 = serde_json::from_slice(bytes)?;
            validate_decision(&dec).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::Compatibility => {
            let manifest: CompatibilityManifestV1 = serde_json::from_slice(bytes)?;
            validate_compatibility(&manifest, repo_root)
        }
    }
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>, ValidatorError> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn check_suite(
    label: &str,
    valid_dir: &Path,
    invalid_dir: &Path,
    kind: ContractKind,
    failures: &mut Vec<String>,
) -> Result<(usize, usize), ValidatorError> {
    let valid_files = json_files(valid_dir)?;
    let invalid_files = json_files(invalid_dir)?;
    if valid_files.is_empty() {
        failures.push(format!(
            "{label}: no valid fixtures in {}",
            valid_dir.display()
        ));
    }
    if invalid_files.is_empty() {
        failures.push(format!(
            "{label}: no invalid fixtures in {}",
            invalid_dir.display()
        ));
    }

    for path in &valid_files {
        let bytes = read_bounded(File::open(path)?)?;
        if let Err(err) = validate_bytes(kind, &bytes, None) {
            failures.push(format!("VALID {label} failed ({}): {err}", path.display()));
        }
    }
    for path in &invalid_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(kind, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID {label} unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    Ok((valid_files.len(), invalid_files.len()))
}

/// Runs all fixture suites and `compatibility.json` checks against `root`.
pub fn check_repo(root: &Path) -> Result<RepoCheckSummary, ValidatorError> {
    let mut failures = Vec::new();
    let md_root = root.join("schemas/fixtures/message-delivery-v1");
    let sh_root = root.join("schemas/fixtures/stop-hook-v1");

    let (valid_envelopes, invalid_envelopes) = check_suite(
        "envelope",
        &md_root.join("valid"),
        &md_root.join("invalid"),
        ContractKind::DeliveryEnvelope,
        &mut failures,
    )?;
    let (valid_events, invalid_events) = check_suite(
        "event",
        &md_root.join("events/valid"),
        &md_root.join("events/invalid"),
        ContractKind::DeliveryEvent,
        &mut failures,
    )?;
    let (valid_stop_requests, mut invalid_stop_requests) = check_suite(
        "stop-request",
        &sh_root.join("requests/valid"),
        &sh_root.join("requests/invalid"),
        ContractKind::StopHookRequest,
        &mut failures,
    )?;

    let crossfield_files = json_files(&sh_root.join("requests/invalid-crossfield"))?;
    if crossfield_files.is_empty() {
        failures.push("stop-request-crossfield: no fixtures found".to_string());
    }
    for path in &crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::StopHookRequest, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID stop-request-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_stop_requests += crossfield_files.len();

    let (valid_stop_decisions, invalid_stop_decisions) = check_suite(
        "stop-decision",
        &sh_root.join("decisions/valid"),
        &sh_root.join("decisions/invalid"),
        ContractKind::StopHookDecision,
        &mut failures,
    )?;

    let compat_path = root.join("compatibility.json");
    let compat_bytes = read_bounded(File::open(&compat_path)?)?;
    let compatibility_ok =
        match validate_bytes(ContractKind::Compatibility, &compat_bytes, Some(root)) {
            Ok(()) => true,
            Err(err) => {
                failures.push(format!("compatibility.json failed: {err}"));
                false
            }
        };

    if !failures.is_empty() {
        return Err(ValidatorError::Invalid(failures));
    }

    Ok(RepoCheckSummary {
        valid_envelopes,
        invalid_envelopes,
        valid_events,
        invalid_events,
        valid_stop_requests,
        invalid_stop_requests,
        valid_stop_decisions,
        invalid_stop_decisions,
        compatibility_ok,
    })
}

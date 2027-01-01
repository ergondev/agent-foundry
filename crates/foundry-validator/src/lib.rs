//! Bounded-read validator library for Agent Foundry wire contracts and
//! `compatibility.json`.

pub mod app_identity;
pub mod approval_contract;
pub mod artifact_contracts;
pub mod connected_account;
pub mod entity_profile;
pub mod project_secret_namespace;

pub use app_identity::validate_app_identity_value;
pub use approval_contract::validate_approval_contract_value;
pub use artifact_contracts::{validate_artifact_manifest_value, validate_artifact_reference_value};
pub use connected_account::validate_connected_account_value;
pub use entity_profile::validate_entity_profile_value;
pub use project_secret_namespace::validate_project_secret_namespace_value;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use foundry_acp_normaliser::{
    AcpNormalisedEventV1, FailureEnvelopeV1, VendorExtensionDisplayV1,
    validate_acp_normalised_event, validate_failure_envelope, validate_vendor_extension_display,
};
use foundry_delivery::{
    DeliveryTransitionEventV1, MessageDeliveryEnvelopeV1, validate_envelope,
    validate_transition_event,
};
use foundry_encrypted_sync::{
    EncryptedEnvelopeV1, EncryptedSyncError, validate_envelope as validate_encrypted_sync_envelope,
};
use foundry_interaction_router::{InteractionSinkV1, validate_interaction_sink};
use foundry_session::{
    SessionLaunchSpecV1, SessionStatusV1, validate_session_launch_spec, validate_session_status,
};
use foundry_stop_hook::{
    StopHookDecisionV1, StopHookRequestV1, validate_decision, validate_request,
};
use semver::{Version, VersionReq};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum validation errors collected before truncating further error accumulation.
const MAX_VIOLATIONS: usize = 64;
/// Maximum characters of an untrusted value echoed into a validation error message.
const MAX_ERR_VALUE_CHARS: usize = 64;

/// Maximum bytes read from any input file or stdin stream (2 MiB).
pub const MAX_INPUT_BYTES: usize = 2_097_152;

/// Maximum bytes read for an `encrypted-sync` envelope JSON file or stdin stream (24 MiB),
/// accommodating up to 16 MiB decoded ciphertext (~22.37 MiB base64) plus envelope metadata.
pub const MAX_ENCRYPTED_SYNC_JSON_BYTES: usize = 24 * 1024 * 1024;

/// Canonical schema version for `compatibility.json`.
pub const COMPATIBILITY_SCHEMA_VERSION: &str = "agent-foundry.compatibility.v1";

/// Canonical repository identifier for `compatibility.json`.
pub const COMPATIBILITY_REPOSITORY: &str = "ergondev/agent-foundry";

/// Required contract keys in `compatibility.json`.
pub const REQUIRED_CONTRACTS: &[&str] = &[
    "message-delivery-v1",
    "stop-hook-v1",
    "agent-dots-v1",
    "session-launch-v1",
    "encrypted-sync-v1",
    "approval-contract-v1",
    "artifact-manifest-v1",
    "artifact-reference-v1",
    "entity-profile-v1",
    "connected-account-v1",
    "app-identity-v1",
    "project-secret-namespace-v1",
    "failure-envelope-v1",
    "acp-normalised-event-v1",
    "interaction-sink-v1",
    "vendor-extension-display-v1",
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
    "agent-artifacts",
    "agent-broker",
];

/// Supported contract kinds accepted by `foundry-validate validate <kind> <path|->`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractKind {
    DeliveryEnvelope,
    DeliveryEvent,
    StopHookRequest,
    StopHookDecision,
    SessionLaunchSpec,
    SessionStatus,
    EncryptedSyncEnvelope,
    ApprovalContract,
    ArtifactManifest,
    ArtifactReference,
    EntityProfile,
    ConnectedAccount,
    AppIdentity,
    ProjectSecretNamespace,
    FailureEnvelope,
    AcpNormalisedEvent,
    InteractionSink,
    VendorExtensionDisplay,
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
            "session-launch-spec" | "session-launch" => Ok(Self::SessionLaunchSpec),
            "session-status" => Ok(Self::SessionStatus),
            "encrypted-sync" | "encrypted-sync-envelope" => Ok(Self::EncryptedSyncEnvelope),
            "approval-contract" | "approval-contract-v1" => Ok(Self::ApprovalContract),
            "artifact-manifest" | "artifact-manifest-v1" => Ok(Self::ArtifactManifest),
            "artifact-reference" | "artifact-reference-v1" => Ok(Self::ArtifactReference),
            "entity-profile" | "entity-profile-v1" => Ok(Self::EntityProfile),
            "connected-account" | "connected-account-v1" => Ok(Self::ConnectedAccount),
            "app-identity" | "app-identity-v1" => Ok(Self::AppIdentity),
            "project-secret-namespace" | "project-secret-namespace-v1" => {
                Ok(Self::ProjectSecretNamespace)
            }
            "failure-envelope" | "failure-envelope-v1" => Ok(Self::FailureEnvelope),
            "acp-normalised-event" | "acp-normalised-event-v1" => Ok(Self::AcpNormalisedEvent),
            "interaction-sink" | "interaction-sink-v1" => Ok(Self::InteractionSink),
            "vendor-extension-display" | "vendor-extension-display-v1" => {
                Ok(Self::VendorExtensionDisplay)
            }
            "compatibility" => Ok(Self::Compatibility),
            other => Err(format!(
                "unknown kind '{other}' (expected delivery-envelope|delivery-event|stop-hook-request|stop-hook-decision|session-launch-spec|session-status|encrypted-sync|approval-contract|artifact-manifest|artifact-reference|entity-profile|connected-account|app-identity|project-secret-namespace|failure-envelope|acp-normalised-event|interaction-sink|vendor-extension-display|compatibility)"
            )),
        }
    }
}

/// Entry describing a single contract inside `compatibility.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractEntryV1 {
    pub schema_version: String,
    pub version: String,
    pub schema_path: String,
    pub spec_path: Option<String>,
}

impl<'de> Deserialize<'de> for ContractEntryV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ContractVisitor;

        impl<'de> Visitor<'de> for ContractVisitor {
            type Value = ContractEntryV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ContractEntryV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut version: Option<String> = None;
                let mut schema_path: Option<String> = None;
                let mut spec_path: Option<Option<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "version" => {
                            if version.is_some() {
                                return Err(de::Error::duplicate_field("version"));
                            }
                            version = Some(map.next_value()?);
                        }
                        "schemaPath" => {
                            if schema_path.is_some() {
                                return Err(de::Error::duplicate_field("schemaPath"));
                            }
                            schema_path = Some(map.next_value()?);
                        }
                        "specPath" => {
                            if spec_path.is_some() {
                                return Err(de::Error::duplicate_field("specPath"));
                            }
                            spec_path = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in contract entry"));
                        }
                    }
                }

                Ok(ContractEntryV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    version: version.ok_or_else(|| de::Error::missing_field("version"))?,
                    schema_path: schema_path
                        .ok_or_else(|| de::Error::missing_field("schemaPath"))?,
                    spec_path: spec_path.ok_or_else(|| de::Error::missing_field("specPath"))?,
                })
            }
        }

        deserializer.deserialize_map(ContractVisitor)
    }
}

/// Entry describing a sibling Agent Foundry peer repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerEntryV1 {
    pub repository: String,
    pub version_range: String,
    pub contracts: Vec<String>,
}

impl<'de> Deserialize<'de> for PeerEntryV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PeerVisitor;

        impl<'de> Visitor<'de> for PeerVisitor {
            type Value = PeerEntryV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a PeerEntryV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut repository: Option<String> = None;
                let mut version_range: Option<String> = None;
                let mut contracts: Option<Vec<String>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "repository" => {
                            if repository.is_some() {
                                return Err(de::Error::duplicate_field("repository"));
                            }
                            repository = Some(map.next_value()?);
                        }
                        "versionRange" => {
                            if version_range.is_some() {
                                return Err(de::Error::duplicate_field("versionRange"));
                            }
                            version_range = Some(map.next_value()?);
                        }
                        "contracts" => {
                            if contracts.is_some() {
                                return Err(de::Error::duplicate_field("contracts"));
                            }
                            contracts = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in peer entry"));
                        }
                    }
                }

                Ok(PeerEntryV1 {
                    repository: repository.ok_or_else(|| de::Error::missing_field("repository"))?,
                    version_range: version_range
                        .ok_or_else(|| de::Error::missing_field("versionRange"))?,
                    contracts: contracts.ok_or_else(|| de::Error::missing_field("contracts"))?,
                })
            }
        }

        deserializer.deserialize_map(PeerVisitor)
    }
}

/// Wrapper around `BTreeMap<String, V>` whose `Deserialize` rejects duplicate keys.
struct StrictBTreeMap<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for StrictBTreeMap<V> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictMapVisitor<V>(std::marker::PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for StrictMapVisitor<V> {
            type Value = StrictBTreeMap<V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object with unique keys")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, V>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom("duplicate key in object"));
                    }
                    out.insert(k, v);
                }
                Ok(StrictBTreeMap(out))
            }
        }

        deserializer.deserialize_map(StrictMapVisitor(std::marker::PhantomData))
    }
}

/// Parsed `compatibility.json` manifest (`agent-foundry.compatibility.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityManifestV1 {
    pub schema_version: String,
    pub repository: String,
    pub version: String,
    pub next_version: String,
    pub contracts: BTreeMap<String, ContractEntryV1>,
    pub peers: BTreeMap<String, PeerEntryV1>,
}

impl<'de> Deserialize<'de> for CompatibilityManifestV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = CompatibilityManifestV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a CompatibilityManifestV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut repository: Option<String> = None;
                let mut version: Option<String> = None;
                let mut next_version: Option<String> = None;
                let mut contracts: Option<BTreeMap<String, ContractEntryV1>> = None;
                let mut peers: Option<BTreeMap<String, PeerEntryV1>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        "repository" => {
                            if repository.is_some() {
                                return Err(de::Error::duplicate_field("repository"));
                            }
                            repository = Some(map.next_value()?);
                        }
                        "version" => {
                            if version.is_some() {
                                return Err(de::Error::duplicate_field("version"));
                            }
                            version = Some(map.next_value()?);
                        }
                        "nextVersion" => {
                            if next_version.is_some() {
                                return Err(de::Error::duplicate_field("nextVersion"));
                            }
                            next_version = Some(map.next_value()?);
                        }
                        "contracts" => {
                            if contracts.is_some() {
                                return Err(de::Error::duplicate_field("contracts"));
                            }
                            let parsed: StrictBTreeMap<ContractEntryV1> = map.next_value()?;
                            contracts = Some(parsed.0);
                        }
                        "peers" => {
                            if peers.is_some() {
                                return Err(de::Error::duplicate_field("peers"));
                            }
                            let parsed: StrictBTreeMap<PeerEntryV1> = map.next_value()?;
                            peers = Some(parsed.0);
                        }
                        _ => {
                            return Err(de::Error::custom(
                                "unexpected field in compatibility manifest",
                            ));
                        }
                    }
                }

                Ok(CompatibilityManifestV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    repository: repository.ok_or_else(|| de::Error::missing_field("repository"))?,
                    version: version.ok_or_else(|| de::Error::missing_field("version"))?,
                    next_version: next_version
                        .ok_or_else(|| de::Error::missing_field("nextVersion"))?,
                    contracts: contracts.ok_or_else(|| de::Error::missing_field("contracts"))?,
                    peers: peers.ok_or_else(|| de::Error::missing_field("peers"))?,
                })
            }
        }

        deserializer.deserialize_map(ManifestVisitor)
    }
}

/// Errors produced during bounded reading, parsing, or validation.
#[derive(Debug, Error)]
pub enum ValidatorError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("input exceeds maximum allowed size of {max_bytes} bytes")]
    InputTooLarge { max_bytes: usize },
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
    pub valid_session_launch_specs: usize,
    pub invalid_session_launch_specs: usize,
    pub valid_encrypted_sync_envelopes: usize,
    pub invalid_encrypted_sync_envelopes: usize,
    pub valid_approval_contracts: usize,
    pub invalid_approval_contracts: usize,
    pub valid_artifact_manifests: usize,
    pub invalid_artifact_manifests: usize,
    pub valid_artifact_references: usize,
    pub invalid_artifact_references: usize,
    pub valid_entity_profiles: usize,
    pub invalid_entity_profiles: usize,
    pub valid_connected_accounts: usize,
    pub invalid_connected_accounts: usize,
    pub valid_app_identities: usize,
    pub invalid_app_identities: usize,
    pub valid_project_secret_namespaces: usize,
    pub invalid_project_secret_namespaces: usize,
    pub valid_failure_envelopes: usize,
    pub invalid_failure_envelopes: usize,
    pub valid_acp_normalised_events: usize,
    pub invalid_acp_normalised_events: usize,
    pub valid_interaction_sinks: usize,
    pub invalid_interaction_sinks: usize,
    pub valid_vendor_extension_displays: usize,
    pub invalid_vendor_extension_displays: usize,
    pub compatibility_ok: bool,
}

/// Reads at most `max_bytes` from `reader`, returning `InputTooLarge` if
/// more bytes are available.
pub fn read_bounded_with_limit(
    reader: impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, ValidatorError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64) + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ValidatorError::InputTooLarge { max_bytes });
    }
    Ok(buf)
}

/// Reads at most `MAX_INPUT_BYTES` from `reader`, returning `InputTooLarge` if
/// more bytes are available.
pub fn read_bounded(reader: impl Read) -> Result<Vec<u8>, ValidatorError> {
    read_bounded_with_limit(reader, MAX_INPUT_BYTES)
}

/// Reads at most `max_bytes` from `path` (or stdin when `path == "-"`).
pub fn read_path_or_stdin_with_limit(
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, ValidatorError> {
    if path == "-" {
        read_bounded_with_limit(io::stdin().lock(), max_bytes)
    } else {
        let file = File::open(path)?;
        read_bounded_with_limit(file, max_bytes)
    }
}

/// Reads at most `MAX_INPUT_BYTES` from `path` (or stdin when `path == "-"`).
pub fn read_path_or_stdin(path: &str) -> Result<Vec<u8>, ValidatorError> {
    read_path_or_stdin_with_limit(path, MAX_INPUT_BYTES)
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

fn short_label(value: &str) -> String {
    let mut out: String = value.chars().take(MAX_ERR_VALUE_CHARS).collect();
    if value.chars().count() > MAX_ERR_VALUE_CHARS {
        out.push_str("...");
    }
    out
}

fn push_violation(v: &mut Vec<String>, msg: String) {
    if v.len() < MAX_VIOLATIONS {
        v.push(msg);
    }
}

/// Returns `true` when `rel` is a safe repository-relative path with only normal
/// path components (no leading `/`, no `..`, no `.`, no empty segments, no backslashes, no NUL).
pub fn is_safe_relative_path(rel: &str) -> bool {
    if !is_non_empty(rel) || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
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

/// Returns `true` when `repo` matches `^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$` without `..` segments.
pub fn is_valid_repository_slug(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    if name == "." || name == ".." || name.contains("..") {
        return false;
    }
    owner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn file_exists_within_root(canonical_root: &Path, rel: &str) -> bool {
    let joined = canonical_root.join(rel);
    match fs::canonicalize(&joined) {
        Ok(canon) => canon.starts_with(canonical_root) && canon.is_file(),
        Err(_) => false,
    }
}

/// Validates a parsed [`CompatibilityManifestV1`]. If `repo_root` is provided,
/// also verifies that every declared `schemaPath` and non-null `specPath` exists
/// inside `repo_root` without escaping via traversal or symlinks.
pub fn validate_compatibility(
    manifest: &CompatibilityManifestV1,
    repo_root: Option<&Path>,
) -> Result<(), ValidatorError> {
    let mut v = Vec::new();
    let canonical_root = match repo_root {
        Some(root) => match fs::canonicalize(root) {
            Ok(c) => Some(c),
            Err(_) => {
                push_violation(
                    &mut v,
                    "repo_root does not exist or cannot be canonicalized".to_string(),
                );
                None
            }
        },
        None => None,
    };

    if manifest.schema_version != COMPATIBILITY_SCHEMA_VERSION {
        push_violation(
            &mut v,
            format!("schemaVersion must equal '{COMPATIBILITY_SCHEMA_VERSION}'"),
        );
    }
    if !is_valid_repository_slug(&manifest.repository) {
        push_violation(
            &mut v,
            format!(
                "repository must be a valid 'owner/repo' slug without '..': '{}'",
                short_label(&manifest.repository)
            ),
        );
    }
    if Version::parse(&manifest.version).is_err() {
        push_violation(
            &mut v,
            format!(
                "version is not valid SemVer: '{}'",
                short_label(&manifest.version)
            ),
        );
    }
    if Version::parse(&manifest.next_version).is_err() {
        push_violation(
            &mut v,
            format!(
                "nextVersion is not valid SemVer: '{}'",
                short_label(&manifest.next_version)
            ),
        );
    }

    for &required in REQUIRED_CONTRACTS {
        if !manifest.contracts.contains_key(required) {
            push_violation(
                &mut v,
                format!("contracts missing required entry '{required}'"),
            );
        }
    }
    for (name, entry) in &manifest.contracts {
        if v.len() >= MAX_VIOLATIONS {
            break;
        }
        let cname = short_label(name);
        if !is_non_empty(&entry.schema_version) {
            push_violation(
                &mut v,
                format!("contracts.{cname}.schemaVersion must be non-empty"),
            );
        }
        if Version::parse(&entry.version).is_err() {
            push_violation(
                &mut v,
                format!(
                    "contracts.{cname}.version is not valid SemVer: '{}'",
                    short_label(&entry.version)
                ),
            );
        }
        if !is_safe_relative_path(&entry.schema_path) {
            push_violation(
                &mut v,
                format!("contracts.{cname}.schemaPath must be a safe relative path"),
            );
        } else if let Some(root) = canonical_root.as_deref()
            && !file_exists_within_root(root, &entry.schema_path)
        {
            push_violation(
                &mut v,
                format!(
                    "contracts.{cname}.schemaPath does not exist within repo root: '{}'",
                    short_label(&entry.schema_path)
                ),
            );
        }
        if let Some(spec_path) = &entry.spec_path {
            if !is_safe_relative_path(spec_path) {
                push_violation(
                    &mut v,
                    format!("contracts.{cname}.specPath must be null or a safe relative path"),
                );
            } else if let Some(root) = canonical_root.as_deref()
                && !file_exists_within_root(root, spec_path)
            {
                push_violation(
                    &mut v,
                    format!(
                        "contracts.{cname}.specPath does not exist within repo root: '{}'",
                        short_label(spec_path)
                    ),
                );
            }
        }
    }

    for &required in REQUIRED_PEERS {
        if !manifest.peers.contains_key(required) {
            push_violation(&mut v, format!("peers missing required entry '{required}'"));
        }
    }
    for (name, entry) in &manifest.peers {
        if v.len() >= MAX_VIOLATIONS {
            break;
        }
        let pname = short_label(name);
        if !is_non_empty(&entry.repository) {
            push_violation(
                &mut v,
                format!("peers.{pname}.repository must be non-empty"),
            );
        }
        if VersionReq::parse(&entry.version_range).is_err() {
            push_violation(
                &mut v,
                format!(
                    "peers.{pname}.versionRange is not valid SemVer range: '{}'",
                    short_label(&entry.version_range)
                ),
            );
        }
        for (idx, contract) in entry.contracts.iter().enumerate() {
            if v.len() >= MAX_VIOLATIONS {
                break;
            }
            if !manifest.contracts.contains_key(contract) {
                push_violation(
                    &mut v,
                    format!(
                        "peers.{pname}.contracts[{idx}] references unknown contract '{}'",
                        short_label(contract)
                    ),
                );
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
        ValidatorError::Invalid(vec![format!(
            "unknown peer repository '{}'",
            short_label(peer)
        )])
    })?;
    let req = VersionReq::parse(&entry.version_range).map_err(|e| {
        ValidatorError::Invalid(vec![format!(
            "invalid declared versionRange for '{}': {e}",
            short_label(peer)
        )])
    })?;
    let ver = Version::parse(version_str).map_err(|e| {
        ValidatorError::Invalid(vec![format!(
            "invalid peer version '{}': {e}",
            short_label(version_str)
        )])
    })?;
    Ok((req.matches(&ver), entry.version_range.clone()))
}

fn max_bytes_for_kind(kind: ContractKind) -> usize {
    match kind {
        ContractKind::StopHookDecision => foundry_stop_hook::MAX_DECISION_BYTES,
        ContractKind::EncryptedSyncEnvelope => MAX_ENCRYPTED_SYNC_JSON_BYTES,
        _ => MAX_INPUT_BYTES,
    }
}

/// Validates raw UTF-8 JSON bytes as the specified [`ContractKind`].
pub fn validate_bytes(
    kind: ContractKind,
    bytes: &[u8],
    repo_root: Option<&Path>,
) -> Result<(), ValidatorError> {
    let max_bytes = max_bytes_for_kind(kind);
    if bytes.len() > max_bytes {
        return Err(ValidatorError::InputTooLarge { max_bytes });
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
        ContractKind::SessionLaunchSpec => {
            let spec: SessionLaunchSpecV1 = serde_json::from_slice(bytes)?;
            validate_session_launch_spec(&spec).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::SessionStatus => {
            let status: SessionStatusV1 = serde_json::from_slice(bytes)?;
            validate_session_status(&status).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::EncryptedSyncEnvelope => {
            let env: EncryptedEnvelopeV1 = serde_json::from_slice(bytes)?;
            validate_encrypted_sync_envelope(&env).map_err(|e| match e {
                EncryptedSyncError::ValidationFailed { violations } => {
                    ValidatorError::Invalid(violations)
                }
                other => ValidatorError::Invalid(vec![other.to_string()]),
            })
        }
        ContractKind::ApprovalContract => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_approval_contract_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::ArtifactManifest => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_artifact_manifest_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::ArtifactReference => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_artifact_reference_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::EntityProfile => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_entity_profile_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::ConnectedAccount => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_connected_account_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::AppIdentity => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_app_identity_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::ProjectSecretNamespace => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            validate_project_secret_namespace_value(&parsed.0).map_err(ValidatorError::Invalid)
        }
        ContractKind::FailureEnvelope => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            let env: FailureEnvelopeV1 = serde_json::from_value(parsed.0)?;
            validate_failure_envelope(&env).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::AcpNormalisedEvent => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            let evt: AcpNormalisedEventV1 = serde_json::from_value(parsed.0)?;
            validate_acp_normalised_event(&evt).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::InteractionSink => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            let sink: InteractionSinkV1 = serde_json::from_value(parsed.0)?;
            validate_interaction_sink(&sink).map_err(|e| ValidatorError::Invalid(e.violations))
        }
        ContractKind::VendorExtensionDisplay => {
            let parsed: approval_contract::StrictJsonValue = serde_json::from_slice(bytes)?;
            let policy: VendorExtensionDisplayV1 = serde_json::from_value(parsed.0)?;
            validate_vendor_extension_display(&policy)
                .map_err(|e| ValidatorError::Invalid(e.violations))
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

    let max_bytes = max_bytes_for_kind(kind);
    for path in &valid_files {
        let bytes = read_bounded_with_limit(File::open(path)?, max_bytes)?;
        if let Err(err) = validate_bytes(kind, &bytes, None) {
            failures.push(format!("VALID {label} failed ({}): {err}", path.display()));
        }
    }
    for path in &invalid_files {
        let bytes = match read_bounded_with_limit(File::open(path)?, max_bytes) {
            Ok(raw) => raw,
            Err(ValidatorError::InputTooLarge { .. }) => continue,
            Err(err) => return Err(err),
        };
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

    let sl_root = root.join("schemas/fixtures/session-launch-v1");
    let (valid_session_launch_specs, mut invalid_session_launch_specs) = check_suite(
        "session-launch",
        &sl_root.join("valid"),
        &sl_root.join("invalid"),
        ContractKind::SessionLaunchSpec,
        &mut failures,
    )?;
    let sl_crossfield_files = json_files(&sl_root.join("invalid-crossfield"))?;
    if sl_crossfield_files.is_empty() {
        failures.push("session-launch-crossfield: no fixtures found".to_string());
    }
    for path in &sl_crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::SessionLaunchSpec, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID session-launch-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_session_launch_specs += sl_crossfield_files.len();

    let es_root = root.join("schemas/fixtures/encrypted-sync-v1");
    let (valid_encrypted_sync_envelopes, invalid_encrypted_sync_envelopes) = check_suite(
        "encrypted-sync",
        &es_root.join("valid"),
        &es_root.join("invalid"),
        ContractKind::EncryptedSyncEnvelope,
        &mut failures,
    )?;

    let ac_root = root.join("schemas/fixtures/approval-contract-v1");
    let (valid_approval_contracts, invalid_approval_contracts) = check_suite(
        "approval-contract",
        &ac_root.join("valid"),
        &ac_root.join("invalid"),
        ContractKind::ApprovalContract,
        &mut failures,
    )?;

    let am_root = root.join("schemas/fixtures/artifact-manifest-v1");
    let (valid_artifact_manifests, mut invalid_artifact_manifests) = check_suite(
        "artifact-manifest",
        &am_root.join("valid"),
        &am_root.join("invalid"),
        ContractKind::ArtifactManifest,
        &mut failures,
    )?;
    let am_crossfield_files = json_files(&am_root.join("crossfield-invalid"))?;
    if am_crossfield_files.is_empty() {
        failures.push("artifact-manifest-crossfield: no fixtures found".to_string());
    }
    for path in &am_crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::ArtifactManifest, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID artifact-manifest-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_artifact_manifests += am_crossfield_files.len();

    let ar_root = root.join("schemas/fixtures/artifact-reference-v1");
    let (valid_artifact_references, invalid_artifact_references) = check_suite(
        "artifact-reference",
        &ar_root.join("valid"),
        &ar_root.join("invalid"),
        ContractKind::ArtifactReference,
        &mut failures,
    )?;

    let ep_root = root.join("schemas/fixtures/entity-profile-v1");
    let (valid_entity_profiles, invalid_entity_profiles) = check_suite(
        "entity-profile",
        &ep_root.join("valid"),
        &ep_root.join("invalid"),
        ContractKind::EntityProfile,
        &mut failures,
    )?;

    let ca_root = root.join("schemas/fixtures/connected-account-v1");
    let (valid_connected_accounts, mut invalid_connected_accounts) = check_suite(
        "connected-account",
        &ca_root.join("valid"),
        &ca_root.join("invalid"),
        ContractKind::ConnectedAccount,
        &mut failures,
    )?;
    let ca_crossfield_files = json_files(&ca_root.join("crossfield-invalid"))?;
    if ca_crossfield_files.is_empty() {
        failures.push("connected-account-crossfield: no fixtures found".to_string());
    }
    for path in &ca_crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::ConnectedAccount, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID connected-account-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_connected_accounts += ca_crossfield_files.len();

    let ai_root = root.join("schemas/fixtures/app-identity-v1");
    let (valid_app_identities, mut invalid_app_identities) = check_suite(
        "app-identity",
        &ai_root.join("valid"),
        &ai_root.join("invalid"),
        ContractKind::AppIdentity,
        &mut failures,
    )?;
    let ai_crossfield_files = json_files(&ai_root.join("crossfield-invalid"))?;
    if ai_crossfield_files.is_empty() {
        failures.push("app-identity-crossfield: no fixtures found".to_string());
    }
    for path in &ai_crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::AppIdentity, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID app-identity-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_app_identities += ai_crossfield_files.len();

    let psn_root = root.join("schemas/fixtures/project-secret-namespace-v1");
    let (valid_project_secret_namespaces, mut invalid_project_secret_namespaces) = check_suite(
        "project-secret-namespace",
        &psn_root.join("valid"),
        &psn_root.join("invalid"),
        ContractKind::ProjectSecretNamespace,
        &mut failures,
    )?;
    let psn_crossfield_files = json_files(&psn_root.join("crossfield-invalid"))?;
    if psn_crossfield_files.is_empty() {
        failures.push("project-secret-namespace-crossfield: no fixtures found".to_string());
    }
    for path in &psn_crossfield_files {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::ProjectSecretNamespace, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID project-secret-namespace-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_project_secret_namespaces += psn_crossfield_files.len();

    let fe_root = root.join("schemas/fixtures/failure-envelope-v1");
    let (valid_failure_envelopes, mut invalid_failure_envelopes) = check_suite(
        "failure-envelope",
        &fe_root.join("valid"),
        &fe_root.join("invalid"),
        ContractKind::FailureEnvelope,
        &mut failures,
    )?;
    let fe_cf = json_files(&fe_root.join("crossfield-invalid"))?;
    if fe_cf.is_empty() {
        failures.push("failure-envelope-crossfield: no fixtures found".to_string());
    }
    for path in &fe_cf {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::FailureEnvelope, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID failure-envelope-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_failure_envelopes += fe_cf.len();

    let ane_root = root.join("schemas/fixtures/acp-normalised-event-v1");
    let (valid_acp_normalised_events, mut invalid_acp_normalised_events) = check_suite(
        "acp-normalised-event",
        &ane_root.join("valid"),
        &ane_root.join("invalid"),
        ContractKind::AcpNormalisedEvent,
        &mut failures,
    )?;
    let ane_cf = json_files(&ane_root.join("crossfield-invalid"))?;
    if ane_cf.is_empty() {
        failures.push("acp-normalised-event-crossfield: no fixtures found".to_string());
    }
    for path in &ane_cf {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::AcpNormalisedEvent, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID acp-normalised-event-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_acp_normalised_events += ane_cf.len();

    let is_root = root.join("schemas/fixtures/interaction-sink-v1");
    let (valid_interaction_sinks, mut invalid_interaction_sinks) = check_suite(
        "interaction-sink",
        &is_root.join("valid"),
        &is_root.join("invalid"),
        ContractKind::InteractionSink,
        &mut failures,
    )?;
    let is_cf = json_files(&is_root.join("crossfield-invalid"))?;
    if is_cf.is_empty() {
        failures.push("interaction-sink-crossfield: no fixtures found".to_string());
    }
    for path in &is_cf {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::InteractionSink, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID interaction-sink-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_interaction_sinks += is_cf.len();

    let ved_root = root.join("schemas/fixtures/vendor-extension-display-v1");
    let (valid_vendor_extension_displays, mut invalid_vendor_extension_displays) = check_suite(
        "vendor-extension-display",
        &ved_root.join("valid"),
        &ved_root.join("invalid"),
        ContractKind::VendorExtensionDisplay,
        &mut failures,
    )?;
    let ved_cf = json_files(&ved_root.join("crossfield-invalid"))?;
    if ved_cf.is_empty() {
        failures.push("vendor-extension-display-crossfield: no fixtures found".to_string());
    }
    for path in &ved_cf {
        let bytes = read_bounded(File::open(path)?)?;
        if validate_bytes(ContractKind::VendorExtensionDisplay, &bytes, None).is_ok() {
            failures.push(format!(
                "INVALID vendor-extension-display-crossfield unexpectedly passed ({})",
                path.display()
            ));
        }
    }
    invalid_vendor_extension_displays += ved_cf.len();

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
        valid_session_launch_specs,
        invalid_session_launch_specs,
        valid_encrypted_sync_envelopes,
        invalid_encrypted_sync_envelopes,
        valid_approval_contracts,
        invalid_approval_contracts,
        valid_artifact_manifests,
        invalid_artifact_manifests,
        valid_artifact_references,
        invalid_artifact_references,
        valid_entity_profiles,
        invalid_entity_profiles,
        valid_connected_accounts,
        invalid_connected_accounts,
        valid_app_identities,
        invalid_app_identities,
        valid_project_secret_namespaces,
        invalid_project_secret_namespaces,
        valid_failure_envelopes,
        invalid_failure_envelopes,
        valid_acp_normalised_events,
        invalid_acp_normalised_events,
        valid_interaction_sinks,
        invalid_interaction_sinks,
        valid_vendor_extension_displays,
        invalid_vendor_extension_displays,
        compatibility_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn check_suite_counts_oversized_invalid_fixture_as_rejected() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "foundry-validator-oversized-{}-{nanos}",
            std::process::id()
        ));
        let valid_dir = base.join("valid");
        let invalid_dir = base.join("invalid");
        fs::create_dir_all(&valid_dir).expect("create valid dir");
        fs::create_dir_all(&invalid_dir).expect("create invalid dir");

        let valid_fixture =
            include_bytes!("../../../schemas/fixtures/stop-hook-v1/decisions/valid/01-allow.json");
        fs::write(valid_dir.join("01-allow.json"), valid_fixture).expect("write valid fixture");

        let mut oversized = valid_fixture.to_vec();
        oversized.resize(foundry_stop_hook::MAX_DECISION_BYTES + 1, b' ');
        fs::write(invalid_dir.join("01-oversized.json"), &oversized)
            .expect("write oversized invalid fixture");

        let mut failures = Vec::new();
        let result = check_suite(
            "stop-decision",
            &valid_dir,
            &invalid_dir,
            ContractKind::StopHookDecision,
            &mut failures,
        );
        let _ = fs::remove_dir_all(&base);

        let (valid_count, invalid_count) =
            result.expect("oversized invalid fixture must not abort check_suite");
        assert_eq!(valid_count, 1);
        assert_eq!(invalid_count, 1);
        assert!(failures.is_empty(), "unexpected failures: {failures:?}");
    }
}

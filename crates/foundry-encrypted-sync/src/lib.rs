//! Canonical `agent-foundry.encrypted-sync.v1` envelope types, strict
//! deserializers, hash-chain verification, `age` X25519 sealing/opening,
//! recipient rotation, and deterministic conflict resolution.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Canonical schema version identifier for encrypted-sync v1.
pub const SCHEMA_VERSION: &str = "agent-foundry.encrypted-sync.v1";

/// Maximum allowed length for identifier fields (`bundleId`, `namespace`, `signerKeyId`).
pub const MAX_ID_LEN: usize = 128;
/// Maximum allowed number of recipients per envelope.
pub const MAX_RECIPIENTS: usize = 64;
/// Maximum allowed length of a relative file path inside a decrypted bundle.
pub const MAX_FILE_PATH_LEN: usize = 512;
/// Maximum allowed number of files inside a decrypted bundle.
pub const MAX_FILES: usize = 1024;
/// Maximum allowed decoded ciphertext size (16 MiB).
pub const MAX_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed base64-encoded ciphertext string length for 16 MiB decoded bytes.
pub const MAX_CIPHERTEXT_BASE64_LEN: usize = 22_369_624;
/// Maximum allowed total decoded plaintext content across all files in a bundle (16 MiB).
pub const MAX_TOTAL_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed validation violations collected per call.
const MAX_VIOLATIONS: usize = 64;

/// Conflict resolution policy declared on an encrypted envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ConflictPolicy {
    #[serde(rename = "explicit-conflict")]
    ExplicitConflict,
    #[serde(rename = "last-writer-wins")]
    LastWriterWins,
}

impl ConflictPolicy {
    /// Returns the canonical wire string for this policy.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitConflict => "explicit-conflict",
            Self::LastWriterWins => "last-writer-wins",
        }
    }
}

impl fmt::Display for ConflictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ConflictPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PolicyVisitor;

        impl Visitor<'_> for PolicyVisitor {
            type Value = ConflictPolicy;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ConflictPolicy string (explicit-conflict|last-writer-wins)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "explicit-conflict" => Ok(ConflictPolicy::ExplicitConflict),
                    "last-writer-wins" => Ok(ConflictPolicy::LastWriterWins),
                    _ => Err(E::custom(
                        "invalid ConflictPolicy (expected explicit-conflict|last-writer-wins)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(PolicyVisitor)
    }
}

/// Payload encoding identifier for encrypted bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum PayloadEncoding {
    #[serde(rename = "age-x25519-json-v1")]
    AgeX25519JsonV1,
}

impl PayloadEncoding {
    /// Returns the canonical wire string for this encoding.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgeX25519JsonV1 => "age-x25519-json-v1",
        }
    }
}

impl fmt::Display for PayloadEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PayloadEncoding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EncodingVisitor;

        impl Visitor<'_> for EncodingVisitor {
            type Value = PayloadEncoding;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a PayloadEncoding string (age-x25519-json-v1)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "age-x25519-json-v1" => Ok(PayloadEncoding::AgeX25519JsonV1),
                    _ => Err(E::custom(
                        "invalid PayloadEncoding (expected age-x25519-json-v1)",
                    )),
                }
            }
        }

        deserializer.deserialize_str(EncodingVisitor)
    }
}

/// Allowed POSIX file mode strings in a plaintext bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum FileMode {
    #[serde(rename = "0644")]
    Mode0644,
    #[serde(rename = "0600")]
    Mode0600,
    #[serde(rename = "0755")]
    Mode0755,
}

impl FileMode {
    /// Returns the canonical octal string for this file mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mode0644 => "0644",
            Self::Mode0600 => "0600",
            Self::Mode0755 => "0755",
        }
    }
}

impl fmt::Display for FileMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for FileMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ModeVisitor;

        impl Visitor<'_> for ModeVisitor {
            type Value = FileMode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a FileMode string (0644|0600|0755)")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "0644" => Ok(FileMode::Mode0644),
                    "0600" => Ok(FileMode::Mode0600),
                    "0755" => Ok(FileMode::Mode0755),
                    _ => Err(E::custom("invalid FileMode (expected 0644|0600|0755)")),
                }
            }
        }

        deserializer.deserialize_str(ModeVisitor)
    }
}

/// Single file entry inside the encrypted plaintext bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntryV1 {
    pub path: String,
    pub mode: FileMode,
    pub content_base64: String,
}

impl<'de> Deserialize<'de> for FileEntryV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FileEntryVisitor;

        impl<'de> Visitor<'de> for FileEntryVisitor {
            type Value = FileEntryV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a FileEntryV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut path = None;
                let mut mode = None;
                let mut content_base64 = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "path" => {
                            if path.is_some() {
                                return Err(de::Error::duplicate_field("path"));
                            }
                            path = Some(map.next_value::<String>()?);
                        }
                        "mode" => {
                            if mode.is_some() {
                                return Err(de::Error::duplicate_field("mode"));
                            }
                            mode = Some(map.next_value::<FileMode>()?);
                        }
                        "contentBase64" => {
                            if content_base64.is_some() {
                                return Err(de::Error::duplicate_field("contentBase64"));
                            }
                            content_base64 = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in FileEntryV1"));
                        }
                    }
                }

                Ok(FileEntryV1 {
                    path: path.ok_or_else(|| de::Error::missing_field("path"))?,
                    mode: mode.ok_or_else(|| de::Error::missing_field("mode"))?,
                    content_base64: content_base64
                        .ok_or_else(|| de::Error::missing_field("contentBase64"))?,
                })
            }
        }

        deserializer.deserialize_map(FileEntryVisitor)
    }
}

/// Canonical plaintext bundle encrypted inside an [`EncryptedEnvelopeV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlaintextBundleV1 {
    pub files: Vec<FileEntryV1>,
}

impl<'de> Deserialize<'de> for PlaintextBundleV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BundleVisitor;

        impl<'de> Visitor<'de> for BundleVisitor {
            type Value = PlaintextBundleV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a PlaintextBundleV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut files = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "files" => {
                            if files.is_some() {
                                return Err(de::Error::duplicate_field("files"));
                            }
                            files = Some(map.next_value::<Vec<FileEntryV1>>()?);
                        }
                        _ => {
                            return Err(de::Error::custom("unexpected field in PlaintextBundleV1"));
                        }
                    }
                }

                Ok(PlaintextBundleV1 {
                    files: files.ok_or_else(|| de::Error::missing_field("files"))?,
                })
            }
        }

        deserializer.deserialize_map(BundleVisitor)
    }
}

/// Signed, hash-chained encrypted sync envelope (`agent-foundry.encrypted-sync.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedEnvelopeV1 {
    pub schema_version: String,
    pub bundle_id: String,
    pub namespace: String,
    pub sequence: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    pub created_at: String,
    pub conflict_policy: ConflictPolicy,
    pub signer_key_id: String,
    pub signer_public_key: String,
    pub recipients: Vec<String>,
    pub payload_encoding: PayloadEncoding,
    pub ciphertext_sha256: String,
    pub ciphertext_base64: String,
    pub signature_base64: String,
}

impl<'de> Deserialize<'de> for EncryptedEnvelopeV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = EncryptedEnvelopeV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an EncryptedEnvelopeV1 JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut schema_version = None;
                let mut bundle_id = None;
                let mut namespace = None;
                let mut sequence = None;
                let mut prev_hash = None;
                let mut created_at = None;
                let mut conflict_policy = None;
                let mut signer_key_id = None;
                let mut signer_public_key = None;
                let mut recipients = None;
                let mut payload_encoding = None;
                let mut ciphertext_sha256 = None;
                let mut ciphertext_base64 = None;
                let mut signature_base64 = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schemaVersion" => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schemaVersion"));
                            }
                            schema_version = Some(map.next_value::<String>()?);
                        }
                        "bundleId" => {
                            if bundle_id.is_some() {
                                return Err(de::Error::duplicate_field("bundleId"));
                            }
                            bundle_id = Some(map.next_value::<String>()?);
                        }
                        "namespace" => {
                            if namespace.is_some() {
                                return Err(de::Error::duplicate_field("namespace"));
                            }
                            namespace = Some(map.next_value::<String>()?);
                        }
                        "sequence" => {
                            if sequence.is_some() {
                                return Err(de::Error::duplicate_field("sequence"));
                            }
                            sequence = Some(map.next_value::<u64>()?);
                        }
                        "prevHash" => {
                            if prev_hash.is_some() {
                                return Err(de::Error::duplicate_field("prevHash"));
                            }
                            // Reading as String rejects explicit `null`.
                            prev_hash = Some(map.next_value::<String>()?);
                        }
                        "createdAt" => {
                            if created_at.is_some() {
                                return Err(de::Error::duplicate_field("createdAt"));
                            }
                            created_at = Some(map.next_value::<String>()?);
                        }
                        "conflictPolicy" => {
                            if conflict_policy.is_some() {
                                return Err(de::Error::duplicate_field("conflictPolicy"));
                            }
                            conflict_policy = Some(map.next_value::<ConflictPolicy>()?);
                        }
                        "signerKeyId" => {
                            if signer_key_id.is_some() {
                                return Err(de::Error::duplicate_field("signerKeyId"));
                            }
                            signer_key_id = Some(map.next_value::<String>()?);
                        }
                        "signerPublicKey" => {
                            if signer_public_key.is_some() {
                                return Err(de::Error::duplicate_field("signerPublicKey"));
                            }
                            signer_public_key = Some(map.next_value::<String>()?);
                        }
                        "recipients" => {
                            if recipients.is_some() {
                                return Err(de::Error::duplicate_field("recipients"));
                            }
                            recipients = Some(map.next_value::<Vec<String>>()?);
                        }
                        "payloadEncoding" => {
                            if payload_encoding.is_some() {
                                return Err(de::Error::duplicate_field("payloadEncoding"));
                            }
                            payload_encoding = Some(map.next_value::<PayloadEncoding>()?);
                        }
                        "ciphertextSha256" => {
                            if ciphertext_sha256.is_some() {
                                return Err(de::Error::duplicate_field("ciphertextSha256"));
                            }
                            ciphertext_sha256 = Some(map.next_value::<String>()?);
                        }
                        "ciphertextBase64" => {
                            if ciphertext_base64.is_some() {
                                return Err(de::Error::duplicate_field("ciphertextBase64"));
                            }
                            ciphertext_base64 = Some(map.next_value::<String>()?);
                        }
                        "signatureBase64" => {
                            if signature_base64.is_some() {
                                return Err(de::Error::duplicate_field("signatureBase64"));
                            }
                            signature_base64 = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            return Err(de::Error::custom(
                                "unexpected field in EncryptedEnvelopeV1",
                            ));
                        }
                    }
                }

                Ok(EncryptedEnvelopeV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schemaVersion"))?,
                    bundle_id: bundle_id.ok_or_else(|| de::Error::missing_field("bundleId"))?,
                    namespace: namespace.ok_or_else(|| de::Error::missing_field("namespace"))?,
                    sequence: sequence.ok_or_else(|| de::Error::missing_field("sequence"))?,
                    prev_hash,
                    created_at: created_at.ok_or_else(|| de::Error::missing_field("createdAt"))?,
                    conflict_policy: conflict_policy
                        .ok_or_else(|| de::Error::missing_field("conflictPolicy"))?,
                    signer_key_id: signer_key_id
                        .ok_or_else(|| de::Error::missing_field("signerKeyId"))?,
                    signer_public_key: signer_public_key
                        .ok_or_else(|| de::Error::missing_field("signerPublicKey"))?,
                    recipients: recipients.ok_or_else(|| de::Error::missing_field("recipients"))?,
                    payload_encoding: payload_encoding
                        .ok_or_else(|| de::Error::missing_field("payloadEncoding"))?,
                    ciphertext_sha256: ciphertext_sha256
                        .ok_or_else(|| de::Error::missing_field("ciphertextSha256"))?,
                    ciphertext_base64: ciphertext_base64
                        .ok_or_else(|| de::Error::missing_field("ciphertextBase64"))?,
                    signature_base64: signature_base64
                        .ok_or_else(|| de::Error::missing_field("signatureBase64"))?,
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

/// Expected chain state used to prevent rollback, replay, or truncation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedChainState {
    pub sequence: u64,
    pub envelope_hash: String,
}

/// Outcome of comparing a local and remote [`EncryptedEnvelopeV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncResolution {
    /// Both envelopes represent the exact same sequence and hash.
    InSync,
    /// Local envelope is a direct fast-forward descendant of remote.
    FastForwardLocal,
    /// Remote envelope is a direct fast-forward descendant of local.
    FastForwardRemote,
    /// Branches diverged and at least one envelope enforces `explicit-conflict`.
    Conflict {
        local_hash: String,
        remote_hash: String,
    },
    /// Branches diverged under `last-writer-wins` and local wins deterministically.
    LastWriterWinsLocal,
    /// Branches diverged under `last-writer-wins` and remote wins deterministically.
    LastWriterWinsRemote,
}

/// Parameters for [`seal_bundle`].
pub struct SealParams<'a> {
    pub bundle_id: &'a str,
    pub namespace: &'a str,
    pub sequence: u64,
    pub prev_hash: Option<&'a str>,
    pub created_at: &'a str,
    pub conflict_policy: ConflictPolicy,
    pub signer_key_id: &'a str,
    pub signing_key: &'a SigningKey,
    pub recipients: &'a [String],
    pub files: &'a [FileEntryV1],
}

/// Errors produced by validation, crypto, chain checks, or conflict resolution.
#[derive(Debug, Error)]
pub enum EncryptedSyncError {
    #[error("envelope validation failed: {violations:?}")]
    ValidationFailed { violations: Vec<String> },
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("ciphertext SHA-256 mismatch: expected {expected}, actual {actual}")]
    CiphertextHashMismatch { expected: String, actual: String },
    #[error("chain state mismatch: {0}")]
    ChainMismatch(String),
    #[error("encryption error: {0}")]
    Encrypt(String),
    #[error("decryption error: {0}")]
    Decrypt(String),
    #[error("bundle identity mismatch: {0}")]
    BundleMismatch(String),
    #[error("plaintext bundle error: {0}")]
    InvalidPlaintext(String),
}

fn push_violation(v: &mut Vec<String>, msg: String) {
    if v.len() < MAX_VIOLATIONS {
        v.push(msg);
    }
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

/// Returns `true` when `value` is a 64-char lowercase hex SHA-256 digest.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` when `value` matches `^age1[0-9ac-hj-np-z]{58}$` and parses as an X25519 recipient.
pub fn is_valid_age_recipient(value: &str) -> bool {
    if value.len() != 62 || !value.starts_with("age1") {
        return false;
    }
    let ok_chars = value[4..].bytes().all(|b| {
        matches!(
            b,
            b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'
        )
    });
    ok_chars && age::x25519::Recipient::from_str(value).is_ok()
}

/// Returns `true` when `rel` is a safe relative path (`1..=512` Unicode chars, no leading `/`, no `..`, no `.`,
/// no empty segments, no backslashes, no NUL bytes).
pub fn is_safe_relative_path(rel: &str) -> bool {
    if !is_non_empty(rel) || rel.chars().count() > MAX_FILE_PATH_LEN {
        return false;
    }
    if rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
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

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts a civil Gregorian date to days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses and strictly validates an RFC 3339 date-time string, returning UTC
/// `(epoch_seconds, frac_digits)` where `frac_digits` has trailing `'0'` stripped
/// so lexicographical comparison matches exact decimal fraction ordering at any precision.
pub fn parse_rfc3339_utc(value: &str) -> Option<(i64, String)> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let parse_digits = |start: usize, len: usize| -> Option<u32> {
        let slice = bytes.get(start..start + len)?;
        if !slice.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };

    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }

    let year = parse_digits(0, 4)?;
    let month = parse_digits(5, 2)?;
    let day = parse_digits(8, 2)?;
    let hour = parse_digits(11, 2)?;
    let minute = parse_digits(14, 2)?;
    let second = parse_digits(17, 2)?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut idx = 19;
    let mut frac_digits = String::new();
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac_str = std::str::from_utf8(&bytes[frac_start..idx]).ok()?;
        let trimmed = frac_str.trim_end_matches('0');
        frac_digits.push_str(trimmed);
    }

    let offset_seconds: i64 = match bytes.get(idx) {
        Some(b'Z') => {
            if idx + 1 != bytes.len() {
                return None;
            }
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if idx + 6 != bytes.len() || bytes.get(idx + 3) != Some(&b':') {
                return None;
            }
            let oh = parse_digits(idx + 1, 2)?;
            let om = parse_digits(idx + 4, 2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let mag = i64::from(oh) * 3600 + i64::from(om) * 60;
            if *sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };

    let days = days_from_civil(i64::from(year), month, day);
    let local_secs =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = local_secs - offset_seconds;
    Some((utc_secs, frac_digits))
}

/// Validates an RFC 3339 date-time string with mandatory timezone designator.
pub fn is_valid_rfc3339(value: &str) -> bool {
    parse_rfc3339_utc(value).is_some()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn canonical_signing_payload(envelope: &EncryptedEnvelopeV1) -> String {
    format!(
        "{}\nbundleId={}\nnamespace={}\nsequence={}\nprevHash={}\ncreatedAt={}\nconflictPolicy={}\nsignerKeyId={}\nsignerPublicKey={}\nrecipients={}\npayloadEncoding={}\nciphertextSha256={}\n",
        SCHEMA_VERSION,
        envelope.bundle_id,
        envelope.namespace,
        envelope.sequence,
        envelope.prev_hash.as_deref().unwrap_or(""),
        envelope.created_at,
        envelope.conflict_policy.as_str(),
        envelope.signer_key_id,
        envelope.signer_public_key,
        envelope.recipients.join(","),
        envelope.payload_encoding.as_str(),
        envelope.ciphertext_sha256,
    )
}

/// Computes the canonical lowercase hex SHA-256 hash of an [`EncryptedEnvelopeV1`].
pub fn envelope_hash(envelope: &EncryptedEnvelopeV1) -> String {
    let signing_payload = canonical_signing_payload(envelope);
    let preimage = format!(
        "{SCHEMA_VERSION}.hash\n{signing_payload}signatureBase64={}\n",
        envelope.signature_base64
    );
    sha256_hex(preimage.as_bytes())
}

fn decode_verifying_key(pubkey_b64: &str) -> Result<VerifyingKey, String> {
    let bytes = BASE64_STANDARD
        .decode(pubkey_b64)
        .map_err(|_| "signerPublicKey is not valid standard base64".to_string())?;
    let key_bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signerPublicKey must decode to exactly 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "signerPublicKey is not a valid Ed25519 public key".to_string())
}

fn decode_signature(sig_b64: &str) -> Result<Signature, String> {
    let bytes = BASE64_STANDARD
        .decode(sig_b64)
        .map_err(|_| "signatureBase64 is not valid standard base64".to_string())?;
    let sig_bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "signatureBase64 must decode to exactly 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&sig_bytes))
}

fn verify_envelope_signature(envelope: &EncryptedEnvelopeV1) -> Result<(), EncryptedSyncError> {
    let key = decode_verifying_key(&envelope.signer_public_key)
        .map_err(|_| EncryptedSyncError::InvalidSignature)?;
    let sig = decode_signature(&envelope.signature_base64)
        .map_err(|_| EncryptedSyncError::InvalidSignature)?;
    let payload = canonical_signing_payload(envelope);
    key.verify(payload.as_bytes(), &sig)
        .map_err(|_| EncryptedSyncError::InvalidSignature)
}

/// Validates all schema and cryptographic-format invariants on an [`EncryptedEnvelopeV1`].
///
/// Note: this checks `ciphertextSha256` against decoded `ciphertextBase64`, key/signature
/// encoding lengths, RFC 3339 format, recipients uniqueness/format, and sequence/`prevHash` rules.
pub fn validate_envelope(envelope: &EncryptedEnvelopeV1) -> Result<(), EncryptedSyncError> {
    let mut v = Vec::new();

    if envelope.schema_version != SCHEMA_VERSION {
        push_violation(
            &mut v,
            format!("schemaVersion must equal '{SCHEMA_VERSION}'"),
        );
    }

    for (field, value) in [
        ("bundleId", envelope.bundle_id.as_str()),
        ("namespace", envelope.namespace.as_str()),
        ("signerKeyId", envelope.signer_key_id.as_str()),
    ] {
        if !is_non_empty(value) || value.chars().count() > MAX_ID_LEN {
            push_violation(
                &mut v,
                format!("{field} must be a non-empty string <= {MAX_ID_LEN} chars"),
            );
        }
    }

    if envelope.sequence < 1 {
        push_violation(&mut v, "sequence must be >= 1".to_string());
    } else if envelope.sequence == 1 {
        if envelope.prev_hash.is_some() {
            push_violation(
                &mut v,
                "prevHash must be omitted when sequence == 1".to_string(),
            );
        }
    } else {
        match &envelope.prev_hash {
            None => push_violation(&mut v, "prevHash is required when sequence > 1".to_string()),
            Some(h) if !is_sha256_hex(h) => push_violation(
                &mut v,
                "prevHash must be a 64-char lowercase hex SHA-256 string".to_string(),
            ),
            Some(_) => {}
        }
    }

    if !is_valid_rfc3339(&envelope.created_at) {
        push_violation(
            &mut v,
            "createdAt must be a valid RFC 3339 date-time string".to_string(),
        );
    }

    if let Err(msg) = decode_verifying_key(&envelope.signer_public_key) {
        push_violation(&mut v, msg);
    }

    if envelope.recipients.is_empty() || envelope.recipients.len() > MAX_RECIPIENTS {
        push_violation(
            &mut v,
            format!("recipients must contain between 1 and {MAX_RECIPIENTS} items"),
        );
    } else {
        let mut seen = BTreeSet::new();
        for (idx, recipient) in envelope.recipients.iter().enumerate() {
            if !is_valid_age_recipient(recipient) {
                push_violation(
                    &mut v,
                    format!("recipients[{idx}] is not a valid age X25519 recipient"),
                );
            } else if !seen.insert(recipient.as_str()) {
                push_violation(
                    &mut v,
                    format!("recipients[{idx}] is a duplicate recipient"),
                );
            }
        }
    }

    if !is_sha256_hex(&envelope.ciphertext_sha256) {
        push_violation(
            &mut v,
            "ciphertextSha256 must be a 64-char lowercase hex SHA-256 string".to_string(),
        );
    }

    if envelope.ciphertext_base64.is_empty()
        || envelope.ciphertext_base64.len() > MAX_CIPHERTEXT_BASE64_LEN
    {
        push_violation(
            &mut v,
            format!("ciphertextBase64 length must be between 1 and {MAX_CIPHERTEXT_BASE64_LEN}"),
        );
    } else {
        match BASE64_STANDARD.decode(&envelope.ciphertext_base64) {
            Err(_) => push_violation(
                &mut v,
                "ciphertextBase64 is not valid standard base64".to_string(),
            ),
            Ok(decoded) if decoded.is_empty() || decoded.len() > MAX_CIPHERTEXT_BYTES => {
                push_violation(
                    &mut v,
                    format!(
                        "decoded ciphertext size must be between 1 and {MAX_CIPHERTEXT_BYTES} bytes"
                    ),
                );
            }
            Ok(decoded) => {
                if is_sha256_hex(&envelope.ciphertext_sha256) {
                    let actual = sha256_hex(&decoded);
                    if actual != envelope.ciphertext_sha256 {
                        push_violation(
                            &mut v,
                            format!(
                                "ciphertextSha256 mismatch: expected {}, actual {actual}",
                                envelope.ciphertext_sha256
                            ),
                        );
                    }
                }
            }
        }
    }

    if let Err(msg) = decode_signature(&envelope.signature_base64) {
        push_violation(&mut v, msg);
    }

    if v.is_empty() {
        Ok(())
    } else {
        Err(EncryptedSyncError::ValidationFailed { violations: v })
    }
}

fn validate_and_canonicalize_files(
    files: &[FileEntryV1],
) -> Result<PlaintextBundleV1, EncryptedSyncError> {
    if files.len() > MAX_FILES {
        return Err(EncryptedSyncError::InvalidPlaintext(format!(
            "file count exceeds maximum of {MAX_FILES}"
        )));
    }
    let mut seen = BTreeSet::new();
    let mut total_bytes: usize = 0;
    let mut sorted: Vec<FileEntryV1> = Vec::with_capacity(files.len());

    for entry in files {
        if !is_safe_relative_path(&entry.path) {
            return Err(EncryptedSyncError::InvalidPlaintext(format!(
                "unsafe relative file path: '{}'",
                entry.path
            )));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(EncryptedSyncError::InvalidPlaintext(format!(
                "duplicate file path: '{}'",
                entry.path
            )));
        }
        let decoded = BASE64_STANDARD.decode(&entry.content_base64).map_err(|_| {
            EncryptedSyncError::InvalidPlaintext(format!(
                "contentBase64 is not valid standard base64 for '{}'",
                entry.path
            ))
        })?;
        total_bytes = total_bytes.checked_add(decoded.len()).ok_or_else(|| {
            EncryptedSyncError::InvalidPlaintext("total size overflow".to_string())
        })?;
        if total_bytes > MAX_TOTAL_PLAINTEXT_BYTES {
            return Err(EncryptedSyncError::InvalidPlaintext(format!(
                "total plaintext size exceeds maximum of {MAX_TOTAL_PLAINTEXT_BYTES} bytes"
            )));
        }
        sorted.push(entry.clone());
    }

    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(PlaintextBundleV1 { files: sorted })
}

fn parse_recipients(
    recipients: &[String],
) -> Result<Vec<age::x25519::Recipient>, EncryptedSyncError> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(EncryptedSyncError::ValidationFailed {
            violations: vec![format!(
                "recipients must contain between 1 and {MAX_RECIPIENTS} items"
            )],
        });
    }
    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(recipients.len());
    for (idx, r) in recipients.iter().enumerate() {
        if !is_valid_age_recipient(r) {
            return Err(EncryptedSyncError::ValidationFailed {
                violations: vec![format!(
                    "recipients[{idx}] is not a valid age X25519 recipient"
                )],
            });
        }
        if !seen.insert(r.as_str()) {
            return Err(EncryptedSyncError::ValidationFailed {
                violations: vec![format!("recipients[{idx}] is a duplicate recipient")],
            });
        }
        let rec = age::x25519::Recipient::from_str(r)
            .map_err(|e| EncryptedSyncError::Encrypt(format!("invalid recipient: {e}")))?;
        parsed.push(rec);
    }
    Ok(parsed)
}

/// Validates files, canonicalises the sorted JSON bundle, encrypts to all `age` X25519
/// recipients, hashes ciphertext, and signs the canonical envelope metadata with Ed25519.
pub fn seal_bundle(params: SealParams<'_>) -> Result<EncryptedEnvelopeV1, EncryptedSyncError> {
    let parsed_recipients = parse_recipients(params.recipients)?;
    let bundle = validate_and_canonicalize_files(params.files)?;
    let plaintext = serde_json::to_vec(&bundle)
        .map_err(|e| EncryptedSyncError::InvalidPlaintext(e.to_string()))?;

    let recipient_refs: Vec<&dyn age::Recipient> = parsed_recipients
        .iter()
        .map(|r| r as &dyn age::Recipient)
        .collect();
    let encryptor = age::Encryptor::with_recipients(recipient_refs.into_iter())
        .map_err(|e| EncryptedSyncError::Encrypt(e.to_string()))?;

    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| EncryptedSyncError::Encrypt(e.to_string()))?;
    writer
        .write_all(&plaintext)
        .map_err(|e| EncryptedSyncError::Encrypt(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| EncryptedSyncError::Encrypt(e.to_string()))?;

    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(EncryptedSyncError::Encrypt(format!(
            "ciphertext exceeds maximum of {MAX_CIPHERTEXT_BYTES} bytes"
        )));
    }

    let ciphertext_sha256 = sha256_hex(&ciphertext);
    let ciphertext_base64 = BASE64_STANDARD.encode(&ciphertext);
    let signer_public_key = BASE64_STANDARD.encode(params.signing_key.verifying_key().to_bytes());

    let mut envelope = EncryptedEnvelopeV1 {
        schema_version: SCHEMA_VERSION.to_string(),
        bundle_id: params.bundle_id.to_string(),
        namespace: params.namespace.to_string(),
        sequence: params.sequence,
        prev_hash: params.prev_hash.map(ToOwned::to_owned),
        created_at: params.created_at.to_string(),
        conflict_policy: params.conflict_policy,
        signer_key_id: params.signer_key_id.to_string(),
        signer_public_key,
        recipients: params.recipients.to_vec(),
        payload_encoding: PayloadEncoding::AgeX25519JsonV1,
        ciphertext_sha256,
        ciphertext_base64,
        signature_base64: String::new(),
    };

    let signing_payload = canonical_signing_payload(&envelope);
    let signature = params.signing_key.sign(signing_payload.as_bytes());
    envelope.signature_base64 = BASE64_STANDARD.encode(signature.to_bytes());

    validate_envelope(&envelope)?;
    Ok(envelope)
}

/// Validates envelope invariants, verifies the Ed25519 signature BEFORE decrypting,
/// checks `ciphertextSha256`, enforces `expected_chain` (if provided), decrypts with
/// the supplied `age` X25519 identity, and validates every file entry in the plaintext bundle.
pub fn open_bundle(
    envelope: &EncryptedEnvelopeV1,
    identity: &age::x25519::Identity,
    expected_chain: Option<&ExpectedChainState>,
) -> Result<PlaintextBundleV1, EncryptedSyncError> {
    validate_envelope(envelope)?;

    // Verify ciphertext integrity explicitly.
    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_base64)
        .map_err(|e| EncryptedSyncError::Decrypt(e.to_string()))?;
    let actual_sha = sha256_hex(&ciphertext);
    if actual_sha != envelope.ciphertext_sha256 {
        return Err(EncryptedSyncError::CiphertextHashMismatch {
            expected: envelope.ciphertext_sha256.clone(),
            actual: actual_sha,
        });
    }

    // Verify Ed25519 signature BEFORE attempting decryption.
    verify_envelope_signature(envelope)?;

    // Verify hash-chain continuity if caller supplied expected prior state.
    if let Some(expected) = expected_chain {
        let want_seq = expected.sequence.checked_add(1).ok_or_else(|| {
            EncryptedSyncError::ChainMismatch("expected sequence overflow".to_string())
        })?;
        if envelope.sequence != want_seq {
            return Err(EncryptedSyncError::ChainMismatch(format!(
                "expected sequence {want_seq}, got {}",
                envelope.sequence
            )));
        }
        if envelope.prev_hash.as_deref() != Some(expected.envelope_hash.as_str()) {
            return Err(EncryptedSyncError::ChainMismatch(format!(
                "expected prevHash '{}', got {:?}",
                expected.envelope_hash, envelope.prev_hash
            )));
        }
    }

    let decryptor = age::Decryptor::new(ciphertext.as_slice())
        .map_err(|e| EncryptedSyncError::Decrypt(e.to_string()))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| EncryptedSyncError::Decrypt(e.to_string()))?;

    let mut plaintext = Vec::new();
    let mut limited = reader.by_ref().take((MAX_CIPHERTEXT_BYTES as u64) + 1);
    limited
        .read_to_end(&mut plaintext)
        .map_err(|e| EncryptedSyncError::Decrypt(e.to_string()))?;
    if plaintext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(EncryptedSyncError::InvalidPlaintext(
            "decrypted payload exceeds maximum allowed size".to_string(),
        ));
    }

    let bundle: PlaintextBundleV1 = serde_json::from_slice(&plaintext)
        .map_err(|e| EncryptedSyncError::InvalidPlaintext(e.to_string()))?;
    validate_and_canonicalize_files(&bundle.files)
}

/// Opens an existing envelope with an authorised identity and re-seals the plaintext
/// bundle to `new_recipients`, advancing `sequence` by 1 and chaining `prevHash`.
pub fn rotate_recipients(
    previous: &EncryptedEnvelopeV1,
    identity: &age::x25519::Identity,
    new_recipients: &[String],
    signer_key_id: &str,
    signing_key: &SigningKey,
    created_at: &str,
) -> Result<EncryptedEnvelopeV1, EncryptedSyncError> {
    let bundle = open_bundle(previous, identity, None)?;
    let prev_hash = envelope_hash(previous);
    let next_sequence = previous.sequence.checked_add(1).ok_or_else(|| {
        EncryptedSyncError::ChainMismatch("sequence overflow on rotation".to_string())
    })?;

    seal_bundle(SealParams {
        bundle_id: &previous.bundle_id,
        namespace: &previous.namespace,
        sequence: next_sequence,
        prev_hash: Some(&prev_hash),
        created_at,
        conflict_policy: previous.conflict_policy,
        signer_key_id,
        signing_key,
        recipients: new_recipients,
        files: &bundle.files,
    })
}

/// Deterministically compares a `local` and `remote` envelope for the same bundle.
pub fn resolve_conflict(
    local: &EncryptedEnvelopeV1,
    remote: &EncryptedEnvelopeV1,
) -> Result<SyncResolution, EncryptedSyncError> {
    validate_envelope(local)?;
    validate_envelope(remote)?;

    if local.bundle_id != remote.bundle_id || local.namespace != remote.namespace {
        return Err(EncryptedSyncError::BundleMismatch(format!(
            "local ({}/{}) != remote ({}/{})",
            local.namespace, local.bundle_id, remote.namespace, remote.bundle_id
        )));
    }

    let local_hash = envelope_hash(local);
    let remote_hash = envelope_hash(remote);

    if local.sequence == remote.sequence && local_hash == remote_hash {
        return Ok(SyncResolution::InSync);
    }

    if local.sequence == remote.sequence.saturating_add(1)
        && local.prev_hash.as_deref() == Some(remote_hash.as_str())
    {
        return Ok(SyncResolution::FastForwardLocal);
    }

    if remote.sequence == local.sequence.saturating_add(1)
        && remote.prev_hash.as_deref() == Some(local_hash.as_str())
    {
        return Ok(SyncResolution::FastForwardRemote);
    }

    // Divergent branches: if either envelope demands explicit-conflict, do not auto-pick.
    if local.conflict_policy == ConflictPolicy::ExplicitConflict
        || remote.conflict_policy == ConflictPolicy::ExplicitConflict
    {
        return Ok(SyncResolution::Conflict {
            local_hash,
            remote_hash,
        });
    }

    // Both use last-writer-wins: compare sequence, then UTC createdAt instant, then envelope_hash.
    match local.sequence.cmp(&remote.sequence) {
        std::cmp::Ordering::Greater => return Ok(SyncResolution::LastWriterWinsLocal),
        std::cmp::Ordering::Less => return Ok(SyncResolution::LastWriterWinsRemote),
        std::cmp::Ordering::Equal => {}
    }

    let local_ts = parse_rfc3339_utc(&local.created_at).ok_or_else(|| {
        EncryptedSyncError::ValidationFailed {
            violations: vec!["local createdAt invalid RFC 3339".to_string()],
        }
    })?;
    let remote_ts = parse_rfc3339_utc(&remote.created_at).ok_or_else(|| {
        EncryptedSyncError::ValidationFailed {
            violations: vec!["remote createdAt invalid RFC 3339".to_string()],
        }
    })?;

    match local_ts.cmp(&remote_ts) {
        std::cmp::Ordering::Greater => return Ok(SyncResolution::LastWriterWinsLocal),
        std::cmp::Ordering::Less => return Ok(SyncResolution::LastWriterWinsRemote),
        std::cmp::Ordering::Equal => {}
    }

    if local_hash >= remote_hash {
        Ok(SyncResolution::LastWriterWinsLocal)
    } else {
        Ok(SyncResolution::LastWriterWinsRemote)
    }
}

/// Helper returning the Bech32 recipient string for an [`age::x25519::Identity`] (testing/CLI).
pub fn identity_public_recipient(identity: &age::x25519::Identity) -> String {
    identity.to_public().to_string()
}

/// Zeroizes/exposes nothing: small guard helper to confirm identity is usable without leaking secret.
pub fn identity_is_x25519(identity: &age::x25519::Identity) -> bool {
    identity
        .to_string()
        .expose_secret()
        .starts_with("AGE-SECRET-KEY-1")
}

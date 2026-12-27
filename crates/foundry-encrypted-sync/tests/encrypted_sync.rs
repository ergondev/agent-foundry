use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::SigningKey;
use foundry_encrypted_sync::{
    ConflictPolicy, EncryptedEnvelopeV1, EncryptedSyncError, ExpectedChainState, FileEntryV1,
    FileMode, PayloadEncoding, SealParams, SyncResolution, envelope_hash,
    identity_public_recipient, is_safe_relative_path, is_valid_rfc3339, open_bundle,
    parse_rfc3339_utc, resolve_conflict, rotate_recipients, seal_bundle, validate_envelope,
};
use sha2::{Digest, Sha256};
use std::path::Path;

fn signing_key_from_byte(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sample_files() -> Vec<FileEntryV1> {
    vec![
        FileEntryV1 {
            path: "z-last/config.toml".to_string(),
            mode: FileMode::Mode0644,
            content_base64: BASE64_STANDARD.encode(b"mode = \"sync\"\n"),
        },
        FileEntryV1 {
            path: "a-first/profile.env".to_string(),
            mode: FileMode::Mode0600,
            content_base64: BASE64_STANDARD.encode(b"KEY=value\n"),
        },
    ]
}

#[test]
fn round_trip_seal_open_and_canonical_sort() {
    let id1 = age::x25519::Identity::generate();
    let rec1 = identity_public_recipient(&id1);
    let sk = signing_key_from_byte(7);

    let env = seal_bundle(SealParams {
        bundle_id: "bundle-alpha",
        namespace: "workstation",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec1),
        files: &sample_files(),
    })
    .expect("seal must succeed");

    assert_eq!(env.schema_version, "agent-foundry.encrypted-sync.v1");
    assert_eq!(env.payload_encoding, PayloadEncoding::AgeX25519JsonV1);
    assert!(env.prev_hash.is_none());

    let opened = open_bundle(&env, &id1, None).expect("open must succeed");
    assert_eq!(opened.files.len(), 2);
    assert_eq!(opened.files[0].path, "a-first/profile.env");
    assert_eq!(opened.files[1].path, "z-last/config.toml");

    // Verify JSON round-trip preserves exact envelope hash.
    let json_text = serde_json::to_string(&env).expect("serialize");
    let parsed: EncryptedEnvelopeV1 = serde_json::from_str(&json_text).expect("deserialize");
    assert_eq!(envelope_hash(&env), envelope_hash(&parsed));
}

#[test]
fn rejects_tampered_metadata_ciphertext_and_signature() {
    let id1 = age::x25519::Identity::generate();
    let rec1 = identity_public_recipient(&id1);
    let sk = signing_key_from_byte(9);

    let env = seal_bundle(SealParams {
        bundle_id: "bundle-tamper",
        namespace: "workstation",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: &[rec1],
        files: &sample_files(),
    })
    .expect("seal must succeed");

    // Tampered metadata field (signature must fail before decrypt).
    let mut bad_meta = env.clone();
    bad_meta.namespace = "tampered".to_string();
    assert!(matches!(
        open_bundle(&bad_meta, &id1, None),
        Err(EncryptedSyncError::InvalidSignature)
    ));

    // Tampered ciphertext bytes with recomputed hash (signature must still fail).
    let mut bad_ct = env.clone();
    let mut raw_ct = BASE64_STANDARD.decode(&bad_ct.ciphertext_base64).unwrap();
    raw_ct[0] ^= 0xff;
    bad_ct.ciphertext_sha256 = sha256_hex(&raw_ct);
    bad_ct.ciphertext_base64 = BASE64_STANDARD.encode(&raw_ct);
    assert!(matches!(
        open_bundle(&bad_ct, &id1, None),
        Err(EncryptedSyncError::InvalidSignature)
    ));

    // Tampered ciphertext bytes with stale hash (validation catches hash mismatch).
    let mut stale_hash = env.clone();
    stale_hash.ciphertext_base64 = BASE64_STANDARD.encode(&raw_ct);
    assert!(matches!(
        open_bundle(&stale_hash, &id1, None),
        Err(EncryptedSyncError::ValidationFailed { .. })
    ));

    // Tampered signature byte.
    let mut bad_sig = env;
    let mut raw_sig = BASE64_STANDARD.decode(&bad_sig.signature_base64).unwrap();
    raw_sig[0] ^= 0x01;
    bad_sig.signature_base64 = BASE64_STANDARD.encode(&raw_sig);
    assert!(matches!(
        open_bundle(&bad_sig, &id1, None),
        Err(EncryptedSyncError::InvalidSignature)
    ));
}

#[test]
fn hash_chain_and_rollback_detection() {
    let id1 = age::x25519::Identity::generate();
    let rec1 = identity_public_recipient(&id1);
    let sk = signing_key_from_byte(11);

    let seq1 = seal_bundle(SealParams {
        bundle_id: "bundle-chain",
        namespace: "nodes",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec1),
        files: &sample_files(),
    })
    .expect("seq1");
    let seq1_hash = envelope_hash(&seq1);

    let seq2 = seal_bundle(SealParams {
        bundle_id: "bundle-chain",
        namespace: "nodes",
        sequence: 2,
        prev_hash: Some(&seq1_hash),
        created_at: "2026-12-27T12:05:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: &[rec1],
        files: &sample_files(),
    })
    .expect("seq2");

    let expected = ExpectedChainState {
        sequence: 1,
        envelope_hash: seq1_hash.clone(),
    };
    assert!(open_bundle(&seq2, &id1, Some(&expected)).is_ok());

    // Rollback to seq1 when chain expects seq2 must fail.
    assert!(matches!(
        open_bundle(&seq1, &id1, Some(&expected)),
        Err(EncryptedSyncError::ChainMismatch(_))
    ));

    // Wrong prevHash must fail.
    let wrong_expected = ExpectedChainState {
        sequence: 1,
        envelope_hash: "0".repeat(64),
    };
    assert!(matches!(
        open_bundle(&seq2, &id1, Some(&wrong_expected)),
        Err(EncryptedSyncError::ChainMismatch(_))
    ));
}

#[test]
fn recipient_rotation_and_revocation() {
    let old_id = age::x25519::Identity::generate();
    let kept_id = age::x25519::Identity::generate();
    let new_id = age::x25519::Identity::generate();
    let sk = signing_key_from_byte(13);

    let initial_recipients = vec![
        identity_public_recipient(&old_id),
        identity_public_recipient(&kept_id),
    ];
    let seq1 = seal_bundle(SealParams {
        bundle_id: "bundle-rotate",
        namespace: "dotfiles",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: &initial_recipients,
        files: &sample_files(),
    })
    .expect("seq1");

    let rotated_recipients = vec![
        identity_public_recipient(&kept_id),
        identity_public_recipient(&new_id),
    ];
    let seq2 = rotate_recipients(
        &seq1,
        &kept_id,
        &rotated_recipients,
        "signer-1",
        &sk,
        "2026-12-27T12:10:00Z",
    )
    .expect("rotation must succeed");

    assert_eq!(seq2.sequence, 2);
    assert_eq!(
        seq2.prev_hash.as_deref(),
        Some(envelope_hash(&seq1).as_str())
    );
    assert!(open_bundle(&seq2, &kept_id, None).is_ok());
    assert!(open_bundle(&seq2, &new_id, None).is_ok());
    assert!(matches!(
        open_bundle(&seq2, &old_id, None),
        Err(EncryptedSyncError::Decrypt(_))
    ));
}

#[test]
fn conflict_resolution_all_cases() {
    let id = age::x25519::Identity::generate();
    let rec = identity_public_recipient(&id);
    let sk = signing_key_from_byte(17);

    let seq1_ec = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    let seq1_ec_hash = envelope_hash(&seq1_ec);

    // InSync
    assert_eq!(
        resolve_conflict(&seq1_ec, &seq1_ec).unwrap(),
        SyncResolution::InSync
    );

    // FastForwardRemote / FastForwardLocal
    let seq2_ec = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&seq1_ec_hash),
        created_at: "2026-12-27T12:01:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    assert_eq!(
        resolve_conflict(&seq1_ec, &seq2_ec).unwrap(),
        SyncResolution::FastForwardRemote
    );
    assert_eq!(
        resolve_conflict(&seq2_ec, &seq1_ec).unwrap(),
        SyncResolution::FastForwardLocal
    );

    // Divergent explicit-conflict
    let seq2_ec_alt = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&seq1_ec_hash),
        created_at: "2026-12-27T12:02:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    assert!(matches!(
        resolve_conflict(&seq2_ec, &seq2_ec_alt).unwrap(),
        SyncResolution::Conflict { .. }
    ));

    // Divergent last-writer-wins: higher sequence wins
    let lww_seq2 = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    let lww_seq3 = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 3,
        prev_hash: Some(&"b".repeat(64)),
        created_at: "2026-12-27T11:00:00Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    assert_eq!(
        resolve_conflict(&lww_seq2, &lww_seq3).unwrap(),
        SyncResolution::LastWriterWinsRemote
    );
    assert_eq!(
        resolve_conflict(&lww_seq3, &lww_seq2).unwrap(),
        SyncResolution::LastWriterWinsLocal
    );

    // Divergent last-writer-wins: same sequence, later UTC instant wins (cross-offset)
    let lww_earlier = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T19:00:00+07:00", // 12:00:00Z
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    let lww_later = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:01Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    assert_eq!(
        resolve_conflict(&lww_earlier, &lww_later).unwrap(),
        SyncResolution::LastWriterWinsRemote
    );

    // Divergent last-writer-wins: same sequence, sub-nanosecond timestamps preserve exact ordering
    let lww_subns_a = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:00.0000000001Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    let lww_subns_b = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:00.0000000002Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    assert_eq!(
        resolve_conflict(&lww_subns_a, &lww_subns_b).unwrap(),
        SyncResolution::LastWriterWinsRemote
    );
    assert_eq!(
        resolve_conflict(&lww_subns_b, &lww_subns_a).unwrap(),
        SyncResolution::LastWriterWinsLocal
    );

    // Divergent last-writer-wins: same sequence & instant, higher hash wins deterministically
    let lww_tie_a = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: std::slice::from_ref(&rec),
        files: &sample_files(),
    })
    .unwrap();
    let lww_tie_b = seal_bundle(SealParams {
        bundle_id: "bundle-cr",
        namespace: "sync",
        sequence: 2,
        prev_hash: Some(&"a".repeat(64)),
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::LastWriterWins,
        signer_key_id: "signer-1",
        signing_key: &sk,
        recipients: &[rec],
        files: &sample_files(),
    })
    .unwrap();
    let expected_tie = if envelope_hash(&lww_tie_a) >= envelope_hash(&lww_tie_b) {
        SyncResolution::LastWriterWinsLocal
    } else {
        SyncResolution::LastWriterWinsRemote
    };
    assert_eq!(
        resolve_conflict(&lww_tie_a, &lww_tie_b).unwrap(),
        expected_tie
    );
}

#[test]
fn strict_deserialization_and_validation_helpers() {
    assert!(is_valid_rfc3339("2024-02-29T23:59:59.123Z"));
    assert!(!is_valid_rfc3339("2026-02-29T12:00:00Z"));
    assert!(!is_valid_rfc3339("2026-12-27T24:00:00Z"));
    assert!(!is_valid_rfc3339("2026-12-27T12:00:00+24:00"));
    assert!(!is_valid_rfc3339("2026-12-27T12:00:00+01:60"));
    assert_eq!(
        parse_rfc3339_utc("2026-12-27T19:00:00+07:00"),
        parse_rfc3339_utc("2026-12-27T12:00:00Z")
    );
    assert_eq!(
        parse_rfc3339_utc("2026-12-27T12:00:00.50Z"),
        parse_rfc3339_utc("2026-12-27T12:00:00.5Z")
    );
    assert!(
        parse_rfc3339_utc("2026-12-27T12:00:00.0000000001Z")
            < parse_rfc3339_utc("2026-12-27T12:00:00.0000000002Z")
    );

    // 65-char multibyte UTF-8 identifier (130 bytes, 65 Unicode scalar values) must pass <= 128 chars.
    let id_unicode = age::x25519::Identity::generate();
    let rec_unicode = identity_public_recipient(&id_unicode);
    let sk_unicode = signing_key_from_byte(23);
    let multibyte_65: String = "é".repeat(65);
    assert_eq!(multibyte_65.len(), 130);
    assert_eq!(multibyte_65.chars().count(), 65);
    let unicode_env = seal_bundle(SealParams {
        bundle_id: &multibyte_65,
        namespace: "ns",
        sequence: 1,
        prev_hash: None,
        created_at: "2026-12-27T12:00:00Z",
        conflict_policy: ConflictPolicy::ExplicitConflict,
        signer_key_id: "signer-1",
        signing_key: &sk_unicode,
        recipients: &[rec_unicode],
        files: &sample_files(),
    })
    .expect("65-char multibyte UTF-8 bundleId must be accepted");
    validate_envelope(&unicode_env).expect("validate_envelope must accept 65-char multibyte id");
    // 129-char multibyte UTF-8 identifier must fail (> 128 chars).
    let mut too_long = unicode_env;
    too_long.bundle_id = "é".repeat(129);
    assert!(validate_envelope(&too_long).is_err());

    assert!(is_safe_relative_path("ssh/config"));
    assert!(is_safe_relative_path(&"é".repeat(300)));
    assert!(!is_safe_relative_path(&"é".repeat(513)));
    assert!(!is_safe_relative_path("/etc/passwd"));
    assert!(!is_safe_relative_path("../secret"));
    assert!(!is_safe_relative_path("a/./b"));
    assert!(!is_safe_relative_path("a\\b"));
    assert!(!is_safe_relative_path("a\0b"));

    // Reject duplicate keys and object-form enums.
    let dup = r#"{"schemaVersion":"agent-foundry.encrypted-sync.v1","schemaVersion":"agent-foundry.encrypted-sync.v1"}"#;
    assert!(serde_json::from_str::<EncryptedEnvelopeV1>(dup).is_err());
    assert!(serde_json::from_str::<ConflictPolicy>(r#"{"explicit-conflict":null}"#).is_err());
    assert!(serde_json::from_str::<PayloadEncoding>(r#"{"age-x25519-json-v1":null}"#).is_err());
}

#[test]
fn fixtures_match_crate_validator() {
    let base =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/fixtures/encrypted-sync-v1");
    let valid_dir = base.join("valid");
    let invalid_dir = base.join("invalid");

    let mut valid_count = 0usize;
    for entry in std::fs::read_dir(&valid_dir).expect("valid fixtures dir") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let text = std::fs::read_to_string(&path).unwrap();
            let env: EncryptedEnvelopeV1 =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            validate_envelope(&env).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            valid_count += 1;
        }
    }
    assert!(valid_count >= 3, "expected at least 3 valid fixtures");

    let mut invalid_count = 0usize;
    for entry in std::fs::read_dir(&invalid_dir).expect("invalid fixtures dir") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let text = std::fs::read_to_string(&path).unwrap();
            let parsed = serde_json::from_str::<EncryptedEnvelopeV1>(&text);
            if let Ok(env) = parsed {
                assert!(
                    validate_envelope(&env).is_err(),
                    "invalid fixture unexpectedly passed: {}",
                    path.display()
                );
            }
            invalid_count += 1;
        }
    }
    assert!(invalid_count >= 7, "expected at least 7 invalid fixtures");
}

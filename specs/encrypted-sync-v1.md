# Encrypted Sync Bundle Contract (`agent-foundry.encrypted-sync.v1`)

- **Schema version:** `agent-foundry.encrypted-sync.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/encrypted-sync-v1.schema.json`
- **Rust crate:** `crates/foundry-encrypted-sync`

## 1. Purpose and Scope

`agent-foundry.encrypted-sync.v1` defines a zero-trust, versioned, hash-chained encrypted file bundle format designed to be stored in ordinary Git repositories (for example workstation SSH profiles, dotfile overlays, node configs, and agent state) without exposing plaintext files to the Git host.

It is clean-room MIT-licensed, uses only standard permissive cryptographic primitives (`age` X25519 encryption, Ed25519 signatures, SHA-256 hashing), works cleanly alongside `agent-depot` and any standard Git remote, and requires no daemon or custom Git transport.

## 2. Wire Format (`EncryptedEnvelopeV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.encrypted-sync.v1"`. |
| `bundleId` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=128` chars. |
| `namespace` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=128` chars. |
| `sequence` | integer | Yes | `uint64 >= 1`. Strictly increasing within a chain. |
| `prevHash` | string | Conditional | MUST be omitted when `sequence == 1`. MUST be present and match `^[0-9a-f]{64}$` (lowercase hex SHA-256 of the previous envelope's `envelope_hash`) when `sequence > 1`. Never `null`. |
| `createdAt` | string | Yes | Strict RFC 3339 date-time string with mandatory timezone designator (`Z` or `±HH:MM`). |
| `conflictPolicy` | string | Yes | Exact lowercase enum string: `"explicit-conflict"` or `"last-writer-wins"`. |
| `signerKeyId` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=128` chars. |
| `signerPublicKey` | string | Yes | Standard base64 (with padding) encoding of a 32-byte Ed25519 public key. |
| `recipients` | string[] | Yes | Non-empty array (max 64 items) of deduplicated `age` X25519 recipient strings matching `^age1[0-9ac-hj-np-z]{58}$`. |
| `payloadEncoding` | string | Yes | Exact enum string: `"age-x25519-json-v1"`. |
| `ciphertextSha256` | string | Yes | 64-char lowercase hex SHA-256 digest of the decoded `ciphertextBase64` bytes. |
| `ciphertextBase64` | string | Yes | Standard base64 (with padding) encoding of the `age` ciphertext. Decoded size bounded to `16 MiB` (`16_777_216` bytes); base64 string bounded accordingly (`22_369_624` chars). |
| `signatureBase64` | string | Yes | Standard base64 (with padding) encoding of a 64-byte Ed25519 signature over the canonical signing payload. |

## 3. Plaintext Payload (`age-x25519-json-v1`)

Before encryption, the plaintext bundle is serialized as canonical compact JSON:

```json
{
  "files": [
    {
      "path": "config/profile.toml",
      "mode": "0600",
      "contentBase64": "..."
    }
  ]
}
```

Invariants enforced on both `seal_bundle` and `open_bundle`:

1. `files` is sorted strictly by `path` in lexicographical UTF-8 byte order.
2. Duplicate `path` entries are rejected.
3. Every `path` is a safe relative path (`1..=512` chars): no leading `/`, no `..`, no `.`, no empty segments (`//`), no backslashes (`\`), and no NUL bytes (`\0`).
4. `mode` MUST be one of `"0644"`, `"0600"`, or `"0755"`.
5. `contentBase64` is standard base64 (with padding).
6. Bounded limits: max `1024` files per bundle, max `16 MiB` (`16_777_216` bytes) total decoded file content per bundle.

## 4. Canonical Signing Payload and Hash Chain

### 4.1 Domain-Separated Signing Payload

`signatureBase64` is the Ed25519 signature over the UTF-8 bytes of:

```
agent-foundry.encrypted-sync.v1\n
bundleId=<bundleId>\n
namespace=<namespace>\n
sequence=<sequence>\n
prevHash=<prevHash or empty>\n
createdAt=<createdAt>\n
conflictPolicy=<conflictPolicy>\n
signerKeyId=<signerKeyId>\n
signerPublicKey=<signerPublicKey>\n
recipients=<comma-joined recipients>\n
payloadEncoding=<payloadEncoding>\n
ciphertextSha256=<ciphertextSha256>\n
```

Every field covered by the signature is bound in a fixed canonical order. Verification MUST check the Ed25519 signature BEFORE attempting `age` decryption.

### 4.2 Envelope Hash (`envelope_hash`)

`envelope_hash` is the lowercase hex SHA-256 digest of the UTF-8 bytes of:

```
agent-foundry.encrypted-sync.v1.hash\n
<canonical signing payload>
signatureBase64=<signatureBase64>\n
```

For any sequence `N + 1`, `prevHash` MUST equal `envelope_hash(N)`. Callers supply `ExpectedChainState { sequence, envelope_hash }` to `open_bundle` to detect rollback, truncation, replay, or branch tampering.

## 5. Recipient Key Rotation and Revocation

To rotate recipients or revoke access:

1. Call `open_bundle` with an authorised `age::x25519::Identity` (and optional `ExpectedChainState`).
2. Update the recipient list (removing revoked keys and/or adding new keys).
3. Re-seal the plaintext bundle using `rotate_recipients`, which sets:
   - `sequence = previous.sequence + 1`
   - `prevHash = envelope_hash(previous)`
   - Fresh `createdAt` timestamp
   - Updated `recipients` list
   - Newly encrypted ciphertext (fresh `age` file key) and fresh Ed25519 signature.

Revoked identities cannot decrypt the rotated envelope because the fresh `age` file key is wrapped only for the new recipient list.

## 6. Deterministic Conflict Resolution

`resolve_conflict(local, remote)` validates both envelopes, confirms matching `bundleId` and `namespace`, computes `local_hash` and `remote_hash`, and returns:

1. **`InSync`**: `local.sequence == remote.sequence && local_hash == remote_hash`.
2. **`FastForwardLocal`**: `local.sequence == remote.sequence.saturating_add(1) && local.prev_hash == Some(remote_hash)` (local is already ahead of remote).
3. **`FastForwardRemote`**: `remote.sequence == local.sequence.saturating_add(1) && remote.prev_hash == Some(local_hash)` (remote advances cleanly from local).
4. **Divergent branches**:
   - Under `"explicit-conflict"` (if either envelope uses `"explicit-conflict"`, to avoid silent data loss): return `Conflict { local_hash, remote_hash }`.
   - Under `"last-writer-wins"` (both envelopes use `"last-writer-wins"`): choose the deterministic winner by:
     1. Higher `sequence`
     2. Later `createdAt` UTC instant (parsed with timezone offset applied, preserving full arbitrary-length fractional second precision with trailing zeroes normalized)
     3. Lexicographically higher `envelope_hash` as deterministic tie-breaker.
     Returns `LastWriterWinsLocal` or `LastWriterWinsRemote`.

## 7. Security Invariants

1. **Verify before decrypt:** `open_bundle` validates envelope invariants, verifies `ciphertextSha256`, verifies the Ed25519 signature against `signerPublicKey`, and verifies `ExpectedChainState` BEFORE invoking `age` decryption.
2. **Duplicate-key and unknown-field rejection:** All JSON deserializers reject unknown fields and duplicate keys.
3. **String-only enums:** `ConflictPolicy` and `PayloadEncoding` accept only exact lowercase JSON strings via `Visitor::visit_str`.
4. **Strict RFC 3339:** Leap-year-aware calendar validation, clock `0..=23:0..=59:0..=59`, and offset `0..=23:0..=59`.
5. **No `null` on non-nullable fields:** `prevHash` MUST be omitted on sequence 1 and present as a 64-char lowercase hex string on sequence > 1. Explicit `null` is rejected.
6. **Clean-room permissive licensing:** Zero GPL/AGPL dependencies; all direct and transitive Rust crates use permissive licenses (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, CC0-1.0, etc.).
7. **Validator and MCP transport size limits:** `foundry-validate` accepts up to `24 MiB` JSON (`MAX_ENCRYPTED_SYNC_JSON_BYTES`) for `encrypted-sync` file/stdin validation to cover full `16 MiB` ciphertext envelopes. `foundry-mcp` keeps a `2 MiB` stdio JSON-RPC line cap (`MAX_LINE_BYTES`) for inline control-plane validation; validate larger envelopes via `foundry-validate validate encrypted-sync <path|->`.
8. **Character-count bounds:** Identifier and relative-path length bounds (`bundleId`, `namespace`, `signerKeyId` `<= 128`, `path` `<= 512`) count Unicode scalar values, matching JSON Schema `maxLength` and Python `len()`. Byte limits apply only where explicitly stated (decoded ciphertext and plaintext file content sizes).

# Artifact Manifest Contract (`agent-foundry.artifact-manifest.v1`)

- **Schema version:** `agent-foundry.artifact-manifest.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/artifact-manifest-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/artifact_contracts.rs`

## 1. Purpose and Scope

`agent-foundry.artifact-manifest.v1` describes a self-contained static artifact bundle produced or consumed by agents and host runtimes. It defines bundle metadata, asset integrity digests, Content Security Policy (CSP) hashes, and optional declarations for host-registered capabilities.

### Static-Only Boundary

This contract intentionally contains **no** user management, authentication, multi-tenant ACLs, billing, or backend storage bindings. Storage, access policy, and capability provisioning remain host concerns expressed through policy hooks outside this manifest.

## 2. Wire Format (`ArtifactManifestV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys. Optional fields MUST be omitted rather than set to `null`.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.artifact-manifest.v1"`. |
| `artifactId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (`1..=128` chars). |
| `title` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=256` chars. |
| `summary` | string | No | Non-empty, non-whitespace (`\S`), `1..=2048` chars. Never `null`. |
| `version` | string | Yes | Valid SemVer 2.0.0 string (`5..=128` chars). |
| `entry` | string | Yes | Safe NFC-normalized relative POSIX path (`1..=512` chars). MUST match an entry in `assets`. |
| `deliveryMode` | string | Yes | Exact enum: `"singlefile"` or `"multi-file"`. |
| `thumbnail` | string | No | Safe NFC-normalized relative POSIX path (`1..=512` chars). When present, MUST match an entry in `assets`. Never `null`. |
| `assets` | object[] | Yes | `1..=4096` `ArtifactAssetV1` entries with unique case-folded paths. |
| `csp` | object | Yes | `ArtifactCspV1` containing `scriptHashes` and `styleHashes`. |
| `hostCapabilities` | object | No | `HostCapabilitiesV1` declaring `required` and/or `optional` host-registered entries. Never `null`. |

### 2.1 `ArtifactAssetV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `path` | string | Yes | Safe NFC-normalized relative POSIX path (`1..=512` chars). |
| `mediaType` | string | Yes | Valid MIME media type (`3..=128` chars), e.g. `text/html; charset=utf-8`. |
| `sha256` | string | Yes | 64-character lowercase hexadecimal SHA-256 digest of the asset bytes. |
| `sizeBytes` | integer | Yes | Non-negative `uint64` byte length (`0..=18446744073709551615`). Booleans rejected. |

### 2.2 `ArtifactCspV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `scriptHashes` | string[] | Yes | Up to `256` unique strings matching `^sha256-[A-Za-z0-9+/]+={0,2}$`. |
| `styleHashes` | string[] | Yes | Up to `256` unique strings matching `^sha256-[A-Za-z0-9+/]+={0,2}$`. |

## 3. Path Normalization and Collision Rules

Every path field (`entry`, `thumbnail`, and `assets[].path`) MUST satisfy:

1. Length `1..=512` Unicode scalar values, containing at least one non-whitespace character.
2. Relative POSIX form: no leading `/`, no backslashes (`\`), no NUL bytes (`\0`), no empty segments (`//`), and no `.` or `..` segments.
3. Unicode **NFC** normalized. Non-NFC paths (for example NFD combining sequences that differ from their NFC form) are rejected to avoid cross-platform mismatches.
4. Unique under Unicode case-folding across `assets`. Two entries such as `assets/Logo.png` and `assets/logo.png` are rejected to avoid collisions on case-insensitive filesystems.
5. `entry` MUST exist in `assets` by exact path match.
6. If `thumbnail` is present, it MUST exist in `assets` by exact path match.

## 4. Host-Registered Capability Catalogue (`hostCapabilities`)

Artifacts often need embedded libraries, SDKs, APIs, or tools supplied by the host runtime without hardcoding any vendor backend into the public manifest format. The optional `hostCapabilities` object lets an artifact declare these dependencies generically:

```json
{
  "hostCapabilities": {
    "required": [
      {
        "id": "runtime:storage-kv",
        "kind": "sdk",
        "versionRange": ">=1.0.0, <2.0.0",
        "purpose": "Persist user-approved filter presets in the host store."
      }
    ],
    "optional": [
      {
        "id": "charts:vega-lite",
        "kind": "library",
        "versionRange": "^5.0.0",
        "purpose": "Render interactive Vega-Lite specifications."
      }
    ]
  }
}
```

### 4.1 `HostCapabilityEntryV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `id` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars). |
| `kind` | string | Yes | Exact enum: `"library"`, `"sdk"`, `"api"`, or `"tool"`. |
| `versionRange` | string | No | Valid SemVer version requirement (`1..=128` chars). Never `null`. |
| `purpose` | string | No | Human-readable rationale (`1..=512` chars). Never `null`. |

### 4.2 Discovery and Pre-Launch Verification

- Every capability `id` MUST be unique across the combined `required` and `optional` arrays.
- Before launching an artifact, the host runtime compares `required` entries against its registered capability catalogue (matching both `id`, `kind`, and optional `versionRange`). If any `required` capability is absent or incompatible, the host MUST fail closed before rendering.
- Missing `optional` capabilities MUST NOT block launch; the host SHOULD advertise which optional capabilities were bound so the artifact can degrade gracefully.

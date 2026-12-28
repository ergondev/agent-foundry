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

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic/cross-field validator (`validate_artifact_manifest_stdlib` or `foundry_validator::validate_artifact_manifest_value`) to enforce Unicode NFC normalization, full Unicode case-folding uniqueness across `assets[].path`, `entry`/`thumbnail` membership in `assets`, cross-bucket capability ID uniqueness, strict `sizeBytes` integer typing (rejecting floats such as `1.0`), and `u64` SemVer bounds.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.artifact-manifest.v1"`. |
| `artifactId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (`1..=128` chars). |
| `title` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=256` chars, no ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`). |
| `summary` | string | No | Non-empty, non-whitespace (`\S`), `1..=2048` chars. Never `null`. |
| `version` | string | Yes | Valid SemVer 2.0.0 string with ASCII digits only (`5..=128` chars). |
| `entry` | string | Yes | Safe NFC-normalized relative POSIX path (`1..=512` chars). MUST match an entry in `assets`. |
| `deliveryMode` | string | Yes | Exact enum: `"singlefile"` or `"multi-file"`. |
| `thumbnail` | string | No | Safe NFC-normalized relative POSIX path (`1..=512` chars). When present, MUST match an entry in `assets`. Never `null`. |
| `assets` | object[] | Yes | `1..=4096` `ArtifactAssetV1` entries with unique full-Unicode case-folded paths. |
| `csp` | object | Yes | `ArtifactCspV1` containing `scriptHashes` and `styleHashes`. |
| `hostCapabilities` | object | No | `HostCapabilitiesV1` declaring `required` and/or `optional` host-registered entries. Never `null`. |

### 2.1 `ArtifactAssetV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `path` | string | Yes | Safe NFC-normalized relative POSIX path (`1..=512` chars). |
| `mediaType` | string | Yes | Valid MIME media type (`3..=128` chars), e.g. `text/html; charset=utf-8`. Only spaces and tabs (`[ \t]*`) allowed after `;` (no CR/LF). |
| `sha256` | string | Yes | 64-character lowercase hexadecimal SHA-256 digest of the asset bytes. |
| `sizeBytes` | integer | Yes | Non-negative `uint64` byte length (`0..=18446744073709551615`). Booleans, floats (e.g. `1.0`), and `-0` rejected. |

### 2.2 `ArtifactCspV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `scriptHashes` | string[] | Yes | Up to `256` unique exact SHA-256 CSP hashes matching `^sha256-[A-Za-z0-9+/]{43}=$` (`51` chars). |
| `styleHashes` | string[] | Yes | Up to `256` unique exact SHA-256 CSP hashes matching `^sha256-[A-Za-z0-9+/]{43}=$` (`51` chars). |

## 3. Path Normalization and Collision Rules

Every path field (`entry`, `thumbnail`, and `assets[].path`) MUST satisfy:

1. Length `1..=512` Unicode scalar values, containing at least one non-whitespace character, with no leading or trailing whitespace on the path or any segment.
2. Relative POSIX form: no leading `/`, no trailing `/`, no backslashes (`\`), no colons (`:`, blocking Windows drive letters and alternate data streams), no empty segments (`//`), and no `.` or `..` segments.
3. No ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`) and no Unicode bidirectional override/isolate characters (`U+202A..=U+202E`, `U+2066..=U+2069`).
4. Unicode **NFC** normalized (verified via full UAX #15 NFC check, rejecting decomposed sequences such as Cyrillic `и` + U+0306, U+212B, and U+2126 while accepting valid NFC sequences such as `x` + U+0301).
5. Unique under full Unicode case-folding (C+F, matching Python `str.casefold()`) across `assets`. Collisions such as `assets/Logo.png`/`assets/logo.png`, `ſ`/`s`, `ﬀ`/`ff`, `ς`/`σ`, `µ`/`μ`, and `straße.js`/`STRASSE.js` are rejected.
6. `entry` MUST exist in `assets` by exact path match.
7. If `thumbnail` is present, it MUST exist in `assets` by exact path match.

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
| `versionRange` | string | No | Valid SemVer comparator range (`*` alone, or `1..=32` comma-separated strict `MAJOR.MINOR.PATCH` comparators with optional `>=`, `<=`, `>`, `<`, `=`, `^`, `~` prefix, ASCII digits, no leading zeros, `u64` component bounds). Never `null`. |
| `purpose` | string | No | Human-readable rationale (`1..=512` chars). Never `null`. |

### 4.2 Discovery and Pre-Launch Verification

- Every capability `id` MUST be unique across the combined `required` and `optional` arrays.
- Before launching an artifact, the host runtime compares `required` entries against its registered capability catalogue (matching both `id`, `kind`, and optional `versionRange`). If any `required` capability is absent or incompatible, the host MUST fail closed before rendering.
- Missing `optional` capabilities MUST NOT block launch; the host SHOULD advertise which optional capabilities were bound so the artifact can degrade gracefully.

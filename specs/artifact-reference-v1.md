# Artifact Reference Contract (`agent-foundry.artifact-reference.v1`)

- **Schema version:** `agent-foundry.artifact-reference.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/artifact-reference-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/artifact_contracts.rs`

## 1. Purpose and Scope

`agent-foundry.artifact-reference.v1` defines the lightweight payload used by chat transcripts, UI kits (such as `agent-surfaces`), and host viewers to render an artifact preview card and launch the corresponding static bundle safely.

It decouples card rendering from bundle transport and storage. Like `artifact-manifest-v1`, this contract stays static-only and carries zero user management, auth tokens, or vendor backend bindings.

## 2. Wire Format (`ArtifactReferenceV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys. Optional fields MUST be omitted rather than set to `null`.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.artifact-reference.v1"`. |
| `artifactId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (`1..=128` chars). |
| `revision` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=128` chars. |
| `title` | string | Yes | Non-empty, non-whitespace (`\S`), `1..=256` chars. |
| `summary` | string | No | Non-empty, non-whitespace (`\S`), `1..=2048` chars. Never `null`. |
| `bundleDigest` | string | Yes | Exact format `sha256:<64-hex-lowercase>` (`71` chars). |
| `entry` | string | Yes | Safe NFC-normalized relative POSIX path (`1..=512` chars). |
| `deliveryMode` | string | Yes | Exact enum: `"singlefile"` or `"multi-file"`. |
| `thumbnailUrl` | string | No | HTTP(S) URL (`8..=2048` chars). Mutually exclusive with `thumbnailAsset`. Never `null`. |
| `thumbnailAsset` | string | No | Safe NFC-normalized relative POSIX path (`1..=512` chars). Mutually exclusive with `thumbnailUrl`. Never `null`. |
| `sandboxProfile` | string | Yes | MUST equal `"opaque-origin"`. |
| `launchUrl` | string | No | HTTP(S) URL (`8..=2048` chars) used by a viewer to open the bundle. Never `null`. |
| `requiredHostCapabilities` | string[] | No | Up to `128` unique capability IDs (`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`) mirroring required entries from the manifest. Never `null`. |
| `createdAt` | string | No | Strict RFC 3339 date-time string with timezone (`Z` or `±HH:MM`). Never `null`. |

## 3. Opaque-Origin Sandbox Contract

`sandboxProfile` is locked to `"opaque-origin"` in v1. Viewers and UI kits rendering an `ArtifactReferenceV1` MUST mount the artifact inside an isolated frame configured with:

- `sandbox="allow-scripts"` (and **never** `allow-same-origin`).
- The CSP hashes declared in the referenced bundle's `artifact-manifest-v1` document.
- No direct access to host cookies, `localStorage`, DOM, or ambient credentials.

When a host wants to expose registered libraries, SDKs, APIs, or tools to the artifact, it bridges them explicitly over a structured message channel gated by the host's policy hooks rather than relaxing the iframe origin boundary.

## 4. Capability Discovery Pre-Flight

UI kits and viewers may inspect `requiredHostCapabilities` before fetching the full bundle:

1. Check every listed ID against the host runtime's registered catalogue.
2. If any ID is unavailable, render a clear unavailable/degraded state rather than launching a broken frame.
3. Authoritative version-range and `kind` verification still happens against `artifact-manifest-v1` `hostCapabilities.required` before launch.

## 5. Path and Hygiene Invariants

- `entry` and optional `thumbnailAsset` follow the same safe POSIX relative path and Unicode NFC rules defined in `specs/artifact-manifest-v1.md`.
- `thumbnailUrl` and `launchUrl` accept `http://` and `https://` URIs only (`javascript:` and `data:` URIs are rejected).
- `bundleDigest` binds the reference to a specific immutable bundle revision.

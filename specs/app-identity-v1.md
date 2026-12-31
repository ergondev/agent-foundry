# App Identity Contract (`agent-foundry.app-identity.v1`)

- **Schema version:** `agent-foundry.app-identity.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/app-identity-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/app_identity.rs`

## 1. Purpose and Scope

`agent-foundry.app-identity.v1` defines a portable, vendor-neutral contract for **Multi-Platform App Identity Bootstrap**.

It lets orchestrators, credential brokers, and release runners describe a repository's store and signing identities without embedding plaintext credentials or hardcoding any specific vault, tracker, or organisation.

Key properties:

1. One canonical identity record per repository (`<org>/<repo>`) bound to a project secret namespace (`app:<org>/<repo>`).
2. Composable `distributionTargets[]` (`1..=16`, unique entries) covering Google Play, Apple, Steam, and Epic Games across desktop, mobile, TV, and spatial platforms.
3. Strict vendor, platform, permission template, and `directDistribution` consistency enforcement.
4. Opaque URI credential references (`credentialRef`) and strict shared org certificate references (`org:<org>/<name>` in `signingCertRefs[]`), with custody constrained to `proxy_only` or `short_lived_lease`.
5. Explicit approval binding via a non-empty `approvalRef` string referencing an approval record.

## 2. Top-Level Wire Format (`AppIdentityV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth. Optional fields MUST be omitted rather than set to `null`.

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic validator (`validate_app_identity_stdlib` or `foundry_validator::validate_app_identity_value`) to enforce Unicode NFC normalization, duplicate-key rejection, repository/namespace binding, `..` traversal rejection, vendor/platform/template consistency, duplicate target rejection, percent-decoded URI checks, zero-width char rejection, plaintext secret rejection, and no-secret-echo error reporting.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.app-identity.v1"`. |
| `appIdentityId` | string | Yes | Matches `^[a-z0-9][a-z0-9._-]{0,63}$` (`1..=64` chars, lowercase ASCII, NFC). |
| `repository` | string | Yes | Canonical lowercase `<org>/<repo>` slug (`^[a-z0-9._-]+/[a-z0-9._-]+$`, no `..` segments). |
| `secretNamespace` | string | Yes | Matches `^app:[a-z0-9._-]+/[a-z0-9._-]+$` and MUST equal `app:<repository>`. |
| `distributionTargets` | `DistributionTargetV1[]` | Yes | Array of `1..=16` unique composable distribution targets (compared with sorted `platforms`). |
| `custodyMode` | string | Yes | Exact enum: `"proxy_only"` or `"short_lived_lease"`. MUST be `"proxy_only"` if any `distributionTargets[]` entry has `vendor == "apple"`. |
| `status` | string | Yes | Exact enum: `"pending_bootstrap"`, `"active"`, `"rotating"`, or `"revoked"`. |
| `approvalRef` | string | Yes | Non-empty, non-whitespace NFC string (`1..=128` chars, no control chars, no plaintext secret). |

## 3. Nested Objects

### 3.1 `DistributionTargetV1` (`distributionTargets[]`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `vendor` | string | Yes | Exact enum: `"google_play"`, `"apple"`, `"steam"`, or `"epic_games"`. |
| `platforms` | string[] | Yes | Non-empty unique subset (`1..=9`) of `"android"`, `"ios"`, `"ipados"`, `"macos"`, `"tvos"`, `"visionos"`, `"watchos"`, `"windows"`, `"linux"`. |
| `appIdentifier` | string | Yes | Non-empty NFC string (`1..=256` chars, no whitespace or control chars). Store package name, bundle ID, or app ID. |
| `permissionTemplate` | string | Yes | Exact enum: `"android_app_release_full"`, `"apple_per_app_key_shared_org_cert"`, `"steam_depot_upload"`, or `"epic_games_build_upload"`. |
| `credentialRef` | string | Yes | Opaque URI matching `^[a-z][a-z0-9+.-]*://[^\s@#?%\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060\uFEFF]+$` (`3..=512` chars, NFC). Userinfo (`@`), query (`?`), fragment (`#`), percent-encoding (`%`), `/../` traversal, whitespace, zero-width chars, and control chars are rejected. |
| `signingCertRefs` | string[] | No | Up to `16` unique shared certificate references matching `^org:[a-z0-9-]+/[a-z0-9._-]+$` (lowercase ASCII, no `..`, no trailing `/`, no query/fragment/userinfo/control/zero-width chars). |
| `directDistribution` | boolean | No | Indicates direct outside-store distribution (for example, direct notarised macOS DMG/PKG). When `true`, `platforms` MUST include `"macos"`. |

## 4. Vendor, Platform, and Template Consistency

Each `DistributionTargetV1` entry MUST satisfy the vendor compatibility table:

| `vendor` | Allowed `platforms` | Required `permissionTemplate` |
| --- | --- | --- |
| `google_play` | `android` | `android_app_release_full` |
| `apple` | `ios`, `ipados`, `macos`, `tvos`, `visionos`, `watchos` | `apple_per_app_key_shared_org_cert` |
| `steam` | `windows`, `linux`, `macos` | `steam_depot_upload` |
| `epic_games` | `windows`, `linux`, `macos`, `android`, `ios` | `epic_games_build_upload` |

## 5. Lifecycle Status

1. **`pending_bootstrap`:** Identity record declared; awaiting initial store or vault bootstrap approval.
2. **`active`:** Credentials bootstrapped and usable under the declared `custodyMode`.
3. **`rotating`:** Active credential rotation in progress; brokers must coordinate replacement before retiring the prior version.
4. **`revoked`:** Identity retired; brokers must reject new lease or proxy operations.

## 6. Security Invariants

1. **Zero plaintext secrets:** Contract documents MUST NOT carry plaintext API keys, private keys, passwords, tokens, cookies, or PEM blocks. Validators reject secret-like property names and secret-like string prefixes (`sk-`, `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`, `xoxb-`, `xoxp-`, `xoxs-`, `AKIA`, `ASIA`, `AIza`, `Bearer `, `Basic `, `eyJ`, `-----BEGIN `, `LS0tLS1CRUdJTi`) across all strings and URI segments (including percent-decoded ASCII).
2. **Zero secret echo in errors:** Validator errors report only field paths and violated rules. Raw values, unknown field names, and invalid enum values are never echoed.
3. **Opaque URI and shared cert references only:** `credentialRef` rejects userinfo (`@`), query strings (`?`), fragments (`#`), percent-encoding (`%`), `/../` traversal, whitespace, zero-width characters, and ASCII/C1 control characters. `signingCertRefs[]` require strict `org:<org>/<name>`.
4. **Repository/namespace binding:** `secretNamespace` MUST strictly equal `app:<repository>` so identities cannot drift across namespaces.
5. **Direct distribution scoping:** `directDistribution: true` is permitted only when `platforms` includes `"macos"`.
6. **Apple custody mode:** Any record containing a `distributionTargets[]` entry with `vendor == "apple"` MUST set top-level `custodyMode` to `"proxy_only"`.
7. **Unicode NFC and strict JSON:** All strings must be Unicode NFC. Duplicate JSON object keys and duplicate `distributionTargets[]` entries (including reordered `platforms`) are rejected.

## 7. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/app-identity-v1/`). Use `foundry-validate validate app-identity <path|->` or the `foundry_validate_app_identity` MCP tool for bounded-read (2 MiB) runtime validation.

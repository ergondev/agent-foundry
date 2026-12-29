# Connected Account Contract (`agent-foundry.connected-account.v1`)

- **Schema version:** `agent-foundry.connected-account.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/connected-account-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/connected_account.rs`

## 1. Purpose and Scope

`agent-foundry.connected-account.v1` defines a portable, strictly typed representation of a **Connected Account / Federated Identity** record used by agents, credential brokers, and runtime proxies.

It gives host runtimes and brokers a shared contract for:

1. Identifying external provider accounts (`oauth2`, `oidc`, `saml`, `sso`, `cookie_session`, `api_key`, `mtls`, `workload_federation`, `credential_broker`, or custom plugins).
2. Declaring authentication schemes and credential custody boundaries so refresh tokens and long-lived secrets never enter agent pods.
3. Tracking a **single-use rotating refresh token state machine** with monotonic generations, fencing tokens, and write-ahead persistence invariants.
4. Referencing federated identity metadata, approval policies (`agent-resource.approval-contract.v1`), external secret/profile brokers (`agent-broker` / `entity-profile-v1`), and envelope encryption parameters without ever carrying plaintext secrets.

### Storage and Authority Boundary

- **Encrypted storage at rest:** Secret payloads and rotating token material stored outside this contract reuse `agent-foundry.encrypted-sync.v1` or an external envelope-encrypted vault referenced by `encryption` and `credentialRef`.
- **Approval authority:** Runtime authorization to invoke sensitive scopes or mint short-lived leases reuses `agent-resource.approval-contract.v1`.
- **Entity correlation:** Optional `credentialRef` URIs may reference an `entity-profile-v1` record or external broker entry by opaque URI pointer.

## 2. Top-Level Wire Format (`ConnectedAccountV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth. Optional fields MUST be omitted rather than set to `null`.

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic validator (`validate_connected_account_stdlib` or `foundry_validator::validate_connected_account_value`) to enforce Unicode NFC normalization, duplicate-key rejection, strict integer typing (rejecting floats such as `1.0` and booleans), RFC 3339 `date-time` validation, URL scheme/userinfo/local-dev rules, rotation state-machine invariants, plaintext secret rejection, and no-secret-echo error reporting.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.connected-account.v1"`. |
| `accountId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars, NFC, no control chars or whitespace). |
| `provider` | string | Yes | Matches `^[a-z][a-z0-9._-]{0,63}$` (`1..=64` chars, NFC). Standard values include `oauth2`, `oidc`, `saml`, `sso`, `cookie_session`, `api_key`, `mtls`, `workload_federation`, `credential_broker`, or a custom plugin identifier. |
| `displayName` | string | Yes | Non-empty, non-whitespace (`\S`), NFC-normalized, `1..=256` chars, no ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`). |
| `subject` | string | No | Non-empty, non-whitespace, NFC-normalized, `1..=256` chars, no control chars. Never `null`. |
| `tenant` | string | No | Non-empty, non-whitespace, NFC-normalized, `1..=128` chars, no control chars. Never `null`. |
| `issuer` | string | No | Non-empty, non-whitespace, NFC-normalized, `1..=256` chars, no control chars. Never `null`. |
| `authScheme` | string | Yes | Exact enum: `"oauth2_rotating"`, `"oauth2_static"`, `"oidc_federated"`, `"saml_sso"`, `"cookie_csrf"`, `"api_key"`, `"mtls"`, `"broker_credentials"`, or `"custom_plugin"`. |
| `custodyMode` | string | Yes | Exact enum: `"proxy_only"` (default) or `"short_lived_lease"`. Refresh tokens and long-lived secrets MUST NEVER be exposed to agent pods. |
| `rotationState` | string | Yes | Exact enum: `"active"`, `"pending_rotation"`, `"recovery_needed"`, `"revoked"`, or `"expired"`. |
| `tokenGeneration` | integer | Yes | Monotonic strict integer `>= 1` (`1..=9007199254740991`). Booleans and floats are rejected. |
| `fencingToken` | integer | Yes | Monotonic strict integer `>= 0` (`0..=9007199254740991`). MUST be `>= 1` when `rotationState == "pending_rotation"`. Booleans and floats are rejected. |
| `pendingRotationId` | string | Conditional | Required when `rotationState == "pending_rotation"`. Forbidden when `rotationState` is `"active"`, `"revoked"`, or `"expired"`. Matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. |
| `leaseTtlSeconds` | integer | Conditional | Required when `custodyMode == "short_lived_lease"`. Strict integer in `30..=3600` (recommended default: `300`). Optional on `proxy_only`. |
| `allowLocalDevEndpoints` | boolean | No | Defaults to `false`. When `true`, loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) are permitted over `http://` or `https://`. Cloud metadata/link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), and numeric-only non-dotted IPv4 hostnames are ALWAYS rejected. |
| `tokenEndpoint` | string | No | Strict URL (`<= 512` chars, NFC, no control chars, no userinfo `@`, no query `?`, no fragment `#`, no `\`, `%`, or non-ASCII in authority). Must use `https://` for remote hosts; loopback (`127.0.0.0/8`, `localhost`, `[::1]`) is rejected even over `https://` unless `allowLocalDevEndpoints` is `true`. Link-local/metadata and unspecified addresses are always rejected. Consumers MUST also enforce SSRF checks after DNS resolution. |
| `issuerUrl` | string | No | Same URL rules as `tokenEndpoint`. |
| `proxyUpstream` | string | No | Same URL rules as `tokenEndpoint`. |
| `scopes` | string[] | No | Up to `64` unique non-empty NFC strings (`1..=128` chars, no control chars, no whitespace). Never `null`. |
| `federation` | object | No | `FederationMetadataV1` (`audience`, `subjectPattern`, `workloadIdentityProvider`). Never `null`. |
| `approvalPolicy` | object | No | `ApprovalPolicyRefV1` referencing `agent-resource.approval-contract.v1`. Never `null`. |
| `credentialRef` | string | No | Opaque URI pointer matching `^[a-z][a-z0-9+.-]*://[^\s@#?\u0000-\u001F\u007F-\u009F]+$` (`3..=512` chars, NFC). Userinfo (`@`), query (`?`), and fragment (`#`) are rejected. |
| `encryption` | object | No | `EncryptionMetadataV1` envelope encryption metadata (`algorithm`, `keyId`, `aadVersion`). Never carries plaintext secrets or key bytes. |
| `metadata` | object | No | `ConnectedAccountMetadataV1` (`createdAt`, `updatedAt`, `lastRotatedAt`, `owner`, `tags`). Never `null`. |

## 3. Nested Objects

### 3.1 `FederationMetadataV1` (`federation`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `audience` | string | No | Non-empty NFC string (`1..=256` chars, no control chars). |
| `subjectPattern` | string | No | Non-empty NFC string (`1..=256` chars, no control chars). |
| `workloadIdentityProvider` | string | No | Non-empty NFC string (`1..=256` chars, no control chars). |

### 3.2 `ApprovalPolicyRefV1` (`approvalPolicy`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `contractVersion` | string | Yes | MUST equal `"agent-resource.approval-contract.v1"`. |
| `policyId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars, NFC). |
| `requireApproval` | boolean | Yes | Whether explicit runtime approval is required before issuing leases or calling sensitive scopes. |
| `defaultGrantScope` | string | No | Non-empty NFC identifier matching `^[a-z][a-z0-9_]{0,63}$`. |

### 3.3 `EncryptionMetadataV1` (`encryption`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `algorithm` | string | Yes | Exact enum: `"xchacha20poly1305"` or `"aes256gcm"`. |
| `keyId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars, NFC). Key identifier only, never key material. |
| `aadVersion` | integer | Yes | Strict integer `>= 1` (`1..=65535`). |

### 3.4 `ConnectedAccountMetadataV1` (`metadata`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `createdAt` | string | No | Valid RFC 3339 `date-time` timestamp with uppercase `T`/`Z` delimiters. |
| `updatedAt` | string | No | Valid RFC 3339 `date-time` timestamp with uppercase `T`/`Z` delimiters. |
| `lastRotatedAt` | string | No | Valid RFC 3339 `date-time` timestamp with uppercase `T`/`Z` delimiters. |
| `owner` | string | No | Non-empty NFC string (`1..=128` chars, no control chars). |
| `tags` | string[] | No | Up to `32` unique non-empty NFC strings (`1..=64` chars, no control chars). |

## 4. Single-Use Rotating Refresh Token State Machine

Implementations that store single-use rotating refresh tokens (`authScheme: "oauth2_rotating"`) MUST enforce the following write-ahead persistence invariants:

1. **`active`:** Steady state holding the current encrypted refresh token at `tokenGeneration >= 1`. `pendingRotationId` MUST be absent.
2. **`pending_rotation`:** Before calling the provider token endpoint, the broker MUST increment `fencingToken` and durably commit `rotationState: "pending_rotation"` together with a fresh `pendingRotationId`.
3. **Commit on success:** After receiving the replacement refresh token, the broker MUST durably encrypt and commit it under `tokenGeneration + 1`, transition `rotationState` to `"active"`, clear `pendingRotationId`, and update `metadata.lastRotatedAt`.
4. **`recovery_needed`:** If the process crashes, times out, or observes an indeterminate provider response while in `pending_rotation`, the broker MUST transition to `recovery_needed` (never blindly retrying the old single-use token). Recovery requires operator or provider reconciliation (`pendingRotationId` MAY remain present for correlation).
5. **`revoked` / `expired`:** Terminal states requiring explicit re-authentication. `pendingRotationId` MUST be absent.

## 5. Credential Custody Rules

- **`proxy_only` (default):** All authenticated upstream calls pass through a trusted credential proxy. Agent pods never receive access tokens, refresh tokens, API keys, cookies, or private keys.
- **`short_lived_lease`:** Permitted fallback only when an explicit `leaseTtlSeconds` in `30..=3600` is declared. Brokers MUST mint short-lived scoped credentials (for example, access tokens or ephemeral certificates) and MUST NEVER lease refresh tokens or long-lived secrets to agent pods.

## 6. Security Invariants

1. **Zero plaintext secrets:** Contract documents MUST NOT carry plaintext passwords, tokens, API keys, private keys, or PEM blocks. Validators reject secret-like key names (`accessToken`, `refreshToken`, `clientSecret`, `password`, `apiKey`, `privateKey`, `cookie`, `authorization`) and secret-like string prefixes (`sk-`, `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`, `xoxb-`, `xoxp-`, `xoxs-`, `AKIA`, `ASIA`, `Bearer `, `Basic `, `eyJ`, `-----BEGIN `) across all string fields, including identifiers and every URI path segment.
2. **Zero secret echo in errors:** Validator error messages MUST report only the field path and rule violated. They MUST NEVER echo raw field values, unknown property names, or invalid enum values that might accidentally contain a secret.
3. **No control characters:** All identifiers, URLs, display strings, scopes, and tags reject ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`), NUL, CR, and LF.
4. **Strict URL scheme and SSRF hygiene:** `tokenEndpoint`, `issuerUrl`, and `proxyUpstream` reject userinfo (`@`), query strings (`?`), fragments (`#`), backslashes (`\`), percent-encoding (`%`), and non-ASCII characters in the authority/host. Bracketed IPv6 hosts are parsed strictly with port bounds `1..=65535`. Remote hosts MUST use `https://`. Loopback hosts (`127.0.0.0/8`, `localhost`, `[::1]`) are rejected even over `https://` unless `allowLocalDevEndpoints` is explicitly `true`. Link-local/metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), and numeric-only non-dotted IPv4 hostnames (e.g. `2130706433`) are ALWAYS rejected. Because static URL validation cannot prevent DNS rebinding or aliases, consumers MUST also enforce SSRF checks on the resolved IP addresses after DNS resolution.
5. **Unicode NFC and strict JSON:** All string identifiers and display strings must be Unicode NFC. Duplicate JSON object keys are rejected at any nesting depth.

## 7. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/connected-account-v1/`). Use `foundry-validate validate connected-account <path|->` or the `foundry_validate_connected_account` MCP tool for bounded-read (2 MiB) runtime validation.

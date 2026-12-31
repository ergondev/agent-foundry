# Project Secret Namespace Contract (`agent-foundry.project-secret-namespace.v1`)

- **Schema version:** `agent-foundry.project-secret-namespace.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/project-secret-namespace-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/project_secret_namespace.rs`

## 1. Purpose and Scope

`agent-foundry.project-secret-namespace.v1` defines a portable, vendor-neutral contract for **Standing Project Orchestrator Access** to a repository-scoped secret namespace (`app:<org>/<repo>`).

It pairs with `agent-foundry.app-identity.v1` so that after a single bootstrap approval, a project orchestrator can operate on secrets inside its own namespace without repeated per-call owner prompts, while keeping cross-project isolation and optional delegation bounds explicit.

## 2. Top-Level Wire Format (`ProjectSecretNamespaceV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth. Optional fields MUST be omitted rather than set to `null`.

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic validator (`validate_project_secret_namespace_stdlib` or `foundry_validator::validate_project_secret_namespace_value`) to enforce Unicode NFC normalization, duplicate-key rejection, strict integer typing, namespace/repository equality, `orchestratorProject`/repository equality, `..` traversal rejection, plaintext secret rejection, and no-secret-echo error reporting.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.project-secret-namespace.v1"`. |
| `namespace` | string | Yes | Matches `^app:[a-z0-9._-]+/[a-z0-9._-]+$` and MUST equal `app:<repository>`. |
| `repository` | string | Yes | Canonical lowercase `<org>/<repo>` slug (`^[a-z0-9._-]+/[a-z0-9._-]+$`, no `..` segments). |
| `accessPolicy` | string | Yes | Exact enum: `"bootstrap_once_standing_project_access"` or `"per_request_approval"`. |
| `allowedPrincipals` | `AllowedPrincipalsV1` | Yes | Orchestrator project binding and delegation bounds. |
| `sharedReadOnlyRefs` | string[] | No | Up to `32` unique shared read-only references matching `^org:[a-z0-9-]+/[a-z0-9._-]+$` (lowercase ASCII, no `..`, no trailing `/`, no query/fragment/userinfo/control/zero-width chars). |
| `grantGeneration` | integer | Yes | Monotonic strict integer `>= 1` (`1..=9007199254740991`). Booleans and floats are rejected. |
| `bootstrapApprovalId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars, NFC). |

## 3. Nested Objects

### 3.1 `AllowedPrincipalsV1` (`allowedPrincipals`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `orchestratorProject` | string | Yes | Canonical lowercase `<org>/<repo>` repository slug (`^[a-z0-9._-]+/[a-z0-9._-]+$`, no `..` segments) and MUST strictly equal top-level `repository`. |
| `inheritToDelegatedWorkers` | boolean | Yes | Whether delegated workers launched by the orchestrator inherit access to this namespace. |
| `maxDelegationDepth` | integer | Yes | Strict integer in `0..=2`. When `inheritToDelegatedWorkers` is `false`, `maxDelegationDepth` MUST equal `0`. |

## 4. Access Policies

1. **`bootstrap_once_standing_project_access`:** One bootstrap approval (`bootstrapApprovalId`) establishes standing access for `allowedPrincipals.orchestratorProject` within `namespace`. Incrementing `grantGeneration` supersedes prior grants.
2. **`per_request_approval`:** Every sensitive operation within `namespace` requires an explicit per-request approval decision.

## 5. Security Invariants

1. **Zero plaintext secrets:** Contract documents MUST NOT carry plaintext API keys, private keys, passwords, tokens, cookies, or PEM blocks. Validators reject secret-like property names and secret-like string prefixes (`sk-`, `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`, `xoxb-`, `xoxp-`, `xoxs-`, `AKIA`, `ASIA`, `AIza`, `Bearer `, `Basic `, `eyJ`, `-----BEGIN `, `LS0tLS1CRUdJTi`) across all strings and URI segments (including percent-decoded ASCII).
2. **Zero secret echo in errors:** Validator errors report only field paths and violated rules. Raw values, unknown field names, and invalid enum values are never echoed.
3. **Shared org refs only:** `sharedReadOnlyRefs[]` require strict `org:<org>/<name>` (lowercase ASCII, no `..`, no trailing `/`, no userinfo/query/fragment/control/zero-width chars).
4. **Namespace and orchestrator binding:** `namespace` MUST strictly equal `app:<repository>`, and `allowedPrincipals.orchestratorProject` MUST strictly equal `repository`. `..` path traversal segments are rejected.
5. **Delegation bound consistency:** If `inheritToDelegatedWorkers` is `false`, `maxDelegationDepth` MUST be `0`.
6. **Unicode NFC and strict JSON:** All strings must be Unicode NFC. Duplicate JSON object keys are rejected at any nesting depth.

## 6. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/project-secret-namespace-v1/`). Use `foundry-validate validate project-secret-namespace <path|->` or the `foundry_validate_project_secret_namespace` MCP tool for bounded-read (2 MiB) runtime validation.

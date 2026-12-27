# Approval Contract (v1)

- **Schema version:** `agent-resource.approval-contract.v1` (`schema_version: 1`)
- **Status:** Canonical v1 registration
- **Canonical source:** `ergondev/agent-resource` (`schemas/approval-contract-v1.schema.json`, commit `c362e6bd3d576cd68e8a3f0b711cf0856c126a1c`, `ergondev/agent-resource#10`)
- **Mirrored schema file:** `schemas/approval-contract-v1.schema.json`

## 1. Purpose and Scope

This specification registers the `agent-resource` structured approval contract (`approval-contract-v1`) in `agent-foundry`.

The schema defines the Draft 2020-12 JSON Schema for two mutually exclusive top-level payloads (`oneOf`):

- `StructuredApprovalRequest`: emitted by the broker to an external approval UI or backend.
- `StructuredApprovalDecision`: returned by an approval backend or callback for a request.

The canonical schema `$id` is preserved verbatim: `https://ergondev.github.io/agent-resource/schemas/approval-contract-v1.schema.json`.

## 2. Export and Embedding

Upstream `ergondev/agent-resource` exposes the canonical schema via:

- CLI export: `agent-resource schema approval-contract-v1`
- Rust embedding: `agent-resource-core::approval_contract::approval_contract_v1_schema_json()`

## 3. Payload Summary (`schema_version = 1`)

### `StructuredApprovalRequest`

- Required fields: `schema_version` (`1`), `approval_id` (`^[A-Za-z0-9_-]{1,128}$`), `request_hash` (empty string or 64-character lowercase SHA-256 hex digest), `action` (`ApprovalActionKind`, known snake_case enum or any non-empty custom string), `grant_scope` (`one_shot`, `same_thread`, or `thread_tree`), `title`, `summary`, `expires_at` (RFC 3339 `date-time`), `subject` (`ApprovalSubject`, requiring `node`), and `target` (arbitrary JSON).
- Optional fields: `reason` (string, default `""`), `controls` (array of `ApprovalControl`, default `[]`).
- Controls (`oneOf` tagged by `type`): `duration_select`, `memory_slider` (with optional nullable `headroom: MemoryHeadroomHint`), and `cpu_slider`.
- Unknown fields are rejected (`additionalProperties: false`).

### `StructuredApprovalDecision`

- Required fields: `schema_version` (`1`), `approval_id` (`^[A-Za-z0-9_-]{1,128}$`), `request_hash` (64-character lowercase SHA-256 hex digest), `decision` (`approved` or `declined`), `decided_by` (string), `actor_kind` (`owner`, `agent`, or `system`), `decided_at` (RFC 3339 `date-time`), and `settled` (boolean).
- Optional fields: `granted` (`ApprovedParameters`, with optional nullable `duration_seconds`, `memory_bytes`, `cpu_millis`, and empty-only `extra`), `reason` (nullable string), `action` (nullable `ApprovalActionKind`), and `thread_id` (nullable string).
- Unknown fields are rejected (`additionalProperties: false`).

## 4. Format Assertion and Semantic Validation

- **Format assertion:** Validators MUST enable Draft 2020-12 `format` assertion for `date-time` (`expires_at` and `decided_at` must be valid RFC 3339 timestamps).
- **Duplicate keys:** Strict JSON parsers reject duplicate object keys at any nesting depth.
- **Strictness note:** The Rust and Python validators fail safe by rejecting float-encoded integers (for example `1.0`) and lowercase `t`/`z` RFC 3339 delimiters even where lenient JSON Schema engines accept them.
- **Semantic validation:** Schema validation covers structural shape and format only. Callers consuming decisions MUST also enforce full semantic validation via upstream `validate_structured_decision` in `ergondev/agent-resource` (for example, confirming `actor_kind == "owner"`, `settled == true`, matching `approval_id` and canonical `request_hash`, and empty `granted.extra`).

## 5. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the mirrored schema document and fixture suite (`schemas/fixtures/approval-contract-v1/`). Use `foundry-validate validate approval-contract <path|->` or the `foundry_validate_approval_contract` MCP tool for bounded-read (2 MiB) runtime validation.

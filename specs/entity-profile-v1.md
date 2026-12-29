# Entity Profile Contract (`agent-foundry.entity-profile.v1`)

- **Schema version:** `agent-foundry.entity-profile.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/entity-profile-v1.schema.json`
- **Validator:** `crates/foundry-validator/src/entity_profile.rs`

## 1. Purpose and Scope

`agent-foundry.entity-profile.v1` defines a portable, strictly typed representation of an entity profile (such as an organization, customer, person, brand, or workspace) with **field-level 3-tier data classification**.

It lets agents and host runtimes:

1. Project safe Tier 1 (`public`) identity context at startup without granting access to sensitive fields.
2. Gate Tier 2 (`gated_pii`) fields behind explicit runtime approval and bounded TTLs using `agent-resource.approval-contract.v1`.
3. Reference Tier 3 (`secret_ref`) credentials strictly by opaque URI pointer so plaintext secrets never enter profiles, logs, or transcripts.

### Storage and Authority Boundary

- **Local encrypted storage:** Serialized profiles stored at rest or synced across nodes reuse `agent-foundry.encrypted-sync.v1`.
- **Approval authority:** Runtime grants to read or unredact `gated_pii` fields reuse `agent-resource.approval-contract.v1` (`StructuredApprovalRequest` / `StructuredApprovalDecision`).
- **Credential minting and handoff:** Privileged secret resolution, token minting, and credential injection stay inside external secret stores and approval authorities behind an adapter interface. This contract never carries plaintext credentials.

## 2. Top-Level Wire Format (`EntityProfileV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth. Optional fields MUST be omitted rather than set to `null`.

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic validator (`validate_entity_profile_stdlib` or `foundry_validator::validate_entity_profile_value`) to enforce Unicode NFC normalization, duplicate-key rejection, strict integer typing for `ttlSeconds` (rejecting floats such as `900.0` and booleans), RFC 3339 `date-time` format checks on `metadata.updatedAt`, and field-level uniqueness invariants.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.entity-profile.v1"`. |
| `entityId` | string | Yes | Matches `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`1..=128` chars, no control chars or whitespace). |
| `kind` | string | Yes | Exact enum: `"organization"`, `"customer"`, `"person"`, `"brand"`, or `"workspace"`. |
| `displayName` | string | Yes | Non-empty, non-whitespace (`\S`), NFC-normalized, `1..=256` chars, no ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`). |
| `aliases` | string[] | No | Up to `64` unique non-empty NFC-normalized strings (`1..=256` chars, no control chars). Never `null`. |
| `relationships` | object[] | No | Up to `256` `EntityRelationshipV1` entries linking this entity to other entities. Never `null`. |
| `metadata` | object | No | `EntityMetadataV1` provenance metadata (`locale`, `updatedAt`, `sources`). Never `null`. |
| `fields` | object | Yes | Map of field key (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, max `256` keys) to `ClassifiedFieldV1`. |

### 2.1 Entity Kinds (`kind`)

- `organization`: Self or partner organization identity.
- `customer`: External customer or client entity.
- `person`: Personal knowledge profile for an individual.
- `brand`: Distinct brand identity owned by or associated with an organization.
- `workspace`: Logical project or operational workspace.

### 2.2 `EntityRelationshipV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `type` | string | Yes | Relationship label matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (`1..=64` chars). |
| `targetEntityId` | string | Yes | Valid `entityId` referencing the related entity. |

### 2.3 `EntityMetadataV1`

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `locale` | string | No | Language tag matching `^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$` (`2..=64` chars). Never `null`. |
| `updatedAt` | string | No | Valid RFC 3339 `date-time` timestamp with uppercase `T`/`Z` delimiters. Never `null`. |
| `sources` | string[] | No | Up to `64` unique non-empty NFC-normalized source identifiers (`1..=256` chars, no control chars). Never `null`. |

## 3. Field-Level 3-Tier Classification (`ClassifiedFieldV1`)

Every entry in `fields` MUST declare a `tier` discriminator selecting one of three mutually exclusive shapes:

### 3.1 Tier 1: `public` (`PublicFieldV1`)

Auto-readable, cacheable, and safe for startup projection.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `tier` | string | Yes | MUST equal `"public"`. |
| `value` | `PublicFieldValue` | Yes | Non-secret value: string (`<= 4096` chars), finite number, boolean, string array (max `128` items, each `<= 512` chars), or flat object (max `64` entries with key pattern `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` and string `<= 1024` / number / boolean values). |
| `description` | string | No | Non-empty string (`1..=512` chars, no control chars). Never `null`. |

### 3.2 Tier 2: `gated_pii` (`GatedPiiFieldV1`)

Permission-gated personally identifiable information. Runtime access to unredacted values MUST be authorized via `agent-resource.approval-contract.v1` and cached only up to `ttlSeconds`.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `tier` | string | Yes | MUST equal `"gated_pii"`. |
| `ttlSeconds` | integer | Yes | Bounded integer in `60..=86400` (recommended default: `900`). Booleans and float-encoded integers (e.g. `900.0`) are rejected. |
| `value` | `PublicFieldValue` | Conditional | Present in encrypted vault/store form. Mutually exclusive with `redacted`. |
| `redacted` | boolean | Conditional | MUST equal `true` in redacted wire form. Mutually exclusive with `value`. |
| `description` | string | No | Non-empty string (`1..=512` chars, no control chars). Never `null`. |

Exactly one of `value` or `redacted: true` MUST be present.

### 3.3 Tier 3: `secret_ref` (`SecretRefFieldV1`)

Never-printed secret pointer. Plaintext `value` MUST NOT be present.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `tier` | string | Yes | MUST equal `"secret_ref"`. |
| `secretRef` | string | Yes | Opaque URI pointer matching `^[a-z][a-z0-9+.-]*://[^\s@#?\u0000-\u001F\u007F-\u009F]+$` (`3..=512` chars), e.g. `vault://...`, `keychain://...`, or `env://...`. Userinfo (`@`), query (`?`), and fragment (`#`) delimiters are rejected. |
| `description` | string | No | Non-empty string (`1..=512` chars, no control chars). Never `null`. |

## 4. Security Invariants

1. **No control characters:** `entityId`, `fields` keys, flat-object keys, `relationships[].type`, and `secretRef` MUST NOT contain ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`), NUL, CR, or LF.
2. **Unicode NFC normalization:** `displayName`, `aliases[]`, `metadata.sources[]`, `entityId`, `secretRef`, and object keys MUST be valid Unicode NFC.
3. **Length bounds:** All strings, arrays, and maps enforce explicit upper bounds to prevent unbounded memory growth.
4. **Strict objects and duplicate keys:** Every object enforces `additionalProperties: false` and parsers MUST reject duplicate object keys at any nesting depth.
5. **No plaintext secrets or URI credentials:** `secret_ref` entries MUST carry `secretRef` without userinfo (`@`), query (`?`), or fragment (`#`) delimiters, and MUST reject any `value` property.

## 5. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/entity-profile-v1/`). Use `foundry-validate validate entity-profile <path|->` or the `foundry_validate_entity_profile` MCP tool for bounded-read (2 MiB) runtime validation.

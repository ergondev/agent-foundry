# Interaction Sink Contract (`agent-foundry.interaction-sink.v1`)

- **Schema version:** `agent-foundry.interaction-sink.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/interaction-sink-v1.schema.json`
- **Rust crate:** `crates/foundry-interaction-router`

## 1. Purpose and Scope

`agent-foundry.interaction-sink.v1` defines a vendor-neutral contract for routing structured human-in-the-loop interaction requests (`question`, `approval`, `sign_off`, `adr_review`, `secret_request`) to declarative sinks, tracking transport acceptance separately from handling completion, and classifying target thread states explicitly.

## 2. Top-Level Wire Format (`InteractionSinkV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.interaction-sink.v1"`. |
| `requestId` | string | Yes | Non-empty interaction request identifier (`1..=256` chars). |
| `kind` | string | Yes | Exact enum: `question`, `approval`, `sign_off`, `adr_review`, `secret_request`. |
| `routing` | `InteractionRoutingConfigV1` | Yes | Declarative sink routing configuration. |
| `delivery` | `InteractionDeliveryRecordV1` | Yes | Delivery tracking record separating acceptance from handling. |

## 3. Nested Objects

### 3.1 `InteractionRoutingConfigV1` (`routing`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `defaultSink` | string | Yes | Non-empty sink identifier (`1..=128` chars, for example `local-ui`, `issue-tracker`). |
| `failClosed` | boolean | Yes | When `true`, unavailable sinks return `SinkUnavailable` instead of silently falling back. |
| `routes` | `InteractionRouteV1[]` | Yes | Up to 32 per-kind route overrides. Duplicate `kind` entries are rejected. |

### 3.2 `InteractionDeliveryRecordV1` (`delivery`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `askerThread` | string | Yes | Thread identifier of the asking agent (`1..=256` chars). |
| `ownerThread` | string or null | Yes | Owning parent or coordinator thread identifier (`1..=256` chars), or `null`. |
| `environment` | string | Yes | Execution environment identifier (`1..=128` chars). |
| `revision` | integer | Yes | Monotonic delivery revision `>= 1`. |
| `expiry` | string or null | Yes | Optional RFC 3339 expiry timestamp, or `null`. |
| `attempts` | integer | Yes | Delivery attempt count (`0..=1000000`). |
| `transportAcceptedAt` | string or null | Yes | RFC 3339 timestamp when the sink transport accepted the payload, or `null`. |
| `handledAt` | string or null | Yes | RFC 3339 timestamp when the recipient handled the interaction, or `null`. |
| `targetState` | string | Yes | Distinct target state enum: `active`, `archived`, `settled`, `deleted`, `unknown_env`. |
| `settledAskerPolicy` | string | Yes | Policy when the asker thread is settled: `resume_asker` or `reassign_to_owner`. |

## 4. Cross-Field Invariants

1. **Unique route kinds:** `routing.routes` MUST NOT contain duplicate `kind` values.
2. **Handled implies accepted:** When `delivery.handledAt` is non-null, `delivery.transportAcceptedAt` MUST also be non-null and `handledAt >= transportAcceptedAt`.
3. **Accepted implies at least one attempt:** When `delivery.transportAcceptedAt` is non-null, `delivery.attempts` MUST be `>= 1`.
4. **Reassign requires ownerThread:** When `delivery.targetState == "settled"` and `delivery.settledAskerPolicy == "reassign_to_owner"`, `delivery.ownerThread` MUST be a non-empty string.

## 5. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/interaction-sink-v1/`). Use `foundry-validate validate interaction-sink <path|->` for bounded-read runtime validation.

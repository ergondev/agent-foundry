# ACP Normalised Event Contract (`agent-foundry.acp-normalised-event.v1`)

- **Schema version:** `agent-foundry.acp-normalised-event.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/acp-normalised-event-v1.schema.json`
- **Rust crate:** `crates/foundry-acp-normaliser`

## 1. Purpose and Scope

`agent-foundry.acp-normalised-event.v1` defines the canonical stream of normalised events produced from heterogeneous ACP agent harnesses. Every event carries bounded UTF-8 payloads (`<= 65536` bytes), structured failure envelopes for `turn.failure`, and redacted telemetry for unrecognised or malformed vendor extension frames.

## 2. Top-Level Wire Format (`AcpNormalisedEventV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.acp-normalised-event.v1"`. |
| `eventId` | string | Yes | Non-empty event identifier (`1..=256` chars). |
| `eventKind` | string | Yes | Exact enum: `turn.summary`, `turn.progress`, `tool.trace`, `model.usage`, `turn.limit`, `turn.failure`, `turn.diagnostic`, `vendor.extension.unrecognised`, `vendor.extension.malformed`, `session.keepalive`. |
| `sessionId` | string | Yes | Non-empty session identifier (`1..=256` chars). |
| `turnId` | string or null | Yes | Non-empty turn identifier (`1..=256` chars), or `null` for session-level events. |
| `occurredAt` | string | Yes | Valid RFC 3339 date-time string with mandatory timezone designator. |
| `harnessName` | string | Yes | Non-empty harness identifier (`1..=128` chars, for example `codex`, `claude`, `antigravity`, `kimi`, `grok`, `glm`, `generic`). |
| `payload` | string or null | Yes | Optional bounded payload (`<= 65536` bytes UTF-8), or `null`. |
| `payloadTruncated` | boolean | Yes | `true` if `payload` was safely truncated on a UTF-8 character boundary to fit the 64 KiB cap. |
| `failure` | `FailureEnvelopeV1` or null | Yes | MUST be a valid `FailureEnvelopeV1` when `eventKind == "turn.failure"`, and MUST be `null` for all other event kinds. |
| `telemetry` | `VendorTelemetryV1` or null | Yes | MUST be a valid `VendorTelemetryV1` when `eventKind` is `"vendor.extension.unrecognised"` or `"vendor.extension.malformed"`. |

## 3. Nested Objects

### 3.1 `VendorTelemetryV1` (`telemetry`)

Redacted diagnostic metadata for unrecognised or malformed `_vendor_*` extension frames. Secret values (bearer tokens, API keys, passwords, cookies, PEM blocks) MUST be redacted before emission.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `vendorPrefix` | string | Yes | Non-empty vendor namespace prefix (`1..=128` chars). |
| `frameType` | string | Yes | Non-empty raw frame method or type name (`1..=128` chars). |
| `reason` | string | Yes | Non-empty redacted explanation (`1..=1024` chars). |
| `validationError` | string or null | Yes | Redacted schema or parse error (`1..=2048` chars), or `null`. |
| `harnessName` | string | Yes | Non-empty harness identifier (`1..=128` chars). |
| `sessionId` | string | Yes | Non-empty session identifier (`1..=256` chars). |
| `byteSize` | integer | Yes | Original raw frame size in bytes (`0..=1073741824`). |

## 4. Cross-Field Invariants

1. **Failure attachment:** `failure` MUST be non-null if and only if `eventKind == "turn.failure"`.
2. **Vendor telemetry attachment:** `telemetry` MUST be non-null when `eventKind` is `"vendor.extension.unrecognised"` or `"vendor.extension.malformed"`.
3. **Malformed frames require validationError:** When `eventKind == "vendor.extension.malformed"`, `telemetry.validationError` MUST be non-null and non-empty.
4. **Payload UTF-8 byte bound:** When `payload` is non-null, its UTF-8 byte length MUST NOT exceed `65536` bytes.
5. **Truncated flag consistency:** When `payload` is `null`, `payloadTruncated` MUST be `false`.

## 5. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/acp-normalised-event-v1/`). Use `foundry-validate validate acp-normalised-event <path|->` for bounded-read runtime validation.

# Failure Envelope Contract (`agent-foundry.failure-envelope.v1`)

- **Schema version:** `agent-foundry.failure-envelope.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/failure-envelope-v1.schema.json`
- **Rust crate:** `crates/foundry-acp-normaliser`

## 1. Purpose and Scope

`agent-foundry.failure-envelope.v1` defines a portable, vendor-neutral failure envelope emitted across ACP harnesses, process launchers, runtimes, transports, and tools. It separates failure origin, lifecycle stage, semantic category, turn acceptance, and retryability so orchestrators and UIs make safe recovery decisions without guessing from raw stderr text.

## 2. Top-Level Wire Format (`FailureEnvelopeV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth. Nullable fields MUST be explicitly set to `null` when absent.

> **Important:** JSON Schema validation alone is **insufficient**. Consumers MUST run the semantic validator (`validate_failure_envelope_stdlib` or `foundry_acp_normaliser::validate_failure_envelope`) to enforce duplicate-key rejection, strict integer typing, RFC 3339 calendar validation, and cross-field invariants.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.failure-envelope.v1"`. |
| `origin` | string | Yes | Exact enum: `host`, `runtime`, `launcher`, `transport`, `protocol`, `provider`, `agent`, `tool`. |
| `stage` | string | Yes | Exact enum: `pre_start`, `session_resume`, `prompt_dispatch`, `mid_stream`, `post_output`, `cleanup`. |
| `category` | string | Yes | Exact enum: `launch_failure`, `sqlite_busy`, `oom_kill`, `rate_limit`, `quota_exhausted`, `protocol_error`, `unknown_start_outcome`, `process_exit`, `tool_error`. |
| `turnAccepted` | boolean | Yes | Whether the remote agent accepted the turn before this failure occurred. |
| `retryable` | boolean | Yes | Whether automated retry is safe under the single-recovery-owner policy. |
| `exitCode` | integer or null | Yes | Signed 32-bit process exit code, or `null` when not applicable. |
| `signal` | string or null | Yes | OS signal name (for example `SIGKILL`, `SIGTERM`), 1..=64 chars, or `null`. |
| `httpStatus` | integer or null | Yes | HTTP status code in `100..=599`, or `null`. |
| `resetAt` | string or null | Yes | Valid RFC 3339 date-time string with mandatory timezone designator, or `null`. |
| `reason` | string | Yes | Non-empty, non-whitespace diagnostic reason (`1..=8192` chars). |
| `boundedStderr` | string or null | Yes | Bounded stderr excerpt (`<= 65536` chars), or `null`. |

## 3. Cross-Field Invariants

1. **Launcher pre-start exit 64:** When `category == "launch_failure"`, `stage == "pre_start"`, and `exitCode == 64`, `origin` MUST equal `"launcher"` and `turnAccepted` MUST equal `false`.
2. **Unknown start outcome is never auto-retried:** When `category == "unknown_start_outcome"`, `retryable` MUST equal `false`. A prompt whose acceptance outcome is unknown must never be automatically re-sent.
3. **Rate limit and quota reset timestamps:** When `category` is `"rate_limit"` or `"quota_exhausted"` and `resetAt` is non-null, `resetAt` MUST be a valid RFC 3339 date-time string with valid calendar date and timezone offset.
4. **Post-output failures preserve turn delivery:** A transport or process failure occurring after a final answer has been delivered MUST record `stage == "post_output"` so downstream consumers do not erase the completed turn.

## 4. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/failure-envelope-v1/`). Use `foundry-validate validate failure-envelope <path|->` for bounded-read runtime validation.

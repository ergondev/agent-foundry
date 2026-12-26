# Standardised Turn-End Stop Hooks (`agent-foundry.stop-hook.v1`)

- **Schema version:** `agent-foundry.stop-hook.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/stop-hook-v1.schema.json` (schema root validates `StopHookRequestV1`; `#/$defs/StopHookDecisionV1` validates decisions)

## 1. Purpose and Scope

This specification defines a runtime-agnostic contract for synchronous turn-end `Stop` hooks in Agent Foundry's orchestration layer. It applies uniformly across coding-agent runtimes (`claude-code`, `codex`, `antigravity`, `opencode`, `acp`, and custom harnesses).

`Stop` hooks enforce deterministic, mechanical turn-end gates before a run commits its final response and returns to idle:

- **Unanswered-question and inline-ask checks (`unanswered-question`):** Block turns that end with inline chat questions or approval prompts when a structured question tool is required, or attempts to close a turn while required user questions remain unanswered.
- **Proof-before-signoff checks (`proof-before-signoff`):** Block completion, merge, or verification claims unless deterministic verification tool evidence occurred in the turn.
- **Structured UI enforcement (`openui-enforcement`):** On non-delegated `inbox` or `orchestrator` threads, block multi-item status reports or Markdown tables unless the structured UI render tool was invoked in the current turn.
- **Declarative policy extensions:** Allow host-specific or organisation-specific gates to run through a stateless policy engine (such as `ergondev/agent-guard`) without embedding private rules in `agent-foundry`.

Explicit user cancellation or interrupt (`abort`) is exempt from `Stop` hooks.

## 2. Responsibility Split

| Component | Owns |
| --- | --- |
| **Orchestration contract (`ergondev/agent-foundry`)** | Canonical `stop-hook-v1` wire schemas, conformance fixtures, Session Launch Contract fields, and continuation/retry invariants. |
| **Policy evaluator (`ergondev/agent-guard`)** | Stateless gate evaluation, built-in generic gate primitives, and thin provider flavour adapters (`claude`, `codex`, `agy-stop`, `opencode`, `exit2`, `decision`). |
| **Runtime launcher (host / orchestrator)** | Session context injection, per-turn attempt counter ownership, hook registration, read-only hook binary provisioning, timeout and byte-cap enforcement, and driving the continuation re-prompt loop. |

## 3. Session Context and Environment Contract

Every runtime launched under an Agent Foundry orchestration layer MUST receive consistent role and session identity through both process environment variables and the structured `StopHookRequestV1` payload. When both are present, structured `StopHookRequestV1` payload fields take precedence over environment variables.

| Environment Variable | Payload Field | Meaning |
| --- | --- | --- |
| `AGENT_ROLE` | `role` | Canonical thread role (`orchestrator`, `inbox`, `worker`, `subagent`, `reviewer`, or custom slug). |
| `AGENT_IS_DELEGATED` | `delegated` | Explicit `"true"` or `"false"` flag so orchestrator-only gates never fire on delegated workers or subagents. |
| `AGENT_PINNED_SKILLS` | `pinnedSkills` | Comma-separated pinned skill identifiers active for the session. Skill identifiers MUST NOT contain commas. |
| `AGENT_THREAD_ID` | `threadId` | Canonical thread identifier. |
| `AGENT_RUN_ID` | `runId` | Canonical active run identifier. |
| `AGENT_SESSION_ID` | `sessionId` | Canonical provider session identifier. |

## 4. Wire Contracts

### 4.1 `StopHookRequestV1` (stdin JSON)

Sent to the hook command on `stdin` (raw stdin payload MUST be capped at `2 MiB` UTF-8 bytes before JSON parsing) when the runtime finishes generating a candidate final assistant response and all pending tool calls in the turn have settled.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.stop-hook.v1"`. |
| `event` | string | Yes | MUST equal `"stop"` (normalised from provider events such as `Stop`, `AfterAgent`, `after_agent_response`, or `turn.end`). |
| `runtime` | string | Yes | One of `"claude-code"`, `"codex"`, `"antigravity"`, `"opencode"`, `"acp"`, `"custom"`. |
| `sessionId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `threadId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `runId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `role` | string | Yes | Non-empty, non-whitespace (`\S`), max 128 chars. |
| `delegated` | boolean | Yes | `true` for delegated workers/subagents; `false` for top-level sessions. |
| `pinnedSkills` | string[] | Yes | Array of non-empty skill names without commas (may be empty, max 128 items). |
| `stopHookAttempt` | integer | Yes | Zero-based attempt counter (`0` on initial turn end, incremented on each hook-triggered continuation). |
| `maxStopHookAttempts` | integer | Yes | Maximum automatic continuations allowed (`1` to `10`; default `1`, recommended `1` or `2`). |
| `stopHookActive` | boolean | Yes | MUST be `false` when `stopHookAttempt == 0` and `true` when `stopHookAttempt >= 1`. Maps to legacy `stop_hook_active` and `continuationActive` flags. |
| `assistantOutput` | string | Yes | Candidate final assistant text for the turn (max `262144` Unicode characters). |
| `toolCallsInTurn` | `ToolCallSummaryV1[]` | Yes | Structured summary of tool calls executed in the current turn (`toolName`, `status`: `"ok" \| "error" \| "denied"`, optional `callId`, max `2048` items). Eliminates fragile transcript scraping across runtimes. |
| `transcriptPath` | string or `null` | Yes | Optional fallback path to the session transcript for legacy harnesses that do not populate `toolCallsInTurn`. Evaluators reading `transcriptPath` MUST confine reads to the trusted runtime transcript directory, reject symlinks escaping that root, and enforce a bounded read size. |
| `pendingQuestionIds` | string[] | Yes | Open structured user-question identifiers awaiting response (may be empty, max `128` items). |
| `truncated` | `TruncationFlagsV1` | No | Optional object `{ "assistantOutput": bool, "toolCallsInTurn": bool, "pendingQuestionIds": bool }`. When omitted, all flags default to `false`. |

#### Deterministic Truncation Rules

To prevent oversized agent output or high tool-call counts from producing an invalid request and bypassing gates via fail-open error handling, producers MUST truncate before serialising `StopHookRequestV1`:

1. `assistantOutput`: If longer than `262144` characters, keep the final `262144` characters (tail truncation) and set `truncated.assistantOutput = true`.
2. `toolCallsInTurn`: If longer than `2048` items, keep the most recent `2048` tool calls in chronological order and set `truncated.toolCallsInTurn = true`.
3. `pendingQuestionIds`: If longer than `128` items, keep the first `128` items and set `truncated.pendingQuestionIds = true`.
4. **Serialised byte budget (`<= 2 MiB`):** After steps 1–3, producers MUST measure the final serialised UTF-8 JSON byte length (accounting for UTF-8 multi-byte characters and JSON escaping). If the serialised payload still exceeds `2,097,152` bytes, producers MUST iteratively drop the oldest `toolCallsInTurn` entries (setting `truncated.toolCallsInTurn = true`) and then trim the head of `assistantOutput` (setting `truncated.assistantOutput = true`) until the serialised payload fits within `2,097,152` bytes.

Evaluators MUST still evaluate truncated requests normally rather than failing open.

> **Cross-field invariant (validator-enforced):** Consumers MUST reject requests where `stopHookAttempt > maxStopHookAttempts`. Because JSON Schema Draft 2020-12 cannot compare two sibling numeric properties natively, this check MUST be enforced in validator and runtime code.

### 4.2 `StopHookDecisionV1` (stdout JSON)

Returned by the hook command on `stdout` (raw stdout payload MUST be capped at `64 KiB` UTF-8 bytes).

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.stop-hook.v1"`. |
| `decision` | string | Yes | `"allow"` or `"block"`. |
| `gateId` | string or `null` | Yes | MUST be `null` when `decision == "allow"`. MUST be a non-empty gate identifier (`\S`, max 128 chars) when `decision == "block"`. |
| `reason` | string or `null` | Yes | MUST be `null` when `decision == "allow"`. MUST be a non-empty actionable remediation prompt (`\S`, max 8192 chars) when `decision == "block"`. MUST be static or template-generated remediation text and MUST NOT echo raw untrusted assistant output or secrets. |
| `severity` | string | Yes | `"enforce"` or `"warn"`. When `decision == "allow"`, `severity` MUST be `"enforce"`. When `decision == "block"` and `severity == "warn"`, the runtime logs telemetry and allows turn end without re-prompting. |

## 5. Provider Flavour Mapping

Runtimes that cannot speak canonical `StopHookDecisionV1` natively use a thin flavour adapter. Note that `block` with `severity: "warn"` MUST map to the runtime's native allow output (with telemetry emitted out-of-band) so an advisory warning is never escalated into a hard block.

| Flavour / Runtime | Canonical `allow` | Canonical `block` (`severity: "warn"`) | Canonical `block` (`severity: "enforce"`) |
| --- | --- | --- | --- |
| Canonical (`stop-hook-v1`) | exit `0`, `decision: "allow"` | exit `0`, `decision: "block", severity: "warn"` (runtime allows turn end) | exit `0`, `decision: "block", severity: "enforce"` |
| `claude` / `codex` | exit `0`, empty stdout | exit `0`, empty stdout (telemetry logged) | exit `0`, `{"decision": "block", "reason": "<reason>"}` |
| `agy-stop` (Antigravity) | exit `0`, empty stdout | exit `0`, empty stdout (telemetry logged) | exit `0`, `{"decision": "continue", "reason": "<reason>"}` |
| `exit2` (generic shell) | exit `0` | exit `0` (telemetry logged) | exit `2`, `<reason>` on `stderr` |

## 6. Evaluation Order, Loop Bounds, and Failure Semantics

### 6.1 Mandatory Loop Bound and Counter Ownership

1. The runtime launcher MUST own and persist `stopHookAttempt` per active turn, initialising it to `0` on each new user turn (and resetting on user cancellation).
2. If `stopHookAttempt >= maxStopHookAttempts`, both the runtime and evaluators MUST allow the turn to end (`decision: "allow"`).
3. For legacy harnesses that only expose a boolean continuation flag (`stop_hook_active` or `continuationActive`) without a trusted numeric counter, the adapter MUST cap `maxStopHookAttempts` to `1` and MUST treat `true` as exhausted (`decision: "allow"`).

### 6.2 Deterministic Gate Order and Short-Circuit Rules

Multi-gate evaluators run gates in deterministic order:

1. `unanswered-question`
2. `proof-before-signoff`
3. `openui-enforcement`
4. Custom declarative policy gates in configured order

**Short-circuit rule:** Only a blocking gate with `severity: "enforce"` short-circuits evaluation and returns `decision: "block", severity: "enforce"`. Gates configured with `severity: "warn"` MUST record telemetry and continue evaluating all remaining gates so a warning never hides an enforced gate. If all `enforce` gates pass after one or more `warn` gates fire, a multi-gate evaluator returns `decision: "allow", severity: "enforce"` (with warning telemetry emitted out-of-band), whereas a single-gate evaluator MAY return `decision: "block", severity: "warn"`; in both cases the runtime allows turn end.

### 6.3 Timeout and Hook-Level `failClosed` Semantics

Each hook registration in the runtime launcher configures:
- `timeoutSeconds`: wall-clock timeout per invocation (default `5`).
- `failClosed`: boolean configured **per hook registration** (default `false`).

On hook timeout, unexpected non-zero exit (other than intentional exit `2` under `exit2`), process crash, oversized stdin (`> 2,097,152` bytes), invalid JSON, valid JSON that fails `StopHookDecisionV1` schema validation, or stdout exceeding `64 KiB` (`65,536` bytes):
- If `failClosed` is `false` (default): the runtime emits a structured warning and fails open (`allow`).
- If `failClosed` is `true` AND `stopHookAttempt < maxStopHookAttempts`: the runtime synthesises a canonical blocking decision with `gateId: "stop-hook-runtime-error"`, `severity: "enforce"`, and a fixed safe `reason` (`"Stop hook verification failed due to a hook runtime error; verify outputs before ending the turn."`) without echoing raw `stderr`.
- **Loop bound precedence:** When `stopHookAttempt >= maxStopHookAttempts`, the mandatory loop bound ALWAYS wins over `failClosed: true` and the runtime MUST allow turn end so a permanently broken hook cannot loop forever.

### 6.4 Interaction with `message-delivery-v1`

While a `Stop` hook blocks and triggers a continuation turn, the active run remains in flight (`boundRunId` unchanged). User messages in `queued` state MUST remain `queued` (or steer only at safe tool boundaries) and MUST NOT be dropped or interleaved into the committed transcript.

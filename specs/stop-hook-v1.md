# Standardised Turn-End Stop Hooks (`agent-foundry.stop-hook.v1`)

- **Schema version:** `agent-foundry.stop-hook.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/stop-hook-v1.schema.json`

## 1. Purpose and Scope

This specification defines a runtime-agnostic contract for synchronous turn-end `Stop` hooks in Agent Foundry's orchestration layer. It applies uniformly across coding-agent runtimes (`claude-code`, `codex`, `antigravity`, `opencode`, `acp`, and custom harnesses).

`Stop` hooks enforce deterministic, mechanical turn-end gates before a run commits its final response and returns to idle:

- **Unanswered-question and inline-ask checks (`unanswered-question`):** Block turns that end with inline chat questions or approval prompts when a structured question tool is required, or attempts to close a turn while required user questions remain unanswered.
- **Proof-before-signoff checks (`proof-before-signoff`):** Block completion, merge, or verification claims unless deterministic verification tool evidence occurred in the turn.
- **Structured UI enforcement (`openui-enforcement`):** On non-delegated `inbox` or `orchestrator` threads, block multi-item status reports or Markdown tables unless the structured UI render tool was invoked in the current turn.
- **Declarative policy extensions:** Allow host-specific or organisation-specific gates to run through a stateless policy engine (such as `ergondev/agent-guard`) without embedding private rules in `agent-foundry`.

## 2. Responsibility Split

| Component | Owns |
| --- | --- |
| **Orchestration contract (`ergondev/agent-foundry`)** | Canonical `stop-hook-v1` wire schemas, conformance fixtures, Session Launch Contract fields, and continuation/retry invariants. |
| **Policy evaluator (`ergondev/agent-guard`)** | Stateless gate evaluation, built-in generic gate primitives, and thin provider flavour adapters (`claude`, `codex`, `agy-stop`, `opencode`, `exit2`, `decision`). |
| **Runtime launcher (host / orchestrator)** | Session context injection, hook registration, read-only hook binary provisioning, timeout enforcement, and driving the continuation re-prompt loop. |

## 3. Session Context and Environment Contract

Every runtime launched under an Agent Foundry orchestration layer MUST receive consistent role and session identity through both process environment variables and the structured `StopHookRequestV1` payload:

| Environment Variable | Payload Field | Meaning |
| --- | --- | --- |
| `AGENT_ROLE` | `role` | Canonical thread role (`orchestrator`, `inbox`, `worker`, `subagent`, `reviewer`, or custom slug). |
| `AGENT_IS_DELEGATED` | `delegated` | Explicit `"true"` or `"false"` flag so orchestrator-only gates never fire on delegated workers or subagents. |
| `AGENT_PINNED_SKILLS` | `pinnedSkills` | Comma-separated pinned skill identifiers active for the session. |
| `AGENT_THREAD_ID` | `threadId` | Canonical thread identifier. |
| `AGENT_RUN_ID` | `runId` | Canonical active run identifier. |
| `AGENT_SESSION_ID` | `sessionId` | Canonical provider session identifier. |

## 4. Wire Contracts

### 4.1 `StopHookRequestV1` (stdin JSON)

Sent to the hook command on `stdin` when the runtime finishes generating a candidate final assistant response and all pending tool calls in the turn have settled.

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
| `pinnedSkills` | string[] | Yes | Array of non-empty skill names (may be empty, max 128 items). |
| `stopHookAttempt` | integer | Yes | Zero-based attempt counter (`0` on initial turn end, incremented on each hook-triggered continuation). |
| `maxStopHookAttempts` | integer | Yes | Maximum automatic continuations allowed (`1` to `10`; default `1`, recommended `1` or `2`). |
| `stopHookActive` | boolean | Yes | MUST be `false` when `stopHookAttempt == 0` and `true` when `stopHookAttempt >= 1`. Maps to legacy `stop_hook_active` and `continuationActive` flags. |
| `assistantOutput` | string | Yes | Candidate final assistant text for the turn (max 1 MiB). |
| `toolCallsInTurn` | `ToolCallSummaryV1[]` | Yes | Structured summary of tool calls executed in the current turn (`toolName`, `status`: `"ok" \| "error" \| "denied"`, optional `callId`). Eliminates fragile transcript scraping across runtimes. |
| `transcriptPath` | string or `null` | Yes | Optional fallback path to the session transcript for legacy harnesses that do not populate `toolCallsInTurn`. |
| `pendingQuestionIds` | string[] | Yes | Open structured user-question identifiers awaiting response (may be empty, max 128 items). |

> **Cross-field invariant (validator-enforced):** Consumers MUST reject requests where `stopHookAttempt > maxStopHookAttempts`. Because JSON Schema Draft 2020-12 cannot compare two sibling numeric properties natively, this check MUST be enforced in validator and runtime code.

### 4.2 `StopHookDecisionV1` (stdout JSON)

Returned by the hook command on `stdout`.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.stop-hook.v1"`. |
| `decision` | string | Yes | `"allow"` or `"block"`. |
| `gateId` | string or `null` | Yes | MUST be `null` when `decision == "allow"`. MUST be a non-empty gate identifier (`\S`, max 128 chars) when `decision == "block"`. |
| `reason` | string or `null` | Yes | MUST be `null` when `decision == "allow"`. MUST be a non-empty actionable remediation prompt (`\S`, max 16384 chars) when `decision == "block"`. |
| `severity` | string | Yes | `"enforce"` or `"warn"`. When `"warn"`, the runtime records telemetry and allows turn end without re-prompting. |

## 5. Provider Flavour Mapping

Runtimes that cannot speak canonical `StopHookDecisionV1` natively use a thin flavour adapter:

| Flavour / Runtime | Canonical `allow` | Canonical `block` (`severity: "enforce"`) |
| --- | --- | --- |
| Canonical (`stop-hook-v1`) | exit `0`, `StopHookDecisionV1` with `decision: "allow"` | exit `0`, `StopHookDecisionV1` with `decision: "block"` |
| `claude` / `codex` | exit `0`, empty stdout or `{"decision": "allow"}` | exit `0`, `{"decision": "block", "reason": "<reason>"}` |
| `agy-stop` (Antigravity) | exit `0`, empty stdout | exit `0`, `{"decision": "continue", "reason": "<reason>"}` |
| `exit2` (generic shell) | exit `0` | exit `2`, `<reason>` on `stderr` |

## 6. Evaluation Order, Loop Bounds, and Failure Semantics

1. **Mandatory loop bound:** If `stopHookAttempt >= maxStopHookAttempts` (or legacy `stop_hook_active == true` / `continuationActive == true` with `maxStopHookAttempts == 1`), evaluators MUST return `decision: "allow"`. Runtimes MUST ALSO enforce `stopHookAttempt < maxStopHookAttempts` before invoking a continuation turn.
2. **Deterministic gate order:**
   1. `unanswered-question`
   2. `proof-before-signoff`
   3. `openui-enforcement`
   4. Custom declarative policy gates in configured order
   The first blocking gate short-circuits and returns one focused remediation prompt.
3. **Timeout and fail-safe policy:** Each hook invocation MUST run under a strict wall-clock timeout (default `5` seconds). On timeout, malformed JSON, or unexpected non-zero exit (other than intentional exit `2` under `exit2`), the runtime MUST emit a structured warning and fail-open (`allow`) unless the gate is explicitly configured `failClosed: true`.
4. **Interaction with `message-delivery-v1`:** While a `Stop` hook blocks and triggers a continuation turn, the active run remains in flight (`boundRunId` unchanged). User messages in `queued` state MUST remain `queued` (or steer only at safe tool boundaries) and MUST NOT be dropped or interleaved into the committed transcript.

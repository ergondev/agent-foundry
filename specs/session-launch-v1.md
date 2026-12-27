# Session Launch & Runtime Contract (`agent-foundry.session-launch.v1`)

- **Schema version:** `agent-foundry.session-launch.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/session-launch-v1.schema.json` (schema root validates `SessionLaunchSpecV1`; `#/$defs/SessionStatusV1` validates runtime status snapshots)

## 1. Purpose and Scope

This specification defines a host-agnostic, open-source contract for launching, monitoring, and terminating agent runtime sessions across diverse execution backends without hardcoding any single host, cloud provider, or cluster topology.

Supported target environments include:

- Kubernetes pods (`kubernetes_pod`)
- OCI containers (`container`)
- Local host processes (`host_process`)
- Isolated sandbox VMs (`sandbox_vm`)
- Custom runtime backends (`custom`)

The contract composes sibling `ergondev/*` specifications through explicit, typed blocks and strict secret/path references so orchestrators and launchers share a single validated wire format.

## 2. Responsibility Split

| Component | Owns |
| --- | --- |
| **Session contract (`ergondev/agent-foundry`)** | Canonical `SessionLaunchSpecV1` and `SessionStatusV1` schemas, conformance fixtures, Rust validator library (`foundry-session`), `RuntimeBackend` trait, and deterministic `DryRunBackend`. |
| **Orchestrator / Launcher** | Translating user/task requests into a `SessionLaunchSpecV1`, resolving `secret://` references via a secret manager at launch time, choosing a backend, and tracking lifecycle transitions. |
| **Backend Adapter** | Implementing `RuntimeBackend` (`kubernetes_pod`, `container`, `host_process`, `sandbox_vm`, `custom`) without leaking backend-specific types into the canonical spec. |
| **Sibling Contracts** | Toolset layering (`agent-toolset`), guard policy (`agent-guard`), resource ceilings (`agent-resource`), gateway auth/model routing (`agent-gateway`), compaction (`agent-compaction`), turn-end gates (`stop-hook-v1`), message delivery (`message-delivery-v1`), and dotfile/overlay profiles (`agent-dots-v1`). |

## 3. Lifecycle States

Every session progresses through explicit lowercase lifecycle states (`SessionLifecycleState`):

| State | Terminal | Meaning |
| --- | --- | --- |
| `pending` | No | Spec accepted and validated; backend provisioning has not started. |
| `provisioning` | No | Backend is allocating compute, mounts, workspace, and secret bindings. |
| `running` | No | Agent runtime process is active and handling turns. |
| `draining` | No | Graceful shutdown requested; active work is completing or checkpointing. |
| `completed` | Yes | Session exited cleanly. |
| `failed` | Yes | Provisioning or runtime execution failed. |
| `cancelled` | Yes | Session was cancelled before completion. |

Allowed state transitions:

- `null` -> `pending`
- `pending` -> `provisioning` | `failed` | `cancelled`
- `provisioning` -> `running` | `failed` | `cancelled`
- `running` -> `draining` | `completed` | `failed` | `cancelled`
- `draining` -> `completed` | `failed` | `cancelled`
- `completed`, `failed`, `cancelled` -> (terminal, no outgoing transitions)

## 4. Runtime Backend Kinds

`backend.kind` MUST be one of the following exact lowercase strings (`RuntimeBackendKind`):

- `kubernetes_pod`
- `container`
- `host_process`
- `sandbox_vm`
- `custom`

Backend targeting stays opaque and host-agnostic:

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `kind` | `RuntimeBackendKind` | Yes | Exact lowercase enum string. |
| `targetRef` | string | No | Non-empty string (`1..=256`, `\S`), opaque host/cluster/namespace/socket selector. |
| `imageRef` | string | No | Non-empty string (`1..=512`, `\S`), OCI image reference for container, pod, or VM backends. |
| `workspaceRelPath` | string | No | Safe relative path (`1..=512`) inside the mounted workspace root. |
| `annotations` | object | No | String-to-string map (max 64 entries, key `1..=128`, value `0..=512`, no duplicate keys, no NUL bytes). |

## 5. `SessionLaunchSpecV1` Wire Contract

All objects MUST reject unknown fields (`additionalProperties: false`) and duplicate JSON keys.

### 5.1 Core Fields

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.session-launch.v1"`. |
| `sessionId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `threadId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `runId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `role` | string | Yes | Non-empty, non-whitespace (`\S`), max 128 chars. |
| `delegated` | boolean | Yes | `true` for delegated workers/subagents; `false` for top-level sessions. |
| `backend` | `RuntimeBackendTargetV1` | Yes | Backend kind and opaque target fields. |
| `resources` | `ResourceBudgetV1` | Yes | CPU, memory, disk, timeout, and process limits. |
| `gateway` | `GatewayConfigV1` | Yes | Provider, model, and `secret://` auth reference (never inline credentials). |
| `pinnedSkills` | string[] | No | Array of non-empty skill names without commas (max 128 items, each `1..=128`). |
| `secretRefs` | `NamedSecretRefV1[]` | No | Named secret bindings using `secret://` URIs only (max 64 items). |
| `createdAt` | string | No | Valid RFC 3339 timestamp string. |

### 5.2 Resource Budget (`resources`, `agent-resource`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `cpuMillicoresRequest` | integer | No | `1..=1000000`. |
| `cpuMillicoresLimit` | integer | No | `1..=1000000`. If both request and limit are set, `limit >= request`. |
| `memoryBytesRequest` | integer | No | `>= 1` (uint64). |
| `memoryBytesLimit` | integer | No | `>= 1` (uint64). If both request and limit are set, `limit >= request`. |
| `diskBytesRequest` | integer | No | `>= 1` (uint64). |
| `diskBytesLimit` | integer | No | `>= 1` (uint64). If both request and limit are set, `limit >= request`. |
| `timeoutSeconds` | integer | Yes | `1..=604800` (positive wall-clock timeout up to 7 days). |
| `maxProcesses` | integer | No | `1..=1000000`. |

### 5.3 Gateway Routing (`gateway`, `agent-gateway`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `provider` | string | Yes | Non-empty string (`1..=128`, `\S`). |
| `model` | string | Yes | Non-empty string (`1..=256`, `\S`). |
| `authRef` | `SecretRefV1` | Yes | MUST match `^secret://[^/\s]+/[^\s]+$`. Inline API keys or tokens are forbidden. |
| `endpointRef` | string | No | Non-empty string (`1..=512`, `\S`). |

### 5.4 Composed Sibling Contract Blocks (Optional)

| Block | Sibling Contract | Fields |
| --- | --- | --- |
| `toolset` | `agent-toolset` | `mountSpecRef` (required), `layers` (required string[], max 64), `manifestRelPath` (optional safe relative path). |
| `guard` | `agent-guard` | `profile` (required), `hookConfigRelPath` (optional safe relative path), `enforce` (optional bool). |
| `compaction` | `agent-compaction` | `contextBudgetTokens` (required uint64 `>= 1`), `thresholdRatio` (required finite number `> 0.0` and `<= 1.0`), `strategy` (optional). |
| `stopHook` | `stop-hook-v1` | `enabled` (required bool), `maxAttempts` (required uint32 `1..=10`), `policyProfile` (optional), `flavour` (optional). |
| `delivery` | `message-delivery-v1` | `channel` (required), `queueEnabled` (optional bool), `steeringEnabled` (optional bool). |
| `dots` | `agent-dots-v1` | `profileRef` (required), `overlayRelPath` (optional safe relative path). |

## 6. `SessionStatusV1` Wire Contract

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.session-launch.v1"`. |
| `sessionId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `threadId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `runId` | string | Yes | Non-empty, non-whitespace (`\S`), max 256 chars. |
| `state` | `SessionLifecycleState` | Yes | Exact lowercase enum string. |
| `backendKind` | `RuntimeBackendKind` | Yes | Exact lowercase enum string. |
| `backendHandle` | string \| null | No | Opaque backend session/pod/PID handle (`1..=256`, `\S`). |
| `exitCode` | integer \| null | No | Signed 32-bit process exit code if exited. |
| `failureReason` | string \| null | No | Non-empty string (`1..=4096`, `\S`) when `state == "failed"`. |
| `updatedAt` | string | Yes | Valid RFC 3339 timestamp string. |

## 7. Security Invariants

1. **Secret references only:** Inline credentials, bearer tokens, or private keys MUST NOT appear in `SessionLaunchSpecV1`. All auth and secret bindings MUST use `secret://<store>/<key>` URIs.
2. **Safe relative paths:** All relative path fields (`workspaceRelPath`, `manifestRelPath`, `hookConfigRelPath`, `overlayRelPath`) MUST contain only normal forward-slash path components: no leading `/`, no `..`, no `.`, no empty segments (`//`), no backslashes (`\`), and no NUL bytes (`\0`).
3. **Bounded limits:** Every string, array, map, and numeric field is bounded to prevent unbounded memory allocation and denial-of-service.
4. **String-only enums:** Wire parsers MUST accept only exact lowercase JSON strings for `SessionLifecycleState` and `RuntimeBackendKind`. Object, array, numeric, boolean, null, wrong-case, and whitespace-padded forms MUST be rejected.
5. **Duplicate-key rejection:** Parsers MUST reject duplicate keys in both fixed structs and dynamic `annotations` maps.
6. **Cross-field invariants:** Validators MUST enforce `limit >= request` for CPU, memory, and disk, positive `timeoutSeconds`, and `0.0 < thresholdRatio <= 1.0`.

## 8. `RuntimeBackend` Trait (`crates/foundry-session`)

Implementations provide a host-agnostic adapter interface:

- `kind(&self) -> RuntimeBackendKind`
- `validate_target(&self, target: &RuntimeBackendTargetV1) -> Result<(), SessionError>`
- `plan_launch(&self, spec: &SessionLaunchSpecV1) -> Result<LaunchPlanV1, SessionError>`
- `launch(&self, spec: &SessionLaunchSpecV1) -> Result<SessionStatusV1, SessionError>`
- `status(&self, session_id: &str) -> Result<SessionStatusV1, SessionError>`
- `terminate(&self, session_id: &str, reason: Option<&str>) -> Result<SessionStatusV1, SessionError>`

`DryRunBackend` implements `RuntimeBackend` entirely in memory with deterministic IDs and zero external cluster or container dependencies.

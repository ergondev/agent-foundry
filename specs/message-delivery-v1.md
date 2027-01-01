# User-Message Delivery States and Race-Free Transcript Ordering (v1)

- **Schema version:** `agent-foundry.message-delivery.v1`
- **Contract version:** `1.1.0` (adds `consumedByModelStep` watermark and `steering -> queued` requeue; downstream consumers `ergondev/agent-surfaces` and `ergon-core-types` must update to match `1.1.0`)
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/message-delivery-v1.schema.json`

## 1. Purpose and Scope

This specification defines a host-agnostic contract for user-message delivery states, state transitions, wire payloads, and race-free transcript ordering.

Clients and servers that implement this contract prevent:

- Optimistic or queued messages from interleaving into committed transcript items.
- Races between mid-run steering and run completion.
- Visual or index jumps caused by rewriting sequence ordinals after binding.

## 2. Canonical Delivery States

A user message MUST occupy exactly one of the five canonical states below.

| State | Meaning | `messageId` | `boundRunId` | `sequenceOrdinal` | `queuePosition` | `failureReason` | `consumedByModelStep` | Rendering Surface |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sending` | Client-local optimistic submit before server acknowledgement. | `null` | `null` | `null` | `null` | `null` | `null` / omitted | Pending/queue tray. Never mid-transcript. |
| `queued` | Server persisted the message while the active run is busy or past its steering window. | non-empty string | `null` | `null` | integer `>= 1` | `null` | `null` / omitted | Dedicated non-jumping queue lane below the active run. |
| `steering` | Server confirmed mid-run injection into an active run at a safe tool or turn boundary. | non-empty string | non-empty string | `uint64` (`>= 0`) | `null` | `null` | optional non-empty string or `null` | Inline at `sequenceOrdinal` inside the active run. |
| `committed` | Message is permanently bound to a run and monotonic `sequenceOrdinal` in the canonical transcript. | non-empty string | non-empty string | `uint64` (`>= 0`) | `null` | `null` | optional non-empty string or `null` (required on `steering -> committed`) | Immutable canonical transcript position. |
| `failed` | Server rejected the message or transport failed. | non-empty string or `null` | `null` | `null` | `null` | non-empty string | `null` / omitted | Retryable and editable error item in the pending tray. |

### 2.1 Field Rules

- `clientMessageId`: Client idempotency key. Non-empty string containing at least one non-whitespace character (`\S`). Servers MUST deduplicate retries that share the same `clientMessageId` within the same thread scope.
- `messageId`: Durable server-assigned identifier. MUST be `null` in `sending`. MUST be a non-empty string (`\S`) in `queued`, `steering`, and `committed`. May be a non-empty string or `null` in `failed` depending on whether failure occurred before or after server persistence.
- `boundRunId`: Identifier of the run that owns the message. MUST be a non-empty string (`\S`) only in `steering` and `committed`. MUST be `null` in all other states.
- `sequenceOrdinal`: Zero-based monotonic `uint64` integer (`0` to `18446744073709551615`). MUST be present only in `steering` and `committed`. MUST be `null` in all other states.
- `queuePosition`: One-based `uint64` integer (`1` to `18446744073709551615`) indicating FIFO position in the thread queue lane. MUST be present only in `queued`. MUST be `null` in all other states.
- `failureReason`: Human-readable non-empty error summary (`\S`). MUST be present only in `failed`. MUST be `null` in all other states.
- `updatedAt`: RFC 3339 date-time string with timezone designator.
- `consumedByModelStep`: Optional identifier of the model step that actually consumed the message (non-empty string `\S` or `null`). Distinct from server acknowledgement, attachment, or transcript persistence. MAY be non-null only in `steering` and `committed`; MUST be `null` (or omitted) in `sending`, `queued`, and `failed`.

## 3. Allowed Transitions

Only the transitions listed below are valid.

```mermaid
stateDiagram-v2
    [*] --> sending
    sending --> queued
    sending --> steering
    sending --> committed
    sending --> failed
    queued --> steering
    queued --> committed
    queued --> failed
    steering --> committed: consumed by model step
    steering --> queued: unconsumed at run completion (auto-requeue)
    failed --> sending: explicit user retry
    committed --> [*]
```

| From | Allowed Targets | Trigger |
| --- | --- | --- |
| `null` (initial) | `sending` | User submits a new message locally. |
| `sending` | `queued`, `steering`, `committed`, `failed` | Server acknowledges, injects, commits, or rejects the submit. Transport failure produces `failed`. |
| `queued` | `steering`, `committed`, `failed` | Scheduler promotes the queued message into a steering window, commits it to the next run, or fails it. |
| `steering` | `committed`, `queued` | Bound run finalises the turn: transitions to `committed` if consumed by a model step (`consumedByModelStep != null`), or automatically requeues to `queued` if unconsumed (`consumedByModelStep == null`). |
| `failed` | `sending` | Explicit user retry only. Automatic silent retries MUST NOT mutate the state to `sending` without keeping idempotency semantics. |
| `committed` | None | Terminal state. Reverse transitions are forbidden. |

### 3.1 Forbidden Transitions

- Any transition out of `committed` is forbidden.
- Direct `failed` -> `queued`, `failed` -> `steering`, or `failed` -> `committed` transitions without passing through `sending` on explicit user retry are forbidden.
- Direct `steering` -> `failed` transitions are forbidden because the message is already acknowledged by the server. `steering` -> `queued` is permitted **only** when a run completes without consuming the steer (requeuing it to the front of the FIFO queue for a follow-up turn).

## 4. Wire Contracts

### 4.1 `MessageDeliveryEnvelopeV1`

Canonical state snapshot for a single user message.

```json
{
  "schemaVersion": "agent-foundry.message-delivery.v1",
  "clientMessageId": "cmsg_01j9example0001",
  "messageId": "msg_01j9example0001",
  "deliveryState": "committed",
  "boundRunId": "run_01j9example0001",
  "sequenceOrdinal": 42,
  "queuePosition": null,
  "failureReason": null,
  "updatedAt": "2026-12-26T00:00:00Z"
}
```

All nine core properties are required. `consumedByModelStep` is optional on envelopes (and required to be a non-empty string on `steering -> committed` transition events). Additional properties are forbidden.

### 4.2 `DeliveryTransitionEventV1`

Emitted when a message moves between delivery states.

```json
{
  "schemaVersion": "agent-foundry.message-delivery.v1",
  "eventId": "evt_01j9example0001",
  "clientMessageId": "cmsg_01j9example0001",
  "messageId": "msg_01j9example0001",
  "fromState": "steering",
  "toState": "committed",
  "occurredAt": "2026-12-26T00:00:01Z",
  "envelope": {
    "schemaVersion": "agent-foundry.message-delivery.v1",
    "clientMessageId": "cmsg_01j9example0001",
    "messageId": "msg_01j9example0001",
    "deliveryState": "committed",
    "boundRunId": "run_01j9example0001",
    "sequenceOrdinal": 42,
    "queuePosition": null,
    "failureReason": null,
    "updatedAt": "2026-12-26T00:00:01Z",
    "consumedByModelStep": "step_1"
  }
}
```

Invariants for `DeliveryTransitionEventV1`:

- `fromState` -> `toState` MUST match Section 3 (enforced by JSON Schema).
- `envelope.deliveryState` MUST equal `toState` (enforced by JSON Schema).
- `steering` -> `committed` MUST include a non-empty `envelope.consumedByModelStep` string (enforced by JSON Schema, Python, and Rust validators).
- `envelope.clientMessageId` MUST equal `clientMessageId`. Because JSON Schema cannot compare sibling fields, consumers MUST verify this equality in application code before applying the event.
- `envelope.messageId` MUST equal `messageId`. Because JSON Schema cannot compare sibling fields, consumers MUST verify this equality in application code before applying the event.

## 5. Race-Free Ordering Invariants

Implementations MUST uphold all three invariants below.

### 5.1 Never Interleave Unbound Messages

Messages in `sending`, `queued`, or `failed` are unbound. They have no `boundRunId` and no `sequenceOrdinal`.

- Clients MUST render unbound messages strictly outside the committed transcript stream (pending tray or queue lane).
- Servers MUST NOT emit unbound messages inside canonical transcript sequence ranges.

### 5.2 Single-Owner Per-Thread Steering Lock

Every thread MUST serialise `steer` attempts against `run_complete` transitions under a single-owner lock (or equivalent linearisable compare-and-swap on the active run record).

- If `steer` acquires the lock while the run is active and inside a safe boundary AND no earlier `queued` message remains in the FIFO queue barrier, the server assigns `boundRunId` and the next monotonic `sequenceOrdinal`, then transitions the message to `steering`.
- **Queued-message / steer ordering barrier:** While any `queued` message remains waiting on the thread (whether requeued from an earlier run, queued between runs or while the steering window was closed, or held behind another queued message), newly arriving steers MUST be appended to `queued` (and join the barrier) rather than overtaking older waiting messages. Once every queued entry leaves the queue (via promotion, commit, or failure), direct `sending -> steering` resumes.
- If `run_complete` commits first, the subsequent `steer` MUST observe the closed run, keep `boundRunId` and `sequenceOrdinal` as `null`, and place or keep the message in `queued` with a `queuePosition >= 1`.

### 5.3 Zero Transcript Jumps

Once a message binds to `(boundRunId, sequenceOrdinal)` upon entering `steering` or `committed`:

- `boundRunId` and `sequenceOrdinal` MUST NOT be rewritten, reassigned, or reused while the message remains in `steering` or `committed`.
- Clients MUST sort bound messages strictly by `sequenceOrdinal` ascending.
- Moving a message from `steering` to `committed` MUST preserve its exact `boundRunId` and `sequenceOrdinal`, eliminating transcript reordering and scroll jumps.

### 5.4 Zero-Dropped-Steer Delivery Invariant

Every accepted user message or steer MUST have an explicit model-step consumption watermark (`consumedByModelStep`) distinct from server acknowledgement, attachment, or transcript persistence.

- When a run ends via `complete_run`, `fail_run`, or `cancel_run`, only `steering` messages with a non-null `consumedByModelStep` transition to `committed`.
- The consumption watermark (`consumedByModelStep`) is immutable once set: repeating the same `step_id` is idempotent, and attempting to overwrite it with a different `step_id` MUST fail.
- Any `steering` message whose `consumedByModelStep` is `null` when the run finishes MUST be automatically requeued (`steering` -> `queued`, clearing `boundRunId` and `sequenceOrdinal`) at the front of the FIFO queue lane so a follow-up turn is started. This covers all three race windows:
  1. **Text-only model step:** steer arrives with no subsequent tool boundary in the active run.
  2. **Final output emission:** steer arrives after final text is emitted and before post-turn hooks complete.
  3. **Post-turn Stop hook evaluation / retry / teardown:** steer arrives during Stop-hook execution. If a Stop hook blocks and retries a new model step that *does* consume the steer (advancing `consumedByModelStep`), the message transitions to `committed` and MUST NOT be duplicated as a follow-up turn.
- Follow-up run startup SHOULD use `begin_run_with_next_follow_up` so the new run starts and promotes the front queued message under a single lock acquisition, preventing newly arriving steers from overtaking requeued steers.

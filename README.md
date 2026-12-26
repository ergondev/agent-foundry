# agent-foundry

Agent Foundry repository under `ergondev`.

## Specifications (`specs/`)

- [`specs/message-delivery-v1.md`](specs/message-delivery-v1.md): Canonical User-Message Delivery States and Race-Free Transcript Ordering (`agent-foundry.message-delivery.v1`), aligned 1:1 with `ergondev/agent-surfaces`.
- [`specs/stop-hook-v1.md`](specs/stop-hook-v1.md): Standardised Turn-End Stop Hooks (`agent-foundry.stop-hook.v1`) for runtime-agnostic mechanical turn-end gates.
- [`specs/agent-dots-v1.md`](specs/agent-dots-v1.md): Multi-Harness Agent Configuration Manifest Contract (`agent-foundry.agent-dots.v1`), registered from canonical `ergondev/agent-dots`.

## Schemas (`schemas/`)

- [`schemas/message-delivery-v1.schema.json`](schemas/message-delivery-v1.schema.json): JSON Schema Draft 2020-12 contract for `MessageDeliveryEnvelopeV1`, `DeliveryState`, and `DeliveryTransitionEventV1`.
- [`schemas/fixtures/message-delivery-v1/`](schemas/fixtures/message-delivery-v1/): Valid and invalid test fixtures covering all delivery states and field invariants.
- [`schemas/stop-hook-v1.schema.json`](schemas/stop-hook-v1.schema.json): JSON Schema Draft 2020-12 contract for `StopHookRequestV1`, `ToolCallSummaryV1`, and `StopHookDecisionV1`.
- [`schemas/fixtures/stop-hook-v1/`](schemas/fixtures/stop-hook-v1/): Valid and invalid test fixtures covering request and decision invariants.
- [`schemas/agent-dots-v1.schema.json`](schemas/agent-dots-v1.schema.json): Mirrored JSON Schema Draft 2020-12 contract for `agent-dots` `schema_version = 1` node manifests (`RawNode`).
- [`schemas/fixtures/agent-dots-v1/`](schemas/fixtures/agent-dots-v1/): Valid and invalid test fixtures for `agent-dots` node manifests.

## Validation

Run the schema, fixture, and public-repo hygiene checks locally:

```bash
python3 scripts/validate-schemas.py
```

The script always runs its strict built-in stdlib validator. If `jsonschema` is installed, it also validates the schema document and every fixture with `Draft202012Validator`.

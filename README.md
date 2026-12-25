# agent-foundry

Agent Foundry repository under `ergondev`.

## Specifications (`specs/`)

- [`specs/message-delivery-v1.md`](specs/message-delivery-v1.md): Canonical User-Message Delivery States and Race-Free Transcript Ordering (`agent-foundry.message-delivery.v1`), aligned 1:1 with `ergondev/agent-surfaces`.

## Schemas (`schemas/`)

- [`schemas/message-delivery-v1.schema.json`](schemas/message-delivery-v1.schema.json): JSON Schema Draft 2020-12 contract for `MessageDeliveryEnvelopeV1`, `DeliveryState`, and `DeliveryTransitionEventV1`.
- [`schemas/fixtures/message-delivery-v1/`](schemas/fixtures/message-delivery-v1/): Valid and invalid test fixtures covering all delivery states and field invariants.

## Validation

Run the schema, fixture, and public-repo hygiene checks locally:

```bash
python3 scripts/validate-schemas.py
```

The script always runs its strict built-in stdlib validator. If `jsonschema` is installed, it also validates the schema document and every fixture with `Draft202012Validator`.

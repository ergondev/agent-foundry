<p align="center">
  <img src="./banner.png" alt="agent-foundry" width="100%" />
</p>

# agent-foundry

Agent Foundry repository under `ergondev`.

## Specifications (`specs/`)

- [`specs/message-delivery-v1.md`](specs/message-delivery-v1.md): Canonical User-Message Delivery States and Race-Free Transcript Ordering (`agent-foundry.message-delivery.v1`, contract `1.1.0` with `consumedByModelStep` and `steering -> queued` requeue).
- [`specs/stop-hook-v1.md`](specs/stop-hook-v1.md): Standardised Turn-End Stop Hooks (`agent-foundry.stop-hook.v1`) for runtime-agnostic mechanical turn-end gates.
- [`specs/agent-dots-v1.md`](specs/agent-dots-v1.md): Multi-Harness Agent Configuration Manifest Contract (`agent-foundry.agent-dots.v1`), registered from canonical `ergondev/agent-dots`.
- [`specs/session-launch-v1.md`](specs/session-launch-v1.md): Host-agnostic Session Launch & Runtime Contract (`agent-foundry.session-launch.v1`).
- [`specs/encrypted-sync-v1.md`](specs/encrypted-sync-v1.md): Zero-trust versioned encrypted file bundle contract (`agent-foundry.encrypted-sync.v1`).
- [`specs/approval-contract-v1.md`](specs/approval-contract-v1.md): Structured approval request and decision contract (`agent-resource.approval-contract.v1`), registered from canonical `ergondev/agent-resource`.
- [`specs/artifact-manifest-v1.md`](specs/artifact-manifest-v1.md): Static artifact bundle manifest contract (`agent-foundry.artifact-manifest.v1`) with asset SHA-256 hashes, CSP hashes, and optional host capability catalogue.
- [`specs/artifact-reference-v1.md`](specs/artifact-reference-v1.md): Durable artifact pointer and integrity reference contract (`agent-foundry.artifact-reference.v1`).
- [`specs/entity-profile-v1.md`](specs/entity-profile-v1.md): Entity profile contract (`agent-foundry.entity-profile.v1`) with field-level 3-tier classification (`public`, `gated_pii`, `secret_ref`).
- [`specs/connected-account-v1.md`](specs/connected-account-v1.md): Connected account and federated identity contract (`agent-foundry.connected-account.v1`) with custody modes, single-use rotating refresh token state machine, and envelope encryption metadata.
- [`specs/app-identity-v1.md`](specs/app-identity-v1.md): Multi-platform app identity bootstrap contract (`agent-foundry.app-identity.v1`) with composable vendor distribution targets, template consistency rules, and opaque credential/signing references.
- [`specs/project-secret-namespace-v1.md`](specs/project-secret-namespace-v1.md): Project secret namespace and standing orchestrator access contract (`agent-foundry.project-secret-namespace.v1`) with namespace/repository binding and delegation bounds.

## Schemas (`schemas/`)

- [`schemas/message-delivery-v1.schema.json`](schemas/message-delivery-v1.schema.json): JSON Schema Draft 2020-12 contract for `MessageDeliveryEnvelopeV1`, `DeliveryState`, and `DeliveryTransitionEventV1`.
- [`schemas/fixtures/message-delivery-v1/`](schemas/fixtures/message-delivery-v1/): Valid and invalid test fixtures covering all delivery states and field invariants.
- [`schemas/stop-hook-v1.schema.json`](schemas/stop-hook-v1.schema.json): JSON Schema Draft 2020-12 contract for `StopHookRequestV1`, `ToolCallSummaryV1`, and `StopHookDecisionV1`.
- [`schemas/fixtures/stop-hook-v1/`](schemas/fixtures/stop-hook-v1/): Valid and invalid test fixtures covering request and decision invariants.
- [`schemas/agent-dots-v1.schema.json`](schemas/agent-dots-v1.schema.json): Mirrored JSON Schema Draft 2020-12 contract for `agent-dots` `schema_version = 1` node manifests (`RawNode`).
- [`schemas/fixtures/agent-dots-v1/`](schemas/fixtures/agent-dots-v1/): Valid and invalid test fixtures for `agent-dots` node manifests.
- [`schemas/session-launch-v1.schema.json`](schemas/session-launch-v1.schema.json): JSON Schema Draft 2020-12 contract for `SessionLaunchSpecV1` and `SessionStatusV1`.
- [`schemas/fixtures/session-launch-v1/`](schemas/fixtures/session-launch-v1/): Valid, invalid, and cross-field invalid test fixtures for session launch specs.
- [`schemas/encrypted-sync-v1.schema.json`](schemas/encrypted-sync-v1.schema.json): JSON Schema Draft 2020-12 contract for `EncryptedEnvelopeV1`.
- [`schemas/fixtures/encrypted-sync-v1/`](schemas/fixtures/encrypted-sync-v1/): Valid and invalid test fixtures for encrypted sync envelopes.
- [`schemas/approval-contract-v1.schema.json`](schemas/approval-contract-v1.schema.json): Mirrored JSON Schema Draft 2020-12 contract for `StructuredApprovalRequest` and `StructuredApprovalDecision` (canonical upstream: `ergondev/agent-resource`).
- [`schemas/fixtures/approval-contract-v1/`](schemas/fixtures/approval-contract-v1/): Valid and invalid test fixtures for structured approval requests and decisions.
- [`schemas/artifact-manifest-v1.schema.json`](schemas/artifact-manifest-v1.schema.json): JSON Schema Draft 2020-12 contract for static artifact bundle manifests (`ArtifactManifestV1`).
- [`schemas/fixtures/artifact-manifest-v1/`](schemas/fixtures/artifact-manifest-v1/): Valid and invalid test fixtures for artifact manifests.
- [`schemas/artifact-reference-v1.schema.json`](schemas/artifact-reference-v1.schema.json): JSON Schema Draft 2020-12 contract for artifact references (`ArtifactReferenceV1`).
- [`schemas/fixtures/artifact-reference-v1/`](schemas/fixtures/artifact-reference-v1/): Valid and invalid test fixtures for artifact references.
- [`schemas/entity-profile-v1.schema.json`](schemas/entity-profile-v1.schema.json): JSON Schema Draft 2020-12 contract for entity profiles (`EntityProfileV1`).
- [`schemas/fixtures/entity-profile-v1/`](schemas/fixtures/entity-profile-v1/): Valid and invalid test fixtures for entity profiles and 3-tier classification rules.
- [`schemas/connected-account-v1.schema.json`](schemas/connected-account-v1.schema.json): JSON Schema Draft 2020-12 contract for connected accounts (`ConnectedAccountV1`).
- [`schemas/fixtures/connected-account-v1/`](schemas/fixtures/connected-account-v1/): Valid and invalid test fixtures for connected accounts, rotation state machine, custody modes, and secret-hygiene rules.
- [`schemas/app-identity-v1.schema.json`](schemas/app-identity-v1.schema.json): JSON Schema Draft 2020-12 contract for app identities (`AppIdentityV1`).
- [`schemas/fixtures/app-identity-v1/`](schemas/fixtures/app-identity-v1/): Valid and invalid test fixtures for multi-platform app identities, vendor/platform consistency, and secret-hygiene rules.
- [`schemas/project-secret-namespace-v1.schema.json`](schemas/project-secret-namespace-v1.schema.json): JSON Schema Draft 2020-12 contract for project secret namespaces (`ProjectSecretNamespaceV1`).
- [`schemas/fixtures/project-secret-namespace-v1/`](schemas/fixtures/project-secret-namespace-v1/): Valid and invalid test fixtures for project secret namespaces, delegation bounds, and secret-hygiene rules.
- [`schemas/compatibility-v1.schema.json`](schemas/compatibility-v1.schema.json): JSON Schema Draft 2020-12 contract for the ecosystem peer compatibility manifest (`compatibility.json`).

## Compatibility Manifest (`compatibility.json`)

[`compatibility.json`](compatibility.json) declares the `agent-foundry` version, contract versions (`message-delivery-v1`, `stop-hook-v1`, `agent-dots-v1`, `session-launch-v1`, `encrypted-sync-v1`, `approval-contract-v1`, `artifact-manifest-v1`, `artifact-reference-v1`, `entity-profile-v1`, `connected-account-v1`, `app-identity-v1`, `project-secret-namespace-v1`, `compatibility-v1`), and compatible SemVer ranges for sibling Agent Foundry repositories (`agent-toolset`, `agent-guard`, `agent-gateway`, `agent-resource`, `agent-compaction`, `agent-depot`, `agent-dots`, `agent-surfaces`, `agent-artifacts`, `agent-broker`).

## Rust Workspace (`crates/`)

- [`crates/foundry-delivery`](crates/foundry-delivery): Canonical `message-delivery-v1` types, validators, and thread-safe `ThreadDeliveryCoordinator` with atomic steering-window lock, `clientMessageId` idempotency, FIFO queue lane, and monotonic `u64` `sequenceOrdinal` allocation.
- [`crates/foundry-encrypted-sync`](crates/foundry-encrypted-sync): Clean-room MIT `encrypted-sync-v1` types, `age` X25519 encryption, Ed25519 signing/verification before decrypt, SHA-256 hash chaining, recipient rotation, and deterministic conflict resolution.
- [`crates/foundry-session`](crates/foundry-session): Canonical `session-launch-v1` types with string-only enum deserializers and duplicate-key rejection, `validate_session_launch_spec`, host-agnostic `RuntimeBackend` trait, and deterministic in-memory `DryRunBackend`.
- [`crates/foundry-stop-hook`](crates/foundry-stop-hook): Canonical `stop-hook-v1` types, validators, deterministic 2 MiB budget truncation (`truncate_request_to_budget`), and provider flavour mapping (`format_for_flavour`).
- [`crates/foundry-validator`](crates/foundry-validator): Bounded-read (2 MiB max) validator library and `foundry-validate` CLI (`validate <kind> <path|->`, `check-repo <root>`).
- [`crates/foundry-mcp`](crates/foundry-mcp): Zero-bloat stdio JSON-RPC 2.0 MCP server (`foundry-mcp`) exposing `foundry_validate_delivery`, `foundry_validate_stop_hook`, `foundry_validate_session_launch`, `foundry_validate_encrypted_sync`, `foundry_validate_approval_contract`, `foundry_validate_artifact_manifest`, `foundry_validate_artifact_reference`, `foundry_validate_entity_profile`, `foundry_validate_connected_account`, `foundry_validate_app_identity`, `foundry_validate_project_secret_namespace`, and `foundry_compatibility`.

## Icon Family (`assets/icons/`)

- [`assets/icons/`](assets/icons/README.md): Canonical **Live Trace** animated SVG (`idle`, `thinking`, `success`, `error`, full 128 px and `.small` 32 px cuts) and transparent PNG (`16`, `32`, `128`, `512` px) icon family for all 12 active `ergondev/*` repositories, with [`assets/icons/manifest.json`](assets/icons/manifest.json).

## Validation

Run the schema, fixture, compatibility, and public-repo hygiene checks locally:

```bash
python3 scripts/validate-schemas.py
```

The script always runs its strict built-in stdlib validator. If `jsonschema` is installed, it also validates each schema document, `compatibility.json`, and every fixture with `Draft202012Validator`.

Run the Rust workspace checks:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

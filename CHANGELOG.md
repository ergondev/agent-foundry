# Changelog

All notable changes to `ergondev/agent-foundry` are documented in this file.

## [Unreleased]

### Changed
- Bumped `message-delivery-v1` contract version to `1.1.0` in `compatibility.json` with optional `consumedByModelStep` watermark (required on `steering -> committed`), `steering -> queued` requeue on unconsumed run end (`complete_run`, `fail_run`, `cancel_run`), immutable watermark enforcement, atomic `begin_run_with_next_follow_up`, and strict `commit_message` / `commit_message_with_step` invariants.

### Added
- `app-identity-v1` (`agent-foundry.app-identity.v1`) and `project-secret-namespace-v1` (`agent-foundry.project-secret-namespace.v1`) specifications, JSON Schema Draft 2020-12 contracts, conformance fixtures, Python/Rust parity validators with no-secret-echo error reporting, `foundry-validate` CLI kinds, and `foundry_validate_app_identity` / `foundry_validate_project_secret_namespace` MCP tools.
- `connected-account-v1` (`agent-foundry.connected-account.v1`) specification, JSON Schema Draft 2020-12 contract, conformance fixtures, Python/Rust parity validators with no-secret-echo error reporting, `foundry-validate` CLI kind, and `foundry_validate_connected_account` MCP tool.
- Registered `connected-account-v1` in `compatibility.json` (including `agent-broker` peer contracts) and `README.md`.

## [0.5.0] - 2026-12-28

### Added
- `artifact-manifest-v1` and `artifact-reference-v1` specifications, JSON Schema Draft 2020-12 contracts, conformance fixtures, Rust validators (`foundry-validator`), and MCP validation tools (`foundry_validate_artifact_manifest`, `foundry_validate_artifact_reference`).
- `agent-artifacts` peer registration in `compatibility.json`.
- `approval-contract-v1` contract registration and sync for `scope_seal` and `scope_extend` with `ergondev/agent-resource`.
- Canonical **Live Trace** animated SVG and PNG icon family in `assets/icons/` with `assets/icons/manifest.json`.

### Changed
- Aligned Rust workspace package version in `Cargo.toml` and `Cargo.lock` with `compatibility.json` (`0.5.0`).
- Updated `README.md` with all v1 artifact contracts, peer entries, and MCP tools.

## [0.4.0] - 2026-12-27

### Added
- `encrypted-sync-v1` specification, JSON Schema, fixtures, and `foundry-encrypted-sync` Rust crate (`age` X25519 encryption, Ed25519 signing/verification before decrypt, SHA-256 hash chaining, recipient rotation, and conflict resolution).
- `session-launch-v1` specification, JSON Schema, fixtures, and `foundry-session` Rust crate (`RuntimeBackend` trait and `DryRunBackend`).

## [0.2.0] - 2026-12-27

### Added
- Rust workspace (`foundry-delivery`, `foundry-stop-hook`, `foundry-validator`, `foundry-mcp`), `compatibility.json` manifest, and CI workflow.
- `agent-dots-v1` specification, JSON Schema, and fixtures.

## [0.1.0] - 2026-12-26

### Added
- `message-delivery-v1` and `stop-hook-v1` specifications, JSON Schemas, conformance fixtures, and `scripts/validate-schemas.py`.

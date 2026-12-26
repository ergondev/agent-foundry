# Multi-Harness Agent Configuration Manifest Contract (v1)

- **Schema version:** `agent-foundry.agent-dots.v1` (manifest `schema_version: 1`)
- **Status:** Canonical v1 registration
- **Canonical source:** `ergondev/agent-dots` (`schemas/agent-dots-v1.schema.json`, `proto/agent_dots/v1/agent_dots.proto`)
- **Mirrored schema file:** `schemas/agent-dots-v1.schema.json`

## 1. Purpose and Scope

This specification registers the `agent-dots` v1 node manifest contract as a reusable building block in `agent-foundry`.

`agent-dots` provides a declarative, multi-harness configuration format (JSON, TOML, YAML) with inheritance, conditional overlays, tombstones, trust zones, opaque secret references, and a versioned gRPC control-plane contract (`agent_dots.v1.AgentDotsService`).

## 2. Manifest Structure (`RawNode`)

Every v1 node manifest MUST be a JSON/TOML/YAML object with no unknown top-level fields.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer (`1`) | Yes | Must equal `1`. |
| `id` | non-empty string (`\S`) | Yes | Unique node identifier. |
| `extends` | array of non-empty strings | No | Parent node IDs inherited in order. |
| `selectors` | `RawSelectors` | No | Matching dimensions (`os`, `arch`, `env`, `host`, `profile`, `role`, `harness`, `model`, `tags`). |
| `meta` | `RawMeta` | No | Node metadata (`trust_zone`, `description`, `tags`). |
| `settings` | map of `RawSetting \| Tombstone` | No | Typed scalar settings (`string`, `int64`, `bool`, or `secret://<store>/<key>`). |
| `permissions` | `RawPermissions` | No | List mutations for `allow`, `deny`, and `ask`. |
| `mcp_servers` | map of `RawMcpServer \| Tombstone` | No | MCP server declarations with opaque `secret://` env references. |
| `hooks` | map of `RawHook \| Tombstone` | No | Harness lifecycle hooks. |
| `instructions` | array of `RawInstructionSection` | No | Inline (`content`), file-backed (`content_file`), or tombstoned instruction sections. |
| `dotfiles` | map of `RawDotfile \| Tombstone` | No | Managed dotfiles specifying exactly one of `content` or relative `source_path`. |
| `plugins` | `RawListMutation \| null` | No | Plugin list mutation (`append`, `prepend`, `remove`, `replace`). |
| `plugin_bundles` | array of `RawBundle` | No | Declarative plugin directory bundles. |
| `skills` | array of `RawBundle` | No | Declarative skill directory bundles. |
| `package_hooks` | array of `RawPackageHook` | No | Pre-apply or post-apply package installer hooks. |
| `overlays` | array of `RawOverlay` | No | Conditional `when`-gated overrides. |
| `source`, `field_spans` | `SourceSpan` / map | No | Optional parser-populated source locations. |

## 3. Core Invariants

1. **Trust zones:** `trust_zone` MUST be one of `host-trusted`, `pod-writable`, or `repo-tracked`.
2. **Priorities:** `priority` MUST be one of `default`, `normal`, or `force` (`force > normal > default`).
3. **Opaque secret references:** Any string starting with `secret://` MUST follow `secret://<store>/<key>` with non-empty, whitespace-free store and key segments. Plaintext secrets are forbidden.
4. **Mutual exclusion:**
   - A live dotfile MUST specify either `content` or `source_path`, never both and never neither.
   - An instruction section MUST NOT specify both `content` and `content_file`.
   - A tombstoned instruction section (`tombstone: true`) MUST NOT specify `content` or `content_file`.
5. **Path safety:** External references (`content_file`, `source_path`, `source_dir`) MUST be relative and MUST NOT contain `..` parent traversal segments. Bundle `name` values MUST be a single safe path segment.

## 4. Control-Plane gRPC Service (`agent_dots.v1.AgentDotsService`)

The canonical proto3 definition lives in `ergondev/agent-dots` at `proto/agent_dots/v1/agent_dots.proto` and exposes:

- Read/plan: `Explain`, `Diff`, `Export`, `ListLayers`
- Apply/recovery: `Apply`, `Rollback`
- Store mutation/sync: `AddMemory`, `UpdateRule`, `SyncStores`

Every RPC carries an explicit `CallerContext` (`caller_id`, `tenant_id`, `scopes`, `max_trust_zone`, `correlation_id`, `idempotency_key`) and returns structured `LintDiagnostic` and `DriftEntry` records where applicable.

## 5. Validation

The canonical schema and contract tests run in `ergondev/agent-dots` (`tests/schema_contract.rs`). In this repository, `python3 scripts/validate-schemas.py` validates the mirrored schema document and fixture set alongside existing Foundry specs.

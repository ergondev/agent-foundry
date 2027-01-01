# Vendor Extension Display Contract (`agent-foundry.vendor-extension-display.v1`)

- **Schema version:** `agent-foundry.vendor-extension-display.v1`
- **Status:** Canonical v1 specification
- **Schema file:** `schemas/vendor-extension-display-v1.schema.json`
- **Rust crate:** `crates/foundry-acp-normaliser`

## 1. Purpose and Scope

`agent-foundry.vendor-extension-display.v1` defines the UI presentation policy for normalised vendor extension frames (`_vendor_*`) while enforcing the non-negotiable safety invariant that `pending_question` and `terminal_failure` are NEVER hidden, even in `hidden` (Zen) mode.

## 2. Top-Level Wire Format (`VendorExtensionDisplayV1`)

All JSON objects MUST reject unknown fields (`additionalProperties: false`) and duplicate keys at any nesting depth.

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `schemaVersion` | string | Yes | MUST equal `"agent-foundry.vendor-extension-display.v1"`. |
| `vendorExtensionDisplayMode` | string | Yes | Exact enum: `hidden`, `collapsed_after_done`, `expanded`. |
| `visibilityRules` | `VisibilityRulesV1` | Yes | Explicit visibility rules derived from the mode and safety invariants. |

## 3. Nested Objects

### 3.1 `VisibilityRulesV1` (`visibilityRules`)

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `pending_question` | string | Yes | MUST equal `"always_visible"`. |
| `terminal_failure` | string | Yes | MUST equal `"always_visible"`. |
| `vendor_extensions_in_progress` | string | Yes | Exact enum: `hidden`, `collapsed`, `expanded`. |
| `vendor_extensions_after_done` | string | Yes | Exact enum: `hidden`, `collapsed`, `expanded`. |

## 4. Cross-Field Invariants

1. **Non-negotiable visibility:** `visibilityRules.pending_question` and `visibilityRules.terminal_failure` MUST always equal `"always_visible"` regardless of `vendorExtensionDisplayMode`.
2. **Hidden (Zen) mode:** When `vendorExtensionDisplayMode == "hidden"`, both `vendor_extensions_in_progress` and `vendor_extensions_after_done` MUST equal `"hidden"`.
3. **Collapsed-after-done mode:** When `vendorExtensionDisplayMode == "collapsed_after_done"`, `vendor_extensions_after_done` MUST equal `"collapsed"`.
4. **Expanded mode:** When `vendorExtensionDisplayMode == "expanded"`, both `vendor_extensions_in_progress` and `vendor_extensions_after_done` MUST equal `"expanded"`.

## 5. Validation in `agent-foundry`

Run `python3 scripts/validate-schemas.py` to validate the schema document and fixture suite (`schemas/fixtures/vendor-extension-display-v1/`). Use `foundry-validate validate vendor-extension-display <path|->` for bounded-read runtime validation.

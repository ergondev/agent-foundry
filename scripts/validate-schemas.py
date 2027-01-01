#!/usr/bin/env python3
"""Validate Agent Foundry JSON Schemas, fixtures, and generic public-repo hygiene."""

from __future__ import annotations

import argparse
import importlib.metadata
import ipaddress
import json
import math
import re
import sys
import unicodedata
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "message-delivery-v1.schema.json"
FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "message-delivery-v1"
VALID_DIR = FIXTURES_DIR / "valid"
INVALID_DIR = FIXTURES_DIR / "invalid"
EVENTS_VALID_DIR = FIXTURES_DIR / "events" / "valid"
EVENTS_INVALID_DIR = FIXTURES_DIR / "events" / "invalid"

STOP_HOOK_SCHEMA_PATH = ROOT / "schemas" / "stop-hook-v1.schema.json"
STOP_HOOK_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "stop-hook-v1"
STOP_REQ_VALID_DIR = STOP_HOOK_FIXTURES_DIR / "requests" / "valid"
STOP_REQ_INVALID_DIR = STOP_HOOK_FIXTURES_DIR / "requests" / "invalid"
STOP_REQ_CROSSFIELD_INVALID_DIR = STOP_HOOK_FIXTURES_DIR / "requests" / "invalid-crossfield"
STOP_DEC_VALID_DIR = STOP_HOOK_FIXTURES_DIR / "decisions" / "valid"
STOP_DEC_INVALID_DIR = STOP_HOOK_FIXTURES_DIR / "decisions" / "invalid"

COMPAT_SCHEMA_PATH = ROOT / "schemas" / "compatibility-v1.schema.json"
COMPAT_MANIFEST_PATH = ROOT / "compatibility.json"

AGENT_DOTS_SCHEMA_PATH = ROOT / "schemas" / "agent-dots-v1.schema.json"
AGENT_DOTS_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "agent-dots-v1"
AGENT_DOTS_VALID_DIR = AGENT_DOTS_FIXTURES_DIR / "valid"
AGENT_DOTS_INVALID_DIR = AGENT_DOTS_FIXTURES_DIR / "invalid"

SESSION_LAUNCH_SCHEMA_PATH = ROOT / "schemas" / "session-launch-v1.schema.json"
SESSION_LAUNCH_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "session-launch-v1"
SESSION_LAUNCH_VALID_DIR = SESSION_LAUNCH_FIXTURES_DIR / "valid"
SESSION_LAUNCH_INVALID_DIR = SESSION_LAUNCH_FIXTURES_DIR / "invalid"
SESSION_LAUNCH_CROSSFIELD_INVALID_DIR = SESSION_LAUNCH_FIXTURES_DIR / "invalid-crossfield"
SESSION_STATUS_VALID_DIR = SESSION_LAUNCH_FIXTURES_DIR / "status-valid"
SESSION_STATUS_INVALID_DIR = SESSION_LAUNCH_FIXTURES_DIR / "status-invalid"

ENCRYPTED_SYNC_SCHEMA_PATH = ROOT / "schemas" / "encrypted-sync-v1.schema.json"
ENCRYPTED_SYNC_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "encrypted-sync-v1"
ENCRYPTED_SYNC_VALID_DIR = ENCRYPTED_SYNC_FIXTURES_DIR / "valid"
ENCRYPTED_SYNC_INVALID_DIR = ENCRYPTED_SYNC_FIXTURES_DIR / "invalid"

APPROVAL_CONTRACT_SCHEMA_PATH = ROOT / "schemas" / "approval-contract-v1.schema.json"
APPROVAL_CONTRACT_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "approval-contract-v1"
APPROVAL_CONTRACT_VALID_DIR = APPROVAL_CONTRACT_FIXTURES_DIR / "valid"
APPROVAL_CONTRACT_INVALID_DIR = APPROVAL_CONTRACT_FIXTURES_DIR / "invalid"

ARTIFACT_MANIFEST_SCHEMA_PATH = ROOT / "schemas" / "artifact-manifest-v1.schema.json"
ARTIFACT_MANIFEST_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "artifact-manifest-v1"
ARTIFACT_MANIFEST_VALID_DIR = ARTIFACT_MANIFEST_FIXTURES_DIR / "valid"
ARTIFACT_MANIFEST_INVALID_DIR = ARTIFACT_MANIFEST_FIXTURES_DIR / "invalid"
ARTIFACT_MANIFEST_CROSSFIELD_INVALID_DIR = ARTIFACT_MANIFEST_FIXTURES_DIR / "crossfield-invalid"

ARTIFACT_REFERENCE_SCHEMA_PATH = ROOT / "schemas" / "artifact-reference-v1.schema.json"
ARTIFACT_REFERENCE_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "artifact-reference-v1"
ARTIFACT_REFERENCE_VALID_DIR = ARTIFACT_REFERENCE_FIXTURES_DIR / "valid"
ARTIFACT_REFERENCE_INVALID_DIR = ARTIFACT_REFERENCE_FIXTURES_DIR / "invalid"

ENTITY_PROFILE_SCHEMA_PATH = ROOT / "schemas" / "entity-profile-v1.schema.json"
ENTITY_PROFILE_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "entity-profile-v1"
ENTITY_PROFILE_VALID_DIR = ENTITY_PROFILE_FIXTURES_DIR / "valid"
ENTITY_PROFILE_INVALID_DIR = ENTITY_PROFILE_FIXTURES_DIR / "invalid"

CONNECTED_ACCOUNT_SCHEMA_PATH = ROOT / "schemas" / "connected-account-v1.schema.json"
CONNECTED_ACCOUNT_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "connected-account-v1"
CONNECTED_ACCOUNT_VALID_DIR = CONNECTED_ACCOUNT_FIXTURES_DIR / "valid"
CONNECTED_ACCOUNT_INVALID_DIR = CONNECTED_ACCOUNT_FIXTURES_DIR / "invalid"
CONNECTED_ACCOUNT_CROSSFIELD_INVALID_DIR = CONNECTED_ACCOUNT_FIXTURES_DIR / "crossfield-invalid"

APP_IDENTITY_SCHEMA_PATH = ROOT / "schemas" / "app-identity-v1.schema.json"
APP_IDENTITY_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "app-identity-v1"
APP_IDENTITY_VALID_DIR = APP_IDENTITY_FIXTURES_DIR / "valid"
APP_IDENTITY_INVALID_DIR = APP_IDENTITY_FIXTURES_DIR / "invalid"
APP_IDENTITY_CROSSFIELD_INVALID_DIR = APP_IDENTITY_FIXTURES_DIR / "crossfield-invalid"

PROJECT_SECRET_NAMESPACE_SCHEMA_PATH = ROOT / "schemas" / "project-secret-namespace-v1.schema.json"
PROJECT_SECRET_NAMESPACE_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "project-secret-namespace-v1"
PROJECT_SECRET_NAMESPACE_VALID_DIR = PROJECT_SECRET_NAMESPACE_FIXTURES_DIR / "valid"
PROJECT_SECRET_NAMESPACE_INVALID_DIR = PROJECT_SECRET_NAMESPACE_FIXTURES_DIR / "invalid"
PROJECT_SECRET_NAMESPACE_CROSSFIELD_INVALID_DIR = (
    PROJECT_SECRET_NAMESPACE_FIXTURES_DIR / "crossfield-invalid"
)

FAILURE_ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "failure-envelope-v1.schema.json"
FAILURE_ENVELOPE_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "failure-envelope-v1"
FAILURE_ENVELOPE_VALID_DIR = FAILURE_ENVELOPE_FIXTURES_DIR / "valid"
FAILURE_ENVELOPE_INVALID_DIR = FAILURE_ENVELOPE_FIXTURES_DIR / "invalid"
FAILURE_ENVELOPE_CROSSFIELD_INVALID_DIR = FAILURE_ENVELOPE_FIXTURES_DIR / "crossfield-invalid"

ACP_NORMALISED_EVENT_SCHEMA_PATH = ROOT / "schemas" / "acp-normalised-event-v1.schema.json"
ACP_NORMALISED_EVENT_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "acp-normalised-event-v1"
ACP_NORMALISED_EVENT_VALID_DIR = ACP_NORMALISED_EVENT_FIXTURES_DIR / "valid"
ACP_NORMALISED_EVENT_INVALID_DIR = ACP_NORMALISED_EVENT_FIXTURES_DIR / "invalid"
ACP_NORMALISED_EVENT_CROSSFIELD_INVALID_DIR = (
    ACP_NORMALISED_EVENT_FIXTURES_DIR / "crossfield-invalid"
)

INTERACTION_SINK_SCHEMA_PATH = ROOT / "schemas" / "interaction-sink-v1.schema.json"
INTERACTION_SINK_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "interaction-sink-v1"
INTERACTION_SINK_VALID_DIR = INTERACTION_SINK_FIXTURES_DIR / "valid"
INTERACTION_SINK_INVALID_DIR = INTERACTION_SINK_FIXTURES_DIR / "invalid"
INTERACTION_SINK_CROSSFIELD_INVALID_DIR = INTERACTION_SINK_FIXTURES_DIR / "crossfield-invalid"

VENDOR_EXTENSION_DISPLAY_SCHEMA_PATH = ROOT / "schemas" / "vendor-extension-display-v1.schema.json"
VENDOR_EXTENSION_DISPLAY_FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "vendor-extension-display-v1"
VENDOR_EXTENSION_DISPLAY_VALID_DIR = VENDOR_EXTENSION_DISPLAY_FIXTURES_DIR / "valid"
VENDOR_EXTENSION_DISPLAY_INVALID_DIR = VENDOR_EXTENSION_DISPLAY_FIXTURES_DIR / "invalid"
VENDOR_EXTENSION_DISPLAY_CROSSFIELD_INVALID_DIR = (
    VENDOR_EXTENSION_DISPLAY_FIXTURES_DIR / "crossfield-invalid"
)

SCHEMA_VERSION = "agent-foundry.message-delivery.v1"
STOP_HOOK_SCHEMA_VERSION = "agent-foundry.stop-hook.v1"
SESSION_LAUNCH_SCHEMA_VERSION = "agent-foundry.session-launch.v1"
ENCRYPTED_SYNC_SCHEMA_VERSION = "agent-foundry.encrypted-sync.v1"
ARTIFACT_MANIFEST_SCHEMA_VERSION = "agent-foundry.artifact-manifest.v1"
ARTIFACT_REFERENCE_SCHEMA_VERSION = "agent-foundry.artifact-reference.v1"
ENTITY_PROFILE_SCHEMA_VERSION = "agent-foundry.entity-profile.v1"
CONNECTED_ACCOUNT_SCHEMA_VERSION = "agent-foundry.connected-account.v1"
APP_IDENTITY_SCHEMA_VERSION = "agent-foundry.app-identity.v1"
PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION = "agent-foundry.project-secret-namespace.v1"
FAILURE_ENVELOPE_SCHEMA_VERSION = "agent-foundry.failure-envelope.v1"
ACP_NORMALISED_EVENT_SCHEMA_VERSION = "agent-foundry.acp-normalised-event.v1"
INTERACTION_SINK_SCHEMA_VERSION = "agent-foundry.interaction-sink.v1"
VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION = "agent-foundry.vendor-extension-display.v1"
APPROVAL_CONTRACT_VERSION = "agent-resource.approval-contract.v1"
COMPAT_SCHEMA_VERSION = "agent-foundry.compatibility.v1"
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9-]+/(?!\.$)(?!.*\.\.)[A-Za-z0-9._-]+\Z")
EXPECTED_COMPAT_CONTRACTS = frozenset(
    {
        "message-delivery-v1",
        "stop-hook-v1",
        "agent-dots-v1",
        "session-launch-v1",
        "encrypted-sync-v1",
        "approval-contract-v1",
        "artifact-manifest-v1",
        "artifact-reference-v1",
        "entity-profile-v1",
        "connected-account-v1",
        "app-identity-v1",
        "project-secret-namespace-v1",
        "failure-envelope-v1",
        "acp-normalised-event-v1",
        "interaction-sink-v1",
        "vendor-extension-display-v1",
        "compatibility-v1",
    }
)
EXPECTED_COMPAT_PEERS = frozenset(
    {
        "agent-toolset",
        "agent-guard",
        "agent-gateway",
        "agent-resource",
        "agent-compaction",
        "agent-depot",
        "agent-dots",
        "agent-surfaces",
        "agent-artifacts",
        "agent-broker",
    }
)
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\Z"
)
AGENT_DOTS_SCHEMA_VERSION = 1
AGENT_DOTS_ALLOWED_TOP_KEYS = frozenset(
    {
        "schema_version",
        "id",
        "extends",
        "selectors",
        "meta",
        "settings",
        "instructions",
        "permissions",
        "plugins",
        "plugin_bundles",
        "skills",
        "hooks",
        "mcp_servers",
        "dotfiles",
        "package_hooks",
        "overlays",
        "source",
        "field_spans",
    }
)
AGENT_DOTS_TRUST_ZONES = frozenset({"host-trusted", "pod-writable", "repo-tracked"})
AGENT_DOTS_SECRET_URI_RE = re.compile(r"^secret://[^/\s]+/[^\s]+\Z")
AGENT_DOTS_REL_PATH_RE = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))\S.*\Z")
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
UINT64_MAX = (1 << 64) - 1

STOP_RUNTIMES = frozenset({"claude-code", "codex", "antigravity", "opencode", "acp", "custom"})
STOP_TOOL_STATUSES = frozenset({"ok", "error", "denied"})
STOP_DECISIONS = frozenset({"allow", "block"})
STOP_SEVERITIES = frozenset({"enforce", "warn"})
REQUIRED_STOP_REQUEST_FIELDS = frozenset(
    {
        "schemaVersion",
        "event",
        "runtime",
        "sessionId",
        "threadId",
        "runId",
        "role",
        "delegated",
        "pinnedSkills",
        "stopHookAttempt",
        "maxStopHookAttempts",
        "stopHookActive",
        "assistantOutput",
        "toolCallsInTurn",
        "transcriptPath",
        "pendingQuestionIds",
    }
)
REQUIRED_STOP_DECISION_FIELDS = frozenset(
    {
        "schemaVersion",
        "decision",
        "gateId",
        "reason",
        "severity",
    }
)

REQUIRED_ENVELOPE_FIELDS = frozenset(
    {
        "schemaVersion",
        "clientMessageId",
        "messageId",
        "deliveryState",
        "boundRunId",
        "sequenceOrdinal",
        "queuePosition",
        "failureReason",
        "updatedAt",
    }
)
REQUIRED_EVENT_FIELDS = frozenset(
    {
        "schemaVersion",
        "eventId",
        "clientMessageId",
        "messageId",
        "fromState",
        "toState",
        "occurredAt",
        "envelope",
    }
)
DELIVERY_STATES = frozenset({"sending", "queued", "steering", "committed", "failed"})
ALLOWED_TRANSITIONS: dict[str | None, frozenset[str]] = {
    None: frozenset({"sending"}),
    "sending": frozenset({"queued", "steering", "committed", "failed"}),
    "queued": frozenset({"steering", "committed", "failed"}),
    "steering": frozenset({"committed", "queued"}),
    "failed": frozenset({"sending"}),
    "committed": frozenset(),
}

RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z"
)

# Generic public-repository hygiene patterns only (no private host or org names).
GENERIC_HYGIENE_PATTERNS = [
    re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/"),
    re.compile(r"\bt3-thread://"),
    re.compile(r"^\s*Co-Authored-By:", re.IGNORECASE),
    re.compile(r"https?://[A-Za-z0-9.-]+\.(?:internal|local)\b", re.IGNORECASE),
    re.compile(r"\bcloudwarden\b", re.IGNORECASE),
    re.compile(r"\bmomento\b", re.IGNORECASE),
    re.compile(r"dynacom", re.IGNORECASE),
]

TEXT_EXTENSIONS = {
    "",
    ".md",
    ".json",
    ".yml",
    ".yaml",
    ".py",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".js",
    ".go",
    ".rs",
    ".txt",
    ".svg",
}


def is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and len(value) >= 1 and bool(value.strip())


def is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def load_json_no_duplicates(text: str) -> object:
    """Parse JSON while rejecting duplicate object keys and non-finite constants."""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON object key: {key!r}")
            obj[key] = value
        return obj

    def reject_non_finite(token: str) -> None:
        raise ValueError(f"non-finite JSON number: {token!r}")

    return json.loads(text, object_pairs_hook=reject_duplicates, parse_constant=reject_non_finite)


def is_rfc3339(value: object) -> bool:
    if not isinstance(value, str) or not RFC3339_RE.match(value):
        return False
    hour = int(value[11:13])
    if hour >= 24:
        return False
    if not value.endswith("Z"):
        offset_hour = int(value[-5:-3])
        offset_min = int(value[-2:])
        if not (0 <= offset_hour <= 23 and 0 <= offset_min <= 59):
            return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def validate_envelope_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing MessageDeliveryEnvelopeV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["envelope must be a JSON object"]

    keys = set(data.keys())
    missing = REQUIRED_ENVELOPE_FIELDS - keys
    allowed_envelope_fields = REQUIRED_ENVELOPE_FIELDS | {"consumedByModelStep"}
    extra = keys - allowed_envelope_fields
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {SCHEMA_VERSION!r}")

    if not is_non_empty_str(data["clientMessageId"]):
        errors.append("clientMessageId must be a non-empty non-whitespace string")

    if not is_rfc3339(data["updatedAt"]):
        errors.append("updatedAt must be a valid RFC 3339 date-time string")

    state = data["deliveryState"]
    if not isinstance(state, str) or state not in DELIVERY_STATES:
        errors.append(f"unknown deliveryState: {state!r}")
        return errors

    msg_id = data["messageId"]
    bound_run_id = data["boundRunId"]
    seq_ord = data["sequenceOrdinal"]
    queue_pos = data["queuePosition"]
    failure_reason = data["failureReason"]
    consumed_step = data.get("consumedByModelStep")

    if msg_id is not None and not is_non_empty_str(msg_id):
        errors.append("messageId must be null or a non-empty non-whitespace string")
    if bound_run_id is not None and not is_non_empty_str(bound_run_id):
        errors.append("boundRunId must be null or a non-empty non-whitespace string")
    if seq_ord is not None and not (is_strict_int(seq_ord) and 0 <= seq_ord <= UINT64_MAX):
        errors.append("sequenceOrdinal must be null or a uint64 integer")
    if queue_pos is not None and not (is_strict_int(queue_pos) and 1 <= queue_pos <= UINT64_MAX):
        errors.append("queuePosition must be null or a uint64 integer >= 1")
    if failure_reason is not None and not is_non_empty_str(failure_reason):
        errors.append("failureReason must be null or a non-empty non-whitespace string")
    if consumed_step is not None and not is_non_empty_str(consumed_step):
        errors.append("consumedByModelStep must be null or a non-empty non-whitespace string")

    if state == "sending":
        for field in ("messageId", "boundRunId", "sequenceOrdinal", "queuePosition", "failureReason"):
            if data[field] is not None:
                errors.append(f"sending requires {field} to be null")
        if consumed_step is not None:
            errors.append("sending requires consumedByModelStep to be null")
    elif state == "queued":
        if not is_non_empty_str(msg_id):
            errors.append("queued requires non-empty messageId")
        if bound_run_id is not None:
            errors.append("queued requires boundRunId to be null")
        if seq_ord is not None:
            errors.append("queued requires sequenceOrdinal to be null")
        if not (is_strict_int(queue_pos) and 1 <= queue_pos <= UINT64_MAX):
            errors.append("queued requires queuePosition >= 1")
        if failure_reason is not None:
            errors.append("queued requires failureReason to be null")
        if consumed_step is not None:
            errors.append("queued requires consumedByModelStep to be null")
    elif state in ("steering", "committed"):
        if not is_non_empty_str(msg_id):
            errors.append(f"{state} requires non-empty messageId")
        if not is_non_empty_str(bound_run_id):
            errors.append(f"{state} requires non-empty boundRunId")
        if not (is_strict_int(seq_ord) and 0 <= seq_ord <= UINT64_MAX):
            errors.append(f"{state} requires uint64 sequenceOrdinal")
        if queue_pos is not None:
            errors.append(f"{state} requires queuePosition to be null")
        if failure_reason is not None:
            errors.append(f"{state} requires failureReason to be null")
    elif state == "failed":
        if bound_run_id is not None:
            errors.append("failed requires boundRunId to be null")
        if seq_ord is not None:
            errors.append("failed requires sequenceOrdinal to be null")
        if queue_pos is not None:
            errors.append("failed requires queuePosition to be null")
        if not is_non_empty_str(failure_reason):
            errors.append("failed requires non-empty failureReason")
        if consumed_step is not None:
            errors.append("failed requires consumedByModelStep to be null")

    return errors


def validate_event_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing DeliveryTransitionEventV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["event must be a JSON object"]

    keys = set(data.keys())
    missing = REQUIRED_EVENT_FIELDS - keys
    extra = keys - REQUIRED_EVENT_FIELDS
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {SCHEMA_VERSION!r}")
    if not is_non_empty_str(data["eventId"]):
        errors.append("eventId must be a non-empty non-whitespace string")
    if not is_non_empty_str(data["clientMessageId"]):
        errors.append("clientMessageId must be a non-empty non-whitespace string")
    if data["messageId"] is not None and not is_non_empty_str(data["messageId"]):
        errors.append("messageId must be null or a non-empty non-whitespace string")
    if not is_rfc3339(data["occurredAt"]):
        errors.append("occurredAt must be a valid RFC 3339 date-time string")

    from_state = data["fromState"]
    to_state = data["toState"]
    if from_state is not None and (not isinstance(from_state, str) or from_state not in DELIVERY_STATES):
        errors.append(f"unknown fromState: {from_state!r}")
    if not isinstance(to_state, str) or to_state not in DELIVERY_STATES:
        errors.append(f"unknown toState: {to_state!r}")

    if not errors:
        allowed_targets = ALLOWED_TRANSITIONS.get(from_state, frozenset())
        if to_state not in allowed_targets:
            errors.append(f"forbidden transition: {from_state!r} -> {to_state!r}")

    envelope = data["envelope"]
    env_errors = validate_envelope_stdlib(envelope)
    if env_errors:
        errors.extend(f"envelope: {e}" for e in env_errors)
    elif isinstance(envelope, dict):
        if envelope["deliveryState"] != to_state:
            errors.append(
                f"envelope.deliveryState ({envelope['deliveryState']!r}) != toState ({to_state!r})"
            )
        if envelope["clientMessageId"] != data["clientMessageId"]:
            errors.append("envelope.clientMessageId != event.clientMessageId")
        if envelope["messageId"] != data["messageId"]:
            errors.append("envelope.messageId != event.messageId")
        if from_state == "steering" and to_state == "committed":
            if not is_non_empty_str(envelope.get("consumedByModelStep")):
                errors.append(
                    "steering -> committed requires non-empty envelope.consumedByModelStep"
                )

    return errors


def validate_stop_hook_request_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing StopHookRequestV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["stop hook request must be a JSON object"]

    keys = set(data.keys())
    missing = REQUIRED_STOP_REQUEST_FIELDS - keys
    allowed = REQUIRED_STOP_REQUEST_FIELDS | {"truncated"}
    extra = keys - allowed
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != STOP_HOOK_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {STOP_HOOK_SCHEMA_VERSION!r}")
    if data["event"] != "stop":
        errors.append("event must equal 'stop'")
    if not isinstance(data["runtime"], str) or data["runtime"] not in STOP_RUNTIMES:
        errors.append(f"unknown runtime: {data['runtime']!r}")

    for field, max_len in (("sessionId", 256), ("threadId", 256), ("runId", 256), ("role", 128)):
        val = data[field]
        if not is_non_empty_str(val) or len(val) > max_len:
            errors.append(f"{field} must be a non-empty string <= {max_len} chars")

    if not isinstance(data["delegated"], bool):
        errors.append("delegated must be a boolean")

    for arr_field, max_len, forbid_comma in (
        ("pinnedSkills", 128, True),
        ("pendingQuestionIds", 256, False),
    ):
        arr = data[arr_field]
        if not isinstance(arr, list) or len(arr) > 128:
            errors.append(f"{arr_field} must be a list with at most 128 items")
        else:
            for idx, item in enumerate(arr):
                if not is_non_empty_str(item) or len(item) > max_len:
                    errors.append(f"{arr_field}[{idx}] must be a non-empty string <= {max_len} chars")
                elif forbid_comma and "," in item:
                    errors.append(f"{arr_field}[{idx}] must not contain commas")

    attempt = data["stopHookAttempt"]
    max_attempts = data["maxStopHookAttempts"]
    active = data["stopHookActive"]
    if not (is_strict_int(attempt) and 0 <= attempt <= 10):
        errors.append("stopHookAttempt must be an integer between 0 and 10")
    if not (is_strict_int(max_attempts) and 1 <= max_attempts <= 10):
        errors.append("maxStopHookAttempts must be an integer between 1 and 10")
    if not isinstance(active, bool):
        errors.append("stopHookActive must be a boolean")
    if is_strict_int(attempt) and is_strict_int(max_attempts) and isinstance(active, bool):
        if attempt > max_attempts:
            errors.append("stopHookAttempt must be <= maxStopHookAttempts")
        if attempt == 0 and active is not False:
            errors.append("stopHookActive must be false when stopHookAttempt == 0")
        if attempt >= 1 and active is not True:
            errors.append("stopHookActive must be true when stopHookAttempt >= 1")

    output = data["assistantOutput"]
    if not isinstance(output, str) or len(output) > 262144:
        errors.append("assistantOutput must be a string <= 262144 chars")

    calls = data["toolCallsInTurn"]
    if not isinstance(calls, list) or len(calls) > 2048:
        errors.append("toolCallsInTurn must be a list with at most 2048 items")
    else:
        for idx, item in enumerate(calls):
            if not isinstance(item, dict):
                errors.append(f"toolCallsInTurn[{idx}] must be an object")
                continue
            item_keys = set(item.keys())
            if not {"toolName", "status"}.issubset(item_keys) or not item_keys.issubset(
                {"toolName", "status", "callId"}
            ):
                errors.append(f"toolCallsInTurn[{idx}] has invalid keys: {sorted(item_keys)}")
                continue
            if not is_non_empty_str(item["toolName"]) or len(item["toolName"]) > 256:
                errors.append(f"toolCallsInTurn[{idx}].toolName must be a non-empty string <= 256 chars")
            if not isinstance(item["status"], str) or item["status"] not in STOP_TOOL_STATUSES:
                errors.append(f"toolCallsInTurn[{idx}].status invalid: {item['status']!r}")
            if "callId" in item and (not is_non_empty_str(item["callId"]) or len(item["callId"]) > 256):
                errors.append(f"toolCallsInTurn[{idx}].callId must be a non-empty string <= 256 chars")

    tpath = data["transcriptPath"]
    if tpath is not None and (not is_non_empty_str(tpath) or len(tpath) > 4096):
        errors.append("transcriptPath must be null or a non-empty string <= 4096 chars")

    if "truncated" in data:
        trunc = data["truncated"]
        req_trunc = {"assistantOutput", "toolCallsInTurn", "pendingQuestionIds"}
        if not isinstance(trunc, dict) or set(trunc.keys()) != req_trunc:
            errors.append("truncated must be an object with exact keys assistantOutput, toolCallsInTurn, pendingQuestionIds")
        else:
            for k in req_trunc:
                if not isinstance(trunc[k], bool):
                    errors.append(f"truncated.{k} must be a boolean")

    return errors


def validate_stop_hook_decision_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing StopHookDecisionV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["stop hook decision must be a JSON object"]

    keys = set(data.keys())
    missing = REQUIRED_STOP_DECISION_FIELDS - keys
    extra = keys - REQUIRED_STOP_DECISION_FIELDS
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != STOP_HOOK_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {STOP_HOOK_SCHEMA_VERSION!r}")

    decision = data["decision"]
    if not isinstance(decision, str) or decision not in STOP_DECISIONS:
        errors.append(f"unknown decision: {decision!r}")
        return errors

    severity = data["severity"]
    if not isinstance(severity, str) or severity not in STOP_SEVERITIES:
        errors.append(f"unknown severity: {severity!r}")

    gate_id = data["gateId"]
    reason = data["reason"]
    if decision == "allow":
        if gate_id is not None:
            errors.append("allow requires gateId to be null")
        if reason is not None:
            errors.append("allow requires reason to be null")
        if severity != "enforce":
            errors.append("allow requires severity to be 'enforce'")
    elif decision == "block":
        if not is_non_empty_str(gate_id) or len(gate_id) > 128:
            errors.append("block requires non-empty gateId <= 128 chars")
        if not is_non_empty_str(reason) or len(reason) > 8192:
            errors.append("block requires non-empty reason <= 8192 chars")

    return errors


SESSION_LIFECYCLE_STATES = frozenset(
    {"pending", "provisioning", "running", "draining", "completed", "failed", "cancelled"}
)
SESSION_BACKEND_KINDS = frozenset(
    {"kubernetes_pod", "container", "host_process", "sandbox_vm", "custom"}
)
SESSION_REQUIRED_FIELDS = frozenset(
    {
        "schemaVersion",
        "sessionId",
        "threadId",
        "runId",
        "role",
        "delegated",
        "backend",
        "resources",
        "gateway",
    }
)
SESSION_OPTIONAL_FIELDS = frozenset(
    {
        "toolset",
        "guard",
        "compaction",
        "stopHook",
        "delivery",
        "dots",
        "pinnedSkills",
        "secretRefs",
        "createdAt",
    }
)
SESSION_STATUS_REQUIRED_FIELDS = frozenset(
    {
        "schemaVersion",
        "sessionId",
        "threadId",
        "runId",
        "state",
        "backendKind",
        "updatedAt",
    }
)
SESSION_STATUS_OPTIONAL_FIELDS = frozenset({"backendHandle", "exitCode", "failureReason"})


def is_safe_rel_path(value: object) -> bool:
    if not isinstance(value, str) or not is_non_empty_str(value) or len(value) > 512:
        return False
    if value.startswith("/") or "\\" in value or "\x00" in value:
        return False
    return not any(seg in ("", ".", "..") for seg in value.split("/"))


def is_valid_secret_uri(value: object) -> bool:
    return (
        isinstance(value, str)
        and 12 <= len(value) <= 512
        and bool(AGENT_DOTS_SECRET_URI_RE.match(value))
    )


def _check_non_empty_len(errors: list[str], field: str, value: object, max_len: int) -> None:
    if not is_non_empty_str(value) or len(value) > max_len:
        errors.append(f"{field} must be a non-empty string <= {max_len} chars")


def validate_session_launch_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing SessionLaunchSpecV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["session launch spec must be a JSON object"]

    keys = set(data.keys())
    missing = SESSION_REQUIRED_FIELDS - keys
    extra = keys - (SESSION_REQUIRED_FIELDS | SESSION_OPTIONAL_FIELDS)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != SESSION_LAUNCH_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {SESSION_LAUNCH_SCHEMA_VERSION!r}")
    for field, max_len in (("sessionId", 256), ("threadId", 256), ("runId", 256), ("role", 128)):
        _check_non_empty_len(errors, field, data[field], max_len)
    if not isinstance(data["delegated"], bool):
        errors.append("delegated must be a boolean")

    backend = data["backend"]
    if not isinstance(backend, dict):
        errors.append("backend must be an object")
    else:
        bkeys = set(backend.keys())
        if "kind" not in bkeys:
            errors.append("backend.kind is required")
        bextra = bkeys - {"kind", "targetRef", "imageRef", "workspaceRelPath", "annotations"}
        if bextra:
            errors.append(f"backend has unexpected fields: {sorted(bextra)}")
        if not isinstance(backend.get("kind"), str) or backend.get("kind") not in SESSION_BACKEND_KINDS:
            errors.append(f"backend.kind invalid: {backend.get('kind')!r}")
        if "targetRef" in backend:
            _check_non_empty_len(errors, "backend.targetRef", backend["targetRef"], 256)
        if "imageRef" in backend:
            _check_non_empty_len(errors, "backend.imageRef", backend["imageRef"], 512)
        if "workspaceRelPath" in backend and not is_safe_rel_path(backend["workspaceRelPath"]):
            errors.append("backend.workspaceRelPath must be a safe relative path")
        if "annotations" in backend:
            ann = backend["annotations"]
            if not isinstance(ann, dict) or len(ann) > 64:
                errors.append("backend.annotations must be an object with at most 64 entries")
            else:
                for k, v in ann.items():
                    _check_non_empty_len(errors, "backend.annotations key", k, 128)
                    if not isinstance(v, str) or len(v) > 512 or "\x00" in v:
                        errors.append("backend.annotations value must be a string <= 512 chars without NUL")

    res = data["resources"]
    if not isinstance(res, dict):
        errors.append("resources must be an object")
    else:
        rallowed = {
            "cpuMillicoresRequest",
            "cpuMillicoresLimit",
            "memoryBytesRequest",
            "memoryBytesLimit",
            "diskBytesRequest",
            "diskBytesLimit",
            "timeoutSeconds",
            "maxProcesses",
        }
        rextra = set(res.keys()) - rallowed
        if rextra:
            errors.append(f"resources has unexpected fields: {sorted(rextra)}")
        timeout = res.get("timeoutSeconds")
        if not (is_strict_int(timeout) and 1 <= timeout <= 604800):
            errors.append("resources.timeoutSeconds must be an integer between 1 and 604800")
        for req_k, lim_k, max_val in (
            ("cpuMillicoresRequest", "cpuMillicoresLimit", 1_000_000),
            ("memoryBytesRequest", "memoryBytesLimit", UINT64_MAX),
            ("diskBytesRequest", "diskBytesLimit", UINT64_MAX),
        ):
            req_v = res.get(req_k)
            lim_v = res.get(lim_k)
            if req_k in res and not (is_strict_int(req_v) and 1 <= req_v <= max_val):
                errors.append(f"resources.{req_k} must be between 1 and {max_val}")
            if lim_k in res and not (is_strict_int(lim_v) and 1 <= lim_v <= max_val):
                errors.append(f"resources.{lim_k} must be between 1 and {max_val}")
            if is_strict_int(req_v) and is_strict_int(lim_v) and lim_v < req_v:
                errors.append(f"resources.{lim_k} must be >= {req_k}")
        if "maxProcesses" in res:
            mp = res["maxProcesses"]
            if not (is_strict_int(mp) and 1 <= mp <= 1_000_000):
                errors.append("resources.maxProcesses must be an integer between 1 and 1000000")

    gw = data["gateway"]
    if not isinstance(gw, dict):
        errors.append("gateway must be an object")
    else:
        gkeys = set(gw.keys())
        gmissing = {"provider", "model", "authRef"} - gkeys
        gextra = gkeys - {"provider", "model", "authRef", "endpointRef"}
        if gmissing:
            errors.append(f"gateway missing required fields: {sorted(gmissing)}")
        if gextra:
            errors.append(f"gateway has unexpected fields: {sorted(gextra)}")
        if "provider" in gw:
            _check_non_empty_len(errors, "gateway.provider", gw["provider"], 128)
        if "model" in gw:
            _check_non_empty_len(errors, "gateway.model", gw["model"], 256)
        if not is_valid_secret_uri(gw.get("authRef")):
            errors.append("gateway.authRef must be a valid secret://<store>/<key> URI")
        if "endpointRef" in gw:
            _check_non_empty_len(errors, "gateway.endpointRef", gw["endpointRef"], 512)

    if "toolset" in data:
        ts = data["toolset"]
        if not isinstance(ts, dict):
            errors.append("toolset must be an object")
        else:
            ts_keys = set(ts.keys())
            if not {"mountSpecRef", "layers"}.issubset(ts_keys):
                errors.append("toolset requires mountSpecRef and layers")
            if ts_keys - {"mountSpecRef", "layers", "manifestRelPath"}:
                errors.append(f"toolset has unexpected fields: {sorted(ts_keys - {'mountSpecRef', 'layers', 'manifestRelPath'})}")
            if "mountSpecRef" in ts:
                _check_non_empty_len(errors, "toolset.mountSpecRef", ts["mountSpecRef"], 256)
            layers = ts.get("layers")
            if not isinstance(layers, list) or len(layers) > 64:
                errors.append("toolset.layers must be a list with at most 64 items")
            else:
                for idx, layer in enumerate(layers):
                    _check_non_empty_len(errors, f"toolset.layers[{idx}]", layer, 128)
            if "manifestRelPath" in ts and not is_safe_rel_path(ts["manifestRelPath"]):
                errors.append("toolset.manifestRelPath must be a safe relative path")

    if "guard" in data:
        g = data["guard"]
        if not isinstance(g, dict):
            errors.append("guard must be an object")
        else:
            g_keys = set(g.keys())
            if "profile" not in g_keys:
                errors.append("guard.profile is required")
            if g_keys - {"profile", "hookConfigRelPath", "enforce"}:
                errors.append(f"guard has unexpected fields: {sorted(g_keys - {'profile', 'hookConfigRelPath', 'enforce'})}")
            if "profile" in g:
                _check_non_empty_len(errors, "guard.profile", g["profile"], 128)
            if "hookConfigRelPath" in g and not is_safe_rel_path(g["hookConfigRelPath"]):
                errors.append("guard.hookConfigRelPath must be a safe relative path")
            if "enforce" in g and not isinstance(g["enforce"], bool):
                errors.append("guard.enforce must be a boolean")

    if "compaction" in data:
        c = data["compaction"]
        if not isinstance(c, dict):
            errors.append("compaction must be an object")
        else:
            c_keys = set(c.keys())
            if not {"contextBudgetTokens", "thresholdRatio"}.issubset(c_keys):
                errors.append("compaction requires contextBudgetTokens and thresholdRatio")
            if c_keys - {"contextBudgetTokens", "thresholdRatio", "strategy"}:
                errors.append(f"compaction has unexpected fields: {sorted(c_keys - {'contextBudgetTokens', 'thresholdRatio', 'strategy'})}")
            budget = c.get("contextBudgetTokens")
            if not (is_strict_int(budget) and 1 <= budget <= UINT64_MAX):
                errors.append("compaction.contextBudgetTokens must be a uint64 >= 1")
            ratio = c.get("thresholdRatio")
            if (
                isinstance(ratio, bool)
                or not isinstance(ratio, (int, float))
                or not (0.0 < float(ratio) <= 1.0)
            ):
                errors.append("compaction.thresholdRatio must be in (0.0, 1.0]")
            if "strategy" in c:
                _check_non_empty_len(errors, "compaction.strategy", c["strategy"], 128)

    if "stopHook" in data:
        sh = data["stopHook"]
        if not isinstance(sh, dict):
            errors.append("stopHook must be an object")
        else:
            sh_keys = set(sh.keys())
            if not {"enabled", "maxAttempts"}.issubset(sh_keys):
                errors.append("stopHook requires enabled and maxAttempts")
            if sh_keys - {"enabled", "maxAttempts", "policyProfile", "flavour"}:
                errors.append(f"stopHook has unexpected fields: {sorted(sh_keys - {'enabled', 'maxAttempts', 'policyProfile', 'flavour'})}")
            if "enabled" in sh and not isinstance(sh["enabled"], bool):
                errors.append("stopHook.enabled must be a boolean")
            if not (is_strict_int(sh.get("maxAttempts")) and 1 <= sh["maxAttempts"] <= 10):
                errors.append("stopHook.maxAttempts must be an integer between 1 and 10")
            if "policyProfile" in sh:
                _check_non_empty_len(errors, "stopHook.policyProfile", sh["policyProfile"], 128)
            if "flavour" in sh:
                _check_non_empty_len(errors, "stopHook.flavour", sh["flavour"], 64)

    if "delivery" in data:
        d = data["delivery"]
        if not isinstance(d, dict):
            errors.append("delivery must be an object")
        else:
            d_keys = set(d.keys())
            if "channel" not in d_keys:
                errors.append("delivery.channel is required")
            if d_keys - {"channel", "queueEnabled", "steeringEnabled"}:
                errors.append(f"delivery has unexpected fields: {sorted(d_keys - {'channel', 'queueEnabled', 'steeringEnabled'})}")
            if "channel" in d:
                _check_non_empty_len(errors, "delivery.channel", d["channel"], 128)
            for bfield in ("queueEnabled", "steeringEnabled"):
                if bfield in d and not isinstance(d[bfield], bool):
                    errors.append(f"delivery.{bfield} must be a boolean")

    if "dots" in data:
        dt = data["dots"]
        if not isinstance(dt, dict):
            errors.append("dots must be an object")
        else:
            dt_keys = set(dt.keys())
            if "profileRef" not in dt_keys:
                errors.append("dots.profileRef is required")
            if dt_keys - {"profileRef", "overlayRelPath"}:
                errors.append(f"dots has unexpected fields: {sorted(dt_keys - {'profileRef', 'overlayRelPath'})}")
            if "profileRef" in dt:
                _check_non_empty_len(errors, "dots.profileRef", dt["profileRef"], 256)
            if "overlayRelPath" in dt and not is_safe_rel_path(dt["overlayRelPath"]):
                errors.append("dots.overlayRelPath must be a safe relative path")

    if "pinnedSkills" in data:
        skills = data["pinnedSkills"]
        if not isinstance(skills, list) or len(skills) > 128:
            errors.append("pinnedSkills must be a list with at most 128 items")
        else:
            for idx, skill in enumerate(skills):
                _check_non_empty_len(errors, f"pinnedSkills[{idx}]", skill, 128)
                if isinstance(skill, str) and "," in skill:
                    errors.append(f"pinnedSkills[{idx}] must not contain commas")

    if "secretRefs" in data:
        srefs = data["secretRefs"]
        if not isinstance(srefs, list) or len(srefs) > 64:
            errors.append("secretRefs must be a list with at most 64 items")
        else:
            for idx, sr in enumerate(srefs):
                if not isinstance(sr, dict) or set(sr.keys()) != {"name", "ref"}:
                    errors.append(f"secretRefs[{idx}] must be an object with exact keys name, ref")
                    continue
                _check_non_empty_len(errors, f"secretRefs[{idx}].name", sr["name"], 128)
                if not is_valid_secret_uri(sr["ref"]):
                    errors.append(f"secretRefs[{idx}].ref must be a valid secret://<store>/<key> URI")

    if "createdAt" in data and not is_rfc3339(data["createdAt"]):
        errors.append("createdAt must be a valid RFC 3339 date-time string")

    return errors


def validate_session_status_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing SessionStatusV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["session status must be a JSON object"]

    keys = set(data.keys())
    missing = SESSION_STATUS_REQUIRED_FIELDS - keys
    extra = keys - (SESSION_STATUS_REQUIRED_FIELDS | SESSION_STATUS_OPTIONAL_FIELDS)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != SESSION_LAUNCH_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {SESSION_LAUNCH_SCHEMA_VERSION!r}")
    for field in ("sessionId", "threadId", "runId"):
        _check_non_empty_len(errors, field, data[field], 256)
    if not isinstance(data["state"], str) or data["state"] not in SESSION_LIFECYCLE_STATES:
        errors.append(f"unknown state: {data['state']!r}")
    if not isinstance(data["backendKind"], str) or data["backendKind"] not in SESSION_BACKEND_KINDS:
        errors.append(f"unknown backendKind: {data['backendKind']!r}")
    if "backendHandle" in data and data["backendHandle"] is not None:
        _check_non_empty_len(errors, "backendHandle", data["backendHandle"], 256)
    if "exitCode" in data and data["exitCode"] is not None:
        ec = data["exitCode"]
        if not (is_strict_int(ec) and -2147483648 <= ec <= 2147483647):
            errors.append("exitCode must be null or an int32 integer")
    if "failureReason" in data and data["failureReason"] is not None:
        _check_non_empty_len(errors, "failureReason", data["failureReason"], 4096)
    if not is_rfc3339(data["updatedAt"]):
        errors.append("updatedAt must be a valid RFC 3339 date-time string")
    return errors


ENCRYPTED_SYNC_REQUIRED_FIELDS = frozenset(
    {
        "schemaVersion",
        "bundleId",
        "namespace",
        "sequence",
        "createdAt",
        "conflictPolicy",
        "signerKeyId",
        "signerPublicKey",
        "recipients",
        "payloadEncoding",
        "ciphertextSha256",
        "ciphertextBase64",
        "signatureBase64",
    }
)
ENCRYPTED_SYNC_OPTIONAL_FIELDS = frozenset({"prevHash"})
ENCRYPTED_SYNC_POLICIES = frozenset({"explicit-conflict", "last-writer-wins"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9ac-hj-np-z]{58}\Z")
B64_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=\Z")
B64_SIG_RE = re.compile(r"^[A-Za-z0-9+/]{86}==\Z")
B64_STD_RE = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")
ENCRYPTED_SYNC_MAX_CIPHERTEXT_B64 = 22_369_624


def validate_encrypted_sync_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing EncryptedEnvelopeV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["encrypted sync envelope must be a JSON object"]

    keys = set(data.keys())
    missing = ENCRYPTED_SYNC_REQUIRED_FIELDS - keys
    extra = keys - (ENCRYPTED_SYNC_REQUIRED_FIELDS | ENCRYPTED_SYNC_OPTIONAL_FIELDS)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != ENCRYPTED_SYNC_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {ENCRYPTED_SYNC_SCHEMA_VERSION!r}")
    for field in ("bundleId", "namespace", "signerKeyId"):
        _check_non_empty_len(errors, field, data[field], 128)

    seq = data["sequence"]
    if not (is_strict_int(seq) and 1 <= seq <= UINT64_MAX):
        errors.append("sequence must be a uint64 integer >= 1")
    else:
        if seq == 1:
            if "prevHash" in data:
                errors.append("prevHash must be omitted when sequence == 1")
        else:
            if "prevHash" not in data:
                errors.append("prevHash is required when sequence > 1")
            elif not isinstance(data["prevHash"], str) or not SHA256_HEX_RE.match(data["prevHash"]):
                errors.append("prevHash must be a 64-char lowercase hex SHA-256 string")

    if not is_rfc3339(data["createdAt"]):
        errors.append("createdAt must be a valid RFC 3339 date-time string")
    if not isinstance(data["conflictPolicy"], str) or data["conflictPolicy"] not in ENCRYPTED_SYNC_POLICIES:
        errors.append(f"invalid conflictPolicy: {data['conflictPolicy']!r}")
    if data["payloadEncoding"] != "age-x25519-json-v1":
        errors.append("payloadEncoding must equal 'age-x25519-json-v1'")

    pubkey = data["signerPublicKey"]
    if not isinstance(pubkey, str) or not B64_PUBKEY_RE.match(pubkey):
        errors.append("signerPublicKey must be standard base64 encoding of a 32-byte Ed25519 key")
    sig = data["signatureBase64"]
    if not isinstance(sig, str) or not B64_SIG_RE.match(sig):
        errors.append("signatureBase64 must be standard base64 encoding of a 64-byte Ed25519 signature")

    recipients = data["recipients"]
    if not isinstance(recipients, list) or not (1 <= len(recipients) <= 64):
        errors.append("recipients must be a list of 1..64 age X25519 recipients")
    else:
        seen: set[str] = set()
        for idx, rec in enumerate(recipients):
            if not isinstance(rec, str) or not AGE_RECIPIENT_RE.match(rec):
                errors.append(f"recipients[{idx}] must be a valid age1... X25519 recipient")
            elif rec in seen:
                errors.append(f"recipients[{idx}] is a duplicate recipient")
            else:
                seen.add(rec)

    ct_sha = data["ciphertextSha256"]
    if not isinstance(ct_sha, str) or not SHA256_HEX_RE.match(ct_sha):
        errors.append("ciphertextSha256 must be a 64-char lowercase hex SHA-256 string")
    ct_b64 = data["ciphertextBase64"]
    if (
        not isinstance(ct_b64, str)
        or not (4 <= len(ct_b64) <= ENCRYPTED_SYNC_MAX_CIPHERTEXT_B64)
        or not B64_STD_RE.match(ct_b64)
    ):
        errors.append("ciphertextBase64 must be valid non-empty standard base64 within 16 MiB limit")
    elif isinstance(ct_sha, str) and SHA256_HEX_RE.match(ct_sha):
        import base64
        import hashlib

        try:
            raw_ct = base64.b64decode(ct_b64, validate=True)
            if len(raw_ct) == 0 or len(raw_ct) > 16 * 1024 * 1024:
                errors.append("decoded ciphertext size must be between 1 and 16777216 bytes")
            else:
                actual_sha = hashlib.sha256(raw_ct).hexdigest()
                if actual_sha != ct_sha:
                    errors.append(f"ciphertextSha256 mismatch: expected {ct_sha}, actual {actual_sha}")
        except ValueError:
            errors.append("ciphertextBase64 failed strict base64 decoding")

    return errors


APPROVAL_GRANT_SCOPES = frozenset({"one_shot", "same_thread", "thread_tree"})
APPROVAL_DECISION_STATUSES = frozenset({"approved", "declined"})
APPROVAL_DECISION_ACTORS = frozenset({"owner", "agent", "system"})
APPROVAL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
APPROVAL_REQ_HASH_RE = re.compile(r"^(?:[0-9a-f]{64})?\Z")
APPROVAL_DEC_HASH_RE = re.compile(r"^[0-9a-f]{64}\Z")
APPROVAL_SUBJECT_REQUIRED = frozenset({"node"})
APPROVAL_SUBJECT_OPTIONAL = frozenset(
    {"namespace", "pod", "pod_uid", "session", "thread", "lineage", "unit"}
)
APPROVAL_REQUEST_REQUIRED = frozenset(
    {
        "schema_version",
        "approval_id",
        "request_hash",
        "action",
        "grant_scope",
        "title",
        "summary",
        "expires_at",
        "subject",
        "target",
    }
)
APPROVAL_REQUEST_OPTIONAL = frozenset({"reason", "controls"})
APPROVAL_DECISION_REQUIRED = frozenset(
    {
        "schema_version",
        "approval_id",
        "request_hash",
        "decision",
        "decided_by",
        "actor_kind",
        "decided_at",
        "settled",
    }
)
APPROVAL_DECISION_OPTIONAL = frozenset({"granted", "reason", "action", "thread_id"})


def _is_u64(value: object) -> bool:
    return is_strict_int(value) and 0 <= value <= UINT64_MAX


def _is_json_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _validate_approval_action_kind(errors: list[str], field: str, value: object) -> None:
    if not isinstance(value, str) or len(value) < 1:
        errors.append(f"{field} must be a non-empty string")


def _validate_approval_subject(errors: list[str], value: object) -> None:
    if not isinstance(value, dict):
        errors.append("subject must be an object")
        return
    keys = set(value.keys())
    missing = APPROVAL_SUBJECT_REQUIRED - keys
    extra = keys - (APPROVAL_SUBJECT_REQUIRED | APPROVAL_SUBJECT_OPTIONAL)
    if missing:
        errors.append(f"subject missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"subject has unexpected fields: {sorted(extra)}")
    for field in ("node", "namespace", "pod", "pod_uid", "session", "thread", "unit"):
        if field in value and not isinstance(value[field], str):
            errors.append(f"subject.{field} must be a string")
    if "lineage" in value:
        lineage = value["lineage"]
        if not isinstance(lineage, list) or not all(isinstance(item, str) for item in lineage):
            errors.append("subject.lineage must be an array of strings")


def _validate_memory_headroom(errors: list[str], prefix: str, value: object) -> None:
    if not isinstance(value, dict):
        errors.append(f"{prefix} must be an object")
        return
    required = {"host_total_bytes", "host_available_bytes", "host_reserve_ratio"}
    optional = {"psi_some_avg60", "psi_full_avg60"}
    keys = set(value.keys())
    missing = required - keys
    extra = keys - (required | optional)
    if missing:
        errors.append(f"{prefix} missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"{prefix} has unexpected fields: {sorted(extra)}")
    for field in ("host_total_bytes", "host_available_bytes"):
        if field in value and not _is_u64(value[field]):
            errors.append(f"{prefix}.{field} must be a uint64 integer")
    if "host_reserve_ratio" in value and not _is_json_number(value["host_reserve_ratio"]):
        errors.append(f"{prefix}.host_reserve_ratio must be a number")
    for field in ("psi_some_avg60", "psi_full_avg60"):
        if field in value and value[field] is not None and not _is_json_number(value[field]):
            errors.append(f"{prefix}.{field} must be a number or null")


def _validate_approval_control(errors: list[str], idx: int, value: object) -> None:
    prefix = f"controls[{idx}]"
    if not isinstance(value, dict):
        errors.append(f"{prefix} must be an object")
        return
    if "type" not in value or not isinstance(value["type"], str):
        errors.append(f"{prefix}.type must be a string discriminator")
        return
    ctype = value["type"]
    keys = set(value.keys())
    if ctype == "duration_select":
        required = {"type", "id", "label", "options_secs", "requested_secs", "min_secs", "max_secs"}
        optional = {"allow_custom"}
        missing = required - keys
        extra = keys - (required | optional)
        if missing:
            errors.append(f"{prefix} missing required fields: {sorted(missing)}")
        if extra:
            errors.append(f"{prefix} has unexpected fields: {sorted(extra)}")
        for field in ("id", "label"):
            if field in value and not isinstance(value[field], str):
                errors.append(f"{prefix}.{field} must be a string")
        if "options_secs" in value:
            opts = value["options_secs"]
            if not isinstance(opts, list) or not all(_is_u64(item) for item in opts):
                errors.append(f"{prefix}.options_secs must be an array of uint64 integers")
        for field in ("requested_secs", "min_secs", "max_secs"):
            if field in value and not _is_u64(value[field]):
                errors.append(f"{prefix}.{field} must be a uint64 integer")
        if "allow_custom" in value and not isinstance(value["allow_custom"], bool):
            errors.append(f"{prefix}.allow_custom must be a boolean")
    elif ctype == "memory_slider":
        required = {
            "type",
            "id",
            "label",
            "current_bytes",
            "requested_bytes",
            "min_bytes",
            "max_bytes",
            "step_bytes",
        }
        optional = {"headroom"}
        missing = required - keys
        extra = keys - (required | optional)
        if missing:
            errors.append(f"{prefix} missing required fields: {sorted(missing)}")
        if extra:
            errors.append(f"{prefix} has unexpected fields: {sorted(extra)}")
        for field in ("id", "label"):
            if field in value and not isinstance(value[field], str):
                errors.append(f"{prefix}.{field} must be a string")
        for field in ("current_bytes", "requested_bytes", "min_bytes", "max_bytes", "step_bytes"):
            if field in value and not _is_u64(value[field]):
                errors.append(f"{prefix}.{field} must be a uint64 integer")
        if "headroom" in value and value["headroom"] is not None:
            _validate_memory_headroom(errors, f"{prefix}.headroom", value["headroom"])
    elif ctype == "cpu_slider":
        required = {
            "type",
            "id",
            "label",
            "current_milli",
            "requested_milli",
            "min_milli",
            "max_milli",
            "step_milli",
        }
        missing = required - keys
        extra = keys - required
        if missing:
            errors.append(f"{prefix} missing required fields: {sorted(missing)}")
        if extra:
            errors.append(f"{prefix} has unexpected fields: {sorted(extra)}")
        for field in ("id", "label"):
            if field in value and not isinstance(value[field], str):
                errors.append(f"{prefix}.{field} must be a string")
        for field in ("current_milli", "requested_milli", "min_milli", "max_milli", "step_milli"):
            if field in value and not _is_u64(value[field]):
                errors.append(f"{prefix}.{field} must be a uint64 integer")
    else:
        errors.append(f"{prefix}.type invalid: {ctype!r}")


def _validate_approval_request_stdlib(data: dict[str, object]) -> list[str]:
    errors: list[str] = []
    keys = set(data.keys())
    missing = APPROVAL_REQUEST_REQUIRED - keys
    extra = keys - (APPROVAL_REQUEST_REQUIRED | APPROVAL_REQUEST_OPTIONAL)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if not (is_strict_int(data["schema_version"]) and data["schema_version"] == 1):
        errors.append("schema_version must equal integer 1")
    approval_id = data["approval_id"]
    if not isinstance(approval_id, str) or not APPROVAL_ID_RE.match(approval_id):
        errors.append("approval_id must match ^[A-Za-z0-9_-]{1,128}$")
    req_hash = data["request_hash"]
    if not isinstance(req_hash, str) or not APPROVAL_REQ_HASH_RE.match(req_hash):
        errors.append("request_hash must be empty or 64 lowercase hex chars")
    _validate_approval_action_kind(errors, "action", data["action"])
    if not isinstance(data["grant_scope"], str) or data["grant_scope"] not in APPROVAL_GRANT_SCOPES:
        errors.append(f"invalid grant_scope: {data['grant_scope']!r}")
    for field in ("title", "summary"):
        if not isinstance(data[field], str):
            errors.append(f"{field} must be a string")
    if "reason" in data and not isinstance(data["reason"], str):
        errors.append("reason must be a string")
    if not is_rfc3339(data["expires_at"]):
        errors.append("expires_at must be a valid RFC 3339 date-time string")
    _validate_approval_subject(errors, data["subject"])
    if "controls" in data:
        controls = data["controls"]
        if not isinstance(controls, list):
            errors.append("controls must be an array")
        else:
            for idx, ctrl in enumerate(controls):
                _validate_approval_control(errors, idx, ctrl)
    return errors


def _validate_approval_decision_stdlib(data: dict[str, object]) -> list[str]:
    errors: list[str] = []
    keys = set(data.keys())
    missing = APPROVAL_DECISION_REQUIRED - keys
    extra = keys - (APPROVAL_DECISION_REQUIRED | APPROVAL_DECISION_OPTIONAL)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if not (is_strict_int(data["schema_version"]) and data["schema_version"] == 1):
        errors.append("schema_version must equal integer 1")
    approval_id = data["approval_id"]
    if not isinstance(approval_id, str) or not APPROVAL_ID_RE.match(approval_id):
        errors.append("approval_id must match ^[A-Za-z0-9_-]{1,128}$")
    req_hash = data["request_hash"]
    if not isinstance(req_hash, str) or not APPROVAL_DEC_HASH_RE.match(req_hash):
        errors.append("request_hash must be 64 lowercase hex chars")
    if not isinstance(data["decision"], str) or data["decision"] not in APPROVAL_DECISION_STATUSES:
        errors.append(f"invalid decision: {data['decision']!r}")
    if not isinstance(data["decided_by"], str):
        errors.append("decided_by must be a string")
    if not isinstance(data["actor_kind"], str) or data["actor_kind"] not in APPROVAL_DECISION_ACTORS:
        errors.append(f"invalid actor_kind: {data['actor_kind']!r}")
    if not is_rfc3339(data["decided_at"]):
        errors.append("decided_at must be a valid RFC 3339 date-time string")
    if not isinstance(data["settled"], bool):
        errors.append("settled must be a boolean")
    if "granted" in data:
        granted = data["granted"]
        if not isinstance(granted, dict):
            errors.append("granted must be an object")
        else:
            allowed = {"duration_seconds", "memory_bytes", "cpu_millis", "extra"}
            gextra = set(granted.keys()) - allowed
            if gextra:
                errors.append(f"granted has unexpected fields: {sorted(gextra)}")
            for field in ("duration_seconds", "memory_bytes", "cpu_millis"):
                if field in granted and granted[field] is not None and not _is_u64(granted[field]):
                    errors.append(f"granted.{field} must be a uint64 integer or null")
            if "extra" in granted:
                extra_map = granted["extra"]
                if not isinstance(extra_map, dict) or len(extra_map) != 0:
                    errors.append("granted.extra must be an empty object")
    if "reason" in data and data["reason"] is not None and not isinstance(data["reason"], str):
        errors.append("reason must be a string or null")
    if "action" in data and data["action"] is not None:
        _validate_approval_action_kind(errors, "action", data["action"])
    if (
        "thread_id" in data
        and data["thread_id"] is not None
        and not isinstance(data["thread_id"], str)
    ):
        errors.append("thread_id must be a string or null")
    return errors


def validate_approval_contract_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing approval-contract-v1 oneOf invariants."""
    if not isinstance(data, dict):
        return ["approval contract payload must be a JSON object"]

    req_errors = _validate_approval_request_stdlib(data)
    dec_errors = _validate_approval_decision_stdlib(data)
    matches = (not req_errors, not dec_errors)
    if matches == (True, False) or matches == (False, True):
        return []
    if matches == (True, True):
        return ["payload matched both StructuredApprovalRequest and StructuredApprovalDecision"]
    return [f"request: {req_errors}", f"decision: {dec_errors}"]


def validate_compatibility_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing CompatibilityManifestV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["compatibility manifest must be a JSON object"]

    required = {"schemaVersion", "repository", "version", "nextVersion", "contracts", "peers"}
    keys = set(data.keys())
    missing = required - keys
    extra = keys - required
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != COMPAT_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {COMPAT_SCHEMA_VERSION!r}")
    repo = data["repository"]
    if not isinstance(repo, str) or not REPO_SLUG_RE.match(repo):
        errors.append("repository must be a valid 'owner/repo' slug without '..'")
    for ver_field in ("version", "nextVersion"):
        val = data[ver_field]
        if not isinstance(val, str) or not SEMVER_RE.match(val):
            errors.append(f"{ver_field} must be a valid SemVer string")

    contracts = data["contracts"]
    contract_keys: set[str] = set()
    if not isinstance(contracts, dict) or not contracts:
        errors.append("contracts must be a non-empty object")
    else:
        contract_keys = set(contracts.keys())
        missing_contracts = EXPECTED_COMPAT_CONTRACTS - contract_keys
        if missing_contracts:
            errors.append(f"contracts missing required entries: {sorted(missing_contracts)}")
        for name, entry in contracts.items():
            if not isinstance(entry, dict):
                errors.append(f"contracts.{name} must be an object")
                continue
            req = {"schemaVersion", "version", "schemaPath", "specPath"}
            ekeys = set(entry.keys())
            if ekeys != req:
                errors.append(f"contracts.{name} has invalid keys: {sorted(ekeys)}")
                continue
            if not is_non_empty_str(entry["schemaVersion"]):
                errors.append(f"contracts.{name}.schemaVersion must be non-empty")
            if not isinstance(entry["version"], str) or not SEMVER_RE.match(entry["version"]):
                errors.append(f"contracts.{name}.version must be a valid SemVer string")
            schema_path = entry["schemaPath"]
            if (
                not is_non_empty_str(schema_path)
                or schema_path.startswith("/")
                or "\\" in schema_path
                or "\x00" in schema_path
                or any(seg in ("", ".", "..") for seg in schema_path.split("/"))
            ):
                errors.append(f"contracts.{name}.schemaPath must be a safe relative path")
            else:
                resolved_schema = (ROOT / schema_path).resolve()
                if not resolved_schema.is_relative_to(ROOT.resolve()) or not resolved_schema.is_file():
                    errors.append(f"contracts.{name}.schemaPath does not exist within repo root: {schema_path}")
            spec_path = entry["specPath"]
            if spec_path is not None:
                if (
                    not is_non_empty_str(spec_path)
                    or spec_path.startswith("/")
                    or "\\" in spec_path
                    or "\x00" in spec_path
                    or any(seg in ("", ".", "..") for seg in spec_path.split("/"))
                ):
                    errors.append(f"contracts.{name}.specPath must be null or a safe relative path")
                else:
                    resolved_spec = (ROOT / spec_path).resolve()
                    if not resolved_spec.is_relative_to(ROOT.resolve()) or not resolved_spec.is_file():
                        errors.append(f"contracts.{name}.specPath does not exist within repo root: {spec_path}")

    peers = data["peers"]
    if not isinstance(peers, dict) or not peers:
        errors.append("peers must be a non-empty object")
    else:
        missing_peers = EXPECTED_COMPAT_PEERS - set(peers.keys())
        if missing_peers:
            errors.append(f"peers missing required entries: {sorted(missing_peers)}")
        for name, entry in peers.items():
            if not isinstance(entry, dict):
                errors.append(f"peers.{name} must be an object")
                continue
            req = {"repository", "versionRange", "contracts"}
            ekeys = set(entry.keys())
            if ekeys != req:
                errors.append(f"peers.{name} has invalid keys: {sorted(ekeys)}")
                continue
            if not is_non_empty_str(entry["repository"]):
                errors.append(f"peers.{name}.repository must be non-empty")
            if not is_non_empty_str(entry["versionRange"]):
                errors.append(f"peers.{name}.versionRange must be non-empty")
            peer_contracts = entry["contracts"]
            if not isinstance(peer_contracts, list):
                errors.append(f"peers.{name}.contracts must be a list")
            else:
                for idx, cname in enumerate(peer_contracts):
                    if not is_non_empty_str(cname):
                        errors.append(f"peers.{name}.contracts[{idx}] must be non-empty")
                    elif contract_keys and cname not in contract_keys:
                        errors.append(f"peers.{name}.contracts[{idx}] references unknown contract {cname!r}")

    return errors


def validate_agent_dots_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing core agent-dots v1 node manifest invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["agent-dots node manifest must be a JSON object"]

    keys = set(data.keys())
    extra = keys - AGENT_DOTS_ALLOWED_TOP_KEYS
    if extra:
        errors.append(f"unexpected top-level fields: {sorted(extra)}")
    if not is_strict_int(data.get("schema_version")) or data.get("schema_version") != AGENT_DOTS_SCHEMA_VERSION:
        errors.append(f"schema_version must equal {AGENT_DOTS_SCHEMA_VERSION}")
    if not is_non_empty_str(data.get("id")):
        errors.append("id must be a non-empty non-whitespace string")

    meta = data.get("meta")
    if meta is not None:
        if not isinstance(meta, dict):
            errors.append("meta must be an object")
        else:
            tz = meta.get("trust_zone")
            if tz is not None and tz not in AGENT_DOTS_TRUST_ZONES:
                errors.append(f"meta.trust_zone invalid: {tz!r}")

    settings = data.get("settings")
    if isinstance(settings, dict):
        for k, entry in settings.items():
            if not isinstance(entry, dict):
                errors.append(f"settings.{k} must be an object")
                continue
            if entry.get("tombstone") is True:
                continue
            val = entry.get("value")
            if isinstance(val, str) and val.startswith("secret://") and not AGENT_DOTS_SECRET_URI_RE.match(val):
                errors.append(f"settings.{k}.value has malformed secret:// URI")

    instructions = data.get("instructions")
    if isinstance(instructions, list):
        for idx, section in enumerate(instructions):
            if not isinstance(section, dict):
                errors.append(f"instructions[{idx}] must be an object")
                continue
            if not is_non_empty_str(section.get("id")):
                errors.append(f"instructions[{idx}].id must be non-empty")
            has_content = isinstance(section.get("content"), str)
            has_file = isinstance(section.get("content_file"), str)
            if section.get("tombstone") is True and (has_content or has_file):
                errors.append(f"instructions[{idx}] tombstone cannot include content or content_file")
            if has_content and has_file:
                errors.append(f"instructions[{idx}] cannot include both content and content_file")
            if has_file and not AGENT_DOTS_REL_PATH_RE.match(section["content_file"]):
                errors.append(f"instructions[{idx}].content_file must be a safe relative path")

    dotfiles = data.get("dotfiles")
    if isinstance(dotfiles, dict):
        for name, entry in dotfiles.items():
            if not isinstance(entry, dict):
                errors.append(f"dotfiles.{name} must be an object")
                continue
            if entry.get("tombstone") is True:
                continue
            has_content = isinstance(entry.get("content"), str)
            has_src = isinstance(entry.get("source_path"), str)
            if has_content == has_src:
                errors.append(f"dotfiles.{name} must specify exactly one of content or source_path")
            if has_src and not AGENT_DOTS_REL_PATH_RE.match(entry["source_path"]):
                errors.append(f"dotfiles.{name}.source_path must be a safe relative path")

    for bundle_field in ("plugin_bundles", "skills"):
        bundles = data.get(bundle_field)
        if isinstance(bundles, list):
            for idx, bundle in enumerate(bundles):
                if not isinstance(bundle, dict):
                    errors.append(f"{bundle_field}[{idx}] must be an object")
                    continue
                src_dir = bundle.get("source_dir")
                if not isinstance(src_dir, str) or not AGENT_DOTS_REL_PATH_RE.match(src_dir):
                    errors.append(f"{bundle_field}[{idx}].source_dir must be a safe relative path")

    return errors


ARTIFACT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ARTIFACT_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
ARTIFACT_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
ARTIFACT_CSP_HASH_RE = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=\Z")
ARTIFACT_MEDIA_TYPE_RE = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]*/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]*(?:;[ \t]*[a-zA-Z0-9._-]+=[a-zA-Z0-9._+-]+)*\Z"
)
ARTIFACT_CAPABILITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
ARTIFACT_SEMVER_ASCII_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\Z",
    re.ASCII,
)
ARTIFACT_SEMVER_CLAUSE_RE = re.compile(
    r"^(?:>=|<=|>|<|=|\^|~)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z",
    re.ASCII,
)
ARTIFACT_HTTPS_URL_RE = re.compile(
    r"^https://[^/@?#\s<>\"'`\\\x00-\x1f\x7f-\x9f\u00a0\u2028\u2029:]+"
    r"(?::[0-9]{1,5})?"
    r"(?:[/?#][^\s<>\"'`\\\x00-\x1f\x7f-\x9f\u00a0\u2028\u2029]*)?\Z"
)
ARTIFACT_DELIVERY_MODES = frozenset({"singlefile", "multi-file"})
ARTIFACT_CAPABILITY_KINDS = frozenset({"library", "sdk", "api", "tool"})
ARTIFACT_MANIFEST_REQUIRED = frozenset(
    {
        "schemaVersion",
        "artifactId",
        "title",
        "version",
        "entry",
        "deliveryMode",
        "assets",
        "csp",
    }
)
ARTIFACT_MANIFEST_OPTIONAL = frozenset({"summary", "thumbnail", "hostCapabilities"})
ARTIFACT_REFERENCE_REQUIRED = frozenset(
    {
        "schemaVersion",
        "artifactId",
        "revision",
        "title",
        "bundleDigest",
        "entry",
        "deliveryMode",
        "sandboxProfile",
    }
)
ARTIFACT_REFERENCE_OPTIONAL = frozenset(
    {
        "summary",
        "thumbnailUrl",
        "thumbnailAsset",
        "launchUrl",
        "requiredHostCapabilities",
        "createdAt",
    }
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _has_bidi_override(value: str) -> bool:
    return any(0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069 for ch in value)


def _is_valid_title(value: object) -> bool:
    return (
        isinstance(value, str)
        and is_non_empty_str(value)
        and len(value) <= 256
        and not _has_control_chars(value)
    )


def _is_valid_artifact_https_url(value: object) -> bool:
    if not isinstance(value, str) or not (9 <= len(value) <= 2048):
        return False
    if any(ch.isspace() for ch in value):
        return False
    return bool(ARTIFACT_HTTPS_URL_RE.match(value))


def is_safe_nfc_asset_path(value: object) -> bool:
    if not isinstance(value, str) or not is_non_empty_str(value) or len(value) > 512:
        return False
    if value[0].isspace() or value[-1].isspace():
        return False
    if value.startswith("/") or value.endswith("/") or "\\" in value or ":" in value:
        return False
    if _has_control_chars(value) or _has_bidi_override(value):
        return False
    for seg in value.split("/"):
        if seg in ("", ".", "..") or seg[0].isspace() or seg[-1].isspace():
            return False
    return unicodedata.is_normalized("NFC", value)


def _is_strict_semver_version(value: object) -> bool:
    if not isinstance(value, str) or not (5 <= len(value) <= 128):
        return False
    m = ARTIFACT_SEMVER_ASCII_RE.match(value)
    if not m:
        return False
    return all(int(m.group(i)) <= UINT64_MAX for i in (1, 2, 3))


def _is_semver_range_syntax(value: str) -> bool:
    """Validate strict comma-separated SemVer comparator clauses (1..=32) or lone '*'."""
    if not is_non_empty_str(value) or len(value) > 128:
        return False
    if value == "*":
        return True
    parts = [p.lstrip(" \t") for p in value.split(",")]
    if not (1 <= len(parts) <= 32):
        return False
    for part in parts:
        m = ARTIFACT_SEMVER_CLAUSE_RE.match(part)
        if not m:
            return False
        if not all(int(m.group(i)) <= UINT64_MAX for i in (1, 2, 3)):
            return False
    return True


def validate_artifact_manifest_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing ArtifactManifestV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["artifact manifest must be a JSON object"]

    keys = set(data.keys())
    missing = ARTIFACT_MANIFEST_REQUIRED - keys
    extra = keys - (ARTIFACT_MANIFEST_REQUIRED | ARTIFACT_MANIFEST_OPTIONAL)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != ARTIFACT_MANIFEST_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {ARTIFACT_MANIFEST_SCHEMA_VERSION!r}")
    if not isinstance(data["artifactId"], str) or not ARTIFACT_ID_RE.match(data["artifactId"]):
        errors.append("artifactId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    if not _is_valid_title(data["title"]):
        errors.append("title must be a non-empty string <= 256 chars without control characters")
    if "summary" in data:
        if data["summary"] is None:
            errors.append("summary must be omitted rather than null")
        else:
            _check_non_empty_len(errors, "summary", data["summary"], 2048)

    if not _is_strict_semver_version(data["version"]):
        errors.append("version must be a valid ASCII SemVer string <= 128 chars")

    entry = data["entry"]
    if not is_safe_nfc_asset_path(entry):
        errors.append("entry must be a safe NFC-normalized relative POSIX path")

    if not isinstance(data["deliveryMode"], str) or data["deliveryMode"] not in ARTIFACT_DELIVERY_MODES:
        errors.append(f"invalid deliveryMode: {data['deliveryMode']!r}")

    thumbnail = data.get("thumbnail")
    if "thumbnail" in data:
        if thumbnail is None or not is_safe_nfc_asset_path(thumbnail):
            errors.append("thumbnail must be a safe NFC-normalized relative POSIX path (never null)")

    assets = data["assets"]
    exact_paths: set[str] = set()
    folded_paths: set[str] = set()
    if not isinstance(assets, list) or not (1 <= len(assets) <= 4096):
        errors.append("assets must be an array with 1..=4096 items")
    else:
        for idx, asset in enumerate(assets):
            if not isinstance(asset, dict):
                errors.append(f"assets[{idx}] must be an object")
                continue
            akeys = set(asset.keys())
            req = {"path", "mediaType", "sha256", "sizeBytes"}
            if akeys != req:
                errors.append(f"assets[{idx}] has invalid keys: {sorted(akeys)}")
                continue
            apath = asset["path"]
            if not is_safe_nfc_asset_path(apath):
                errors.append(f"assets[{idx}].path must be a safe NFC-normalized relative POSIX path")
            else:
                folded = apath.casefold()
                if folded in folded_paths:
                    errors.append(f"assets[{idx}].path collides under case-folding: {apath!r}")
                folded_paths.add(folded)
                exact_paths.add(apath)
            mt = asset["mediaType"]
            if not isinstance(mt, str) or not (3 <= len(mt) <= 128) or not ARTIFACT_MEDIA_TYPE_RE.match(mt):
                errors.append(f"assets[{idx}].mediaType must be a valid MIME type")
            digest = asset["sha256"]
            if not isinstance(digest, str) or not ARTIFACT_SHA256_RE.match(digest):
                errors.append(f"assets[{idx}].sha256 must be 64 lowercase hex chars")
            size = asset["sizeBytes"]
            if not is_strict_int(size) or not (0 <= size <= UINT64_MAX):
                errors.append(f"assets[{idx}].sizeBytes must be a non-negative uint64 integer")

    if isinstance(entry, str) and exact_paths and entry not in exact_paths:
        errors.append(f"entry path {entry!r} does not exist in assets")
    if isinstance(thumbnail, str) and exact_paths and thumbnail not in exact_paths:
        errors.append(f"thumbnail path {thumbnail!r} does not exist in assets")

    csp = data["csp"]
    if not isinstance(csp, dict) or set(csp.keys()) != {"scriptHashes", "styleHashes"}:
        errors.append("csp must be an object with exact keys scriptHashes and styleHashes")
    else:
        for hfield in ("scriptHashes", "styleHashes"):
            hashes = csp[hfield]
            if not isinstance(hashes, list) or len(hashes) > 256:
                errors.append(f"csp.{hfield} must be an array with at most 256 items")
                continue
            seen: set[str] = set()
            for idx, h in enumerate(hashes):
                if not isinstance(h, str) or len(h) != 51 or not ARTIFACT_CSP_HASH_RE.match(h):
                    errors.append(f"csp.{hfield}[{idx}] must match ^sha256-[A-Za-z0-9+/]{{43}}=$")
                elif h in seen:
                    errors.append(f"csp.{hfield}[{idx}] duplicate hash {h!r}")
                else:
                    seen.add(h)

    if "hostCapabilities" in data:
        hc = data["hostCapabilities"]
        if not isinstance(hc, dict):
            errors.append("hostCapabilities must be an object (never null)")
        else:
            hc_extra = set(hc.keys()) - {"required", "optional"}
            if hc_extra:
                errors.append(f"hostCapabilities unexpected fields: {sorted(hc_extra)}")
            seen_ids: set[str] = set()
            for bucket in ("required", "optional"):
                if bucket not in hc:
                    continue
                entries = hc[bucket]
                if not isinstance(entries, list) or len(entries) > 128:
                    errors.append(f"hostCapabilities.{bucket} must be an array with at most 128 items (never null)")
                    continue
                for idx, item in enumerate(entries):
                    if not isinstance(item, dict):
                        errors.append(f"hostCapabilities.{bucket}[{idx}] must be an object")
                        continue
                    ikeys = set(item.keys())
                    if not {"id", "kind"}.issubset(ikeys) or (ikeys - {"id", "kind", "versionRange", "purpose"}):
                        errors.append(f"hostCapabilities.{bucket}[{idx}] has invalid keys: {sorted(ikeys)}")
                        continue
                    cid = item["id"]
                    if not isinstance(cid, str) or not ARTIFACT_CAPABILITY_ID_RE.match(cid):
                        errors.append(f"hostCapabilities.{bucket}[{idx}].id invalid")
                    elif cid in seen_ids:
                        errors.append(f"hostCapabilities.{bucket}[{idx}].id duplicates {cid!r}")
                    else:
                        seen_ids.add(cid)
                    kind = item["kind"]
                    if not isinstance(kind, str) or kind not in ARTIFACT_CAPABILITY_KINDS:
                        errors.append(f"hostCapabilities.{bucket}[{idx}].kind invalid: {kind!r}")
                    if "versionRange" in item:
                        vr = item["versionRange"]
                        if not isinstance(vr, str) or not _is_semver_range_syntax(vr):
                            errors.append(f"hostCapabilities.{bucket}[{idx}].versionRange must be a valid SemVer range")
                    if "purpose" in item:
                        if item["purpose"] is None:
                            errors.append(f"hostCapabilities.{bucket}[{idx}].purpose must not be null")
                        else:
                            _check_non_empty_len(errors, f"hostCapabilities.{bucket}[{idx}].purpose", item["purpose"], 512)

    return errors


def validate_artifact_reference_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing ArtifactReferenceV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["artifact reference must be a JSON object"]

    keys = set(data.keys())
    missing = ARTIFACT_REFERENCE_REQUIRED - keys
    extra = keys - (ARTIFACT_REFERENCE_REQUIRED | ARTIFACT_REFERENCE_OPTIONAL)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != ARTIFACT_REFERENCE_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {ARTIFACT_REFERENCE_SCHEMA_VERSION!r}")
    if not isinstance(data["artifactId"], str) or not ARTIFACT_ID_RE.match(data["artifactId"]):
        errors.append("artifactId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    _check_non_empty_len(errors, "revision", data["revision"], 128)
    if not _is_valid_title(data["title"]):
        errors.append("title must be a non-empty string <= 256 chars without control characters")
    if "summary" in data:
        if data["summary"] is None:
            errors.append("summary must be omitted rather than null")
        else:
            _check_non_empty_len(errors, "summary", data["summary"], 2048)

    if not isinstance(data["bundleDigest"], str) or not ARTIFACT_DIGEST_RE.match(data["bundleDigest"]):
        errors.append("bundleDigest must match ^sha256:[0-9a-f]{64}$")
    if not is_safe_nfc_asset_path(data["entry"]):
        errors.append("entry must be a safe NFC-normalized relative POSIX path")
    if not isinstance(data["deliveryMode"], str) or data["deliveryMode"] not in ARTIFACT_DELIVERY_MODES:
        errors.append(f"invalid deliveryMode: {data['deliveryMode']!r}")
    if data["sandboxProfile"] != "opaque-origin":
        errors.append("sandboxProfile must equal 'opaque-origin'")

    if "thumbnailUrl" in data and "thumbnailAsset" in data:
        errors.append("thumbnailUrl and thumbnailAsset are mutually exclusive")
    if "thumbnailUrl" in data:
        if not _is_valid_artifact_https_url(data["thumbnailUrl"]):
            errors.append("thumbnailUrl must be a strict HTTPS URI <= 2048 chars")
    if "thumbnailAsset" in data:
        if not is_safe_nfc_asset_path(data["thumbnailAsset"]):
            errors.append("thumbnailAsset must be a safe NFC-normalized relative POSIX path")
    if "launchUrl" in data:
        if not _is_valid_artifact_https_url(data["launchUrl"]):
            errors.append("launchUrl must be a strict HTTPS URI <= 2048 chars")

    if "requiredHostCapabilities" in data:
        caps = data["requiredHostCapabilities"]
        if not isinstance(caps, list) or len(caps) > 128:
            errors.append("requiredHostCapabilities must be an array with at most 128 items")
        else:
            seen: set[str] = set()
            for idx, cid in enumerate(caps):
                if not isinstance(cid, str) or not ARTIFACT_CAPABILITY_ID_RE.match(cid):
                    errors.append(f"requiredHostCapabilities[{idx}] invalid capability id")
                elif cid in seen:
                    errors.append(f"requiredHostCapabilities[{idx}] duplicate capability id {cid!r}")
                else:
                    seen.add(cid)

    if "createdAt" in data and not is_rfc3339(data["createdAt"]):
        errors.append("createdAt must be a valid RFC 3339 date-time string")

    return errors


ENTITY_PROFILE_KINDS = frozenset({"organization", "customer", "person", "brand", "workspace"})
ENTITY_PROFILE_REQUIRED = frozenset({"schemaVersion", "entityId", "kind", "displayName", "fields"})
ENTITY_PROFILE_OPTIONAL = frozenset({"aliases", "relationships", "metadata"})
ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
ENTITY_FIELD_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ENTITY_REL_TYPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
ENTITY_LOCALE_RE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*\Z")
ENTITY_SECRET_REF_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s@#?\x00-\x1f\x7f-\x9f]+\Z")
ENTITY_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _is_nfc(s: str) -> bool:
    return unicodedata.is_normalized("NFC", s)


def _is_valid_entity_display_string(val: object, max_chars: int) -> bool:
    return (
        isinstance(val, str)
        and 1 <= len(val) <= max_chars
        and any(not ch.isspace() for ch in val)
        and ENTITY_CTRL_RE.search(val) is None
        and _is_nfc(val)
    )


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_entity_scalar_value(val: object, prefix: str, errors: list[str]) -> None:
    if isinstance(val, str):
        if len(val) > 1024:
            errors.append(f"{prefix} string exceeds 1024 characters")
    elif isinstance(val, bool):
        return
    elif isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):
            errors.append(f"{prefix} number must be finite")
    else:
        errors.append(f"{prefix} must be a string, number, or boolean")


def _validate_entity_public_value(val: object, prefix: str, errors: list[str]) -> None:
    if isinstance(val, str):
        if len(val) > 4096:
            errors.append(f"{prefix} string exceeds 4096 characters")
    elif isinstance(val, bool):
        return
    elif isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):
            errors.append(f"{prefix} number must be finite")
    elif isinstance(val, list):
        if len(val) > 128:
            errors.append(f"{prefix} array exceeds 128 items")
            return
        for idx, item in enumerate(val):
            if not isinstance(item, str) or len(item) > 512:
                errors.append(f"{prefix}[{idx}] must be a string <= 512 characters")
    elif isinstance(val, dict):
        if len(val) > 64:
            errors.append(f"{prefix} object exceeds 64 properties")
            return
        for k, v in val.items():
            if not isinstance(k, str) or not ENTITY_FIELD_KEY_RE.match(k) or not _is_nfc(k):
                errors.append(f"{prefix}.{k!r} invalid flat object key")
                continue
            _validate_entity_scalar_value(v, f"{prefix}.{k}", errors)
    else:
        errors.append(f"{prefix} must be a string, number, boolean, string array, or flat object")


def validate_entity_profile_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing EntityProfileV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["entity profile must be a JSON object"]

    keys = set(data.keys())
    missing = ENTITY_PROFILE_REQUIRED - keys
    extra = keys - (ENTITY_PROFILE_REQUIRED | ENTITY_PROFILE_OPTIONAL)
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != ENTITY_PROFILE_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {ENTITY_PROFILE_SCHEMA_VERSION!r}")
    if (
        not isinstance(data["entityId"], str)
        or not ENTITY_ID_RE.match(data["entityId"])
        or not _is_nfc(data["entityId"])
    ):
        errors.append("entityId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized")
    if not isinstance(data["kind"], str) or data["kind"] not in ENTITY_PROFILE_KINDS:
        errors.append(f"invalid kind: {data['kind']!r}")
    if not _is_valid_entity_display_string(data["displayName"], 256):
        errors.append("displayName must be a non-empty NFC string <= 256 chars without control chars")

    if "aliases" in data:
        aliases = data["aliases"]
        if not isinstance(aliases, list) or len(aliases) > 64:
            errors.append("aliases must be an array with at most 64 items")
        else:
            seen: set[str] = set()
            for idx, item in enumerate(aliases):
                if not _is_valid_entity_display_string(item, 256):
                    errors.append(f"aliases[{idx}] must be a non-empty NFC string <= 256 chars")
                elif item in seen:
                    errors.append(f"aliases[{idx}] duplicates {item!r}")
                else:
                    seen.add(item)

    if "relationships" in data:
        rels = data["relationships"]
        if not isinstance(rels, list) or len(rels) > 256:
            errors.append("relationships must be an array with at most 256 items")
        else:
            for idx, item in enumerate(rels):
                if not isinstance(item, dict) or set(item.keys()) != {"type", "targetEntityId"}:
                    errors.append(f"relationships[{idx}] must contain only 'type' and 'targetEntityId'")
                    continue
                rtype = item["type"]
                target = item["targetEntityId"]
                if not isinstance(rtype, str) or not ENTITY_REL_TYPE_RE.match(rtype) or not _is_nfc(rtype):
                    errors.append(f"relationships[{idx}].type invalid")
                if not isinstance(target, str) or not ENTITY_ID_RE.match(target) or not _is_nfc(target):
                    errors.append(f"relationships[{idx}].targetEntityId invalid")

    if "metadata" in data:
        meta = data["metadata"]
        if not isinstance(meta, dict):
            errors.append("metadata must be an object")
        else:
            mextra = set(meta.keys()) - {"locale", "updatedAt", "sources"}
            if mextra:
                errors.append(f"metadata unexpected fields: {sorted(mextra)}")
            if "locale" in meta:
                loc = meta["locale"]
                if not isinstance(loc, str) or len(loc) > 64 or not ENTITY_LOCALE_RE.match(loc):
                    errors.append("metadata.locale must be a valid BCP 47 tag")
            if "updatedAt" in meta and not is_rfc3339(meta["updatedAt"]):
                errors.append("metadata.updatedAt must be a valid RFC 3339 date-time string")
            if "sources" in meta:
                sources = meta["sources"]
                if not isinstance(sources, list) or len(sources) > 64:
                    errors.append("metadata.sources must be an array with at most 64 items")
                else:
                    seen_src: set[str] = set()
                    for idx, item in enumerate(sources):
                        if not _is_valid_entity_display_string(item, 256):
                            errors.append(f"metadata.sources[{idx}] must be a non-empty NFC string <= 256 chars")
                        elif item in seen_src:
                            errors.append(f"metadata.sources[{idx}] duplicates {item!r}")
                        else:
                            seen_src.add(item)

    fields = data["fields"]
    if not isinstance(fields, dict) or len(fields) > 256:
        errors.append("fields must be a JSON object with at most 256 entries")
        return errors

    for key, fval in fields.items():
        prefix = f"fields.{key}."
        if not isinstance(key, str) or not ENTITY_FIELD_KEY_RE.match(key) or not _is_nfc(key):
            errors.append(f"fields.{key!r}: invalid field key")
            continue
        if not isinstance(fval, dict):
            errors.append(f"fields.{key} must be an object")
            continue
        fkeys = set(fval.keys())
        tier = fval.get("tier")
        if tier == "public":
            if not {"tier", "value"}.issubset(fkeys) or (fkeys - {"tier", "value", "description"}):
                errors.append(f"{prefix}invalid keys for public tier")
                continue
            _validate_entity_public_value(fval["value"], f"{prefix}value", errors)
            if "description" in fval and not _is_valid_entity_display_string(fval["description"], 512):
                errors.append(f"{prefix}description invalid")
        elif tier == "gated_pii":
            if not {"tier", "ttlSeconds"}.issubset(fkeys) or (
                fkeys - {"tier", "ttlSeconds", "value", "redacted", "description"}
            ):
                errors.append(f"{prefix}invalid keys for gated_pii tier")
                continue
            ttl = fval["ttlSeconds"]
            if not _is_strict_int(ttl) or not (60 <= ttl <= 86400):
                errors.append(f"{prefix}ttlSeconds must be an integer in 60..=86400")
            has_value = "value" in fval
            has_redacted = "redacted" in fval
            if has_value == has_redacted:
                errors.append(f"{prefix}must set exactly one of 'value' or 'redacted: true'")
            if has_value:
                _validate_entity_public_value(fval["value"], f"{prefix}value", errors)
            if has_redacted and fval["redacted"] is not True:
                errors.append(f"{prefix}redacted must equal true")
            if "description" in fval and not _is_valid_entity_display_string(fval["description"], 512):
                errors.append(f"{prefix}description invalid")
        elif tier == "secret_ref":
            if "value" in fval:
                errors.append(f"{prefix}secret_ref field must not carry plaintext 'value'")
                continue
            if not {"tier", "secretRef"}.issubset(fkeys) or (fkeys - {"tier", "secretRef", "description"}):
                errors.append(f"{prefix}invalid keys for secret_ref tier")
                continue
            sref = fval["secretRef"]
            if (
                not isinstance(sref, str)
                or not (3 <= len(sref) <= 512)
                or not ENTITY_SECRET_REF_RE.match(sref)
                or not _is_nfc(sref)
            ):
                errors.append(f"{prefix}secretRef invalid")
            if "description" in fval and not _is_valid_entity_display_string(fval["description"], 512):
                errors.append(f"{prefix}description invalid")
        else:
            errors.append(f"{prefix}expected tier to be one of: public, gated_pii, secret_ref")

    return errors


CONNECTED_ACCOUNT_TOP_REQUIRED = frozenset(
    {
        "schemaVersion",
        "accountId",
        "provider",
        "displayName",
        "authScheme",
        "custodyMode",
        "rotationState",
        "tokenGeneration",
        "fencingToken",
    }
)
CONNECTED_ACCOUNT_TOP_OPTIONAL = frozenset(
    {
        "subject",
        "tenant",
        "issuer",
        "pendingRotationId",
        "leaseTtlSeconds",
        "allowLocalDevEndpoints",
        "tokenEndpoint",
        "issuerUrl",
        "proxyUpstream",
        "scopes",
        "federation",
        "approvalPolicy",
        "credentialRef",
        "encryption",
        "metadata",
    }
)
CONNECTED_ACCOUNT_AUTH_SCHEMES = frozenset(
    {
        "oauth2_rotating",
        "oauth2_static",
        "oidc_federated",
        "saml_sso",
        "cookie_csrf",
        "api_key",
        "mtls",
        "broker_credentials",
        "custom_plugin",
    }
)
CONNECTED_ACCOUNT_CUSTODY_MODES = frozenset({"proxy_only", "short_lived_lease"})
CONNECTED_ACCOUNT_ROTATION_STATES = frozenset(
    {"active", "pending_rotation", "recovery_needed", "revoked", "expired"}
)
CONNECTED_ACCOUNT_ENC_ALGS = frozenset({"xchacha20poly1305", "aes256gcm"})
CONNECTED_ACCOUNT_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "clientsecret",
        "secret",
        "password",
        "apikey",
        "privatekey",
        "cookie",
        "authorization",
        "bearertoken",
        "sessiontoken",
    }
)
CONNECTED_ACCOUNT_SECRET_PREFIXES = (
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "AIza",
    "Bearer ",
    "Basic ",
    "eyJ",
    "-----BEGIN ",
    "LS0tLS1CRUdJTi",
)
CA_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9._-]{0,63}\Z")
CA_PENDING_ROTATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
CA_GRANT_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
CA_SCOPE_RE = re.compile(r"^[^\s\x00-\x1f\x7f-\x9f]{1,128}\Z")
CA_MAX_SAFE_INT = 9007199254740991


def _ca_check_keys(
    obj: dict[str, object],
    required: frozenset[str],
    optional: frozenset[str],
    prefix: str,
    errors: list[str],
) -> bool:
    """Validate object keys without echoing unknown/secret key names."""
    keys = set(obj.keys())
    missing = required - keys
    extra = keys - (required | optional)
    failed = False
    if missing:
        errors.append(f"{prefix}missing required fields: {sorted(missing)}")
        failed = True
    has_secret_key = any(
        "".join(ch.lower() for ch in k if ch.isalnum() and ch.isascii())
        in CONNECTED_ACCOUNT_FORBIDDEN_SECRET_KEYS
        for k in extra
    )
    unknown_count = len(extra) - (
        sum(
            1
            for k in extra
            if "".join(ch.lower() for ch in k if ch.isalnum() and ch.isascii())
            in CONNECTED_ACCOUNT_FORBIDDEN_SECRET_KEYS
        )
    )
    if has_secret_key:
        errors.append(f"{prefix}contains forbidden plaintext secret field")
        failed = True
    if unknown_count > 0:
        errors.append(f"{prefix}contains {unknown_count} unexpected field(s)")
        failed = True
    return failed


def _ca_percent_decode_ascii(s: str) -> str:
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "%" and i + 2 < n:
            hi_lo = s[i + 1 : i + 3]
            if hi_lo.isascii() and all(ch in "0123456789abcdefABCDEF" for ch in hi_lo):
                val = int(hi_lo, 16)
                if val < 0x80:
                    out.append(chr(val))
                    i += 3
                    continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _ca_looks_like_secret(val: str) -> bool:
    if val.lstrip().startswith(CONNECTED_ACCOUNT_SECRET_PREFIXES):
        return True
    if "/" in val or "%" in val or ":" in val:
        decoded = _ca_percent_decode_ascii(val)
        for candidate in (val, decoded):
            if candidate.lstrip().startswith(CONNECTED_ACCOUNT_SECRET_PREFIXES):
                return True
            for seg in re.split(r"[/?&=:]", candidate):
                if seg and seg.lstrip().startswith(CONNECTED_ACCOUNT_SECRET_PREFIXES):
                    return True
    return False


def _ca_check_no_secret(val: object, path: str, errors: list[str]) -> None:
    if isinstance(val, str) and _ca_looks_like_secret(val):
        errors.append(f"{path} must not contain a plaintext secret")


def _ca_check_uri_no_secret(val: object, path: str, errors: list[str]) -> None:
    if not isinstance(val, str):
        return
    if _ca_looks_like_secret(val):
        errors.append(f"{path} must not contain a plaintext secret")
        return
    if "://" not in val:
        return
    rest = _ca_percent_decode_ascii(val.split("://", 1)[1])
    for seg in re.split(r"[/?&=:]", rest):
        if seg and seg.lstrip().startswith(CONNECTED_ACCOUNT_SECRET_PREFIXES):
            errors.append(f"{path} must not contain a plaintext secret")
            return


def _ca_is_numeric_label(p: str) -> bool:
    if not p:
        return False
    if p.isascii() and p.isdigit():
        return True
    if p.startswith(("0x", "0X")):
        hex_part = p[2:]
        return hex_part.isascii() and all(ch in "0123456789abcdefABCDEF" for ch in hex_part)
    return False


def _ca_is_numeric_only_ipv4(host: str) -> bool:
    if not host:
        return False
    parts = host.split(".")
    if not all(_ca_is_numeric_label(p) for p in parts):
        return False
    # Any numeric-only host with != 4 labels (e.g. 2130706433, 127.1, 169.254.43518, 0x7f.1)
    # is a shorthand/non-canonical IPv4 literal and must be rejected.
    if len(parts) != 4:
        return True
    return any(
        p.startswith(("0x", "0X")) or (len(p) > 1 and p.startswith("0"))
        for p in parts
    )


def _ca_is_always_blocked_host(host: str) -> bool:
    trimmed = host.rstrip(".")
    if not trimmed:
        return True
    lower = trimmed.lower()
    if "_" in lower or _ca_is_numeric_only_ipv4(lower):
        return True
    try:
        addr = ipaddress.ip_address(lower)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_link_local or addr.is_unspecified


def _ca_is_loopback_host(host: str) -> bool:
    lower = host.rstrip(".").lower()
    if lower == "localhost" or lower.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(lower)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def _ca_is_valid_port(port: str) -> bool:
    return bool(port) and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535


def _ca_is_valid_endpoint_url(val: object, allow_local_dev: bool) -> bool:
    if not isinstance(val, str) or not (8 <= len(val) <= 512):
        return False
    if ENTITY_CTRL_RE.search(val) is not None or not _is_nfc(val):
        return False
    if any(ch.isspace() or ch in "@?#\\" for ch in val):
        return False
    if val.startswith("https://"):
        is_https = True
        rest = val[len("https://") :]
    elif val.startswith("http://"):
        is_https = False
        rest = val[len("http://") :]
    else:
        return False
    authority = rest.split("/", 1)[0]
    if not authority or not authority.isascii() or "%" in authority or "\\" in authority:
        return False
    if authority.startswith("["):
        if "]" not in authority:
            return False
        ipv6_str, tail = authority[1:].split("]", 1)
        if not ipv6_str:
            return False
        try:
            ipaddress.IPv6Address(ipv6_str)
        except ValueError:
            return False
        if tail:
            if not tail.startswith(":") or not _ca_is_valid_port(tail[1:]):
                return False
        host = ipv6_str
    else:
        if "[" in authority or "]" in authority:
            return False
        if ":" in authority:
            host, port = authority.split(":", 1)
            if not _ca_is_valid_port(port):
                return False
        else:
            host = authority
    if not host or _ca_is_always_blocked_host(host):
        return False
    is_loopback = _ca_is_loopback_host(host)
    if not is_https and (not allow_local_dev or not is_loopback):
        return False
    if is_loopback and not allow_local_dev:
        return False
    return True


def _ca_check_unique_strings(
    val: object,
    path: str,
    max_items: int,
    item_validator,
    rule_msg: str,
    errors: list[str],
) -> None:
    if not isinstance(val, list) or len(val) > max_items:
        errors.append(f"{path} must be an array with at most {max_items} items")
        return
    seen: set[str] = set()
    for idx, item in enumerate(val):
        if not item_validator(item):
            errors.append(f"{path}[{idx}] {rule_msg}")
            continue
        assert isinstance(item, str)
        if item in seen:
            errors.append(f"{path}[{idx}] duplicates an earlier entry")
        else:
            seen.add(item)
        _ca_check_no_secret(item, f"{path}[{idx}]", errors)


def validate_connected_account_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing ConnectedAccountV1 invariants without echoing raw values."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["connected account must be a JSON object"]

    if _ca_check_keys(data, CONNECTED_ACCOUNT_TOP_REQUIRED, CONNECTED_ACCOUNT_TOP_OPTIONAL, "", errors):
        return errors

    if data["schemaVersion"] != CONNECTED_ACCOUNT_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {CONNECTED_ACCOUNT_SCHEMA_VERSION!r}")
    if (
        not isinstance(data["accountId"], str)
        or not ENTITY_ID_RE.match(data["accountId"])
        or not _is_nfc(data["accountId"])
    ):
        errors.append("accountId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized")
    _ca_check_no_secret(data["accountId"], "accountId", errors)
    if (
        not isinstance(data["provider"], str)
        or not CA_PROVIDER_RE.match(data["provider"])
        or not _is_nfc(data["provider"])
    ):
        errors.append("provider must match ^[a-z][a-z0-9._-]{0,63}$ and be NFC-normalized")
    _ca_check_no_secret(data["provider"], "provider", errors)

    for field, max_len in (("displayName", 256), ("subject", 256), ("tenant", 128), ("issuer", 256)):
        if field in data:
            if not _is_valid_entity_display_string(data[field], max_len):
                errors.append(f"{field} must be a non-empty NFC string <= {max_len} chars without control chars")
            _ca_check_no_secret(data[field], field, errors)

    if not isinstance(data["authScheme"], str) or data["authScheme"] not in CONNECTED_ACCOUNT_AUTH_SCHEMES:
        errors.append("authScheme must be a supported enum value")
    custody = data["custodyMode"]
    if not isinstance(custody, str) or custody not in CONNECTED_ACCOUNT_CUSTODY_MODES:
        errors.append("custodyMode must be one of: proxy_only, short_lived_lease")
    rot = data["rotationState"]
    if not isinstance(rot, str) or rot not in CONNECTED_ACCOUNT_ROTATION_STATES:
        errors.append("rotationState must be one of: active, pending_rotation, recovery_needed, revoked, expired")

    if not _is_strict_int(data["tokenGeneration"]) or not (1 <= data["tokenGeneration"] <= CA_MAX_SAFE_INT):
        errors.append(f"tokenGeneration must be an integer in 1..={CA_MAX_SAFE_INT}")
    if not _is_strict_int(data["fencingToken"]) or not (0 <= data["fencingToken"] <= CA_MAX_SAFE_INT):
        errors.append(f"fencingToken must be an integer in 0..={CA_MAX_SAFE_INT}")

    has_pending = "pendingRotationId" in data
    if has_pending:
        pid = data["pendingRotationId"]
        if not isinstance(pid, str) or not CA_PENDING_ROTATION_RE.match(pid) or not _is_nfc(pid):
            errors.append("pendingRotationId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ and be NFC-normalized")
        _ca_check_no_secret(pid, "pendingRotationId", errors)
    if isinstance(rot, str) and rot == "pending_rotation":
        if not has_pending:
            errors.append("pendingRotationId is required when rotationState is 'pending_rotation'")
        if _is_strict_int(data["fencingToken"]) and data["fencingToken"] == 0:
            errors.append("fencingToken must be >= 1 when rotationState is 'pending_rotation'")
    if isinstance(rot, str) and rot in {"active", "revoked", "expired"} and has_pending:
        errors.append("pendingRotationId must be omitted unless rotationState is 'pending_rotation' or 'recovery_needed'")

    if "leaseTtlSeconds" in data:
        ttl = data["leaseTtlSeconds"]
        if not _is_strict_int(ttl) or not (30 <= ttl <= 3600):
            errors.append("leaseTtlSeconds must be an integer in 30..=3600")
    elif custody == "short_lived_lease":
        errors.append("leaseTtlSeconds is required when custodyMode is 'short_lived_lease'")

    allow_local = False
    if "allowLocalDevEndpoints" in data:
        if not isinstance(data["allowLocalDevEndpoints"], bool):
            errors.append("allowLocalDevEndpoints must be a boolean")
        else:
            allow_local = data["allowLocalDevEndpoints"]

    for field in ("tokenEndpoint", "issuerUrl", "proxyUpstream"):
        if field in data:
            if not _ca_is_valid_endpoint_url(data[field], allow_local):
                errors.append(
                    f"{field} must be a valid https:// URL without userinfo, query, fragment, backslash, percent-encoding, or control chars"
                )
            _ca_check_uri_no_secret(data[field], field, errors)

    if "scopes" in data:
        _ca_check_unique_strings(
            data["scopes"],
            "scopes",
            64,
            lambda s: isinstance(s, str) and CA_SCOPE_RE.match(s) is not None and _is_nfc(s),
            "must be a non-empty NFC string <= 128 chars without whitespace or control chars",
            errors,
        )

    if "federation" in data:
        fed = data["federation"]
        if not isinstance(fed, dict):
            errors.append("federation must be an object")
        elif not _ca_check_keys(
            fed,
            frozenset(),
            frozenset({"audience", "subjectPattern", "workloadIdentityProvider"}),
            "federation.",
            errors,
        ):
            for field in ("audience", "subjectPattern", "workloadIdentityProvider"):
                if field in fed:
                    if not _is_valid_entity_display_string(fed[field], 256):
                        errors.append(f"federation.{field} invalid")
                    _ca_check_no_secret(fed[field], f"federation.{field}", errors)

    if "approvalPolicy" in data:
        ap = data["approvalPolicy"]
        if not isinstance(ap, dict):
            errors.append("approvalPolicy must be an object")
        elif not _ca_check_keys(
            ap,
            frozenset({"contractVersion", "policyId", "requireApproval"}),
            frozenset({"defaultGrantScope"}),
            "approvalPolicy.",
            errors,
        ):
            if ap["contractVersion"] != APPROVAL_CONTRACT_VERSION:
                errors.append(f"approvalPolicy.contractVersion must equal {APPROVAL_CONTRACT_VERSION!r}")
            if (
                not isinstance(ap["policyId"], str)
                or not ENTITY_ID_RE.match(ap["policyId"])
                or not _is_nfc(ap["policyId"])
            ):
                errors.append("approvalPolicy.policyId invalid")
            _ca_check_no_secret(ap["policyId"], "approvalPolicy.policyId", errors)
            if not isinstance(ap["requireApproval"], bool):
                errors.append("approvalPolicy.requireApproval must be a boolean")
            if "defaultGrantScope" in ap:
                gs = ap["defaultGrantScope"]
                if not isinstance(gs, str) or not CA_GRANT_SCOPE_RE.match(gs) or not _is_nfc(gs):
                    errors.append("approvalPolicy.defaultGrantScope invalid")
                _ca_check_no_secret(gs, "approvalPolicy.defaultGrantScope", errors)

    if "credentialRef" in data:
        cref = data["credentialRef"]
        if (
            not isinstance(cref, str)
            or not (3 <= len(cref) <= 512)
            or not ENTITY_SECRET_REF_RE.match(cref)
            or not _is_nfc(cref)
        ):
            errors.append("credentialRef invalid")
        _ca_check_uri_no_secret(cref, "credentialRef", errors)

    if "encryption" in data:
        enc = data["encryption"]
        if not isinstance(enc, dict):
            errors.append("encryption must be an object")
        elif not _ca_check_keys(enc, frozenset({"algorithm", "keyId", "aadVersion"}), frozenset(), "encryption.", errors):
            if not isinstance(enc["algorithm"], str) or enc["algorithm"] not in CONNECTED_ACCOUNT_ENC_ALGS:
                errors.append("encryption.algorithm must be one of: xchacha20poly1305, aes256gcm")
            if (
                not isinstance(enc["keyId"], str)
                or not ENTITY_ID_RE.match(enc["keyId"])
                or not _is_nfc(enc["keyId"])
            ):
                errors.append("encryption.keyId invalid")
            _ca_check_no_secret(enc["keyId"], "encryption.keyId", errors)
            if not _is_strict_int(enc["aadVersion"]) or not (1 <= enc["aadVersion"] <= 65535):
                errors.append("encryption.aadVersion must be an integer in 1..=65535")

    if "metadata" in data:
        meta = data["metadata"]
        if not isinstance(meta, dict):
            errors.append("metadata must be an object")
        elif not _ca_check_keys(
            meta,
            frozenset(),
            frozenset({"createdAt", "updatedAt", "lastRotatedAt", "owner", "tags"}),
            "metadata.",
            errors,
        ):
            for ts_field in ("createdAt", "updatedAt", "lastRotatedAt"):
                if ts_field in meta and not is_rfc3339(meta[ts_field]):
                    errors.append(f"metadata.{ts_field} must be a valid RFC 3339 date-time string")
            if "owner" in meta:
                if not _is_valid_entity_display_string(meta["owner"], 128):
                    errors.append("metadata.owner invalid")
                _ca_check_no_secret(meta["owner"], "metadata.owner", errors)
            if "tags" in meta:
                _ca_check_unique_strings(
                    meta["tags"],
                    "metadata.tags",
                    32,
                    lambda s: _is_valid_entity_display_string(s, 64),
                    "must be a non-empty NFC string <= 64 chars without control chars",
                    errors,
                )

    return errors


APP_IDENTITY_TOP_REQUIRED = frozenset(
    {
        "schemaVersion",
        "appIdentityId",
        "repository",
        "secretNamespace",
        "distributionTargets",
        "custodyMode",
        "status",
        "approvalRef",
    }
)
APP_IDENTITY_TARGET_REQUIRED = frozenset(
    {
        "vendor",
        "platforms",
        "appIdentifier",
        "permissionTemplate",
        "credentialRef",
    }
)
APP_IDENTITY_TARGET_OPTIONAL = frozenset({"signingCertRefs", "directDistribution"})
APP_IDENTITY_CUSTODY_MODES = frozenset({"proxy_only", "short_lived_lease"})
APP_IDENTITY_STATUSES = frozenset({"pending_bootstrap", "active", "rotating", "revoked"})
APP_IDENTITY_VENDORS = frozenset({"google_play", "apple", "steam", "epic_games"})
APP_IDENTITY_PLATFORMS = frozenset(
    {"android", "ios", "ipados", "macos", "tvos", "visionos", "watchos", "windows", "linux"}
)
APP_IDENTITY_VENDOR_PLATFORMS = {
    "google_play": frozenset({"android"}),
    "apple": frozenset({"ios", "ipados", "macos", "tvos", "visionos", "watchos"}),
    "steam": frozenset({"windows", "linux", "macos"}),
    "epic_games": frozenset({"windows", "linux", "macos", "android", "ios"}),
}
APP_IDENTITY_VENDOR_TEMPLATE = {
    "google_play": "android_app_release_full",
    "apple": "apple_per_app_key_shared_org_cert",
    "steam": "steam_depot_upload",
    "epic_games": "epic_games_build_upload",
}
APP_IDENTITY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
CANONICAL_REPO_SLUG_RE = re.compile(r"^[a-z0-9._-]+/[a-z0-9._-]+\Z")
APP_IDENTITY_NS_RE = re.compile(r"^app:[a-z0-9._-]+/[a-z0-9._-]+\Z")
SHARED_ORG_REF_RE = re.compile(r"^org:[a-z0-9-]+/[a-z0-9._-]+\Z")
APP_IDENTITY_APP_ID_RE = re.compile(r"^[^\s\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060\ufeff]{1,256}\Z")
ZERO_WIDTH_OR_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def _is_valid_canonical_repository_slug(repo: object) -> bool:
    if not isinstance(repo, str) or not (3 <= len(repo) <= 200) or not _is_nfc(repo):
        return False
    if not CANONICAL_REPO_SLUG_RE.match(repo):
        return False
    org, name = repo.split("/", 1)
    return not (
        org in {".", ".."} or ".." in org or name in {".", ".."} or ".." in name
    )


def _is_valid_secret_namespace(ns: object) -> bool:
    if not isinstance(ns, str) or not (7 <= len(ns) <= 204) or not _is_nfc(ns):
        return False
    if not APP_IDENTITY_NS_RE.match(ns):
        return False
    org, repo = ns[4:].split("/", 1)
    return not (
        org in {".", ".."} or ".." in org or repo in {".", ".."} or ".." in repo
    )


def _is_valid_shared_org_ref(val: object) -> bool:
    if not isinstance(val, str) or not (7 <= len(val) <= 204) or not _is_nfc(val):
        return False
    if ENTITY_CTRL_RE.search(val) is not None or ZERO_WIDTH_OR_BIDI_RE.search(val) is not None:
        return False
    if val.endswith("/") or any(ch.isspace() or ch in "@#?%" for ch in val):
        return False
    if not SHARED_ORG_REF_RE.match(val):
        return False
    org, name = val[4:].split("/", 1)
    return not (
        org in {".", ".."} or ".." in org or name in {".", ".."} or ".." in name
    )


def _is_valid_opaque_uri(val: object) -> bool:
    if not isinstance(val, str) or not (3 <= len(val) <= 512) or not _is_nfc(val):
        return False
    if ENTITY_CTRL_RE.search(val) is not None or ZERO_WIDTH_OR_BIDI_RE.search(val) is not None:
        return False
    if "://" not in val:
        return False
    if ENTITY_SECRET_REF_RE.match(val) is None:
        return False
    _, rest = val.split("://", 1)
    if not rest or "%" in rest:
        return False
    if any(seg in ("..", ".") for seg in rest.split("/")):
        return False
    decoded = _ca_percent_decode_ascii(rest)
    if ENTITY_CTRL_RE.search(decoded) is not None or ZERO_WIDTH_OR_BIDI_RE.search(decoded) is not None:
        return False
    if any(ch.isspace() or ch in "@#?" for ch in decoded):
        return False
    return not any(seg in ("..", ".") for seg in decoded.split("/"))


def _is_valid_approval_ref(val: object) -> bool:
    return (
        isinstance(val, str)
        and 1 <= len(val) <= 128
        and _is_nfc(val)
        and ENTITY_CTRL_RE.search(val) is None
        and ZERO_WIDTH_OR_BIDI_RE.search(val) is None
        and bool(val.strip())
        and val == val.strip()
    )


def validate_app_identity_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing AppIdentityV1 invariants without echoing raw values."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["app identity must be a JSON object"]

    if _ca_check_keys(data, APP_IDENTITY_TOP_REQUIRED, frozenset(), "", errors):
        return errors

    if data["schemaVersion"] != APP_IDENTITY_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {APP_IDENTITY_SCHEMA_VERSION!r}")

    aid = data["appIdentityId"]
    if not isinstance(aid, str) or not APP_IDENTITY_ID_RE.match(aid) or not _is_nfc(aid):
        errors.append("appIdentityId must match ^[a-z0-9][a-z0-9._-]{0,63}$ and be NFC-normalized")
    _ca_check_no_secret(aid, "appIdentityId", errors)

    repo = data["repository"]
    valid_repo = _is_valid_canonical_repository_slug(repo)
    if not valid_repo:
        errors.append("repository must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'")

    ns = data["secretNamespace"]
    if not _is_valid_secret_namespace(ns):
        errors.append("secretNamespace must match ^app:[a-z0-9._-]+/[a-z0-9._-]+$ without '..'")
    else:
        _ca_check_no_secret(ns, "secretNamespace", errors)
        if valid_repo and ns != f"app:{repo}":
            errors.append("secretNamespace must equal 'app:<repository>'")

    custody_mode = data["custodyMode"]
    valid_custody_mode = isinstance(custody_mode, str) and custody_mode in APP_IDENTITY_CUSTODY_MODES
    if not valid_custody_mode:
        errors.append("custodyMode must be one of: proxy_only, short_lived_lease")
    if not isinstance(data["status"], str) or data["status"] not in APP_IDENTITY_STATUSES:
        errors.append("status must be one of: pending_bootstrap, active, rotating, revoked")

    ap = data["approvalRef"]
    if not _is_valid_approval_ref(ap):
        errors.append("approvalRef must be a non-empty string (1..=128 chars, NFC, no control or zero-width chars)")
    else:
        _ca_check_no_secret(ap, "approvalRef", errors)

    targets = data["distributionTargets"]
    if not isinstance(targets, list) or not (1 <= len(targets) <= 16):
        errors.append("distributionTargets must be an array with 1..=16 items")
        return errors

    seen_targets: set[str] = set()
    for idx, target in enumerate(targets):
        prefix = f"distributionTargets[{idx}]."
        if not isinstance(target, dict):
            errors.append(f"distributionTargets[{idx}] must be an object")
            continue
        if _ca_check_keys(target, APP_IDENTITY_TARGET_REQUIRED, APP_IDENTITY_TARGET_OPTIONAL, prefix, errors):
            continue
        canon_target = dict(target)
        if isinstance(canon_target.get("platforms"), list) and all(
            isinstance(p, str) for p in canon_target["platforms"]
        ):
            canon_target["platforms"] = sorted(canon_target["platforms"])
        canonical = json.dumps(canon_target, sort_keys=True, separators=(",", ":"))
        if canonical in seen_targets:
            errors.append(f"distributionTargets[{idx}] duplicates an earlier entry")
        else:
            seen_targets.add(canonical)
        vendor = target["vendor"]
        valid_vendor = isinstance(vendor, str) and vendor in APP_IDENTITY_VENDORS
        if not valid_vendor:
            errors.append(f"{prefix}vendor must be a supported enum value")
        elif vendor == "apple" and valid_custody_mode and custody_mode != "proxy_only":
            errors.append(f"{prefix}vendor 'apple' requires top-level custodyMode 'proxy_only'")
        template = target["permissionTemplate"]
        if not isinstance(template, str) or template not in APP_IDENTITY_VENDOR_TEMPLATE.values():
            errors.append(f"{prefix}permissionTemplate must be a supported enum value")
        elif valid_vendor and APP_IDENTITY_VENDOR_TEMPLATE[vendor] != template:
            errors.append(f"{prefix}permissionTemplate is not compatible with vendor")

        has_macos = False
        plats = target["platforms"]
        if not isinstance(plats, list) or not (1 <= len(plats) <= 9):
            errors.append(f"{prefix}platforms must be a non-empty array with at most 9 items")
        else:
            seen_plats: set[str] = set()
            allowed_plats = APP_IDENTITY_VENDOR_PLATFORMS.get(vendor, frozenset()) if valid_vendor else frozenset()
            for pidx, plat in enumerate(plats):
                if not isinstance(plat, str) or plat not in APP_IDENTITY_PLATFORMS:
                    errors.append(f"{prefix}platforms[{pidx}] must be a supported platform")
                    continue
                if plat == "macos":
                    has_macos = True
                if plat in seen_plats:
                    errors.append(f"{prefix}platforms[{pidx}] duplicates an earlier entry")
                else:
                    seen_plats.add(plat)
                if valid_vendor and plat not in allowed_plats:
                    errors.append(f"{prefix}platforms[{pidx}] is not supported for vendor")

        app_id = target["appIdentifier"]
        if not isinstance(app_id, str) or not APP_IDENTITY_APP_ID_RE.match(app_id) or not _is_nfc(app_id):
            errors.append(f"{prefix}appIdentifier invalid")
        _ca_check_no_secret(app_id, f"{prefix}appIdentifier", errors)

        cref = target["credentialRef"]
        if not _is_valid_opaque_uri(cref):
            errors.append(
                f"{prefix}credentialRef must be a valid opaque URI without userinfo, query, fragment, percent-encoding, traversal, zero-width, or control chars"
            )
        _ca_check_uri_no_secret(cref, f"{prefix}credentialRef", errors)

        if "signingCertRefs" in target:
            _ca_check_unique_strings(
                target["signingCertRefs"],
                f"{prefix}signingCertRefs",
                16,
                _is_valid_shared_org_ref,
                "must match ^org:[a-z0-9-]+/[a-z0-9._-]+$ without '..' or trailing '/'",
                errors,
            )
            if isinstance(target["signingCertRefs"], list):
                for cidx, cert_ref in enumerate(target["signingCertRefs"]):
                    _ca_check_uri_no_secret(cert_ref, f"{prefix}signingCertRefs[{cidx}]", errors)

        if "directDistribution" in target:
            dd = target["directDistribution"]
            if not isinstance(dd, bool):
                errors.append(f"{prefix}directDistribution must be a boolean")
            elif dd is True and not has_macos:
                errors.append(f"{prefix}directDistribution may only be true when platforms includes 'macos'")

    return errors


PSN_TOP_REQUIRED = frozenset(
    {
        "schemaVersion",
        "namespace",
        "repository",
        "accessPolicy",
        "allowedPrincipals",
        "grantGeneration",
        "bootstrapApprovalId",
    }
)
PSN_TOP_OPTIONAL = frozenset({"sharedReadOnlyRefs"})
PSN_ACCESS_POLICIES = frozenset({"bootstrap_once_standing_project_access", "per_request_approval"})


def validate_project_secret_namespace_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing ProjectSecretNamespaceV1 invariants without echoing raw values."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["project secret namespace must be a JSON object"]

    if _ca_check_keys(data, PSN_TOP_REQUIRED, PSN_TOP_OPTIONAL, "", errors):
        return errors

    if data["schemaVersion"] != PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {PROJECT_SECRET_NAMESPACE_SCHEMA_VERSION!r}")

    repo = data["repository"]
    valid_repo = _is_valid_canonical_repository_slug(repo)
    if not valid_repo:
        errors.append("repository must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'")

    ns = data["namespace"]
    if not _is_valid_secret_namespace(ns):
        errors.append("namespace must match ^app:[a-z0-9._-]+/[a-z0-9._-]+$ without '..'")
    else:
        _ca_check_no_secret(ns, "namespace", errors)
        if valid_repo and ns != f"app:{repo}":
            errors.append("namespace must equal 'app:<repository>'")

    if not isinstance(data["accessPolicy"], str) or data["accessPolicy"] not in PSN_ACCESS_POLICIES:
        errors.append("accessPolicy must be one of: bootstrap_once_standing_project_access, per_request_approval")

    ap = data["allowedPrincipals"]
    if not isinstance(ap, dict):
        errors.append("allowedPrincipals must be an object")
    elif not _ca_check_keys(
        ap,
        frozenset({"orchestratorProject", "inheritToDelegatedWorkers", "maxDelegationDepth"}),
        frozenset(),
        "allowedPrincipals.",
        errors,
    ):
        proj = ap["orchestratorProject"]
        if not _is_valid_canonical_repository_slug(proj):
            errors.append("allowedPrincipals.orchestratorProject must match ^[a-z0-9._-]+/[a-z0-9._-]+$ without '..'")
        else:
            _ca_check_no_secret(proj, "allowedPrincipals.orchestratorProject", errors)
            if valid_repo and proj != repo:
                errors.append("allowedPrincipals.orchestratorProject must equal repository")
        inherit = ap["inheritToDelegatedWorkers"]
        if not isinstance(inherit, bool):
            errors.append("allowedPrincipals.inheritToDelegatedWorkers must be a boolean")
        depth = ap["maxDelegationDepth"]
        if not _is_strict_int(depth) or not (0 <= depth <= 2):
            errors.append("allowedPrincipals.maxDelegationDepth must be an integer in 0..=2")
        elif inherit is False and depth != 0:
            errors.append("allowedPrincipals.maxDelegationDepth must be 0 when inheritToDelegatedWorkers is false")

    if "sharedReadOnlyRefs" in data:
        _ca_check_unique_strings(
            data["sharedReadOnlyRefs"],
            "sharedReadOnlyRefs",
            32,
            _is_valid_shared_org_ref,
            "must match ^org:[a-z0-9-]+/[a-z0-9._-]+$ without '..' or trailing '/'",
            errors,
        )
        if isinstance(data["sharedReadOnlyRefs"], list):
            for idx, shared_ref in enumerate(data["sharedReadOnlyRefs"]):
                _ca_check_uri_no_secret(shared_ref, f"sharedReadOnlyRefs[{idx}]", errors)

    gen = data["grantGeneration"]
    if not _is_strict_int(gen) or not (1 <= gen <= CA_MAX_SAFE_INT):
        errors.append(f"grantGeneration must be an integer in 1..={CA_MAX_SAFE_INT}")

    bid = data["bootstrapApprovalId"]
    if not isinstance(bid, str) or not ENTITY_ID_RE.match(bid) or not _is_nfc(bid):
        errors.append("bootstrapApprovalId must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ and be NFC-normalized")
    _ca_check_no_secret(bid, "bootstrapApprovalId", errors)

    return errors


def iter_repo_files() -> list[Path]:
    """Return tracked repository files (falling back to rglob outside git)."""
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )
        return [
            ROOT / entry
            for entry in proc.stdout.decode("utf-8", errors="replace").split("\0")
            if entry
        ]
    except (OSError, subprocess.SubprocessError):
        return sorted(p for p in ROOT.rglob("*") if p.is_file())


FAILURE_ORIGINS = frozenset(
    {"host", "runtime", "launcher", "transport", "protocol", "provider", "agent", "tool"}
)
FAILURE_STAGES = frozenset(
    {"pre_start", "session_resume", "prompt_dispatch", "mid_stream", "post_output", "cleanup"}
)
FAILURE_CATEGORIES = frozenset(
    {
        "launch_failure",
        "sqlite_busy",
        "oom_kill",
        "rate_limit",
        "quota_exhausted",
        "protocol_error",
        "unknown_start_outcome",
        "process_exit",
        "tool_error",
    }
)
FAILURE_ENVELOPE_REQUIRED = frozenset(
    {
        "schemaVersion",
        "origin",
        "stage",
        "category",
        "turnAccepted",
        "retryable",
        "exitCode",
        "signal",
        "httpStatus",
        "resetAt",
        "reason",
        "boundedStderr",
    }
)
ACP_EVENT_KINDS = frozenset(
    {
        "turn.summary",
        "turn.progress",
        "tool.trace",
        "model.usage",
        "turn.limit",
        "turn.failure",
        "turn.diagnostic",
        "vendor.extension.unrecognised",
        "vendor.extension.malformed",
        "session.keepalive",
    }
)
ACP_EVENT_REQUIRED = frozenset(
    {
        "schemaVersion",
        "eventId",
        "eventKind",
        "sessionId",
        "turnId",
        "occurredAt",
        "harnessName",
        "payload",
        "payloadTruncated",
        "failure",
        "telemetry",
    }
)
VENDOR_TELEMETRY_REQUIRED = frozenset(
    {
        "vendorPrefix",
        "frameType",
        "reason",
        "validationError",
        "harnessName",
        "sessionId",
        "byteSize",
    }
)
INTERACTION_KINDS = frozenset(
    {"question", "approval", "sign_off", "adr_review", "secret_request"}
)
TARGET_THREAD_STATES = frozenset(
    {"active", "archived", "settled", "deleted", "unknown_env"}
)
SETTLED_ASKER_POLICIES = frozenset({"resume_asker", "reassign_to_owner"})
VENDOR_DISPLAY_MODES = frozenset({"hidden", "collapsed_after_done", "expanded"})
EXTENSION_VISIBILITY_STATES = frozenset({"hidden", "collapsed", "expanded"})


def validate_failure_envelope_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing FailureEnvelopeV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["failure envelope must be a JSON object"]

    keys = set(data.keys())
    missing = FAILURE_ENVELOPE_REQUIRED - keys
    extra = keys - FAILURE_ENVELOPE_REQUIRED
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != FAILURE_ENVELOPE_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {FAILURE_ENVELOPE_SCHEMA_VERSION!r}")
    origin = data["origin"]
    if not isinstance(origin, str) or origin not in FAILURE_ORIGINS:
        errors.append(f"invalid origin: {origin!r}")
    stage = data["stage"]
    if not isinstance(stage, str) or stage not in FAILURE_STAGES:
        errors.append(f"invalid stage: {stage!r}")
    category = data["category"]
    if not isinstance(category, str) or category not in FAILURE_CATEGORIES:
        errors.append(f"invalid category: {category!r}")
    if not isinstance(data["turnAccepted"], bool):
        errors.append("turnAccepted must be a boolean")
    if not isinstance(data["retryable"], bool):
        errors.append("retryable must be a boolean")

    exit_code = data["exitCode"]
    if exit_code is not None and not (is_strict_int(exit_code) and -(1 << 31) <= exit_code <= (1 << 31) - 1):
        errors.append("exitCode must be null or a signed 32-bit integer")
    sig = data["signal"]
    if sig is not None and (not is_non_empty_str(sig) or len(sig) > 64):
        errors.append("signal must be null or a non-empty string <= 64 chars")
    http_status = data["httpStatus"]
    if http_status is not None and not (is_strict_int(http_status) and 100 <= http_status <= 599):
        errors.append("httpStatus must be null or an integer in 100..=599")
    reset_at = data["resetAt"]
    if reset_at is not None and not is_rfc3339(reset_at):
        errors.append("resetAt must be null or a valid RFC 3339 date-time string")
    reason = data["reason"]
    if not is_non_empty_str(reason) or len(reason) > 8192:
        errors.append("reason must be a non-empty non-whitespace string <= 8192 chars")
    bounded_stderr = data["boundedStderr"]
    if bounded_stderr is not None and (not isinstance(bounded_stderr, str) or len(bounded_stderr) > 65536):
        errors.append("boundedStderr must be null or a string <= 65536 chars")

    # Cross-field invariants
    if category == "launch_failure" and stage == "pre_start" and exit_code == 64:
        if origin != "launcher":
            errors.append("launch_failure at pre_start with exitCode == 64 requires origin == 'launcher'")
        if data["turnAccepted"] is not False:
            errors.append("launch_failure at pre_start with exitCode == 64 requires turnAccepted == false")
    if category == "unknown_start_outcome" and data["retryable"] is not False:
        errors.append("unknown_start_outcome requires retryable == false")
    if category in ("rate_limit", "quota_exhausted") and reset_at is not None and not is_rfc3339(reset_at):
        errors.append(f"{category} resetAt must be valid RFC 3339")

    return errors


def validate_acp_normalised_event_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing AcpNormalisedEventV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["acp normalised event must be a JSON object"]

    keys = set(data.keys())
    missing = ACP_EVENT_REQUIRED - keys
    extra = keys - ACP_EVENT_REQUIRED
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != ACP_NORMALISED_EVENT_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {ACP_NORMALISED_EVENT_SCHEMA_VERSION!r}")
    _check_non_empty_len(errors, "eventId", data["eventId"], 256)
    kind = data["eventKind"]
    if not isinstance(kind, str) or kind not in ACP_EVENT_KINDS:
        errors.append(f"invalid eventKind: {kind!r}")
    _check_non_empty_len(errors, "sessionId", data["sessionId"], 256)
    if data["turnId"] is not None:
        _check_non_empty_len(errors, "turnId", data["turnId"], 256)
    if not is_rfc3339(data["occurredAt"]):
        errors.append("occurredAt must be a valid RFC 3339 date-time string")
    _check_non_empty_len(errors, "harnessName", data["harnessName"], 128)

    payload = data["payload"]
    if payload is not None:
        if not isinstance(payload, str) or len(payload.encode("utf-8")) > 65536:
            errors.append("payload must be null or a UTF-8 string <= 65536 bytes")
    if not isinstance(data["payloadTruncated"], bool):
        errors.append("payloadTruncated must be a boolean")
    elif payload is None and data["payloadTruncated"] is not False:
        errors.append("payloadTruncated must be false when payload is null")

    failure = data["failure"]
    if kind == "turn.failure":
        if failure is None:
            errors.append("turn.failure requires non-null failure envelope")
        else:
            for fe in validate_failure_envelope_stdlib(failure):
                errors.append(f"failure: {fe}")
    elif failure is not None:
        errors.append(f"eventKind {kind!r} requires failure to be null")

    telemetry = data["telemetry"]
    if kind in ("vendor.extension.unrecognised", "vendor.extension.malformed"):
        if not isinstance(telemetry, dict):
            errors.append(f"{kind} requires telemetry object")
        else:
            tkeys = set(telemetry.keys())
            tmissing = VENDOR_TELEMETRY_REQUIRED - tkeys
            textra = tkeys - VENDOR_TELEMETRY_REQUIRED
            if tmissing:
                errors.append(f"telemetry missing required fields: {sorted(tmissing)}")
            if textra:
                errors.append(f"telemetry has unexpected fields: {sorted(textra)}")
            if not tmissing and not textra:
                _check_non_empty_len(errors, "telemetry.vendorPrefix", telemetry["vendorPrefix"], 128)
                _check_non_empty_len(errors, "telemetry.frameType", telemetry["frameType"], 128)
                _check_non_empty_len(errors, "telemetry.reason", telemetry["reason"], 1024)
                verr = telemetry["validationError"]
                if verr is not None:
                    _check_non_empty_len(errors, "telemetry.validationError", verr, 2048)
                if kind == "vendor.extension.malformed" and verr is None:
                    errors.append("vendor.extension.malformed requires non-null telemetry.validationError")
                _check_non_empty_len(errors, "telemetry.harnessName", telemetry["harnessName"], 128)
                _check_non_empty_len(errors, "telemetry.sessionId", telemetry["sessionId"], 256)
                bsize = telemetry["byteSize"]
                if not (is_strict_int(bsize) and 0 <= bsize <= 1_073_741_824):
                    errors.append("telemetry.byteSize must be an integer in 0..=1073741824")
    elif telemetry is not None:
        if not isinstance(telemetry, dict):
            errors.append("telemetry must be null or an object")
        else:
            tkeys = set(telemetry.keys())
            tmissing = VENDOR_TELEMETRY_REQUIRED - tkeys
            textra = tkeys - VENDOR_TELEMETRY_REQUIRED
            if tmissing:
                errors.append(f"telemetry missing required fields: {sorted(tmissing)}")
            if textra:
                errors.append(f"telemetry has unexpected fields: {sorted(textra)}")
            if not tmissing and not textra:
                _check_non_empty_len(errors, "telemetry.vendorPrefix", telemetry["vendorPrefix"], 128)
                _check_non_empty_len(errors, "telemetry.frameType", telemetry["frameType"], 128)
                _check_non_empty_len(errors, "telemetry.reason", telemetry["reason"], 1024)
                verr = telemetry["validationError"]
                if verr is not None:
                    _check_non_empty_len(errors, "telemetry.validationError", verr, 2048)
                _check_non_empty_len(errors, "telemetry.harnessName", telemetry["harnessName"], 128)
                _check_non_empty_len(errors, "telemetry.sessionId", telemetry["sessionId"], 256)
                bsize = telemetry["byteSize"]
                if not (is_strict_int(bsize) and 0 <= bsize <= 1_073_741_824):
                    errors.append("telemetry.byteSize must be an integer in 0..=1073741824")

    return errors


def validate_interaction_sink_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing InteractionSinkV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["interaction sink contract must be a JSON object"]

    req = {"schemaVersion", "requestId", "kind", "routing", "delivery"}
    keys = set(data.keys())
    if req - keys:
        errors.append(f"missing required fields: {sorted(req - keys)}")
    if keys - req:
        errors.append(f"unexpected fields: {sorted(keys - req)}")
    if errors:
        return errors

    if data["schemaVersion"] != INTERACTION_SINK_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {INTERACTION_SINK_SCHEMA_VERSION!r}")
    _check_non_empty_len(errors, "requestId", data["requestId"], 256)
    if not isinstance(data["kind"], str) or data["kind"] not in INTERACTION_KINDS:
        errors.append(f"invalid kind: {data['kind']!r}")

    routing = data["routing"]
    if not isinstance(routing, dict):
        errors.append("routing must be an object")
    else:
        rreq = {"defaultSink", "failClosed", "routes"}
        rkeys = set(routing.keys())
        if rreq - rkeys:
            errors.append(f"routing missing required fields: {sorted(rreq - rkeys)}")
        if rkeys - rreq:
            errors.append(f"routing has unexpected fields: {sorted(rkeys - rreq)}")
        if rkeys == rreq:
            _check_non_empty_len(errors, "routing.defaultSink", routing["defaultSink"], 128)
            if not isinstance(routing["failClosed"], bool):
                errors.append("routing.failClosed must be a boolean")
            routes = routing["routes"]
            if not isinstance(routes, list) or len(routes) > 32:
                errors.append("routing.routes must be an array with at most 32 items")
            else:
                seen_kinds: set[str] = set()
                for idx, item in enumerate(routes):
                    if not isinstance(item, dict):
                        errors.append(f"routing.routes[{idx}] must be an object")
                        continue
                    ikeys = set(item.keys())
                    if not {"kind", "sink"}.issubset(ikeys) or not ikeys.issubset({"kind", "sink", "failClosed"}):
                        errors.append(f"routing.routes[{idx}] has invalid keys")
                        continue
                    rk = item["kind"]
                    if not isinstance(rk, str) or rk not in INTERACTION_KINDS:
                        errors.append(f"routing.routes[{idx}].kind invalid")
                    elif rk in seen_kinds:
                        errors.append(f"routing.routes contains duplicate kind {rk!r}")
                    else:
                        seen_kinds.add(rk)
                    _check_non_empty_len(errors, f"routing.routes[{idx}].sink", item["sink"], 128)
                    if "failClosed" in item and not isinstance(item["failClosed"], bool):
                        errors.append(f"routing.routes[{idx}].failClosed must be a boolean")

    delivery = data["delivery"]
    if not isinstance(delivery, dict):
        errors.append("delivery must be an object")
    else:
        dreq = {
            "askerThread",
            "ownerThread",
            "environment",
            "revision",
            "expiry",
            "attempts",
            "transportAcceptedAt",
            "handledAt",
            "targetState",
            "settledAskerPolicy",
        }
        dkeys = set(delivery.keys())
        if dreq - dkeys:
            errors.append(f"delivery missing required fields: {sorted(dreq - dkeys)}")
        if dkeys - dreq:
            errors.append(f"delivery has unexpected fields: {sorted(dkeys - dreq)}")
        if dkeys == dreq:
            _check_non_empty_len(errors, "delivery.askerThread", delivery["askerThread"], 256)
            if delivery["ownerThread"] is not None:
                _check_non_empty_len(errors, "delivery.ownerThread", delivery["ownerThread"], 256)
            _check_non_empty_len(errors, "delivery.environment", delivery["environment"], 128)
            rev = delivery["revision"]
            if not (is_strict_int(rev) and 1 <= rev <= 9007199254740991):
                errors.append("delivery.revision must be an integer >= 1")
            if delivery["expiry"] is not None and not is_rfc3339(delivery["expiry"]):
                errors.append("delivery.expiry must be null or valid RFC 3339")
            attempts = delivery["attempts"]
            if not (is_strict_int(attempts) and 0 <= attempts <= 1_000_000):
                errors.append("delivery.attempts must be an integer in 0..=1000000")
            accepted = delivery["transportAcceptedAt"]
            handled = delivery["handledAt"]
            if accepted is not None and not is_rfc3339(accepted):
                errors.append("delivery.transportAcceptedAt must be null or valid RFC 3339")
            if handled is not None and not is_rfc3339(handled):
                errors.append("delivery.handledAt must be null or valid RFC 3339")
            if accepted is not None and is_strict_int(attempts) and attempts < 1:
                errors.append("delivery.attempts must be >= 1 when transportAcceptedAt is set")
            if handled is not None and accepted is None:
                errors.append("delivery.handledAt requires non-null transportAcceptedAt")
            if (
                handled is not None
                and accepted is not None
                and is_rfc3339(handled)
                and is_rfc3339(accepted)
            ):
                t_acc = datetime.fromisoformat(accepted.replace("Z", "+00:00"))
                t_han = datetime.fromisoformat(handled.replace("Z", "+00:00"))
                if t_han < t_acc:
                    errors.append("delivery.handledAt must be >= transportAcceptedAt")
            tstate = delivery["targetState"]
            if not isinstance(tstate, str) or tstate not in TARGET_THREAD_STATES:
                errors.append(f"delivery.targetState invalid: {tstate!r}")
            policy = delivery["settledAskerPolicy"]
            if not isinstance(policy, str) or policy not in SETTLED_ASKER_POLICIES:
                errors.append(f"delivery.settledAskerPolicy invalid: {policy!r}")
            if tstate == "settled" and policy == "reassign_to_owner" and not is_non_empty_str(delivery["ownerThread"]):
                errors.append("delivery.ownerThread is required when targetState == 'settled' and settledAskerPolicy == 'reassign_to_owner'")

    return errors


def validate_vendor_extension_display_stdlib(data: object) -> list[str]:
    """Strict stdlib validator enforcing VendorExtensionDisplayV1 invariants."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["vendor extension display contract must be a JSON object"]

    req = {"schemaVersion", "vendorExtensionDisplayMode", "visibilityRules"}
    keys = set(data.keys())
    if req - keys:
        errors.append(f"missing required fields: {sorted(req - keys)}")
    if keys - req:
        errors.append(f"unexpected fields: {sorted(keys - req)}")
    if errors:
        return errors

    if data["schemaVersion"] != VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION!r}")
    mode = data["vendorExtensionDisplayMode"]
    if not isinstance(mode, str) or mode not in VENDOR_DISPLAY_MODES:
        errors.append(f"invalid vendorExtensionDisplayMode: {mode!r}")

    rules = data["visibilityRules"]
    if not isinstance(rules, dict):
        errors.append("visibilityRules must be an object")
    else:
        rreq = {
            "pending_question",
            "terminal_failure",
            "vendor_extensions_in_progress",
            "vendor_extensions_after_done",
        }
        rkeys = set(rules.keys())
        if rreq - rkeys:
            errors.append(f"visibilityRules missing required fields: {sorted(rreq - rkeys)}")
        if rkeys - rreq:
            errors.append(f"visibilityRules has unexpected fields: {sorted(rkeys - rreq)}")
        if rkeys == rreq:
            if rules["pending_question"] != "always_visible":
                errors.append("visibilityRules.pending_question must equal 'always_visible'")
            if rules["terminal_failure"] != "always_visible":
                errors.append("visibilityRules.terminal_failure must equal 'always_visible'")
            in_prog = rules["vendor_extensions_in_progress"]
            after_done = rules["vendor_extensions_after_done"]
            if not isinstance(in_prog, str) or in_prog not in EXTENSION_VISIBILITY_STATES:
                errors.append(f"invalid vendor_extensions_in_progress: {in_prog!r}")
            if not isinstance(after_done, str) or after_done not in EXTENSION_VISIBILITY_STATES:
                errors.append(f"invalid vendor_extensions_after_done: {after_done!r}")
            if mode == "hidden":
                if in_prog != "hidden" or after_done != "hidden":
                    errors.append("hidden mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'hidden'")
            elif mode == "collapsed_after_done":
                if after_done != "collapsed":
                    errors.append("collapsed_after_done mode requires vendor_extensions_after_done to be 'collapsed'")
            elif mode == "expanded":
                if in_prog != "expanded" or after_done != "expanded":
                    errors.append("expanded mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'expanded'")

    return errors


def check_hygiene() -> list[str]:
    """Scan tracked repo text files for generic personal paths, internal links, or AI attribution."""
    errors: list[str] = []
    self_path = Path(__file__).resolve()
    for path in iter_repo_files():
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if ".git" in rel.parts or ".claude" in rel.parts:
            continue
        if path.resolve() == self_path:
            continue
        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            for pattern in GENERIC_HYGIENE_PATTERNS:
                if pattern.search(line):
                    errors.append(f"hygiene violation in {rel}:{line_no}: matched {pattern.pattern!r}")
    return errors


def run_fixture_suite(
    label: str,
    valid_dir: Path,
    invalid_dir: Path,
    stdlib_fn,
    js_validator,
    min_invalid: int,
    failures: list[str],
) -> tuple[int, int]:
    valid_files = sorted(valid_dir.glob("*.json"))
    invalid_files = sorted(invalid_dir.glob("*.json"))
    if not valid_files:
        failures.append(f"{label}: no valid fixtures found in {valid_dir.relative_to(ROOT)}")
    if len(invalid_files) < min_invalid:
        failures.append(
            f"{label}: expected at least {min_invalid} invalid fixtures, found {len(invalid_files)}"
        )

    for path in valid_files:
        case_failures: list[str] = []
        try:
            payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            case_failures.append(f"VALID {label} failed JSON parse ({path.name}): {exc}")
        else:
            stdlib_errors = stdlib_fn(payload)
            if stdlib_errors:
                case_failures.append(f"VALID {label} failed stdlib check ({path.name}): {stdlib_errors}")
            if js_validator is not None:
                js_errors = [e.message for e in js_validator.iter_errors(payload)]
                if js_errors:
                    case_failures.append(f"VALID {label} failed jsonschema ({path.name}): {js_errors}")
        if case_failures:
            failures.extend(case_failures)
            print(f"  [{label}:valid]   {path.name}: FAILED")
        else:
            print(f"  [{label}:valid]   {path.name}: OK")

    for path in invalid_files:
        case_failures = []
        try:
            payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            print(f"  [{label}:invalid] {path.name}: rejected as expected ({exc})")
            continue
        stdlib_errors = stdlib_fn(payload)
        if not stdlib_errors:
            case_failures.append(f"INVALID {label} passed stdlib check ({path.name})")
        if js_validator is not None:
            js_errors = [e.message for e in js_validator.iter_errors(payload)]
            if not js_errors:
                case_failures.append(f"INVALID {label} passed jsonschema ({path.name})")
        if case_failures:
            failures.extend(case_failures)
            print(f"  [{label}:invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [{label}:invalid] {path.name}: rejected as expected")

    return len(valid_files), len(invalid_files)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Agent Foundry schemas and fixtures.")
    parser.add_argument(
        "--require-jsonschema",
        action="store_true",
        help="Fail if the jsonschema package cannot be imported (recommended in CI).",
    )
    args = parser.parse_args()

    failures: list[str] = []

    if not SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {SCHEMA_PATH}")
        return 1
    if not STOP_HOOK_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {STOP_HOOK_SCHEMA_PATH}")
        return 1
    if not COMPAT_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {COMPAT_SCHEMA_PATH}")
        return 1
    if not COMPAT_MANIFEST_PATH.is_file():
        print(f"ERROR: manifest not found: {COMPAT_MANIFEST_PATH}")
        return 1
    if not AGENT_DOTS_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {AGENT_DOTS_SCHEMA_PATH}")
        return 1
    if not SESSION_LAUNCH_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {SESSION_LAUNCH_SCHEMA_PATH}")
        return 1
    if not ENCRYPTED_SYNC_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {ENCRYPTED_SYNC_SCHEMA_PATH}")
        return 1
    if not APPROVAL_CONTRACT_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {APPROVAL_CONTRACT_SCHEMA_PATH}")
        return 1
    if not ARTIFACT_MANIFEST_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {ARTIFACT_MANIFEST_SCHEMA_PATH}")
        return 1
    if not ARTIFACT_REFERENCE_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {ARTIFACT_REFERENCE_SCHEMA_PATH}")
        return 1
    if not ENTITY_PROFILE_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {ENTITY_PROFILE_SCHEMA_PATH}")
        return 1
    if not CONNECTED_ACCOUNT_SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {CONNECTED_ACCOUNT_SCHEMA_PATH}")
        return 1

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    if schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"schema $schema must be {DRAFT_2020_12}")
    defs = schema.get("$defs", {})
    for required_def in ("DeliveryState", "MessageDeliveryEnvelopeV1", "DeliveryTransitionEventV1"):
        if required_def not in defs:
            failures.append(f"schema missing $defs.{required_def}")

    stop_schema = json.loads(STOP_HOOK_SCHEMA_PATH.read_text(encoding="utf-8"))
    if stop_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"stop-hook schema $schema must be {DRAFT_2020_12}")
    stop_defs = stop_schema.get("$defs", {})
    for required_def in ("RuntimeKind", "ToolCallSummaryV1", "StopHookRequestV1", "StopHookDecisionV1"):
        if required_def not in stop_defs:
            failures.append(f"stop-hook schema missing $defs.{required_def}")

    compat_schema = json.loads(COMPAT_SCHEMA_PATH.read_text(encoding="utf-8"))
    if compat_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"compatibility schema $schema must be {DRAFT_2020_12}")
    compat_defs = compat_schema.get("$defs", {})
    for required_def in ("ContractEntryV1", "PeerEntryV1", "CompatibilityManifestV1"):
        if required_def not in compat_defs:
            failures.append(f"compatibility schema missing $defs.{required_def}")

    agent_dots_schema = json.loads(AGENT_DOTS_SCHEMA_PATH.read_text(encoding="utf-8"))
    if agent_dots_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"agent-dots schema $schema must be {DRAFT_2020_12}")
    agent_dots_defs = agent_dots_schema.get("$defs", {})
    for required_def in ("RawNode", "TrustZone", "Priority", "RawMeta", "Tombstone"):
        if required_def not in agent_dots_defs:
            failures.append(f"agent-dots schema missing $defs.{required_def}")

    session_launch_schema = json.loads(SESSION_LAUNCH_SCHEMA_PATH.read_text(encoding="utf-8"))
    if session_launch_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"session-launch schema $schema must be {DRAFT_2020_12}")
    session_defs = session_launch_schema.get("$defs", {})
    for required_def in (
        "SessionLifecycleState",
        "RuntimeBackendKind",
        "SessionLaunchSpecV1",
        "SessionStatusV1",
    ):
        if required_def not in session_defs:
            failures.append(f"session-launch schema missing $defs.{required_def}")

    encrypted_sync_schema = json.loads(ENCRYPTED_SYNC_SCHEMA_PATH.read_text(encoding="utf-8"))
    if encrypted_sync_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"encrypted-sync schema $schema must be {DRAFT_2020_12}")
    es_defs = encrypted_sync_schema.get("$defs", {})
    for required_def in ("ConflictPolicy", "PayloadEncoding", "EncryptedEnvelopeV1"):
        if required_def not in es_defs:
            failures.append(f"encrypted-sync schema missing $defs.{required_def}")

    approval_contract_schema = json.loads(APPROVAL_CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    if approval_contract_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"approval-contract schema $schema must be {DRAFT_2020_12}")
    ac_defs = approval_contract_schema.get("$defs", {})
    for required_def in (
        "ApprovalActionKind",
        "ApprovalGrantScope",
        "ApprovalSubject",
        "ApprovalControl",
        "StructuredApprovalRequest",
        "StructuredApprovalDecision",
    ):
        if required_def not in ac_defs:
            failures.append(f"approval-contract schema missing $defs.{required_def}")

    artifact_manifest_schema = json.loads(ARTIFACT_MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
    if artifact_manifest_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"artifact-manifest schema $schema must be {DRAFT_2020_12}")
    am_defs = artifact_manifest_schema.get("$defs", {})
    for required_def in (
        "ArtifactManifestV1",
        "ArtifactAssetV1",
        "ArtifactCspV1",
        "HostCapabilitiesV1",
        "HostCapabilityEntryV1",
    ):
        if required_def not in am_defs:
            failures.append(f"artifact-manifest schema missing $defs.{required_def}")

    artifact_reference_schema = json.loads(ARTIFACT_REFERENCE_SCHEMA_PATH.read_text(encoding="utf-8"))
    if artifact_reference_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"artifact-reference schema $schema must be {DRAFT_2020_12}")
    ar_defs = artifact_reference_schema.get("$defs", {})
    for required_def in ("ArtifactReferenceV1", "BundleDigest", "SandboxProfile"):
        if required_def not in ar_defs:
            failures.append(f"artifact-reference schema missing $defs.{required_def}")

    entity_profile_schema = json.loads(ENTITY_PROFILE_SCHEMA_PATH.read_text(encoding="utf-8"))
    if entity_profile_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"entity-profile schema $schema must be {DRAFT_2020_12}")
    ep_defs = entity_profile_schema.get("$defs", {})
    for required_def in (
        "EntityProfileV1",
        "EntityKind",
        "ClassifiedFieldV1",
        "PublicFieldV1",
        "GatedPiiFieldV1",
        "SecretRefFieldV1",
    ):
        if required_def not in ep_defs:
            failures.append(f"entity-profile schema missing $defs.{required_def}")

    connected_account_schema = json.loads(CONNECTED_ACCOUNT_SCHEMA_PATH.read_text(encoding="utf-8"))
    if connected_account_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"connected-account schema $schema must be {DRAFT_2020_12}")
    ca_defs = connected_account_schema.get("$defs", {})
    for required_def in (
        "ConnectedAccountV1",
        "AuthScheme",
        "CustodyMode",
        "RotationState",
        "FederationMetadataV1",
        "ApprovalPolicyRefV1",
        "EncryptionMetadataV1",
        "ConnectedAccountMetadataV1",
    ):
        if required_def not in ca_defs:
            failures.append(f"connected-account schema missing $defs.{required_def}")

    app_identity_schema = json.loads(APP_IDENTITY_SCHEMA_PATH.read_text(encoding="utf-8"))
    if app_identity_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"app-identity schema $schema must be {DRAFT_2020_12}")
    ai_defs = app_identity_schema.get("$defs", {})
    for required_def in (
        "AppIdentityV1",
        "DistributionTargetV1",
        "AppIdentityId",
        "ApprovalRef",
        "SharedCertRef",
        "Vendor",
        "Platform",
        "PermissionTemplate",
        "CustodyMode",
        "Status",
    ):
        if required_def not in ai_defs:
            failures.append(f"app-identity schema missing $defs.{required_def}")

    project_secret_namespace_schema = json.loads(
        PROJECT_SECRET_NAMESPACE_SCHEMA_PATH.read_text(encoding="utf-8")
    )
    if project_secret_namespace_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"project-secret-namespace schema $schema must be {DRAFT_2020_12}")
    psn_defs = project_secret_namespace_schema.get("$defs", {})
    for required_def in (
        "ProjectSecretNamespaceV1",
        "AllowedPrincipalsV1",
        "AccessPolicy",
        "SecretNamespace",
        "SharedReadOnlyRef",
    ):
        if required_def not in psn_defs:
            failures.append(f"project-secret-namespace schema missing $defs.{required_def}")

    failure_envelope_schema = json.loads(FAILURE_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    if failure_envelope_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"failure-envelope schema $schema must be {DRAFT_2020_12}")
    fe_defs = failure_envelope_schema.get("$defs", {})
    for required_def in ("FailureEnvelopeV1", "FailureOrigin", "FailureStage", "FailureCategory"):
        if required_def not in fe_defs:
            failures.append(f"failure-envelope schema missing $defs.{required_def}")

    acp_normalised_event_schema = json.loads(
        ACP_NORMALISED_EVENT_SCHEMA_PATH.read_text(encoding="utf-8")
    )
    if acp_normalised_event_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"acp-normalised-event schema $schema must be {DRAFT_2020_12}")
    ane_defs = acp_normalised_event_schema.get("$defs", {})
    for required_def in (
        "AcpNormalisedEventV1",
        "AcpEventKind",
        "FailureEnvelopeV1",
        "VendorTelemetryV1",
    ):
        if required_def not in ane_defs:
            failures.append(f"acp-normalised-event schema missing $defs.{required_def}")

    interaction_sink_schema = json.loads(INTERACTION_SINK_SCHEMA_PATH.read_text(encoding="utf-8"))
    if interaction_sink_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"interaction-sink schema $schema must be {DRAFT_2020_12}")
    is_defs = interaction_sink_schema.get("$defs", {})
    for required_def in (
        "InteractionSinkV1",
        "InteractionKind",
        "TargetThreadState",
        "SettledAskerPolicy",
        "InteractionRoutingConfigV1",
        "InteractionDeliveryRecordV1",
    ):
        if required_def not in is_defs:
            failures.append(f"interaction-sink schema missing $defs.{required_def}")

    vendor_extension_display_schema = json.loads(
        VENDOR_EXTENSION_DISPLAY_SCHEMA_PATH.read_text(encoding="utf-8")
    )
    if vendor_extension_display_schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"vendor-extension-display schema $schema must be {DRAFT_2020_12}")
    ved_defs = vendor_extension_display_schema.get("$defs", {})
    for required_def in (
        "VendorExtensionDisplayV1",
        "VendorExtensionDisplayMode",
        "ExtensionVisibilityState",
        "VisibilityRulesV1",
    ):
        if required_def not in ved_defs:
            failures.append(f"vendor-extension-display schema missing $defs.{required_def}")

    envelope_validator = None
    event_validator = None
    stop_req_validator = None
    stop_dec_validator = None
    compat_validator = None
    agent_dots_validator = None
    session_launch_validator = None
    session_status_validator = None
    encrypted_sync_validator = None
    approval_contract_validator = None
    artifact_manifest_validator = None
    artifact_reference_validator = None
    entity_profile_validator = None
    connected_account_validator = None
    app_identity_validator = None
    project_secret_namespace_validator = None
    failure_envelope_validator = None
    acp_normalised_event_validator = None
    interaction_sink_validator = None
    vendor_extension_display_validator = None
    try:
        from jsonschema import Draft202012Validator, FormatChecker

        Draft202012Validator.check_schema(schema)
        Draft202012Validator.check_schema(stop_schema)
        Draft202012Validator.check_schema(compat_schema)
        Draft202012Validator.check_schema(agent_dots_schema)
        Draft202012Validator.check_schema(session_launch_schema)
        Draft202012Validator.check_schema(encrypted_sync_schema)
        Draft202012Validator.check_schema(approval_contract_schema)
        Draft202012Validator.check_schema(artifact_manifest_schema)
        Draft202012Validator.check_schema(artifact_reference_schema)
        Draft202012Validator.check_schema(entity_profile_schema)
        Draft202012Validator.check_schema(connected_account_schema)
        Draft202012Validator.check_schema(app_identity_schema)
        Draft202012Validator.check_schema(project_secret_namespace_schema)
        Draft202012Validator.check_schema(failure_envelope_schema)
        Draft202012Validator.check_schema(acp_normalised_event_schema)
        Draft202012Validator.check_schema(interaction_sink_schema)
        Draft202012Validator.check_schema(vendor_extension_display_schema)
        format_checker = FormatChecker()
        envelope_validator = Draft202012Validator(schema, format_checker=format_checker)
        event_schema = {
            "$schema": DRAFT_2020_12,
            "$ref": "#/$defs/DeliveryTransitionEventV1",
            "$defs": defs,
        }
        Draft202012Validator.check_schema(event_schema)
        event_validator = Draft202012Validator(event_schema, format_checker=format_checker)

        stop_req_validator = Draft202012Validator(stop_schema, format_checker=format_checker)
        stop_dec_schema = {
            "$schema": DRAFT_2020_12,
            "$ref": "#/$defs/StopHookDecisionV1",
            "$defs": stop_defs,
        }
        Draft202012Validator.check_schema(stop_dec_schema)
        stop_dec_validator = Draft202012Validator(stop_dec_schema, format_checker=format_checker)

        compat_validator = Draft202012Validator(compat_schema, format_checker=format_checker)
        agent_dots_validator = Draft202012Validator(agent_dots_schema, format_checker=format_checker)
        session_launch_validator = Draft202012Validator(
            session_launch_schema, format_checker=format_checker
        )
        session_status_schema = {
            "$schema": DRAFT_2020_12,
            "$ref": "#/$defs/SessionStatusV1",
            "$defs": session_defs,
        }
        Draft202012Validator.check_schema(session_status_schema)
        session_status_validator = Draft202012Validator(
            session_status_schema, format_checker=format_checker
        )
        encrypted_sync_validator = Draft202012Validator(
            encrypted_sync_schema, format_checker=format_checker
        )
        approval_contract_validator = Draft202012Validator(
            approval_contract_schema, format_checker=format_checker
        )
        artifact_manifest_validator = Draft202012Validator(
            artifact_manifest_schema, format_checker=format_checker
        )
        artifact_reference_validator = Draft202012Validator(
            artifact_reference_schema, format_checker=format_checker
        )
        entity_profile_validator = Draft202012Validator(
            entity_profile_schema, format_checker=format_checker
        )
        connected_account_validator = Draft202012Validator(
            connected_account_schema, format_checker=format_checker
        )
        app_identity_validator = Draft202012Validator(
            app_identity_schema, format_checker=format_checker
        )
        project_secret_namespace_validator = Draft202012Validator(
            project_secret_namespace_schema, format_checker=format_checker
        )
        failure_envelope_validator = Draft202012Validator(
            failure_envelope_schema, format_checker=format_checker
        )
        acp_normalised_event_validator = Draft202012Validator(
            acp_normalised_event_schema, format_checker=format_checker
        )
        interaction_sink_validator = Draft202012Validator(
            interaction_sink_schema, format_checker=format_checker
        )
        vendor_extension_display_validator = Draft202012Validator(
            vendor_extension_display_schema, format_checker=format_checker
        )

        js_version = importlib.metadata.version("jsonschema")
        print(f"jsonschema {js_version} Draft 2020-12 check: OK")
    except ImportError as exc:
        if args.require_jsonschema:
            print(f"ERROR: --require-jsonschema set, but jsonschema import failed: {exc}")
            return 1
        print("jsonschema not installed; running built-in stdlib validator")

    env_valid, env_invalid = run_fixture_suite(
        label="envelope",
        valid_dir=VALID_DIR,
        invalid_dir=INVALID_DIR,
        stdlib_fn=validate_envelope_stdlib,
        js_validator=envelope_validator,
        min_invalid=5,
        failures=failures,
    )
    evt_valid, evt_invalid = run_fixture_suite(
        label="event",
        valid_dir=EVENTS_VALID_DIR,
        invalid_dir=EVENTS_INVALID_DIR,
        stdlib_fn=validate_event_stdlib,
        js_validator=event_validator,
        min_invalid=3,
        failures=failures,
    )
    stop_req_valid, stop_req_invalid = run_fixture_suite(
        label="stop-request",
        valid_dir=STOP_REQ_VALID_DIR,
        invalid_dir=STOP_REQ_INVALID_DIR,
        stdlib_fn=validate_stop_hook_request_stdlib,
        js_validator=stop_req_validator,
        min_invalid=5,
        failures=failures,
    )
    stop_dec_valid, stop_dec_invalid = run_fixture_suite(
        label="stop-decision",
        valid_dir=STOP_DEC_VALID_DIR,
        invalid_dir=STOP_DEC_INVALID_DIR,
        stdlib_fn=validate_stop_hook_decision_stdlib,
        js_validator=stop_dec_validator,
        min_invalid=4,
        failures=failures,
    )
    ad_valid, ad_invalid = run_fixture_suite(
        label="agent-dots",
        valid_dir=AGENT_DOTS_VALID_DIR,
        invalid_dir=AGENT_DOTS_INVALID_DIR,
        stdlib_fn=validate_agent_dots_stdlib,
        js_validator=agent_dots_validator,
        min_invalid=5,
        failures=failures,
    )
    sl_valid, sl_invalid = run_fixture_suite(
        label="session-launch",
        valid_dir=SESSION_LAUNCH_VALID_DIR,
        invalid_dir=SESSION_LAUNCH_INVALID_DIR,
        stdlib_fn=validate_session_launch_stdlib,
        js_validator=session_launch_validator,
        min_invalid=6,
        failures=failures,
    )
    ss_valid, ss_invalid = run_fixture_suite(
        label="session-status",
        valid_dir=SESSION_STATUS_VALID_DIR,
        invalid_dir=SESSION_STATUS_INVALID_DIR,
        stdlib_fn=validate_session_status_stdlib,
        js_validator=session_status_validator,
        min_invalid=4,
        failures=failures,
    )
    es_valid, es_invalid = run_fixture_suite(
        label="encrypted-sync",
        valid_dir=ENCRYPTED_SYNC_VALID_DIR,
        invalid_dir=ENCRYPTED_SYNC_INVALID_DIR,
        stdlib_fn=validate_encrypted_sync_stdlib,
        js_validator=encrypted_sync_validator,
        min_invalid=7,
        failures=failures,
    )
    ac_valid, ac_invalid = run_fixture_suite(
        label="approval-contract",
        valid_dir=APPROVAL_CONTRACT_VALID_DIR,
        invalid_dir=APPROVAL_CONTRACT_INVALID_DIR,
        stdlib_fn=validate_approval_contract_stdlib,
        js_validator=approval_contract_validator,
        min_invalid=6,
        failures=failures,
    )
    am_valid, am_invalid = run_fixture_suite(
        label="artifact-manifest",
        valid_dir=ARTIFACT_MANIFEST_VALID_DIR,
        invalid_dir=ARTIFACT_MANIFEST_INVALID_DIR,
        stdlib_fn=validate_artifact_manifest_stdlib,
        js_validator=artifact_manifest_validator,
        min_invalid=6,
        failures=failures,
    )
    ar_valid, ar_invalid = run_fixture_suite(
        label="artifact-reference",
        valid_dir=ARTIFACT_REFERENCE_VALID_DIR,
        invalid_dir=ARTIFACT_REFERENCE_INVALID_DIR,
        stdlib_fn=validate_artifact_reference_stdlib,
        js_validator=artifact_reference_validator,
        min_invalid=4,
        failures=failures,
    )
    ep_valid, ep_invalid = run_fixture_suite(
        label="entity-profile",
        valid_dir=ENTITY_PROFILE_VALID_DIR,
        invalid_dir=ENTITY_PROFILE_INVALID_DIR,
        stdlib_fn=validate_entity_profile_stdlib,
        js_validator=entity_profile_validator,
        min_invalid=8,
        failures=failures,
    )
    ca_valid, ca_invalid = run_fixture_suite(
        label="connected-account",
        valid_dir=CONNECTED_ACCOUNT_VALID_DIR,
        invalid_dir=CONNECTED_ACCOUNT_INVALID_DIR,
        stdlib_fn=validate_connected_account_stdlib,
        js_validator=connected_account_validator,
        min_invalid=8,
        failures=failures,
    )

    ca_crossfield_files = sorted(CONNECTED_ACCOUNT_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not ca_crossfield_files:
        failures.append("connected-account-crossfield: no fixtures found")
    for path in ca_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_connected_account_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID connected-account-crossfield passed stdlib check ({path.name})")
            print(f"  [connected-account:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [connected-account:crossfield-invalid] {path.name}: rejected as expected")

    ai_valid, ai_invalid = run_fixture_suite(
        label="app-identity",
        valid_dir=APP_IDENTITY_VALID_DIR,
        invalid_dir=APP_IDENTITY_INVALID_DIR,
        stdlib_fn=validate_app_identity_stdlib,
        js_validator=app_identity_validator,
        min_invalid=8,
        failures=failures,
    )
    ai_crossfield_files = sorted(APP_IDENTITY_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not ai_crossfield_files:
        failures.append("app-identity-crossfield: no fixtures found")
    for path in ai_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_app_identity_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID app-identity-crossfield passed stdlib check ({path.name})")
            print(f"  [app-identity:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [app-identity:crossfield-invalid] {path.name}: rejected as expected")

    psn_valid, psn_invalid = run_fixture_suite(
        label="project-secret-namespace",
        valid_dir=PROJECT_SECRET_NAMESPACE_VALID_DIR,
        invalid_dir=PROJECT_SECRET_NAMESPACE_INVALID_DIR,
        stdlib_fn=validate_project_secret_namespace_stdlib,
        js_validator=project_secret_namespace_validator,
        min_invalid=6,
        failures=failures,
    )
    psn_crossfield_files = sorted(PROJECT_SECRET_NAMESPACE_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not psn_crossfield_files:
        failures.append("project-secret-namespace-crossfield: no fixtures found")
    for path in psn_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_project_secret_namespace_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID project-secret-namespace-crossfield passed stdlib check ({path.name})")
            print(f"  [project-secret-namespace:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [project-secret-namespace:crossfield-invalid] {path.name}: rejected as expected")

    fe_valid, fe_invalid = run_fixture_suite(
        label="failure-envelope",
        valid_dir=FAILURE_ENVELOPE_VALID_DIR,
        invalid_dir=FAILURE_ENVELOPE_INVALID_DIR,
        stdlib_fn=validate_failure_envelope_stdlib,
        js_validator=failure_envelope_validator,
        min_invalid=4,
        failures=failures,
    )
    fe_crossfield_files = sorted(FAILURE_ENVELOPE_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not fe_crossfield_files:
        failures.append("failure-envelope-crossfield: no fixtures found")
    for path in fe_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_failure_envelope_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID failure-envelope-crossfield passed stdlib check ({path.name})")
            print(f"  [failure-envelope:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [failure-envelope:crossfield-invalid] {path.name}: rejected as expected")

    ane_valid, ane_invalid = run_fixture_suite(
        label="acp-normalised-event",
        valid_dir=ACP_NORMALISED_EVENT_VALID_DIR,
        invalid_dir=ACP_NORMALISED_EVENT_INVALID_DIR,
        stdlib_fn=validate_acp_normalised_event_stdlib,
        js_validator=acp_normalised_event_validator,
        min_invalid=4,
        failures=failures,
    )
    ane_crossfield_files = sorted(ACP_NORMALISED_EVENT_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not ane_crossfield_files:
        failures.append("acp-normalised-event-crossfield: no fixtures found")
    for path in ane_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_acp_normalised_event_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID acp-normalised-event-crossfield passed stdlib check ({path.name})")
            print(f"  [acp-normalised-event:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [acp-normalised-event:crossfield-invalid] {path.name}: rejected as expected")

    is_valid, is_invalid = run_fixture_suite(
        label="interaction-sink",
        valid_dir=INTERACTION_SINK_VALID_DIR,
        invalid_dir=INTERACTION_SINK_INVALID_DIR,
        stdlib_fn=validate_interaction_sink_stdlib,
        js_validator=interaction_sink_validator,
        min_invalid=4,
        failures=failures,
    )
    is_crossfield_files = sorted(INTERACTION_SINK_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not is_crossfield_files:
        failures.append("interaction-sink-crossfield: no fixtures found")
    for path in is_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_interaction_sink_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID interaction-sink-crossfield passed stdlib check ({path.name})")
            print(f"  [interaction-sink:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [interaction-sink:crossfield-invalid] {path.name}: rejected as expected")

    ved_valid, ved_invalid = run_fixture_suite(
        label="vendor-extension-display",
        valid_dir=VENDOR_EXTENSION_DISPLAY_VALID_DIR,
        invalid_dir=VENDOR_EXTENSION_DISPLAY_INVALID_DIR,
        stdlib_fn=validate_vendor_extension_display_stdlib,
        js_validator=vendor_extension_display_validator,
        min_invalid=4,
        failures=failures,
    )
    ved_crossfield_files = sorted(VENDOR_EXTENSION_DISPLAY_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not ved_crossfield_files:
        failures.append("vendor-extension-display-crossfield: no fixtures found")
    for path in ved_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_vendor_extension_display_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID vendor-extension-display-crossfield passed stdlib check ({path.name})")
            print(f"  [vendor-extension-display:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [vendor-extension-display:crossfield-invalid] {path.name}: rejected as expected")

    am_crossfield_files = sorted(ARTIFACT_MANIFEST_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not am_crossfield_files:
        failures.append("artifact-manifest-crossfield: no fixtures found")
    for path in am_crossfield_files:
        payload = load_json_no_duplicates(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_artifact_manifest_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID artifact-manifest-crossfield passed stdlib check ({path.name})")
            print(f"  [artifact-manifest:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [artifact-manifest:crossfield-invalid] {path.name}: rejected as expected")

    sl_crossfield_files = sorted(SESSION_LAUNCH_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not sl_crossfield_files:
        failures.append("session-launch-crossfield: no fixtures found")
    for path in sl_crossfield_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_session_launch_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID session-launch-crossfield passed stdlib check ({path.name})")
            print(f"  [session-launch:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [session-launch:crossfield-invalid] {path.name}: rejected as expected")

    crossfield_files = sorted(STOP_REQ_CROSSFIELD_INVALID_DIR.glob("*.json"))
    if not crossfield_files:
        failures.append("stop-request-crossfield: no fixtures found")
    for path in crossfield_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_stop_hook_request_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID stop-request-crossfield passed stdlib check ({path.name})")
            print(f"  [stop-request:crossfield-invalid] {path.name}: FAILED (unexpectedly accepted)")
        else:
            print(f"  [stop-request:crossfield-invalid] {path.name}: rejected as expected")

    compat_payload = json.loads(COMPAT_MANIFEST_PATH.read_text(encoding="utf-8"))
    compat_case_failures: list[str] = []
    compat_stdlib_errors = validate_compatibility_stdlib(compat_payload)
    if compat_stdlib_errors:
        compat_case_failures.append(
            f"compatibility.json failed stdlib check: {compat_stdlib_errors}"
        )
    if compat_validator is not None:
        compat_js_errors = [e.message for e in compat_validator.iter_errors(compat_payload)]
        if compat_js_errors:
            compat_case_failures.append(
                f"compatibility.json failed jsonschema check: {compat_js_errors}"
            )
    if compat_case_failures:
        failures.extend(compat_case_failures)
        print("  [compatibility]   compatibility.json: FAILED")
    else:
        print("  [compatibility]   compatibility.json: OK")

    hygiene_errors = check_hygiene()
    if hygiene_errors:
        failures.extend(hygiene_errors)
    else:
        print("public-repo hygiene check: OK")

    if failures:
        print("\nVALIDATION FAILED:")
        for err in failures:
            print(f"  - {err}")
        return 1

    print(
        f"\nAll checks passed ({env_valid} valid / {env_invalid} invalid envelopes, "
        f"{evt_valid} valid / {evt_invalid} invalid events, "
        f"{stop_req_valid} valid / {stop_req_invalid} invalid stop requests, "
        f"{stop_dec_valid} valid / {stop_dec_invalid} invalid stop decisions, "
        f"{ad_valid} valid / {ad_invalid} invalid agent-dots manifests, "
        f"{sl_valid} valid / {sl_invalid} invalid session-launch specs, "
        f"{ss_valid} valid / {ss_invalid} invalid session statuses, "
        f"{es_valid} valid / {es_invalid} invalid encrypted sync envelopes, "
        f"{ac_valid} valid / {ac_invalid} invalid approval contracts, "
        f"{am_valid} valid / {am_invalid} invalid artifact manifests, "
        f"{ar_valid} valid / {ar_invalid} invalid artifact references, "
        f"{ep_valid} valid / {ep_invalid} invalid entity profiles, "
        f"{ca_valid} valid / {ca_invalid} invalid connected accounts, "
        f"{ai_valid} valid / {ai_invalid} invalid app identities, "
        f"{psn_valid} valid / {psn_invalid} invalid project secret namespaces, "
        f"{fe_valid} valid / {fe_invalid} invalid failure envelopes, "
        f"{ane_valid} valid / {ane_invalid} invalid acp normalised events, "
        f"{is_valid} valid / {is_invalid} invalid interaction sinks, "
        f"{ved_valid} valid / {ved_invalid} invalid vendor extension displays, "
        f"compatibility.json OK)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Validate Agent Foundry JSON Schemas, fixtures, and public-repo hygiene."""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "message-delivery-v1.schema.json"
FIXTURES_DIR = ROOT / "schemas" / "fixtures" / "message-delivery-v1"
VALID_DIR = FIXTURES_DIR / "valid"
INVALID_DIR = FIXTURES_DIR / "invalid"

SCHEMA_VERSION = "agent-foundry.message-delivery.v1"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
UINT64_MAX = (1 << 64) - 1

REQUIRED_FIELDS = frozenset(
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
DELIVERY_STATES = frozenset({"sending", "queued", "steering", "committed", "failed"})

RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)

FORBIDDEN_PATTERNS = [
    re.compile(r"\bdynacom\b", re.IGNORECASE),
    re.compile(r"\bhq0\b", re.IGNORECASE),
    re.compile(r"\bhq1\b", re.IGNORECASE),
    re.compile(r"\beu2\b", re.IGNORECASE),
    re.compile(r"\beu3\b", re.IGNORECASE),
    re.compile(r"\beu4\b", re.IGNORECASE),
    re.compile(r"/home/thomas", re.IGNORECASE),
    re.compile(r"momento\.dynacom\.dev", re.IGNORECASE),
    re.compile(r"artifacts\.dynacom\.dev", re.IGNORECASE),
]

TEXT_EXTENSIONS = {".md", ".json", ".yml", ".yaml", ".py", ".txt", ".svg"}


def is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and len(value) >= 1


def is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_rfc3339(value: object) -> bool:
    if not isinstance(value, str) or not RFC3339_RE.match(value):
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
    missing = REQUIRED_FIELDS - keys
    extra = keys - REQUIRED_FIELDS
    if missing:
        errors.append(f"missing required fields: {sorted(missing)}")
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    if errors:
        return errors

    if data["schemaVersion"] != SCHEMA_VERSION:
        errors.append(f"schemaVersion must equal {SCHEMA_VERSION!r}")

    if not is_non_empty_str(data["clientMessageId"]):
        errors.append("clientMessageId must be a non-empty string")

    if not is_rfc3339(data["updatedAt"]):
        errors.append("updatedAt must be a valid RFC 3339 date-time string")

    state = data["deliveryState"]
    if state not in DELIVERY_STATES:
        errors.append(f"unknown deliveryState: {state!r}")
        return errors

    msg_id = data["messageId"]
    bound_run_id = data["boundRunId"]
    seq_ord = data["sequenceOrdinal"]
    queue_pos = data["queuePosition"]
    failure_reason = data["failureReason"]

    if msg_id is not None and not is_non_empty_str(msg_id):
        errors.append("messageId must be null or a non-empty string")
    if bound_run_id is not None and not is_non_empty_str(bound_run_id):
        errors.append("boundRunId must be null or a non-empty string")
    if seq_ord is not None and not (is_strict_int(seq_ord) and 0 <= seq_ord <= UINT64_MAX):
        errors.append("sequenceOrdinal must be null or a uint64 integer")
    if queue_pos is not None and not (is_strict_int(queue_pos) and queue_pos >= 1):
        errors.append("queuePosition must be null or an integer >= 1")
    if failure_reason is not None and not is_non_empty_str(failure_reason):
        errors.append("failureReason must be null or a non-empty string")

    if state == "sending":
        for field in ("messageId", "boundRunId", "sequenceOrdinal", "queuePosition", "failureReason"):
            if data[field] is not None:
                errors.append(f"sending requires {field} to be null")
    elif state == "queued":
        if not is_non_empty_str(msg_id):
            errors.append("queued requires non-empty messageId")
        if bound_run_id is not None:
            errors.append("queued requires boundRunId to be null")
        if seq_ord is not None:
            errors.append("queued requires sequenceOrdinal to be null")
        if not (is_strict_int(queue_pos) and queue_pos >= 1):
            errors.append("queued requires queuePosition >= 1")
        if failure_reason is not None:
            errors.append("queued requires failureReason to be null")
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

    return errors


def check_hygiene() -> list[str]:
    """Scan repo text files for private hosts or internal links."""
    errors: list[str] = []
    self_path = Path(__file__).resolve()
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if ".git" in path.parts:
            continue
        if path.resolve() == self_path:
            continue
        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for pattern in FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    rel = path.relative_to(ROOT)
                    errors.append(f"hygiene violation in {rel}:{line_no}: matched {pattern.pattern!r}")
    return errors


def main() -> int:
    failures: list[str] = []

    if not SCHEMA_PATH.is_file():
        print(f"ERROR: schema not found: {SCHEMA_PATH}")
        return 1

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    if schema.get("$schema") != DRAFT_2020_12:
        failures.append(f"schema $schema must be {DRAFT_2020_12}")
    defs = schema.get("$defs", {})
    for required_def in ("DeliveryState", "MessageDeliveryEnvelopeV1", "DeliveryTransitionEventV1"):
        if required_def not in defs:
            failures.append(f"schema missing $defs.{required_def}")

    try:
        import jsonschema
        from jsonschema import Draft202012Validator, FormatChecker

        Draft202012Validator.check_schema(schema)
        format_checker = FormatChecker()
        validator = Draft202012Validator(schema, format_checker=format_checker)
        print(f"jsonschema {jsonschema.__version__} Draft 2020-12 check: OK")
    except ImportError:
        validator = None
        print("jsonschema not installed; running built-in stdlib validator")

    valid_files = sorted(VALID_DIR.glob("*.json"))
    invalid_files = sorted(INVALID_DIR.glob("*.json"))
    if not valid_files:
        failures.append("no valid fixtures found")
    if len(invalid_files) < 5:
        failures.append(f"expected at least 5 invalid fixtures, found {len(invalid_files)}")

    for path in valid_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_envelope_stdlib(payload)
        if stdlib_errors:
            failures.append(f"VALID fixture failed stdlib check ({path.name}): {stdlib_errors}")
        if validator is not None:
            js_errors = [e.message for e in validator.iter_errors(payload)]
            if js_errors:
                failures.append(f"VALID fixture failed jsonschema ({path.name}): {js_errors}")
        print(f"  [valid]   {path.name}: OK")

    for path in invalid_files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        stdlib_errors = validate_envelope_stdlib(payload)
        if not stdlib_errors:
            failures.append(f"INVALID fixture passed stdlib check ({path.name})")
        if validator is not None:
            js_errors = [e.message for e in validator.iter_errors(payload)]
            if not js_errors:
                failures.append(f"INVALID fixture passed jsonschema ({path.name})")
        print(f"  [invalid] {path.name}: rejected as expected")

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
        f"\nAll checks passed ({len(valid_files)} valid, {len(invalid_files)} invalid fixtures)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

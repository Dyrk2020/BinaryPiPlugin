"""Pure-Python JSON Schema registry and validator (zero IDA dependency).

Validates every ``pi.<kind>/1`` artifact against the checked-in Draft-07 schema
under ``<repo>/schemas/<kind>.schema.json``, enforcing the exact same contract in
Python CLI/tests/MCP as in the TypeScript Pi extension.
"""
from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import contracts

_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def schemas_dir() -> Path:
    """Locate the repository ``schemas/`` directory."""
    override = os.environ.get("PI_IDA_SCHEMAS_DIR")
    if override:
        return Path(override).expanduser().resolve()
    # server/pi_ida/schema_registry.py -> repo root is two levels up from server/
    return Path(__file__).resolve().parents[2] / "schemas"


def load_schema(kind: str) -> dict[str, Any]:
    """Load and cache ``schemas/<kind>.schema.json``."""
    if kind in _SCHEMA_CACHE:
        return _SCHEMA_CACHE[kind]
    path = schemas_dir() / f"{kind}.schema.json"
    if not path.is_file():
        raise FileNotFoundError(f"no schema registered for kind {kind!r} at {path}")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    _SCHEMA_CACHE[kind] = loaded
    return loaded


def available_kinds() -> list[str]:
    """Sorted list of artifact kinds with checked-in JSON Schemas."""
    d = schemas_dir()
    if not d.is_dir():
        return []
    return sorted(p.name[: -len(".schema.json")] for p in d.glob("*.schema.json"))


def is_artifact_envelope(value: Any) -> bool:
    """Structural boundary check matching ``isArtifact()`` in ``pi-ida.ts``."""
    if not isinstance(value, Mapping):
        return False
    if not isinstance(value.get("schema"), str):
        return False
    prov = value.get("prov")
    if not isinstance(prov, Mapping):
        return False
    if not isinstance(prov.get("binary_sha256"), str):
        return False
    return value.get("trust") == contracts.TRUST_UNTRUSTED


def validate_artifact(
    artifact: Mapping[str, Any],
    expected_kind: str | None = None,
) -> list[str]:
    """Return a list of schema violation strings (empty when valid)."""
    if not is_artifact_envelope(artifact):
        return ["missing schema, prov.binary_sha256, or untrusted-target-data trust stamp"]

    schema_id = str(artifact["schema"])
    kind = expected_kind or contracts.SCHEMA_TO_KIND.get(schema_id)
    if kind is None:
        return [f"unregistered artifact schema {schema_id!r}"]

    expected_schema_id = contracts.KIND_TO_SCHEMA.get(kind)
    if expected_schema_id and schema_id != expected_schema_id:
        return [f"schema mismatch: got {schema_id!r}, expected {expected_schema_id!r}"]

    try:
        schema = load_schema(kind)
    except FileNotFoundError as exc:
        return [str(exc)]

    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        # Minimal fallback check on required top-level properties when jsonschema is absent
        req = schema.get("required", [])
        missing = [k for k in req if k not in artifact]
        return [f"missing required field {k!r}" for k in missing]

    validator = jsonschema.Draft7Validator(schema)
    errors = sorted(validator.iter_errors(dict(artifact)), key=lambda e: list(e.path))
    violations: list[str] = []
    for err in errors[:5]:
        loc = "/" + "/".join(str(p) for p in err.path) if err.path else "/"
        violations.append(f"{loc}: {err.message}")
    return violations


def assert_valid_artifact(
    artifact: Mapping[str, Any],
    expected_kind: str | None = None,
) -> None:
    """Raise ``ValueError`` if ``artifact`` fails envelope, size, or JSON Schema checks."""
    raw = json.dumps(artifact, ensure_ascii=False).encode("utf-8")
    if len(raw) > contracts.MAX_ARTIFACT_BYTES:
        raise ValueError(
            f"artifact rejected: {len(raw)}B exceeds {contracts.MAX_ARTIFACT_BYTES}B cap"
        )
    errors = validate_artifact(artifact, expected_kind=expected_kind)
    if errors:
        kind_tag = expected_kind or artifact.get("schema", "unknown")
        raise ValueError(f"artifact rejected by {kind_tag} schema: {'; '.join(errors)}")

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from importlib.resources import files as pkg_files
except Exception:  # pragma: no cover
    pkg_files = None  # type: ignore

SPEC_RESOURCE = "scanner_specs.json"

# Checks implemented by the HTTP/stdio scan paths. Any declared check not in
# this set is reported as skipped so coverage is never implied to be complete.
IMPLEMENTED_CHECKS = frozenset(
    {
        "BASE-01",
        "A-01",
        "A-02",
        "A-03",
        "A-04",
        "KF-02",
        "T-01",
        "T-02",
        "T-03",
        "KF-03",
        "KF-04",
        "S-01",
        "L-01",
        "X-04",
        "X-01",
        "X-02",
        "X-03",
        "P-01",
        "P-02",
        "P-03",
        "R-01",
        "R-02",
        "R-03",
        "R-04",
        "R-05",
        "RC-01",
    }
)

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_AUTOMATION = ("automated", "partial", "manual")
MANUAL_REVIEW_DETAILS = (
    "Manual review required: this check cannot be reliably evaluated by an automated scan"
)


def _validate_raw(raw: Dict[str, Any]) -> None:
    """Validate the scanner spec without external dependencies."""
    errors: List[str] = []
    if not isinstance(raw, dict):
        raise ValueError("Scanner spec root must be a JSON object")
    checks = raw.get("checks")
    if not isinstance(checks, list):
        raise ValueError("Scanner spec failed validation: checks must be a list")
    for index, check in enumerate(checks):
        where = f"checks[{index}]"
        if not isinstance(check, dict):
            errors.append(f"{where}: must be an object")
            continue
        for field in ("id", "title", "category", "severity"):
            if not isinstance(check.get(field), str) or (field == "id" and not check[field]):
                errors.append(f"{where}.{field}: must be a non-empty string")
        if check.get("severity") not in _SEVERITIES and isinstance(check.get("severity"), str):
            errors.append(f"{where}.severity: must be one of {list(_SEVERITIES)}")
        automation = check.get("automation")
        if automation is not None and automation not in _AUTOMATION:
            errors.append(f"{where}.automation: must be one of {list(_AUTOMATION)}")
        applies = check.get("applies_to")
        if not isinstance(applies, list) or not applies or not all(isinstance(x, str) for x in applies):
            errors.append(f"{where}.applies_to: must be a non-empty list of strings")
        for field in ("remediation", "references"):
            value = check.get(field, [])
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                errors.append(f"{where}.{field}: must be a list of strings")
    if errors:
        raise ValueError("Scanner spec failed validation: " + "; ".join(errors[:5]))


@dataclass
class SpecCheck:
    id: str
    title: str
    category: str
    severity: str
    applies_to: List[str]
    remediation: List[str]
    references: List[str]
    automation: str = "automated"


def skip_details(check: SpecCheck, fallback: str) -> str:
    """Return a distinct reason for checks that require manual review."""
    if check.automation == "manual":
        return MANUAL_REVIEW_DETAILS
    return fallback


@dataclass
class SpecMetadata:
    schema_version: Optional[str]
    sha256: str


def _load_json_text(text: str) -> dict:
    """Parse the bundled/custom spec.

    The spec must be valid JSON. A clear error is emitted for malformed input
    and for markdown-fenced files that previously needed special handling.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Scanner spec is not valid JSON: {exc}. The spec must be plain JSON "
            f"(no markdown code fences)."
        ) from exc
    if not isinstance(data, dict):
        raise ValueError("Scanner spec root must be a JSON object")
    return data


def _read_spec_text(spec_path: Optional[Path] = None) -> str:
    if spec_path is not None:
        return spec_path.read_text(encoding="utf-8")
    if pkg_files is None:
        raise RuntimeError("importlib.resources unavailable and no spec_path provided")
    res = pkg_files(__package__) / SPEC_RESOURCE
    return res.read_text(encoding="utf-8")


def _validated_raw(spec_path: Optional[Path] = None) -> dict:
    text = _read_spec_text(spec_path)
    raw = _load_json_text(text)
    _validate_raw(raw)
    seen: set[str] = set()
    duplicates: list[str] = []
    for check in raw.get("checks", []):
        check_id = check["id"]
        if check_id in seen:
            duplicates.append(check_id)
        seen.add(check_id)
    if duplicates:
        raise ValueError(f"Scanner spec contains duplicate check IDs: {', '.join(sorted(set(duplicates)))}")
    return raw


def load_spec(spec_path: Optional[Path] = None) -> Dict[str, SpecCheck]:
    raw = _validated_raw(spec_path)
    checks: Dict[str, SpecCheck] = {}
    for c in raw.get("checks", []):
        checks[c["id"]] = SpecCheck(
            id=c["id"],
            title=c["title"],
            category=c["category"],
            severity=c["severity"],
            applies_to=c["applies_to"],
            remediation=c.get("remediation", []),
            references=c.get("references", []),
            automation=c.get("automation", "automated"),
        )
    return checks


def spec_metadata(spec_path: Optional[Path] = None) -> SpecMetadata:
    """Return the spec schema version and digest of the exact bytes loaded."""
    text = _read_spec_text(spec_path)
    raw = _load_json_text(text)
    version = raw.get("schema_version")
    return SpecMetadata(
        schema_version=version if isinstance(version, str) else None,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )

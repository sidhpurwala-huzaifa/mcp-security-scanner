from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, computed_field, model_validator

from . import __version__


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Outcome(str, Enum):
    passed = "pass"
    failed = "fail"
    error = "error"
    skipped = "skipped"


class Finding(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    status: Outcome
    passed: Optional[bool] = None
    details: str = ""
    remediation: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    # Optional structured evidence/confidence for machine consumers; `details`
    # remains the backwards-compatible human-readable representation.
    evidence: Optional[Any] = None
    confidence: Optional[Literal["low", "medium", "high"]] = None

    @model_validator(mode="before")
    @classmethod
    def normalize_outcome(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        data = dict(data)
        if "status" not in data:
            if not isinstance(data.get("passed"), bool):
                raise ValueError("A finding requires status or a boolean passed value")
            data["status"] = Outcome.passed if data["passed"] else Outcome.failed
        status = Outcome(data["status"])
        expected = {Outcome.passed: True, Outcome.failed: False}.get(status)
        if "passed" in data and data["passed"] is not expected:
            raise ValueError("passed must agree with status; error/skipped require null")
        data["passed"] = expected
        return data


class Report(BaseModel):
    # Additive fields keep schema_version 2; legacy consumers ignore unknown
    # top-level keys and continue to read findings as before.
    schema_version: int = 2
    target: str
    started_at: datetime
    finished_at: datetime
    findings: List[Finding]
    scanner_version: Optional[str] = None
    spec_version: Optional[str] = None
    spec_sha256: Optional[str] = None
    transport: Optional[str] = None
    probes: List[Dict[str, Any]] = Field(default_factory=list)
    baseline: Optional[Dict[str, Any]] = None

    @computed_field
    @property
    def duration_ms(self) -> int:
        return max(0, int((self.finished_at - self.started_at).total_seconds() * 1000))

    @computed_field
    @property
    def summary(self) -> Dict[str, int]:
        totals: Dict[str, int] = {s.value: 0 for s in Severity}
        totals["passed"] = 0
        totals["failed"] = 0
        totals["errors"] = 0
        totals["skipped"] = 0
        for f in self.findings:
            if f.status == Outcome.passed:
                totals["passed"] += 1
            elif f.status == Outcome.failed:
                totals["failed"] += 1
                totals[f.severity.value] += 1
            elif f.status == Outcome.error:
                totals["errors"] += 1
            else:
                totals["skipped"] += 1
        return totals

    @property
    def exit_code(self) -> int:
        if self.summary["errors"]:
            return 2
        if self.summary["failed"]:
            return 1
        return 0

    @classmethod
    def new(
        cls,
        target: str,
        findings: List[Finding],
        *,
        started_at: Optional[datetime] = None,
        finished_at: Optional[datetime] = None,
        scanner_version: Optional[str] = None,
        spec_version: Optional[str] = None,
        spec_sha256: Optional[str] = None,
        transport: Optional[str] = None,
        probes: Optional[List[Dict[str, Any]]] = None,
        baseline: Optional[Dict[str, Any]] = None,
    ) -> "Report":
        finished = finished_at or datetime.now(timezone.utc)
        started = started_at or finished
        return cls(
            target=target,
            started_at=started,
            finished_at=finished,
            findings=findings,
            scanner_version=scanner_version or __version__,
            spec_version=spec_version,
            spec_sha256=spec_sha256,
            transport=transport,
            probes=probes or [],
            baseline=baseline,
        )

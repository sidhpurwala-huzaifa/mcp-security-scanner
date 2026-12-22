"""SARIF 2.1.0 report generation for CI/code-scanning integrations."""
from __future__ import annotations

import hashlib
from typing import Any, Dict

from .models import Outcome, Report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_URI = "https://github.com/sidhpurwala-huzaifa/mcp-security-scanner"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def build_sarif(report: Report) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: list[Dict[str, Any]] = []
    for finding in report.findings:
        if finding.status not in (Outcome.failed, Outcome.error):
            continue
        if finding.id not in rules:
            help_text = "\n".join(finding.remediation + finding.references) or finding.title
            rule: Dict[str, Any] = {
                "id": finding.id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": f"{finding.category} check (severity {finding.severity.value})"},
                "help": {"text": help_text},
                "properties": {
                    "category": finding.category,
                    "severity": finding.severity.value,
                    "tags": [finding.category],
                },
            }
            if finding.references:
                rule["helpUri"] = finding.references[0]
            rules[finding.id] = rule
        level = "error" if finding.status == Outcome.error else _LEVEL[finding.severity.value]
        fingerprint = hashlib.sha256(
            f"{report.target}|{finding.id}|{finding.title}".encode("utf-8")
        ).hexdigest()[:32]
        results.append(
            {
                "ruleId": finding.id,
                "level": level,
                "message": {"text": f"{finding.title}: {finding.details}"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": report.target}}}
                ],
                "partialFingerprints": {"mcpScannerFinding/v1": fingerprint},
                "properties": {
                    "status": finding.status.value,
                    "severity": finding.severity.value,
                    "category": finding.category,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-security-scanner",
                        "version": report.scanner_version or "unknown",
                        "informationUri": _TOOL_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": report.summary["errors"] == 0}],
            }
        ],
    }

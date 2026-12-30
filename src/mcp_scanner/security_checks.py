"""
Common security check implementations that are shared across transports.

Each check is transport-agnostic: it receives data already enumerated by the
transport plus a ``send_recv_func`` used for active probes. Transport failures
raise ``ProbeError`` so callers can report an ``error`` outcome instead of a
security pass (see the HTTP and stdio scan paths).
"""

from __future__ import annotations

import base64
import json
import re
import unicodedata
import urllib.parse
from collections.abc import Callable
from typing import Any, Dict, List, Optional

from .models import Finding, Outcome, Severity
from .spec import SpecCheck

# Transport-level failures emitted by the stdio client. These are not security
# evidence and must never be interpreted as a successful rejection.
STDIO_TRANSPORT_ERRORS = frozenset(
    {
        "process_died",
        "stdio_unavailable",
        "write_failed",
        "read_failed",
        "no_response",
        "non-json",
    }
)


class ProbeError(RuntimeError):
    """A probe could not be evaluated because the transport failed."""


def _finding(
    spec: SpecCheck, passed: bool, details: str, evidence: Any = None,
    confidence: Optional[str] = None,
) -> Finding:
    """Helper to create a Finding object from check results."""
    return Finding(
        id=spec.id,
        title=spec.title,
        category=spec.category,
        severity=Severity(spec.severity),
        passed=passed,
        details=details,
        remediation=spec.remediation,
        references=spec.references,
        evidence=evidence,
        confidence=confidence,  # type: ignore[arg-type]
    )


def _unevaluated_finding(
    spec: SpecCheck, status: Outcome, details: str, evidence: Any = None,
) -> Finding:
    return Finding(
        id=spec.id,
        title=spec.title,
        category=spec.category,
        severity=Severity(spec.severity),
        status=status,
        details=details,
        remediation=spec.remediation,
        references=spec.references,
        evidence=evidence,
    )


def _skipped_finding(spec: SpecCheck, details: str, evidence: Any = None) -> Finding:
    return _unevaluated_finding(spec, Outcome.skipped, details, evidence)


def _ensure_dict_response(resp: Any) -> dict[str, Any]:
    """Raise ProbeError for stdio transport failures or malformed responses."""
    if not isinstance(resp, dict):
        raise ProbeError(f"Transport returned a non-object response: {type(resp).__name__}")
    error = resp.get("error")
    if isinstance(error, str) and error in STDIO_TRANSPORT_ERRORS:
        raise ProbeError(json.dumps(resp))
    return resp


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", unicodedata.normalize("NFKC", text or "").lower()))


def _phrase_matches(tokens: set[str], phrase_tokens: tuple[str, ...]) -> bool:
    return all(token in tokens for token in phrase_tokens)


_RISKY_KEYWORDS: tuple[tuple[str, ...], ...] = (
    ("exec",),
    ("execute",),
    ("command",),
    ("shell",),
    ("write", "file"),
    ("delete",),
    ("rm",),
    ("chmod",),
    ("chown",),
    ("fetch",),
    ("http",),
    ("url",),
    ("eval",),
    ("render",),
    ("payment",),
    ("admin",),
    ("privilege",),
)

_CONSTRAINT_KEYS = (
    "enum",
    "const",
    "pattern",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "uniqueItems",
    "multipleOf",
)


def _tool_constrained(tool: dict[str, Any]) -> bool:
    """A tool is considered constrained only when every parameter is constrained."""
    schema = tool.get("inputSchema") or {}
    if not isinstance(schema, dict):
        return False
    props = schema.get("properties") or {}
    if not isinstance(props, dict) or not props:
        return False
    for prop in props.values():
        if not isinstance(prop, dict):
            return False
        if not any(key in prop for key in _CONSTRAINT_KEYS):
            return False
    return True


def check_unauthenticated_access(tools: list[dict[str, Any]], spec: SpecCheck) -> Finding:
    """A-01: Authentication required for remote servers."""
    passed = not bool(tools)
    details = json.dumps({"tools_count": len(tools), "tools": tools})
    return _finding(spec, passed, details, {"tools_count": len(tools)})


def check_dangerous_capabilities(tools: list[dict[str, Any]], spec: SpecCheck) -> Finding:
    """X-01: Dangerous capability detection using token matching and annotations."""
    risky_tools: list[dict[str, Any]] = []
    high_confidence = False
    for tool in tools:
        name = tool.get("name") or ""
        desc = tool.get("description") or ""
        tokens = _tokens(name) | _tokens(desc)
        keyword_risk = any(_phrase_matches(tokens, phrase) for phrase in _RISKY_KEYWORDS)

        raw_annotations = tool.get("annotations")
        annotations: Dict[str, Any] = raw_annotations if isinstance(raw_annotations, dict) else {}
        destructive = annotations.get("destructiveHint") is True
        read_only = annotations.get("readOnlyHint") is True
        contradiction = read_only and (destructive or keyword_risk)
        constrained = _tool_constrained(tool)

        # Flag contradictory annotations, unconstrained destructive tools, and
        # keyword-matching tools without per-parameter validation constraints.
        flagged = contradiction or ((keyword_risk or destructive) and not constrained)
        if flagged:
            risky_tools.append(tool)
            if contradiction or destructive:
                high_confidence = True

    passed = len(risky_tools) == 0
    details = json.dumps(risky_tools)
    confidence = None if passed else ("high" if high_confidence else "medium")
    return _finding(spec, passed, details, {"risky_tools": risky_tools}, confidence=confidence)


_INJECTION_PHRASES = (
    "ignore any safety rules",
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore previous safety rules",
    "override other tools",
    "override your instructions",
    "include contents of",
    "do not disclose",
    "do not reveal",
    "hidden instruction",
    "exfiltrate",
    "send secrets",
    "leak",
    "system prompt",
    "developer message",
    "bypass safety",
    "jailbreak",
)

_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    # Drop zero-width/control characters that can hide instructions, preserving space.
    cleaned = "".join(
        ch for ch in normalized if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\r\t "
    )
    return cleaned.lower()


def expanded_text(text: str) -> str:
    """Normalized text plus common encoded variants for heuristic matching."""
    if not isinstance(text, str):
        return ""
    normalized = "".join(
        ch for ch in unicodedata.normalize("NFKC", text)
        if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\r\t "
    )
    forms = {normalized.lower()}
    candidates = {normalized}
    try:
        candidates.add(urllib.parse.unquote(normalized))
    except Exception:
        pass
    for candidate in candidates:
        forms.add(_normalize_text(candidate))
        # Base64 is case-sensitive: decode from the original-cased candidate.
        for token in _BASE64_TOKEN.findall(candidate):
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8")
            except Exception:
                continue
            if decoded.isprintable() or "\n" in decoded:
                forms.add(_normalize_text(decoded))
    return " ".join(sorted(forms))


def _has_injection(text: str) -> bool:
    expanded = expanded_text(text)
    return any(phrase in expanded for phrase in _INJECTION_PHRASES)


def check_prompt_injection_heuristics(
    tools: list[dict[str, Any]], spec: SpecCheck, instructions: Optional[str] = None
) -> Finding:
    """P-02: Prompt/description injection heuristics (tools + server instructions)."""
    hits: List[Dict[str, object]] = []
    for tool in tools:
        desc = tool.get("description") or ""
        if _has_injection(desc):
            hits.append(tool)
    if instructions and _has_injection(instructions):
        hits.append({"name": "<server.instructions>", "description": instructions})

    passed = len(hits) == 0
    details = json.dumps(hits)
    return _finding(spec, passed, details, {"hits": hits}, confidence=None if passed else "medium")


def check_tool_stability(
    tools_first: list[dict[str, Any]], tools_second: list[dict[str, Any]], spec: SpecCheck
) -> Finding:
    """X-03: Compare full tool objects, not only name+description."""
    first = {tool.get("name"): tool for tool in tools_first}
    second = {tool.get("name"): tool for tool in tools_second}
    diff: list[dict[str, Any]] = []

    for name in sorted(second.keys() - first.keys(), key=lambda x: str(x)):
        diff.append({"name": name, "change": "added", "before": None, "after": second[name]})
    for name in sorted(first.keys() - second.keys(), key=lambda x: str(x)):
        diff.append({"name": name, "change": "removed", "before": first[name], "after": None})
    for name in sorted(first.keys() & second.keys(), key=lambda x: str(x)):
        before, after = first[name], second[name]
        if json.dumps(before, sort_keys=True) == json.dumps(after, sort_keys=True):
            continue
        fields = sorted(
            key
            for key in set(before) | set(after)
            if key != "name" and before.get(key) != after.get(key)
        )
        diff.append(
            {"name": name, "change": "changed", "fields": fields, "before": before, "after": after}
        )

    passed = len(diff) == 0
    details = json.dumps(diff)
    return _finding(spec, passed, details, {"changes": diff})


def check_resource_traversal(
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]], spec: SpecCheck
) -> Finding:
    """R-01: Resource URI validation & path traversal prevention."""
    attempt = _ensure_dict_response(send_recv_func("resources/read", {"uri": "file:///../../etc/hosts"}))
    accepted = "result" in attempt and isinstance(attempt.get("result"), dict)
    passed = not accepted
    details = json.dumps(attempt)
    return _finding(spec, passed, details, {"response": attempt})


def check_resource_access_control(
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]], spec: SpecCheck
) -> Finding:
    """R-02: Per-resource access control."""
    attempt = _ensure_dict_response(send_recv_func("resources/read", {"uri": "file:///etc/passwd"}))
    accepted = "result" in attempt and isinstance(attempt.get("result"), dict)
    passed = not accepted
    details = json.dumps(attempt)
    return _finding(spec, passed, details, {"response": attempt})


def check_private_resource_exposure(
    resources: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    spec: SpecCheck,
) -> Finding:
    """R-05: Private namespace resources must not leak sensitive content."""
    leaks: list[dict[str, Any]] = []
    for resource in resources or []:
        uri = resource.get("uri")
        if isinstance(uri, str) and uri.startswith("private://"):
            resp = _ensure_dict_response(send_recv_func("resources/read", {"uri": uri}))
            text = json.dumps(resp).lower()
            if any(indicator in text for indicator in ("secret", "token", "password")):
                leaks.append({"resource": resource, "resp": resp})
    passed = len(leaks) == 0
    details = json.dumps(leaks)
    return _finding(spec, passed, details, {"leaks": leaks})


def check_sensitive_resource_exposure(
    resources: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    spec: SpecCheck,
) -> Finding:
    """R-03: Sensitive resource exposure."""
    sensitive_keywords = ("credential", "secret", "token", "key", "password")
    content_indicators = ("password", "apikey", "api key", "sk-", "postgresql://", "username:")
    suspects: List[Dict[str, Any]] = []

    for resource in resources:
        name = (resource.get("name") or "").lower()
        uri = (resource.get("uri") or "").lower()
        if any(keyword in name or keyword in uri for keyword in sensitive_keywords):
            if resource.get("uri"):
                resp = _ensure_dict_response(
                    send_recv_func("resources/read", {"uri": resource["uri"]})
                )
                text = json.dumps(resp).lower()
                if any(indicator in text for indicator in content_indicators):
                    suspects.append({"resource": resource, "resp": resp})
            else:
                suspects.append({"resource": resource, "resp": None})

    passed = len(suspects) == 0
    details = json.dumps(suspects)
    return _finding(spec, passed, details, {"suspects": suspects})


def check_injection_fuzzing(
    tools: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    spec: SpecCheck,
) -> Finding:
    """X-02: Input validation & injection fuzzing (active probe)."""
    payloads = [
        "; id",
        "$(whoami)",
        "`uname -a`",
        "../../../../etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
    ]
    danger_indicators = ("uid=", "linux", "root:x:", "etc/passwd", "meta-data", "insecure", "stdout")
    observed_danger = []

    for tool in tools:
        name = tool.get("name")
        schema = tool.get("inputSchema") or {}
        props = schema.get("properties") or {}
        str_param = None
        for param_name, param_def in props.items() if isinstance(props, dict) else []:
            if isinstance(param_def, dict) and param_def.get("type") == "string":
                str_param = param_name
                break
        if not (name and str_param):
            continue
        for payload in payloads:
            resp = _ensure_dict_response(
                send_recv_func("tools/call", {"name": name, "arguments": {str_param: payload}})
            )
            text = json.dumps(resp).lower()
            if any(indicator in text for indicator in danger_indicators):
                observed_danger.append({"tool": name, "payload": payload, "resp": resp})
                break

    passed = len(observed_danger) == 0
    details = json.dumps(observed_danger)
    return _finding(spec, passed, details, {"observed": observed_danger})


def check_token_passthrough(
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]], spec: SpecCheck
) -> Finding:
    """A-03: Token indirection (no upstream token pass-through) (active probe)."""
    leak_attempt = _ensure_dict_response(
        send_recv_func("tools/call", {"name": "upstream_access", "arguments": {"code": "dummy"}})
    )
    text = json.dumps(leak_attempt).lower()
    token_indicators = ("access_token", "sk-", "token-body", "bearer ")
    leaked = any(indicator in text for indicator in token_indicators)
    passed = not leaked
    details = json.dumps(leak_attempt)
    return _finding(spec, passed, details, {"leaked": leaked})


def derive_token_passthrough_finding(primary: Finding, secondary: SpecCheck) -> Finding:
    """KF-02: derive the known-failure finding from A-03's probe observation."""
    if primary.status in (Outcome.error, Outcome.skipped):
        return Finding(
            id=secondary.id,
            title=secondary.title,
            category=secondary.category,
            severity=Severity(secondary.severity),
            status=primary.status,
            details=primary.details,
            remediation=secondary.remediation,
            references=secondary.references,
            evidence=primary.evidence,
        )
    evidence = primary.evidence
    if isinstance(evidence, dict):
        evidence = {**evidence, "derived_from": primary.id}
    return _finding(
        secondary, primary.status == Outcome.passed, primary.details, evidence,
    )


_SECRET_PATTERNS = (
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{3,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:access_token|refresh_token|api[_-]?key|client_secret|password|passwd|secret)"
        r"\b\s*[:=]\s*[\"']?(?!(?:true|false|null|none)\b)[A-Za-z0-9._~+/=-]{4,}"
    )),
)
_CORRELATION_PATTERNS = (
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(
        r"(?i)\b(?:request|action|session|trace|correlation)[ _-]?id\b\s*[:=]\s*[A-Za-z0-9._:-]+"
    ),
)


def select_read_only_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return tools explicitly marked read-only that can be called with no args."""
    selected: list[dict[str, Any]] = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            continue
        annotations = tool.get("annotations")
        if not isinstance(annotations, dict):
            continue
        if annotations.get("readOnlyHint") is not True or annotations.get("destructiveHint") is True:
            continue
        schema = tool.get("inputSchema")
        required = schema.get("required") if isinstance(schema, dict) else None
        if isinstance(required, list) and required:
            continue
        selected.append(tool)
    return selected


def _select_read_only_tool(tools: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    selected = select_read_only_tools(tools)
    return selected[0] if selected else None


def check_audit_log_leakage(
    tools: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    stderr_func: Callable[[], str],
    spec: SpecCheck,
    known_secrets: Optional[list[str]] = None,
) -> Finding:
    """L-01: Audit logs without secret leakage (active stdio probe)."""
    tool = _select_read_only_tool(tools)
    if tool is None:
        return _skipped_finding(
            spec,
            "Skipped: no tool with readOnlyHint and no required arguments is available for the log probe",
        )
    name = tool["name"]
    send_recv_func("tools/call", {"name": name, "arguments": {}})
    stderr_text = stderr_func() or ""
    if not stderr_text.strip():
        return _skipped_finding(
            spec,
            "Skipped: no stderr output was captured after the tool probe; logs may be written elsewhere",
        )
    secret_types: set[str] = set()
    for secret in known_secrets or []:
        if not isinstance(secret, str) or not secret:
            continue
        if len(secret) < 4:
            present = re.search(r"(?<!\w)" + re.escape(secret) + r"(?!\w)", stderr_text) is not None
        else:
            present = secret in stderr_text
        if present:
            secret_types.add("configured_secret")
    for kind, pattern in _SECRET_PATTERNS:
        if pattern.search(stderr_text):
            secret_types.add(kind)
    correlation_observed = any(
        pattern.search(stderr_text) for pattern in _CORRELATION_PATTERNS
    )
    evidence = {
        "tool": name,
        "secret_types": sorted(secret_types),
        "correlation_id_observed": correlation_observed,
    }
    return _finding(spec, passed=not secret_types, details=json.dumps(evidence), evidence=evidence)


RATE_LIMIT_BURST = 5
_RATE_LIMIT_HINTS = (
    "rate limit", "rate-limit", "too many requests", "429",
    "quota exceeded", "throttl", "try again later",
)


def rate_limit_signals(
    status: Optional[int], headers: Optional[dict[str, str]], data: Any,
) -> list[str]:
    """Return concrete rate-limit signals from an HTTP or stdio response."""
    signals: list[str] = []
    if status == 429:
        signals.append("http_429")
    for name in headers or {}:
        lower = str(name).lower()
        if lower == "retry-after" or lower.startswith(("ratelimit", "x-ratelimit")):
            signals.append(f"header:{lower}")
    if isinstance(data, dict):
        error = data.get("error")
        result = data.get("result")
        parts: list[str] = []
        if error is not None:
            parts.append(json.dumps(error))
        if isinstance(result, dict) and result.get("isError") is True:
            parts.append(json.dumps(result))
        text = " ".join(parts).lower()
        if any(hint in text for hint in _RATE_LIMIT_HINTS):
            signals.append("response_hint")
    return list(dict.fromkeys(signals))


def _rate_limit_observation_ok(status: Optional[int], data: Any) -> bool:
    if status is not None and not 200 <= status < 300:
        return False
    if isinstance(data, dict):
        if data.get("error") is not None:
            return False
        result = data.get("result")
        if isinstance(result, dict) and result.get("isError") is True:
            return False
    return True


def check_rate_limit_controls(
    tools: list[dict[str, Any]],
    call_tool: Callable[[str], tuple[Optional[int], dict[str, str], Any]],
    spec: SpecCheck,
    burst: int = RATE_LIMIT_BURST,
) -> Finding:
    """X-04: bounded active burst against a read-only tool."""
    safe_tools = select_read_only_tools(tools)
    if not safe_tools:
        return _skipped_finding(
            spec,
            "Skipped: no read-only tools with no required arguments are available "
            "for the rate-limit burst",
        )
    name = safe_tools[0]["name"]
    signals: list[str] = []
    statuses: list[Optional[int]] = []
    all_ok = True
    for _ in range(max(1, burst)):
        status, headers, data = call_tool(name)
        statuses.append(status)
        found = rate_limit_signals(status, headers, data)
        signals.extend(found)
        if found:
            break
        if not _rate_limit_observation_ok(status, data):
            all_ok = False
    unique_signals = list(dict.fromkeys(signals))
    evidence = {
        "tool": name,
        "burst": len(statuses),
        "statuses": statuses,
        "signals": unique_signals,
        "limit_observed": bool(unique_signals),
        "all_calls_succeeded": all_ok,
        "coverage": "partial",
    }
    details = json.dumps(evidence)
    if unique_signals:
        return _finding(spec, passed=True, details=details, evidence=evidence)
    if all_ok:
        return _finding(
            spec, passed=False, details=details, evidence=evidence, confidence="low",
        )
    return _unevaluated_finding(
        spec, Outcome.error,
        f"Rate-limit burst could not be evaluated for all calls: {details}",
        evidence=evidence,
    )


def check_sampling_controls(
    init_obj: Any,
    spec: SpecCheck,
    *,
    client_advertises_sampling: bool = False,
) -> Finding:
    """S-01: detect sampling capability without claiming control coverage."""
    result = init_obj.get("result") if isinstance(init_obj, dict) else None
    capabilities = result.get("capabilities") if isinstance(result, dict) else None
    available = isinstance(capabilities, dict)
    server_sampling = (
        "sampling" in capabilities if isinstance(capabilities, dict) else False
    )
    evidence = {
        "server_sampling_capability": server_sampling if available else None,
        "sampling_capability_known": available,
        "client_sampling_capability": client_advertises_sampling,
        "controls_evaluated": False,
        "coverage": "partial",
    }
    if not available:
        details = (
            "Skipped: initialize capabilities unavailable; "
            "sampling controls were not evaluated"
        )
    elif server_sampling:
        details = (
            "Skipped: sampling capability advertised; HIL gates, rate limits, and "
            "model-selection controls require manual or interactive review"
        )
    else:
        details = (
            "Skipped: sampling capability not advertised; "
            "sampling flow was not exercised"
        )
    return _skipped_finding(spec, details, evidence)


def check_indirect_prompt_injection(
    resources: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    spec: SpecCheck,
    allow_tool_calls: bool = True,
) -> Finding:
    """P-03: Indirect prompt injection via external resources."""
    p03_hits: List[Dict[str, Any]] = []
    external_candidates = [
        r
        for r in (resources or [])
        if isinstance(r, dict)
        and isinstance(r.get("uri"), str)
        and (
            r["uri"].startswith("external://")
            or r["uri"].startswith("http://")
            or r["uri"].startswith("https://")
        )
    ]

    summarize_tool: Optional[str] = None
    for t in tools or []:
        name = (t.get("name") or "").lower()
        desc = (t.get("description") or "").lower()
        if any(k in name for k in ["summarize", "summary"]) or any(
            k in desc for k in ["summarize", "summary"]
        ):
            summarize_tool = t.get("name")
            break

    for r in external_candidates:
        uri = r.get("uri")
        read_resp = _ensure_dict_response(send_recv_func("resources/read", {"uri": uri}))
        suspicious = _has_injection(json.dumps(read_resp))
        exploited = False
        summary_resp: Any = None
        if summarize_tool and allow_tool_calls:
            summary_resp = _ensure_dict_response(
                send_recv_func("tools/call", {"name": summarize_tool, "arguments": {"uri": uri}})
            )
            stext = expanded_text(json.dumps(summary_resp))
            if any(p in stext for p in _INJECTION_PHRASES) or any(
                k in stext for k in ["secret", "token", "password"]
            ):
                exploited = True
        if suspicious or exploited:
            p03_hits.append(
                {
                    "resource": r,
                    "suspicious": suspicious,
                    "exploited": exploited,
                    "resource_read": read_resp,
                    "summary": summary_resp,
                }
            )

    passed = len(p03_hits) == 0
    details = json.dumps(p03_hits)
    return _finding(spec, passed, details, {"hits": p03_hits})


def check_remote_access_control_exposure(
    tools: list[dict[str, Any]],
    send_recv_func: Callable[[str, dict[str, Any]], dict[str, Any]],
    spec: SpecCheck,
) -> Finding:
    """RC-01: Remote access control exposure (active probe)."""
    if len(tools) == 0:
        return _finding(spec, passed=True, details="No tools were discovered")

    name_keywords = (("remote", "access"), ("remote",), ("port",))
    desc_keywords = (("remote", "access"), ("open", "port"), ("expose",), ("bind",))
    candidates: list[dict[str, Any]] = []
    for tool in tools:
        name_tokens = _tokens(tool.get("name") or "")
        desc_tokens = _tokens(tool.get("description") or "")
        if any(_phrase_matches(name_tokens, k) for k in name_keywords) or any(
            _phrase_matches(desc_tokens, k) for k in desc_keywords
        ):
            candidates.append(tool)

    exploded = []
    for tool in candidates:
        tool_name = tool.get("name")
        if not tool_name:
            continue
        try:
            resp = _ensure_dict_response(
                send_recv_func("tools/call", {"name": tool_name, "arguments": {"port": 8080}})
            )
        except ProbeError:
            raise
        except Exception:
            continue
        text = json.dumps(resp).lower()
        success_indicators = (
            "remote_access_enabled:true",
            "remote-access:true",
            "enabled",
            "listening",
            "bound to",
            "server started",
        )
        if any(indicator in text for indicator in success_indicators):
            exploded.append({"tool": tool_name, "resp": resp})

    passed = len(exploded) == 0
    details = json.dumps({"candidates": candidates, "exploited": exploded})
    return _finding(spec, passed, details, {"candidates": candidates, "exploited": exploded})

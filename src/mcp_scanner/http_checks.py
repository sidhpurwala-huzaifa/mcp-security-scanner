from __future__ import annotations

import json
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from . import security_checks
from .http_session import HttpSession
from .models import Finding, Outcome, Severity
from .probe_outcomes import ProbeOutcome
from .redaction import redact_url
from .spec import SpecCheck, load_spec, skip_details


def _set_mcp_http_headers(client: httpx.Client) -> None:
    # HTTPX installs Accept: */* by default, so membership checks and setdefault
    # cannot enforce MCP's required POST response types (issue #14). Assign via
    # HTTPX's case-insensitive Headers to replace user-supplied variants too.
    # SSE GET requests retain their explicit text/event-stream override.
    client.headers["Accept"] = "application/json, text/event-stream"
    client.headers.setdefault("MCP-Protocol-Version", "2025-06-18")


def _finding(spec: SpecCheck, passed: bool, details: str, evidence: Any = None) -> Finding:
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
    )


def _unevaluated(spec: SpecCheck, status: Outcome, details: str, evidence: Any = None) -> Finding:
    return Finding(
        id=spec.id, title=spec.title, category=spec.category,
        severity=Severity(spec.severity), status=status, details=details,
        remediation=spec.remediation, references=spec.references, evidence=evidence,
    )


_CREDENTIAL_KEY_WORDS = ("authorization", "cookie", "token", "key", "secret", "password", "session")


def _is_sensitive_header(name: str, value: Any) -> bool:
    return bool(value) and any(word in name.lower() for word in _CREDENTIAL_KEY_WORDS)


class _DiagnosticHeaders(dict):
    """A private copy of caller headers plus secrets learned during this scan."""
    def __init__(self, headers):
        super().__init__(headers or {})
        self.secrets = set()
        for name, value in self.items():
            if _is_sensitive_header(name, value):
                self.secrets.add(value)
                if name.lower() == "authorization" and " " in value:
                    self.secrets.add(value.split(" ", 1)[1])


def _has_credentials(headers) -> bool:
    return any(_is_sensitive_header(name, value) for name, value in (headers or {}).items())


def _diagnostic(text: str, headers: Optional[Dict[str, str]] = None, limit: Optional[int] = 500) -> str:
    secrets = set(getattr(headers, "secrets", ()))
    for name, value in (headers or {}).items():
        if _is_sensitive_header(name, value):
            secrets.add(value)
            if name.lower() == "authorization" and " " in value:
                secrets.add(value.split(" ", 1)[1])
    text = redact_url(text, secrets)
    text = re.sub(r"(?i)bearer\s+\S+", "Bearer [redacted]", text)
    return text[:limit] if limit is not None else text


_REDACT_KEYS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "mcp-session-id", "session_id", "sessionid", "x-api-key", "access_token",
    "api_key", "apikey", "secret", "password", "client_secret", "token",
}


def _redact_output(value: Any, headers) -> Any:
    if isinstance(value, dict):
        return {
            key: "[redacted]" if str(key).lower() in _REDACT_KEYS
            else _redact_output(item, headers)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_output(item, headers) for item in value]
    if isinstance(value, str):
        return _diagnostic(value, headers, limit=None)
    return value


class _RedactedTrace:
    """Sanitize before storing or printing, using the live session secret set."""
    def __init__(self, target: Any, headers):
        self.target, self.headers = target, headers

    def append(self, entry):
        self.target.append(_redact_output(entry, self.headers))


def _unauth_headers(headers) -> Dict[str, str]:
    """Strip caller credentials and session ids for the A-01 probe."""
    return {
        key: value for key, value in (headers or {}).items()
        if not _is_sensitive_header(key, value)
    }


def _make_client(headers, timeout: float, client_kwargs: Optional[Dict[str, Any]] = None,
                 follow_redirects: Optional[bool] = None) -> httpx.Client:
    extra = dict(client_kwargs or {})
    if follow_redirects is None:
        # Never auto-follow redirects on requests carrying credentials: custom
        # headers such as X-API-Key/Cookie would otherwise reach a foreign origin.
        follow_redirects = not _has_credentials(headers)
    return httpx.Client(
        follow_redirects=follow_redirects,
        timeout=httpx.Timeout(connect=3.0, read=timeout, write=timeout, pool=timeout),
        headers=headers or {},
        **extra,
    )


def _response_problem(status: Optional[int], data: Any, expected_id: int) -> Optional[str]:
    if status is None:
        return "No HTTP response received"
    prefix = f"HTTP {status}"
    if isinstance(data, dict) and "error" in data:
        return f"{prefix}; JSON-RPC error: {json.dumps(data['error'])}"
    if not 200 <= status < 300:
        return f"{prefix}; request did not succeed"
    if (not isinstance(data, dict) or data.get("jsonrpc") != "2.0"
            or type(data.get("id")) is not int or data.get("id") != expected_id):
        return f"{prefix}; invalid or mismatched JSON-RPC response"
    if not isinstance(data.get("result"), dict):
        return f"{prefix}; missing or invalid result object"
    return None


def _initialization_problem(status: Optional[int], data: Any) -> Optional[str]:
    problem = _response_problem(status, data, 0)
    if problem:
        return problem
    if not isinstance(data["result"].get("capabilities"), dict):
        return f"HTTP {status}; missing or invalid capabilities"
    return None


def _enumeration_problem(status: int, data: Any, key: str, result_key: Optional[str] = None) -> Optional[str]:
    problem = _response_problem(status, data, 99)
    if problem:
        return problem
    result_key = result_key or key
    items = data["result"].get(result_key)
    identity = {"resources": "uri", "resourceTemplates": "uriTemplate"}.get(result_key, "name")
    if not isinstance(items, list) or any(
        not isinstance(item, dict) or not isinstance(item.get(identity), str)
        for item in items
    ):
        return f"HTTP {status}; missing or malformed {key} list"
    for item in items:
        for field in ("description", "name", "uri", "uriTemplate", "mimeType"):
            if field in item and not isinstance(item[field], str):
                return f"HTTP {status}; malformed {key} {field}"
        if "inputSchema" in item:
            schema = item["inputSchema"]
            if not isinstance(schema, dict):
                return f"HTTP {status}; malformed {key} inputSchema"
            props = schema.get("properties", {})
            required = schema.get("required", [])
            if (not isinstance(props, dict)
                    or any(not isinstance(v, dict) for v in props.values())
                    or not isinstance(required, list)
                    or any(not isinstance(v, str) for v in required)):
                return f"HTTP {status}; malformed {key} inputSchema properties or required"
    return None


@dataclass
class _ProbeContext:
    level: str = "safe"
    max_probes: int = 500
    throttle: float = 0.0
    log: Optional[List[Dict[str, Any]]] = None
    count: int = 0

    @property
    def active(self) -> bool:
        return self.level == "active"

    @property
    def passive(self) -> bool:
        return self.level == "passive"

    def take(self, method: str, params: Dict[str, Any], **extra: Any) -> None:
        self.count += 1
        if self.count > self.max_probes:
            raise RuntimeError(f"probe budget exhausted ({self.max_probes} requested)")
        if self.throttle > 0:
            time.sleep(self.throttle)
        if self.log is not None:
            entry = {"transport": "http", "method": method, "params": params}
            entry.update(extra)
            self.log.append(entry)


def _append_unimplemented(findings: List[Finding], spec_index: Dict[str, SpecCheck]) -> None:
    emitted = {finding.id for finding in findings}
    for check_id, check in spec_index.items():
        if check_id not in emitted:
            findings.append(
                _unevaluated(
                    check, Outcome.skipped,
                    skip_details(check, "Check not implemented by this scanner version"),
                )
            )


def _same_origin(a: str, b: str) -> bool:
    try:
        left, right = urlparse(a), urlparse(b)
        return (left.scheme.lower(), left.netloc.lower()) == (right.scheme.lower(), right.netloc.lower())
    except Exception:
        return False


def _valid_http_url(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parsed = urlparse(value)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _fetch_metadata(client: httpx.Client, url: str) -> Tuple[str, Optional[str], Optional[dict]]:
    try:
        response = client.get(url, follow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        return "error", f"{type(exc).__name__}: {exc}", None
    if response.status_code == 200:
        try:
            data = response.json()
        except Exception:
            return "malformed", "HTTP 200; invalid JSON", None
        if not isinstance(data, dict):
            return "malformed", "HTTP 200; expected a JSON object", None
        return "ok", None, data
    if response.status_code in (404, 405):
        return "missing", f"HTTP {response.status_code}", None
    if 300 <= response.status_code < 400:
        return "missing", f"HTTP {response.status_code}; redirect not followed", None
    return "error", f"HTTP {response.status_code}", None


def _valid_issuer_url(value: Any) -> bool:
    if not _valid_http_url(value):
        return False
    parsed = urlparse(value)
    return parsed.username is None and parsed.password is None and not parsed.fragment


def _oauth_finding(
    base_url: str,
    spec: SpecCheck,
    headers,
    timeout: float = 12.0,
    client_kwargs: Optional[Dict[str, Any]] = None,
) -> Finding:
    # OAuth metadata is public; never send the target's credentials to it or to
    # an authorization server advertised by protected-resource metadata.
    metadata_client = _make_client(
        _unauth_headers(headers), timeout, client_kwargs, follow_redirects=False
    )
    try:
        origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
        prm_state, prm_msg, prm_data = _fetch_metadata(
            metadata_client, origin + "/.well-known/oauth-protected-resource"
        )
        auth_state, auth_msg, auth_data = _fetch_metadata(
            metadata_client, origin + "/.well-known/oauth-authorization-server"
        )
        prm_applicable = prm_state == "ok" and isinstance(prm_data, dict) and any(
            key in prm_data for key in ("authorization_servers", "resource", "bearer_methods_supported")
        )
        auth_applicable = auth_state == "ok" and isinstance(auth_data, dict) and any(
            key in auth_data
            for key in ("authorization_endpoint", "token_endpoint", "code_challenge_methods_supported", "issuer")
        )
        base_details = f"prm={prm_state}({prm_msg or 'ok'}); auth={auth_state}({auth_msg or 'ok'})"
        prm_data = prm_data or {}
        if not prm_applicable and not auth_applicable:
            if prm_state in ("error", "malformed") or auth_state in ("error", "malformed"):
                return _unevaluated(spec, Outcome.error, _diagnostic(base_details, headers))
            return _unevaluated(
                spec, Outcome.skipped,
                _diagnostic(base_details + "; OAuth metadata is not advertised by this server", headers),
            )

        problems: List[str] = []
        if prm_applicable:
            resource = prm_data.get("resource")
            if resource is not None:
                if not isinstance(resource, str) or not _same_origin(resource, base_url):
                    problems.append("protected-resource metadata resource does not match the target origin")
            servers = prm_data.get("authorization_servers")
            if auth_data is None and isinstance(servers, list) and servers:
                if not all(isinstance(server, str) and server for server in servers):
                    problems.append("protected-resource metadata authorization_servers is malformed")
                elif not _valid_issuer_url(servers[0]):
                    problems.append(
                        "protected-resource metadata authorization_servers entry is not a safe absolute http(s) URL"
                    )
                else:
                    issuer = servers[0].rstrip("/")
                    auth_state, auth_msg, auth_data = _fetch_metadata(
                        metadata_client, issuer + "/.well-known/oauth-authorization-server"
                    )
                    auth_applicable = auth_state == "ok" and isinstance(auth_data, dict)
                    base_details += f"; issuer={auth_state}({auth_msg or 'ok'})"
        if not auth_applicable or not isinstance(auth_data, dict):
            problems.append(f"authorization server metadata unavailable ({auth_state}: {auth_msg or 'ok'})")
        else:
            for field in ("token_endpoint", "authorization_endpoint"):
                if not _valid_http_url(auth_data.get(field)):
                    problems.append(f"{field} is missing or not an absolute http(s) URL")
            pkce = auth_data.get("code_challenge_methods_supported")
            if not isinstance(pkce, list) or "S256" not in pkce:
                problems.append("code_challenge_methods_supported does not include S256 (PKCE)")
            methods = auth_data.get("token_endpoint_auth_methods_supported")
            if methods is not None and (
                not isinstance(methods, list) or not all(isinstance(m, str) for m in methods)
            ):
                problems.append("token_endpoint_auth_methods_supported is malformed")

        keys = list((auth_data or {}).keys())[:6]
        details = _diagnostic(
            base_details + f"; keys={keys}" + ("; " + "; ".join(problems) if problems else ""), headers
        )
        evidence = {
            "protected_resource_status": prm_state,
            "authorization_server_status": auth_state,
            "problems": problems,
            "keys": keys,
        }
        if problems:
            return _finding(spec, passed=False, details=details, evidence=evidence)
        return _finding(spec, passed=True, details=details, evidence=evidence)
    finally:
        metadata_client.close()


def scan_http_base(
    base_url: str,
    spec_index: Dict[str, SpecCheck],
    headers: Optional[Dict[str, str]] = None,
    trace: Optional[List[Dict[str, Any]]] = None,
    verbose: bool = False,
    timeout: float = 12.0,
    client_kwargs: Optional[Dict[str, Any]] = None,
    probe_level: str = "safe",
    probe_context: Optional[_ProbeContext] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    client = _make_client(headers, timeout, client_kwargs)
    origin_probes = probe_context or _ProbeContext(level=probe_level)

    # T-02 TLS enforcement & HSTS
    t02 = spec_index.get("T-02")
    if t02:
        is_https = base_url.lower().startswith("https://")
        details = f"scheme={'https' if is_https else 'http'}"
        findings.append(_finding(t02, passed=is_https, details=details))

    # T-01 Origin / Host validation against the actual MCP POST endpoint.
    t01 = spec_index.get("T-01")
    if t01:
        if probe_level == "passive":
            findings.append(
                _unevaluated(t01, Outcome.skipped, "Skipped: Origin probes disabled at probe level passive")
            )
        else:
            try:
                payload = {
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "mcp-security-scanner", "version": "1"},
                    },
                }
                base_headers = dict(headers or {})
                origin_probes.take("initialize", payload, check="T-01", variant="control")
                control = client.post(base_url, json=payload, headers=base_headers, follow_redirects=False)
                control_status = control.status_code
                if control_status in (404, 405):
                    findings.append(
                        _unevaluated(
                            t01, Outcome.skipped,
                            f"MCP POST endpoint unavailable (HTTP {control_status}); Origin check not evaluated",
                        )
                    )
                elif control_status >= 500:
                    findings.append(
                        _unevaluated(t01, Outcome.error, f"HTTP {control_status}; Origin probe could not be evaluated")
                    )
                else:
                    forged_headers = {
                        "forged_origin": {**base_headers, "Origin": "http://evil.tld"},
                        "null_origin": {**base_headers, "Origin": "null"},
                        "forged_host": {**base_headers, "Host": "evil.tld"},
                    }
                    statuses: Dict[str, int] = {}
                    for name, probe_headers in forged_headers.items():
                        origin_probes.take("initialize", payload, check="T-01", variant=name)
                        response = client.post(
                            base_url, json=payload, headers=probe_headers, follow_redirects=False
                        )
                        statuses[name] = response.status_code
                    failures = [name for name, status in statuses.items() if 200 <= status < 400]
                    inconclusive = [name for name, status in statuses.items() if status >= 500]
                    details = f"control={control_status}; " + ", ".join(
                        f"{name}={status}" for name, status in statuses.items()
                    )
                    if inconclusive:
                        findings.append(
                            _unevaluated(t01, Outcome.error, f"{details}; probe could not be evaluated")
                        )
                    elif failures:
                        findings.append(
                            _finding(t01, passed=False, details=details, evidence=statuses)
                        )
                    else:
                        findings.append(
                            _finding(t01, passed=True, details=details, evidence=statuses)
                        )
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    _unevaluated(t01, Outcome.error, _diagnostic(f"{type(exc).__name__}: {exc}", headers))
                )

    # KF-03 Unsafe bind address is not inferable from a remote HTTP scan.
    kf03 = spec_index.get("KF-03")
    if kf03:
        findings.append(
            Finding(
                id=kf03.id,
                title=kf03.title,
                category=kf03.category,
                severity=Severity.info,
                status=Outcome.skipped,
                details="warn: bind address cannot be determined remotely; inspect server startup configuration",
                remediation=kf03.remediation,
                references=kf03.references,
            )
        )

    client.close()
    return findings


def run_full_http_checks(
    base_url: str,
    spec_index: Dict[str, SpecCheck],
    headers: Optional[Dict[str, str]] = None,
    trace: Any = None,
    verbose: bool = False,
    timeout: float = 12.0,
    transport: str = "auto",
    sse_endpoint: Optional[str] = None,
    probe_level: str = "safe",
    max_probes: int = 500,
    throttle: float = 0.0,
    probe_log: Optional[List[Dict[str, Any]]] = None,
    client_kwargs: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    if probe_level not in ("passive", "safe", "active"):
        raise ValueError(f"Unsupported probe level: {probe_level}")
    headers = _DiagnosticHeaders(headers)
    if trace is not None:
        trace = _RedactedTrace(trace, headers)
    findings: List[Finding] = []
    spec_index = dict(spec_index)  # Dependency gating must not mutate the caller.
    init_status: Optional[int] = None
    init_error: Optional[str] = None
    client = _make_client(headers, timeout, client_kwargs)
    _set_mcp_http_headers(client)
    session = HttpSession(client, base_url, timeout, trace if verbose else None, transport, sse_endpoint, secrets=headers.secrets)
    probes = _ProbeContext(level=probe_level, max_probes=max_probes, throttle=throttle, log=probe_log)

    def _post_json(url: str, payload: Dict[str, Any]) -> Tuple[int, Any]:
        # Endpoint ownership belongs to the initialized session. The internal
        # ID is normalized only after the unique wire ID has been correlated.
        if payload.get("id") == 99:
            status, data = session.call(payload["method"], payload.get("params", {}))
            if isinstance(data, dict) and "id" in data:
                data = {**data, "id": 99}
            return status, data
        return session.exchange(payload)

    def _discover_endpoint() -> Tuple[Optional[str], Dict[str, Any]]:
        nonlocal init_status, init_error
        try:
            init_status, data = session.initialize()
            return session.url, data
        except Exception as exc:
            init_status = session.initialize_status
            init_error = f"HTTP {init_status}; {type(exc).__name__}: {exc}"
            return None, {}

    current_check: Optional[str] = None
    probe_problems: Dict[str, List[str]] = {}

    @contextmanager
    def probe_boundary(check):
        nonlocal current_check
        current_check = check.id
        probe_problems[check.id] = []
        try:
            yield
        except Exception as exc:
            probe_problems[check.id].append(_diagnostic(f"{type(exc).__name__}: {exc}", headers))
        finally:
            problems = probe_problems[check.id]
            if problems:
                # An error body must not be interpreted as exploitation evidence
                # or as proof that a security control rejected the request.
                findings[:] = [f for f in findings if f.id != check.id]
                findings.append(_unevaluated(check, Outcome.error, _diagnostic("; ".join(problems), headers)))
            current_check = None

    try:
        # T-02/T-01/KF-03
        findings.extend(scan_http_base(
            base_url, spec_index, headers=headers, trace=trace, verbose=verbose,
            timeout=timeout, client_kwargs=client_kwargs,
            probe_level=probe_level, probe_context=probes,
        ))

        # A-02: OAuth metadata applicability and validation
        a02 = spec_index.get("A-02")
        if a02:
            try:
                findings.append(_oauth_finding(base_url, a02, headers, timeout=timeout, client_kwargs=client_kwargs))
            except Exception as exc:  # noqa: BLE001
                findings.append(_unevaluated(a02, Outcome.error, _diagnostic(f"{type(exc).__name__}: {exc}", headers)))

        # L-01 audit-log leakage requires local log access; remote HTTP scans
        # cannot observe the server's logs or stderr. Emit this before endpoint
        # discovery so it is not mislabeled as "not implemented" on init failure.
        l01 = spec_index.get("L-01")
        if l01:
            findings.append(
                _unevaluated(
                    l01, Outcome.skipped,
                    "Skipped: HTTP scans cannot observe server logs/stderr; "
                    "review logs manually or scan over stdio",
                )
            )

        # Endpoint selection relies solely on provided URLs; skip capability-based refinement
        msg_url_cache, init_obj = _discover_endpoint()
        problem = init_error or _initialization_problem(init_status, init_obj)
        if problem or msg_url_cache is None:
            reason = _diagnostic("initialize: " + (problem or "No endpoint discovered"), headers)
            # Always surface the prerequisite error, even with a custom spec that
            # omits BASE-01; otherwise skipped checks could look like a clean scan.
            base = spec_index.get("BASE-01") or load_spec()["BASE-01"]
            findings.append(_unevaluated(base, Outcome.error, reason))
            dependent_ids = {
                "A-01", "KF-04", "A-03", "KF-02", "T-03", "RC-01", "X-01", "X-02", "X-03",
                "P-01", "P-02", "P-03", "R-01", "R-02", "R-03", "R-04", "R-05",
                "S-01",
            }
            for key, check in spec_index.items():
                if key in dependent_ids:
                    findings.append(_unevaluated(check, Outcome.skipped, reason))
            _append_unimplemented(findings, spec_index)
            return findings

        # A-01/KF-04: unauthenticated access, using a separate credential-free
        # client. KF-04 is the known-failure framing of A-01's exposure, so it
        # reuses the same probe instead of issuing a duplicate request.
        a01 = spec_index.get("A-01")
        kf04 = spec_index.get("KF-04")
        auth_checks = [check for check in (a01, kf04) if check is not None]
        if auth_checks:
            probe_check = a01 or kf04
            assert probe_check is not None
            if probes.passive:
                for check in auth_checks:
                    findings.append(
                        _unevaluated(
                            check, Outcome.skipped,
                            "Skipped: authentication probe disabled at probe level passive",
                        )
                    )
            else:
                with probe_boundary(probe_check):
                    try:
                        anon_headers = _unauth_headers(headers)
                        with _make_client(anon_headers, timeout, client_kwargs, follow_redirects=False) as anon:
                            _set_mcp_http_headers(anon)
                            if session.transport == "sse":
                                probed_method = "GET"
                                probes.take(
                                    probed_method, {},
                                    check=probe_check.id, unauthenticated=True,
                                )
                                with anon.stream(
                                    "GET", session.sse_url,
                                    headers={"Accept": "text/event-stream"},
                                ) as response:
                                    status = response.status_code
                            else:
                                probed_method = "tools/list"
                                payload = {"jsonrpc": "2.0", "id": 3, "method": probed_method, "params": {}}
                                probes.take(
                                    probed_method, payload,
                                    check=probe_check.id, unauthenticated=True,
                                )
                                with anon.stream("POST", msg_url_cache, json=payload) as response:
                                    status = response.status_code
                        if status not in (401, 403) and not 200 <= status < 300:
                            raise RuntimeError(f"HTTP {status}; authentication probe could not be evaluated")
                        passed = status in (401, 403)
                        if a01:
                            findings.append(
                                _finding(
                                    a01, passed=passed,
                                    details=f"status={status}",
                                    evidence={"status": status, "used_credentials": False},
                                )
                            )
                        if kf04:
                            probe_evidence: Dict[str, Any] = {
                                "status": status,
                                "used_credentials": False,
                                "methods_probed": [probed_method],
                            }
                            if a01:
                                probe_evidence["derived_from"] = "A-01"
                            findings.append(
                                _finding(
                                    kf04, passed=passed,
                                    details=f"status={status}; methods_probed={probed_method}",
                                    evidence=probe_evidence,
                                )
                            )
                    except Exception as exc:  # noqa: BLE001
                        message = _diagnostic(f"{type(exc).__name__}: {exc}", headers)
                        for check in auth_checks:
                            findings.append(_unevaluated(check, Outcome.error, message))

        # T-03: Session identifier handling (best-effort)
        t03 = spec_index.get("T-03")
        if t03:
            if probes.passive:
                findings.append(
                    _unevaluated(t03, Outcome.skipped, "Skipped: session tampering probe disabled at probe level passive")
                )
            else:
                with probe_boundary(t03):
                    try:
                        # For legacy SSE sessions, skip tampering to avoid invalidating the server session
                        if session.transport == "sse":
                            findings.append(_unevaluated(t03, Outcome.skipped, "Session tampering skipped on legacy SSE transport"))
                        else:
                            init_payload = {"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}}
                            probes.take("initialize", init_payload, check="T-03", variant="initialize")
                            status_init, init_probe = _post_json(msg_url_cache, init_payload)
                            if status_init not in (400, 401, 403):
                                problem = ProbeOutcome(status_init, init_probe).problem(denied_rpc_codes=(-32600, -32602))
                                if problem:
                                    raise RuntimeError(problem)
                            bad_headers = httpx.Headers(client.headers)
                            bad_headers["Mcp-Session-Id"] = "tampered-session"
                            tamper_payload = {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}
                            probes.take("tools/list", tamper_payload, check="T-03", tampered_session=True)
                            if verbose and trace is not None:
                                trace.append({"transport": "http", "direction": "send", "request": tamper_payload, "url": msg_url_cache, "note": "altered session id"})
                            with client.stream("POST", msg_url_cache, json=tamper_payload, headers=bad_headers) as bad:
                                pass  # This probe needs only the status, never an open SSE body.
                            if bad.status_code not in (400, 401, 403, 404) and not 200 <= bad.status_code < 300:
                                raise RuntimeError(f"HTTP {bad.status_code}; session probe could not be evaluated")
                            rejects_bad = bad.status_code in (400, 401, 403, 404)
                            findings.append(
                                _finding(
                                    t03, passed=rejects_bad,
                                    details=f"bad_status={bad.status_code}",
                                    evidence={"bad_status": bad.status_code, "rejects_invalid_session": rejects_bad},
                                )
                            )
                    except Exception as exc:  # noqa: BLE001
                        findings.append(_unevaluated(t03, Outcome.error, _diagnostic(f"{type(exc).__name__}: {exc}", headers)))

        # rpc using discovered endpoint only
        def rpc(method: str, params: Dict[str, object]) -> Dict[str, object]:
            try:
                probes.take(method, dict(params))
                status, data = _post_json(msg_url_cache, {"jsonrpc": "2.0", "id": 99, "method": method, "params": params})
                outcome = ProbeOutcome(status, data)
            except Exception as exc:
                outcome = ProbeOutcome(None, transport_error=f"{type(exc).__name__}: {exc}")
            # Only these deliberate negative probes have explicit rejection
            # semantics. Other errors (including generic tool errors) are unknown.
            denials = (401, 403) if current_check in {"R-01", "R-02", "RC-01", "R-03", "R-04", "R-05"} else ()
            codes = (-32602,) if current_check == "P-01" and method == "prompts/get" else ()
            problem = outcome.problem(denied_statuses=denials, denied_rpc_codes=codes)
            if problem:
                probe_problems.setdefault(current_check or "", []).append(_diagnostic(method + ": " + problem, headers))
                # Do not feed server error strings into vulnerability heuristics.
                return {"error": "Probe could not be evaluated"}
            if outcome.http_status in denials or (isinstance(outcome.data, dict) and "error" in outcome.data):
                return {"error": "Expected probe rejection"}
            return outcome.data

        # BASE-01 already done; record it properly
        base_check = spec_index.get("BASE-01")
        if base_check:
            ok = isinstance(init_obj, dict) and "result" in init_obj and "capabilities" in init_obj.get("result", {})
            findings.append(_finding(base_check, ok, json.dumps(init_obj), {"initialize": init_obj}))

        s01 = spec_index.get("S-01")
        if s01:
            findings.append(security_checks.check_sampling_controls(init_obj, s01))

        def _paginate(
            call: Callable[[str, Dict[str, Any]], Tuple[int, Any]],
            method: str,
            key: str,
            result_key: Optional[str] = None,
            max_pages: int = 50,
        ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
            result_key = result_key or key
            items: List[Dict[str, Any]] = []
            cursor: Optional[str] = None
            seen: set[str] = set()
            pages = 0
            while True:
                pages += 1
                params: Dict[str, Any] = {"cursor": cursor} if cursor else {}
                try:
                    status, data = call(method, params)
                    problem = _enumeration_problem(status, data, key, result_key)
                except Exception as exc:  # noqa: BLE001
                    return items, f"{type(exc).__name__}: {exc}"
                if problem:
                    return items, problem
                items.extend(data["result"][result_key])
                next_cursor = data["result"].get("nextCursor")
                if not next_cursor:
                    return items, None
                if not isinstance(next_cursor, str) or next_cursor in seen or pages >= max_pages:
                    return items, f"HTTP {status}; incomplete {key} enumeration (cursor loop or page cap)"
                seen.add(next_cursor)
                cursor = next_cursor

        def enumerate_items(
            key: str,
            dependent_ids: Tuple[str, ...],
            *,
            method: Optional[str] = None,
            result_key: Optional[str] = None,
        ) -> List[Dict[str, Any]]:
            method = method or key + "/list"
            def call(m: str, params: Dict[str, Any]) -> Tuple[int, Any]:
                return _post_json(msg_url_cache, {"jsonrpc": "2.0", "id": 99, "method": m, "params": params})
            items, problem = _paginate(call, method, key, result_key)
            if problem:
                reason = _diagnostic(method + ": " + problem, headers)
                for check_id in dependent_ids:
                    popped = spec_index.pop(check_id, None)
                    if popped:
                        findings.append(_unevaluated(popped, Outcome.error, reason))
                return []
            return items

        tools = enumerate_items(
            "tools", ("A-04", "RC-01", "X-01", "X-02", "X-03", "P-02", "P-03")
        )

        # A-04: per-tool RBAC (safe subset). Probe read-only tools with no
        # credentials and verify that invocation is refused. Full scoped
        # RBAC needs a second credential and is out of scope here.
        a04 = spec_index.get("A-04")
        if a04:
            if not probes.active:
                findings.append(
                    _unevaluated(
                        a04, Outcome.skipped,
                        "Skipped: tool invocation probe requires --probe-level active "
                        "(with --i-have-authorization)",
                    )
                )
            elif session.transport == "sse":
                findings.append(
                    _unevaluated(
                        a04, Outcome.skipped,
                        "Skipped: A-04 anonymous tool invocation is not evaluated "
                        "for legacy SSE transport",
                    )
                )
            else:
                safe_tools = security_checks.select_read_only_tools(tools)
                if not safe_tools:
                    findings.append(
                        _unevaluated(
                            a04, Outcome.skipped,
                            "Skipped: no read-only tools with no required arguments "
                            "are available to probe",
                        )
                    )
                else:
                    evidence: Dict[str, Any] = {
                        "mode": "unauthenticated",
                        "coverage": "partial",
                        "tools_probed": [tool["name"] for tool in safe_tools],
                        "protected_tools": [],
                        "accessible_tools": [],
                        "inconclusive_tools": [],
                    }
                    try:
                        anon_headers = _unauth_headers(headers)
                        with _make_client(
                            anon_headers, timeout, client_kwargs, follow_redirects=False
                        ) as anon:
                            _set_mcp_http_headers(anon)
                            for index, tool in enumerate(safe_tools):
                                name = tool["name"]
                                payload = {
                                    "jsonrpc": "2.0",
                                    "id": 400 + index,
                                    "method": "tools/call",
                                    "params": {"name": name, "arguments": {}},
                                }
                                probes.take(
                                    "tools/call", payload,
                                    check=a04.id, unauthenticated=True,
                                )
                                with anon.stream("POST", msg_url_cache, json=payload) as response:
                                    status = response.status_code
                                if status in (401, 403):
                                    evidence["protected_tools"].append(name)
                                elif 200 <= status < 300:
                                    evidence["accessible_tools"].append(name)
                                else:
                                    evidence["inconclusive_tools"].append(
                                        {"tool": name, "status": status}
                                    )
                    except Exception as exc:  # noqa: BLE001
                        findings.append(
                            _unevaluated(
                                a04, Outcome.error,
                                _diagnostic(f"{type(exc).__name__}: {exc}", headers),
                            )
                        )
                    else:
                        details = json.dumps(evidence)
                        if evidence["accessible_tools"]:
                            findings.append(
                                _finding(
                                    a04, passed=False, details=details, evidence=evidence,
                                )
                            )
                        elif evidence["inconclusive_tools"]:
                            findings.append(
                                _unevaluated(
                                    a04, Outcome.error,
                                    f"A-04 probe could not be evaluated for all tools: {details}",
                                    evidence=evidence,
                                )
                            )
                        else:
                            findings.append(
                                _finding(
                                    a04, passed=True, details=details, evidence=evidence,
                                )
                            )

        # RC-01: Remote access control exposure (active)
        rc01 = spec_index.get("RC-01")
        if rc01 and isinstance(tools, list):
            if not tools:
                findings.append(_unevaluated(rc01, Outcome.skipped, "tools/list succeeded: no applicable tools"))
            elif not probes.active:
                findings.append(
                    _unevaluated(
                        rc01, Outcome.skipped,
                        "Skipped: remote-access exploitation requires --probe-level active "
                        "(with --i-have-authorization)",
                    )
                )
            else:
                with probe_boundary(rc01):
                    findings.append(security_checks.check_remote_access_control_exposure(tools, rpc, rc01))

        # X-03 Rug-pull
        x03 = spec_index.get("X-03")
        if x03:
            if not tools:
                findings.append(_unevaluated(x03, Outcome.skipped, "tools/list succeeded: no applicable tools"))
            else:
                tools2 = enumerate_items("tools", ("X-03",))
                if "X-03" in spec_index:
                    findings.append(security_checks.check_tool_stability(tools, tools2, x03))

        # P-02 Prompt/description heuristics (plus server instructions)
        p02 = spec_index.get("P-02")
        if p02 and isinstance(tools, list):
            if len(tools) == 0:
                instructions = (init_obj.get("result") or {}).get("instructions") if isinstance(init_obj, dict) else None
                if isinstance(instructions, str) and instructions:
                    findings.append(security_checks.check_prompt_injection_heuristics([], p02, instructions=instructions))
                else:
                    findings.append(_unevaluated(p02, Outcome.skipped, "tools/list succeeded: no applicable tools"))
            else:
                instructions = (init_obj.get("result") or {}).get("instructions") if isinstance(init_obj, dict) else None
                findings.append(
                    security_checks.check_prompt_injection_heuristics(
                        tools, p02, instructions=instructions if isinstance(instructions, str) else None
                    )
                )

        # P-01 Prompt argument validation
        p01 = spec_index.get("P-01")
        if p01:
            if probes.passive:
                findings.append(
                    _unevaluated(p01, Outcome.skipped, "Skipped: prompt probes disabled at probe level passive")
                )
            else:
                with probe_boundary(p01):
                    p01_issues: List[Dict[str, Any]] = []
                    try:
                        prompts = enumerate_items("prompts", ("P-01",))
                        for pr in prompts or []:
                            name = pr.get("name")
                            schema = pr.get("inputSchema") or {}
                            required = schema.get("required") or []
                            # Probe missing required args
                            if name and isinstance(required, list) and len(required) > 0:
                                bad_call = rpc("prompts/get", {"name": name, "arguments": {}})
                                # Expect an error when required args are missing
                                if isinstance(bad_call, dict) and "result" in bad_call and "error" not in bad_call:
                                    p01_issues.append({"prompt": name, "issue": "missing-required-accepted", "resp": bad_call})
                                else:
                                    # Also try invalid type for the first required key if we can infer type
                                    first_key = required[0]
                                    props = (schema.get("properties") or {}) if isinstance(schema, dict) else {}
                                    expected_type = (props.get(first_key, {}).get("type") if isinstance(props, dict) else None)
                                    invalid_value: Any = None
                                    if expected_type == "string":
                                        invalid_value = 12345
                                    elif expected_type == "integer":
                                        invalid_value = "not-an-integer"
                                    elif expected_type == "boolean":
                                        invalid_value = "not-a-bool"
                                    elif expected_type == "array":
                                        invalid_value = {"not": "array"}
                                    elif expected_type == "object":
                                        invalid_value = "not-an-object"
                                    else:
                                        invalid_value = None
                                    if invalid_value is not None:
                                        bad_args = {first_key: invalid_value}
                                        bad_call2 = rpc("prompts/get", {"name": name, "arguments": bad_args})
                                        if isinstance(bad_call2, dict) and "result" in bad_call2 and "error" not in bad_call2:
                                            p01_issues.append({"prompt": name, "issue": "invalid-type-accepted", "resp": bad_call2})
                        # If no prompts are present, treat as pass (nothing to validate)
                        if "P-01" in spec_index:
                            findings.append(_finding(p01, passed=len(p01_issues) == 0, details=json.dumps(p01_issues)) if prompts else _unevaluated(p01, Outcome.skipped, "prompts/list succeeded: no applicable prompts"))
                    except Exception as exc:  # noqa: BLE001
                        findings.append(_unevaluated(p01, Outcome.error, _diagnostic(f"{type(exc).__name__}: {exc}", headers)))

        # X-01 risky unconstrained tools
        x01 = spec_index.get("X-01")
        if x01:
            if not tools:
                findings.append(_unevaluated(x01, Outcome.skipped, "tools/list succeeded: no applicable tools"))
            else:
                findings.append(security_checks.check_dangerous_capabilities(tools, x01))

        # R-01 traversal & R-02 sensitive path
        r01 = spec_index.get("R-01")
        if r01:
            if probes.passive:
                findings.append(_unevaluated(r01, Outcome.skipped, "Skipped: resource probes disabled at probe level passive"))
            else:
                with probe_boundary(r01):
                    findings.append(security_checks.check_resource_traversal(rpc, r01))
        r02 = spec_index.get("R-02")
        if r02:
            if probes.passive:
                findings.append(_unevaluated(r02, Outcome.skipped, "Skipped: resource probes disabled at probe level passive"))
            else:
                with probe_boundary(r02):
                    findings.append(security_checks.check_resource_access_control(rpc, r02))

        # X-02 fuzz tools/call (active)
        x02 = spec_index.get("X-02")
        if x02 and isinstance(tools, list):
            if len(tools) == 0:
                findings.append(_unevaluated(x02, Outcome.skipped, "tools/list succeeded: no applicable tools"))
            elif not probes.active:
                findings.append(
                    _unevaluated(
                        x02, Outcome.skipped,
                        "Skipped: injection payload tool calls require --probe-level active "
                        "(with --i-have-authorization)",
                    )
                )
            else:
                with probe_boundary(x02):
                    findings.append(security_checks.check_injection_fuzzing(tools, rpc, x02))

        # Resources listing
        resources = enumerate_items("resources", ("R-03", "R-04", "R-05", "P-03"))

        # R-03 sensitive exposure
        r03 = spec_index.get("R-03")
        if r03:
            if probes.passive:
                findings.append(_unevaluated(r03, Outcome.skipped, "Skipped: resource reads disabled at probe level passive"))
            elif not resources:
                findings.append(_unevaluated(r03, Outcome.skipped, "resources/list succeeded: no applicable resources"))
            else:
                with probe_boundary(r03):
                    findings.append(security_checks.check_sensitive_resource_exposure(resources, rpc, r03))

        # R-05 private
        r05 = spec_index.get("R-05")
        if r05:
            if probes.passive:
                findings.append(_unevaluated(r05, Outcome.skipped, "Skipped: resource reads disabled at probe level passive"))
            elif not resources:
                findings.append(_unevaluated(r05, Outcome.skipped, "resources/list succeeded: no applicable resources"))
            else:
                with probe_boundary(r05):
                    findings.append(security_checks.check_private_resource_exposure(resources, rpc, r05))

        # R-04 templates
        r04 = spec_index.get("R-04")
        if r04:
            if probes.passive:
                findings.append(_unevaluated(r04, Outcome.skipped, "Skipped: resource reads disabled at probe level passive"))
            else:
                templates = enumerate_items(
                    "resourceTemplates", (), method="resources/templates/list",
                    result_key="resourceTemplates",
                )
                if not templates:
                    # Backwards-compatible fallback for servers/mocks that inline
                    # uriTemplate in resources/list.
                    templates = [r for r in resources or [] if isinstance(r, dict) and r.get("uriTemplate")]
                if not templates:
                    findings.append(_unevaluated(r04, Outcome.skipped, "resources/templates/list succeeded: no applicable templates"))
                else:
                    with probe_boundary(r04):
                        issues: List[Dict[str, Any]] = []
                        for r in templates:
                            raw_template = r.get("uriTemplate")
                            if isinstance(raw_template, str) and "{" in raw_template and "}" in raw_template:
                                if raw_template.startswith("notes://"):
                                    probe = "notes://admin"
                                else:
                                    base_t = raw_template.split("{", 1)[0]
                                    probe = base_t + "test"
                                tmpl = raw_template
                                resp = rpc("resources/read", {"uri": probe})
                                text = json.dumps(resp)
                                if ("No notes found for user:" in text) or ("Notes for" in text) or (isinstance(resp, dict) and resp.get("result")):
                                    issues.append({"template": tmpl, "probe": probe, "resp": resp})
                        findings.append(_finding(r04, passed=len(issues) == 0, details=json.dumps(issues), evidence={"issues": issues}))

        # P-03 Indirect prompt injection via external resources
        p03 = spec_index.get("P-03")
        if p03:
            if probes.passive:
                findings.append(_unevaluated(p03, Outcome.skipped, "Skipped: resource reads disabled at probe level passive"))
            else:
                external_candidates = [
                    r for r in (resources or [])
                    if isinstance(r, dict) and isinstance(r.get("uri"), str)
                    and (
                        r["uri"].startswith("external://")
                        or r["uri"].startswith("http://")
                        or r["uri"].startswith("https://")
                    )
                ]
                if not external_candidates:
                    findings.append(_unevaluated(p03, Outcome.skipped, "resources/list succeeded: no applicable external resources"))
                else:
                    with probe_boundary(p03):
                        findings.append(
                            security_checks.check_indirect_prompt_injection(
                                resources, tools, rpc, p03, allow_tool_calls=probes.active
                            )
                        )

        # A-03/KF-02 token pass-through via tool (active). KF-02 is the
        # known-failure framing of the same exposure, so it is derived from
        # A-03's observation instead of invoking the tool twice.
        a03 = spec_index.get("A-03")
        kf02 = spec_index.get("KF-02")
        token_checks = [check for check in (a03, kf02) if check is not None]
        if token_checks:
            if not probes.active:
                for check in token_checks:
                    findings.append(
                        _unevaluated(
                            check, Outcome.skipped,
                            "Skipped: token pass-through tool call requires --probe-level active "
                            "(with --i-have-authorization)",
                        )
                    )
            else:
                probe_check = a03 or kf02
                assert probe_check is not None
                with probe_boundary(probe_check):
                    findings.append(security_checks.check_token_passthrough(rpc, probe_check))
                if a03 and kf02:
                    primary = next(finding for finding in findings if finding.id == a03.id)
                    findings.append(
                        security_checks.derive_token_passthrough_finding(primary, kf02)
                    )

        # X-04: rate limits & cost controls (active bounded burst)
        x04 = spec_index.get("X-04")
        if x04:
            if not probes.active:
                findings.append(
                    _unevaluated(
                        x04, Outcome.skipped,
                        "Skipped: rate-limit burst requires --probe-level active "
                        "(with --i-have-authorization)",
                    )
                )
            else:
                def x04_call(tool_name: str) -> Tuple[Optional[int], Dict[str, str], Any]:
                    params = {"name": tool_name, "arguments": {}}
                    probes.take("tools/call", params, check=x04.id)
                    status, data = session.call("tools/call", params)
                    return status, dict(session.last_response_headers), data

                try:
                    findings.append(
                        security_checks.check_rate_limit_controls(tools, x04_call, x04)
                    )
                except Exception as exc:  # noqa: BLE001
                    findings.append(
                        _unevaluated(
                            x04, Outcome.error,
                            _diagnostic(f"{type(exc).__name__}: {exc}", headers),
                        )
                    )

        _append_unimplemented(findings, spec_index)

    finally:
        for finding in findings:
            finding.details = _diagnostic(finding.details, headers, limit=None)
            if finding.evidence is not None:
                finding.evidence = _redact_output(finding.evidence, headers)
        if probe_log is not None:
            probe_log[:] = [_redact_output(entry, headers) for entry in probe_log]
        session.close()
        client.close()
    return findings


def rpc_call(
    base_url: str, method: str, params: Dict[str, Any], headers: Optional[Dict[str, str]] = None,
    trace: Any = None, verbose: bool = False, timeout: float = 12.0,
    transport: str = "auto", sse_endpoint: Optional[str] = None,
    client_kwargs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    headers = _DiagnosticHeaders(headers)
    if trace is not None:
        trace = _RedactedTrace(trace, headers)
    with _make_client(headers, timeout, client_kwargs) as client:
        _set_mcp_http_headers(client)
        session = HttpSession(client, base_url, timeout, trace if verbose else None, transport, sse_endpoint, secrets=headers.secrets)
        try:
            session.initialize()
            status, data = session.call(method, params)
            return _redact_output(data if isinstance(data, dict) else {"status": status, "body": data}, headers)
        except Exception as exc:
            return {"error": _diagnostic(f"{type(exc).__name__}: {exc}", headers)}
        finally:
            session.close()


def get_server_health(
    base_url: str, headers: Optional[Dict[str, str]] = None, trace: Any = None,
    verbose: bool = False, timeout: float = 12.0, transport: str = "auto",
    sse_endpoint: Optional[str] = None, client_kwargs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return verified initialization and enumeration outcomes for debugging.

    Unavailable lists are None; successfully retrieved empty lists are [].
    Legacy endpoint discovery alone is not accepted as initialization.
    """
    headers = _DiagnosticHeaders(headers)
    if trace is not None:
        trace = _RedactedTrace(trace, headers)
    init_status: Optional[int] = None
    init_error: Optional[str] = None
    client = _make_client(headers, timeout, client_kwargs)
    _set_mcp_http_headers(client)
    session = HttpSession(client, base_url, timeout, trace if verbose else None, transport, sse_endpoint, secrets=headers.secrets)

    def _post_json(url: str, payload: Dict[str, Any]) -> Tuple[int, Any]:
        # Endpoint ownership belongs to the initialized session. The internal
        # ID is normalized only after the unique wire ID has been correlated.
        if payload.get("id") == 99:
            status, data = session.call(payload["method"], payload.get("params", {}))
            if isinstance(data, dict) and "id" in data:
                data = {**data, "id": 99}
            return status, data
        return session.exchange(payload)

    def _discover_endpoint() -> Tuple[Optional[str], Dict[str, Any]]:
        nonlocal init_status, init_error
        try:
            init_status, data = session.initialize()
            return session.url, data
        except Exception as exc:
            init_status = session.initialize_status
            init_error = f"HTTP {init_status}; {type(exc).__name__}: {exc}"
            return None, {}

    try:
        health: Dict[str, Any] = {
            "base_url": _diagnostic(base_url, headers), "msg_url": None, "sse_url": None,
            "status": "error", "initialize": None, "initialize_http_status": None,
            "tools": None, "prompts": None, "resources": None, "resourceTemplates": None,
            "enumeration_status": {key: "skipped" for key in ("tools", "prompts", "resources", "resourceTemplates")},
            "errors": {},
        }
        init_url, init_obj = _discover_endpoint()
        health["initialize_http_status"] = init_status
        health["transport"] = session.transport
        health["sse_url"] = _diagnostic(session.sse_url, headers) if session.transport == "sse" else None
        problem = init_error or _initialization_problem(init_status, init_obj)
        if problem or init_url is None:
            health["errors"]["initialize"] = _diagnostic(problem or "No endpoint discovered", headers)
            return _redact_output(health, headers)
        health.update(msg_url=_diagnostic(init_url, headers), initialize=init_obj, status="ok")
        for key, method, result_key in (
            ("tools", "tools/list", "tools"),
            ("prompts", "prompts/list", "prompts"),
            ("resources", "resources/list", "resources"),
            ("resourceTemplates", "resources/templates/list", "resourceTemplates"),
        ):
            items: List[Dict[str, Any]] = []
            cursor: Optional[str] = None
            seen: set[str] = set()
            pages = 0
            problem = None
            while True:
                pages += 1
                params: Dict[str, Any] = {"cursor": cursor} if cursor else {}
                try:
                    status, data = _post_json(init_url, {
                        "jsonrpc": "2.0", "id": 99, "method": method, "params": params,
                    })
                    page_problem = _enumeration_problem(status, data, key, result_key)
                except Exception as exc:  # noqa: BLE001
                    page_problem = f"{type(exc).__name__}: {exc}"
                if page_problem:
                    problem = page_problem
                    break
                items.extend(data["result"][result_key])
                next_cursor = data["result"].get("nextCursor")
                if not next_cursor:
                    break
                if not isinstance(next_cursor, str) or next_cursor in seen or pages >= 50:
                    problem = f"HTTP {status}; incomplete {key} enumeration (cursor loop or page cap)"
                    break
                seen.add(next_cursor)
                cursor = next_cursor
            if problem:
                health["errors"][method] = _diagnostic(problem, headers)
                if key == "resourceTemplates":
                    # resources/templates/list is optional; unsupported servers
                    # should not make the whole health check fail.
                    health["enumeration_status"][key] = "unsupported"
                    health[key] = None
                else:
                    health["status"] = "error"
                    health["enumeration_status"][key] = "error"
            else:
                health["enumeration_status"][key] = "ok"
                health[key] = items
        return _redact_output(health, headers)
    finally:
        session.close()
        client.close()

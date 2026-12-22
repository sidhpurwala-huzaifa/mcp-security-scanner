"""Regression tests for the Codex review findings on PR #46."""
import json
import sys
import time

import httpx
from click.testing import CliRunner

from src.mcp_scanner import cli, http_checks
from src.mcp_scanner.models import Finding, Outcome
from src.mcp_scanner.spec import load_spec
from src.mcp_scanner.stdio_scanner import run_checks_stdio

REAL_CLIENT = httpx.Client
VALID_AUTH = {
    "token_endpoint": "https://issuer.example/token",
    "authorization_endpoint": "https://issuer.example/auth",
    "code_challenge_methods_supported": ["S256"],
}


def init_reply(payload):
    return httpx.Response(200, json={
        "jsonrpc": "2.0", "id": payload["id"],
        "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "t", "version": "1"},
        },
    })


def reply(payload, result):
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})


def install(monkeypatch, handler):
    monkeypatch.setattr(
        http_checks.httpx, "Client",
        lambda **kw: REAL_CLIENT(**kw, transport=httpx.MockTransport(handler)),
    )


def post_handler(request, *, list_result=None):
    p = json.loads(request.content)
    method = p["method"]
    if method == "initialize":
        return init_reply(p)
    if method == "notifications/initialized":
        return httpx.Response(202)
    if method.endswith("/list"):
        key = "resourceTemplates" if method == "resources/templates/list" else method.split("/")[0]
        return reply(p, {key: list_result or []})
    return reply(p, {})


# --- P1: OAuth issuer metadata must not receive target credentials -------

def test_a02_external_issuer_metadata_request_is_credential_free(monkeypatch):
    issuer_headers = []
    seen_urls = []

    def handler(request):
        seen_urls.append(str(request.url))
        if request.method == "GET":
            if request.url.host == "example.test" and request.url.path.endswith("/oauth-protected-resource"):
                return httpx.Response(200, json={
                    "resource": "https://example.test/mcp",
                    "authorization_servers": ["https://issuer.example"],
                })
            if request.url.host == "issuer.example" and request.url.path.endswith("/oauth-authorization-server"):
                issuer_headers.append({k.lower(): v for k, v in request.headers.items()})
                return httpx.Response(200, json=VALID_AUTH)
            return httpx.Response(404)
        return post_handler(request)

    install(monkeypatch, handler)
    spec = load_spec()
    findings = http_checks.run_full_http_checks(
        "https://example.test/mcp", {"A-02": spec["A-02"]},
        headers={"Authorization": "Bearer target-secret", "Cookie": "sid=target", "X-API-Key": "target-key"},
        transport="http",
    )
    assert findings[0].status == Outcome.passed
    assert issuer_headers
    for headers in issuer_headers:
        assert "authorization" not in headers
        assert "cookie" not in headers
        assert "x-api-key" not in headers
    assert any("issuer.example" in url for url in seen_urls)


def test_a02_unsafe_issuer_url_is_rejected_without_request(monkeypatch):
    seen_urls = []

    def handler(request):
        seen_urls.append(str(request.url))
        if request.method == "GET":
            if request.url.path.endswith("/oauth-protected-resource"):
                return httpx.Response(200, json={
                    "resource": "https://example.test/mcp",
                    "authorization_servers": ["https://user:pass@issuer.example/path#fragment"],
                })
            return httpx.Response(404)
        return post_handler(request)

    install(monkeypatch, handler)
    spec = load_spec()
    findings = http_checks.run_full_http_checks(
        "https://example.test/mcp", {"A-02": spec["A-02"]}, transport="http",
    )
    assert findings[0].status == Outcome.failed
    assert "safe absolute" in findings[0].details
    assert not any("issuer.example" in url for url in seen_urls)


# --- P2: SARIF stdout must contain only the SARIF document --------------

def test_sarif_stdout_is_machine_parseable(monkeypatch):
    failed = Finding(id="X-01", title="Check", category="test", severity="high", status="fail", details="bad")
    monkeypatch.setattr(cli, "load_spec", lambda *a: {})
    monkeypatch.setattr(cli, "run_full_http_checks", lambda *a, **kw: [failed])
    result = CliRunner().invoke(cli.main, [
        "scan", "--url", "https://example.test/mcp", "--format", "sarif",
    ])
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert document["version"] == "2.1.0"
    assert "Scan failed" not in result.stdout
    assert "Scan failed" in result.stderr


def test_sarif_keeps_legacy_warning_on_stderr(monkeypatch):
    monkeypatch.setattr(cli, "load_spec", lambda *a: {})
    monkeypatch.setattr(cli, "run_full_http_checks", lambda *a, **kw: [])
    result = CliRunner().invoke(cli.main, [
        "scan", "--url", "https://example.test/mcp", "--format", "sarif", "--transport", "sse",
    ])
    json.loads(result.stdout)
    assert "experimental" in result.stderr


# --- P2: stdio notifications must not extend the deadline ---------------

def test_stdio_notification_stream_respects_deadline(tmp_path):
    script = tmp_path / "notifications.py"
    script.write_text(
        "import json, time\n"
        "while True:\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {}}), flush=True)\n"
        "    time.sleep(0.01)\n"
    )
    spec = load_spec()
    started = time.monotonic()
    findings = run_checks_stdio(
        f"{sys.executable} {script}", {"BASE-01": spec["BASE-01"]}, timeout=0.4,
    )
    elapsed = time.monotonic() - started
    assert elapsed < 3
    assert findings[0].status == Outcome.error


# --- P2: passive mode must not send negative probes / bypass budget -----

def _probe_recording_handler(seen):
    def handler(request):
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(404)
        p = json.loads(request.content)
        method = p["method"]
        if method == "initialize":
            return init_reply(p)
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return reply(p, {"tools": []})
        if method.endswith("/list"):
            key = "resourceTemplates" if method == "resources/templates/list" else method.split("/")[0]
            return reply(p, {key: []})
        return reply(p, {})

    return handler


def _assert_no_negative_probes(seen):
    for request in seen:
        assert request.headers.get("origin") is None
        assert request.headers.get("host") != "evil.tld"
        assert request.headers.get("Mcp-Session-Id") != "tampered-session"
        if request.method == "POST" and request.content:
            payload = json.loads(request.content)
            # A-01 uses raw id 3 ("tools/list"); session enumeration uses wire ids > 1000.
            assert not (payload.get("method") == "tools/list" and payload.get("id") == 3)


def test_passive_mode_skips_t01_a01_t03_without_requests(monkeypatch):
    seen = []
    install(monkeypatch, _probe_recording_handler(seen))
    spec = load_spec()
    findings = http_checks.run_full_http_checks(
        "https://example.test/mcp",
        {k: spec[k] for k in ("BASE-01", "T-01", "A-01", "T-03")},
        transport="http", probe_level="passive", max_probes=0,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["BASE-01"].status == Outcome.passed
    for check_id in ("T-01", "A-01", "T-03"):
        assert by_id[check_id].status == Outcome.skipped
        assert "passive" in by_id[check_id].details
    _assert_no_negative_probes(seen)


def test_safe_mode_probes_share_the_probe_budget(monkeypatch):
    seen = []
    install(monkeypatch, _probe_recording_handler(seen))
    spec = load_spec()
    findings = http_checks.run_full_http_checks(
        "https://example.test/mcp",
        {k: spec[k] for k in ("BASE-01", "T-01", "A-01", "T-03")},
        transport="http", probe_level="safe", max_probes=0,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["BASE-01"].status == Outcome.passed
    for check_id in ("T-01", "A-01", "T-03"):
        assert by_id[check_id].status == Outcome.error
        assert "probe budget" in by_id[check_id].details
    _assert_no_negative_probes(seen)

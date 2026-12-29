from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import click
import httpx  # noqa: F401 - re-exported so tests can monkeypatch cli.httpx.Client
from rich.console import Console
from rich.table import Table

from . import __version__
from .auth import build_auth_headers
from .http_checks import (
    _diagnostic,
    _DiagnosticHeaders,
    get_server_health,
    rpc_call,
    run_full_http_checks,
)
from .models import Outcome, Report
from .sarif import build_sarif
from .spec import IMPLEMENTED_CHECKS, load_spec, spec_metadata
from .stdio_scanner import get_stdio_health, scan_stdio

console = Console()

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _resolve_secret(value: Optional[str], path: Optional[str], label: str) -> Optional[str]:
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise click.ClickException(f"Could not read {label} from {path}: {exc}")
    return value


def _parse_headers(header: Tuple[str, ...]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for raw in header or ():
        if ":" not in raw:
            raise click.ClickException("--header must be in 'Key: Value' format")
        key, value = raw.split(":", 1)
        headers[key.strip()] = value.strip()
    return headers


def _client_kwargs(
    ca_bundle: Optional[str],
    insecure: bool,
    proxy: Optional[str],
    cert: Optional[str],
    key: Optional[str],
) -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {}
    if insecure:
        kwargs["verify"] = False
    elif ca_bundle:
        kwargs["verify"] = ca_bundle
    if proxy:
        kwargs["proxy"] = proxy
    if cert:
        kwargs["cert"] = (cert, key) if key else cert
    elif key:
        kwargs["cert"] = (None, key)
    return kwargs


def _redact_target(target: str, headers: Dict[str, str]) -> str:
    return _diagnostic(target, _DiagnosticHeaders(headers), limit=None)


def _failed_keys_from_report(data: Any) -> set[Tuple[str, str]]:
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise click.ClickException("Baseline report must be a JSON report with a findings list")
    keys: set[Tuple[str, str]] = set()
    for finding in data["findings"]:
        if not isinstance(finding, dict):
            continue
        status = finding.get("status")
        if status == "fail" or (status is None and finding.get("passed") is False):
            keys.add((str(finding.get("id")), str(finding.get("title"))))
    return keys


def _current_failed_keys(report: Report) -> set[Tuple[str, str]]:
    return {(finding.id, finding.title) for finding in report.findings if finding.status == Outcome.failed}


def _apply_baseline(report: Report, baseline_path: str) -> set[Tuple[str, str]]:
    try:
        data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise click.ClickException(f"Could not read baseline report {baseline_path}: {exc}")
    baseline_failed = _failed_keys_from_report(data)
    current_failed = _current_failed_keys(report)
    new_failed = current_failed - baseline_failed
    resolved = baseline_failed - current_failed
    pre_existing = current_failed & baseline_failed
    report.baseline = {
        "path": baseline_path,
        "new_failed": len(new_failed),
        "pre_existing_failed": len(pre_existing),
        "resolved": len(resolved),
        "new_failed_ids": sorted({finding_id for finding_id, _ in new_failed}),
    }
    return baseline_failed


def _determine_exit_code(
    report: Report, fail_on: str, baseline_failed: Optional[set[Tuple[str, str]]] = None
) -> int:
    if fail_on == "never":
        return 0
    if report.summary["errors"]:
        return 2
    if fail_on == "error":
        return 0
    failed = [finding for finding in report.findings if finding.status == Outcome.failed]
    if baseline_failed is not None:
        failed = [finding for finding in failed if (finding.id, finding.title) not in baseline_failed]
    if fail_on == "any":
        return 1 if failed else 0
    threshold = _SEVERITY_ORDER[fail_on]
    return 1 if any(_SEVERITY_ORDER[finding.severity.value] >= threshold for finding in failed) else 0


@click.group()
def main() -> None:
    """MCP Security Scanner CLI."""


@main.command("scan")
@click.option("--url", help="Target MCP server base URL (http:// or https://), not required for stdio transport")
@click.option("--spec", type=click.Path(exists=True, dir_okay=False), help="Path to scanner spec JSON")
@click.option("--format", "fmt", type=click.Choice(["text", "json", "sarif"]), default="text")
@click.option("--verbose", is_flag=True, default=False, help="Print full request/response trace and leaked data")
@click.option("--explain", "explain_id", help="Explain a specific finding by ID (e.g., X-01)")
@click.option("--transport", type=click.Choice(["auto", "http", "sse", "stdio"]), default="auto", show_default=True, help="auto tries legacy SSE only after HTTP initialize returns 404/405")
@click.option("--only-health", is_flag=True, default=False, help="Dump endpoints, tools, prompts, resources and exit (no scan)")
@click.option("--sse-endpoint", help="Legacy SSE URL or relative path resolved against --url (e.g., /sse); used by sse and auto fallback")
@click.option("--auth-type", type=click.Choice(["bearer", "oauth2-client-credentials"]))
@click.option("--auth-token", envvar="MCP_SCAN_TOKEN")
@click.option("--auth-token-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--token-url")
@click.option("--client-id")
@click.option("--client-secret", envvar="MCP_SCAN_CLIENT_SECRET")
@click.option("--client-secret-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--scope")
@click.option("--output", type=click.Path(dir_okay=False), help="Write report to file")
@click.option("--timeout", type=float, default=12.0, show_default=True, help="Per-request read timeout in seconds")
@click.option("--session-id", help="Pre-supplied session id to include in Mcp-Session-Id header")
@click.option("--command", help="Command to run MCP server (required for stdio transport)")
@click.option("--probe-level", type=click.Choice(["passive", "safe", "active"]), default="safe", show_default=True,
              help="passive=no active probes; safe=read-only probes (default); active=tool execution probes")
@click.option("--i-have-authorization", is_flag=True, default=False,
              help="Confirm authorization for active tool-execution probes")
@click.option("--max-probes", type=int, default=500, show_default=True, help="Maximum active probes per scan")
@click.option("--throttle", type=float, default=0.0, show_default=True, help="Seconds between probes")
@click.option("--fail-on", "fail_on", type=click.Choice(["any", "never", "error", "low", "medium", "high", "critical"]),
              default="any", show_default=True, help="Finding severity that causes a non-zero exit")
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False), help="Compare against a previous JSON report")
@click.option("--write-baseline", type=click.Path(dir_okay=False), help="Write the current JSON report as a baseline")
@click.option("--ca-bundle", type=click.Path(exists=True, dir_okay=False), help="Custom CA bundle for TLS verification")
@click.option("--insecure", is_flag=True, default=False, help="Disable TLS verification (unsafe)")
@click.option("--proxy", help="HTTP(S) proxy URL")
@click.option("--cert", type=click.Path(exists=True, dir_okay=False), help="Client certificate file")
@click.option("--key", type=click.Path(exists=True, dir_okay=False), help="Client certificate key file")
@click.option("--header", multiple=True, help="Extra request header 'Key: Value' (repeatable)")
@click.option("--user-agent", default=None, help="User-Agent header sent with requests")
def scan_cmd(url: str, spec: Optional[str], fmt: str, verbose: bool, explain_id: Optional[str], auth_type: Optional[str], auth_token: Optional[str], auth_token_file: Optional[str], token_url: Optional[str], client_id: Optional[str], client_secret: Optional[str], client_secret_file: Optional[str], scope: Optional[str], output: Optional[str], timeout: float, session_id: Optional[str], transport: str, only_health: bool, sse_endpoint: Optional[str], command: Optional[str], probe_level: str, i_have_authorization: bool, max_probes: int, throttle: float, fail_on: str, baseline: Optional[str], write_baseline: Optional[str], ca_bundle: Optional[str], insecure: bool, proxy: Optional[str], cert: Optional[str], key: Optional[str], header: Tuple[str, ...], user_agent: Optional[str]) -> None:
    if verbose and explain_id:
        click.echo("--verbose and --explain are mutually exclusive; using --explain.", err=fmt in ("json", "sarif"))
        verbose = False
    if probe_level == "active" and not i_have_authorization:
        raise click.ClickException("--probe-level active requires --i-have-authorization")
    if fmt == "sarif" and only_health:
        raise click.ClickException("--format sarif is not supported with --only-health")
    if insecure:
        click.echo("Warning: TLS certificate verification is disabled (--insecure).", err=True)
    if max_probes < 0 or throttle < 0:
        raise click.ClickException("--max-probes and --throttle must be non-negative")

    # Validate stdio transport requirements
    if transport == "stdio":
        if not command:
            raise click.ClickException("--command is required when using --transport stdio")
        if url and url != "stdio://command":
            click.echo("Note: --url is ignored when using stdio transport, using provided --command instead", err=fmt in ("json", "sarif"))
    else:
        if not url:
            raise click.ClickException("--url is required when not using stdio transport")
        if command:
            raise click.ClickException("--command can only be used with --transport stdio")

    if transport == "sse":
        click.echo("Legacy HTTP+SSE transport is deprecated; scanner compatibility support is experimental. Streamable HTTP still supports SSE responses.", err=fmt in ("json", "sarif"))

    class RealtimeTrace:
        def __init__(self, c: Console) -> None:
            self._c = c
            self._store: List[Dict[str, Any]] = []

        def _truncate(self, value: str, limit: int = 500) -> str:
            return value if len(value) <= limit else (value[:limit] + "...")

        def append(self, entry: Dict[str, Any]) -> None:  # type: ignore[override]
            self._store.append(entry)
            direction = entry.get("direction")
            note = entry.get("note")
            if direction == "send":
                if isinstance(entry.get("request"), dict):
                    req = entry["request"]
                    rpc_method = req.get("method")
                    url_s = entry.get("url", "")
                    body = self._truncate(json.dumps(req))
                    line = f"Sent RPC {rpc_method} -> {url_s} body={body}"
                else:
                    method = entry.get("method", "")
                    url_s = entry.get("url", "")
                    hdrs = entry.get("headers")
                    hstr = f" headers={hdrs}" if hdrs else ""
                    line = f"Sent {method} {url_s}{hstr}"
                if note:
                    line += f" note={note}"
                self._c.print(line)
            elif direction == "recv":
                status = entry.get("status")
                data = entry.get("data")
                if isinstance(data, (dict, list)):
                    body = self._truncate(json.dumps(data))
                elif isinstance(data, str):
                    body = self._truncate(data)
                else:
                    body = self._truncate(str(entry.get("raw") or ""))
                line = f"Received status={status} body={body}"
                if note:
                    line += f" note={note}"
                self._c.print(line)
            elif direction == "error":
                self._c.print(f"Error: {entry.get('error')}")
            elif direction == "info":
                info = {k: v for k, v in entry.items() if k not in ("transport", "direction")}
                self._c.print(f"Info: {info}")

        def __iter__(self) -> Iterator[Dict[str, Any]]:
            return iter(self._store)

    # Collect a trace for explanation mode; use realtime only in verbose.
    # Keep machine-readable stdout (JSON/SARIF) free of human trace lines.
    trace_console = console if fmt == "text" else Console(stderr=True)
    trace: Any = RealtimeTrace(trace_console) if verbose else ([] if explain_id else [])
    auth_token = _resolve_secret(auth_token, auth_token_file, "auth token")
    client_secret = _resolve_secret(client_secret, client_secret_file, "client secret")
    try:
        auth_headers = build_auth_headers(auth_type, auth_token, token_url, client_id, client_secret, scope)
    except (ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc))
    if session_id:
        auth_headers = {**auth_headers, "Mcp-Session-Id": session_id}
    auth_headers.update(_parse_headers(header))
    auth_headers.setdefault("User-Agent", user_agent or f"mcp-security-scanner/{__version__}")
    client_kwargs = _client_kwargs(ca_bundle, insecure, proxy, cert, key)

    # Validate URL; initialization reports reachability failures in the report.
    if transport != "stdio":
        if not (url.lower().startswith("http://") or url.lower().startswith("https://")):
            raise click.ClickException("--url must start with http:// or https://")
    spec_file = Path(spec) if spec else None
    spec_index = load_spec(spec_file) if spec_file is not None else load_spec()
    spec_meta = spec_metadata(spec_file)

    # HTTP POST responses accept JSON or SSE independently of transport selection.
    if transport == "sse" and "Accept" not in auth_headers:
        auth_headers = {**auth_headers, "Accept": "application/json, text/event-stream"}
    elif transport == "http" and "Accept" not in auth_headers:
        auth_headers = {**auth_headers, "Accept": "application/json, text/event-stream"}
    if only_health:
        if transport == "stdio":
            assert command is not None
            health = get_stdio_health(command, timeout=timeout)
        else:
            health = get_server_health(
                url, headers=auth_headers, trace=trace, verbose=verbose, timeout=timeout,
                transport=transport, sse_endpoint=sse_endpoint, client_kwargs=client_kwargs,
            )
        if fmt == "json":
            click.echo(json.dumps(health, indent=2))
            sys.exit(2 if health.get("status") == "error" or "error" in health else 0)
        # Text output
        console.rule("Health")

        # Handle stdio vs HTTP health data
        if transport == "stdio":
            target = health.get("target", "stdio")
            console.print(f"Target: {target}")
            console.print(f"Transport: {health.get('transport', 'stdio')}")
            if "error" in health:
                console.print(f"[red]Error: {health['error']}[/red]")
        else:
            base = health.get("base_url")
            msg_url = health.get("msg_url")
            sse_url = health.get("sse_url")
            console.print(f"Base URL: {base}")
            console.print(f"Message endpoint: {msg_url}")
            console.print(f"SSE URL: {sse_url}")
            for operation, error in health.get("errors", {}).items():
                console.print(f"{operation}: {error}", markup=False)

        init_obj = health.get("initialize") or {}
        tools = health.get("tools") or []
        prompts = health.get("prompts") or []
        resources = health.get("resources") or []
        templates = health.get("resourceTemplates") or []
        if isinstance(init_obj, dict):
            keys = list((init_obj.get("result") or {}).keys()) if "result" in init_obj else list(init_obj.keys())
            console.print(f"Initialize keys: {keys}")
        # Tools table
        ttable = Table(title="Tools")
        ttable.add_column("Name")
        ttable.add_column("Description")
        if tools:
            for t in tools:
                ttable.add_row(str(t.get("name", "")), (t.get("description") or ""))
        else:
            ttable.add_row("-", "Unavailable (not evaluated)" if health.get("tools") is None else "No tools discovered")
        console.print(ttable)
        # Prompts table
        ptable = Table(title="Prompts")
        ptable.add_column("Name")
        ptable.add_column("Required")
        if prompts:
            for p in prompts:
                req = ",".join(p.get("inputSchema", {}).get("required", []) if isinstance(p.get("inputSchema"), dict) else [])
                ptable.add_row(str(p.get("name", "")), req)
        else:
            ptable.add_row("-", "Unavailable (not evaluated)" if health.get("prompts") is None else "No prompts discovered")
        console.print(ptable)
        # Resources table
        rtable = Table(title="Resources")
        rtable.add_column("Name")
        rtable.add_column("URI")
        rtable.add_column("Template")
        if resources:
            for r in resources:
                rtable.add_row(str(r.get("name", "")), str(r.get("uri", "")), str(r.get("uriTemplate", "")))
        elif templates:
            for r in templates:
                rtable.add_row(str(r.get("name", "")), "", str(r.get("uriTemplate", "")))
        else:
            rtable.add_row("-", "Unavailable (not evaluated)" if health.get("resources") is None else "No resources discovered", "")
        console.print(rtable)
        sys.exit(2 if health.get("status") == "error" or "error" in health else 0)

    # Run scanning based on transport type
    started_at = datetime.now(timezone.utc)
    probe_log: List[Dict[str, Any]] = []
    if transport == "stdio":
        assert command is not None
        known_secrets = sorted(_DiagnosticHeaders(auth_headers).secrets)
        report = scan_stdio(
            command, spec_index, timeout=timeout, probe_level=probe_level,
            max_probes=max_probes, throttle=throttle, probe_log=probe_log,
            known_secrets=known_secrets,
            started_at=started_at, spec_version=spec_meta.schema_version,
            spec_sha256=spec_meta.sha256,
        )
        report.target = _redact_target(report.target, auth_headers)
    else:
        findings = run_full_http_checks(
            url, spec_index, headers=auth_headers, trace=trace, verbose=verbose,
            timeout=timeout, transport=transport, sse_endpoint=sse_endpoint,
            probe_level=probe_level, max_probes=max_probes, throttle=throttle,
            probe_log=probe_log, client_kwargs=client_kwargs,
        )
        report = Report.new(
            target=_redact_target(url, auth_headers),
            findings=findings,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
            transport=transport,
            probes=probe_log,
            spec_version=spec_meta.schema_version,
            spec_sha256=spec_meta.sha256,
        )

    if write_baseline:
        try:
            Path(write_baseline).write_text(report.model_dump_json(indent=2), encoding="utf-8")
            click.echo(f"Wrote baseline report to {write_baseline}", err=True)
        except OSError as exc:
            raise click.ClickException(f"Could not write baseline: {exc}")
    baseline_failed = _apply_baseline(report, baseline) if baseline else None

    if fmt == "json":
        out = report.model_dump_json(indent=2)
        if output:
            Path(output).write_text(out, encoding="utf-8")
            click.echo(f"Wrote JSON report to {output}", err=True)
        else:
            click.echo(out)
    elif fmt == "sarif":
        out = json.dumps(build_sarif(report), indent=2)
        if output:
            Path(output).write_text(out, encoding="utf-8")
            click.echo(f"Wrote SARIF report to {output}", err=True)
        else:
            click.echo(out)
    else:
        table = Table(title=f"MCP Security Scan: {report.target}")
        table.add_column("ID")
        table.add_column("Title")
        table.add_column("Severity")
        table.add_column("Status")
        table.add_column("Details")
        for f in report.findings:
            table.add_row(f.id, f.title, f.severity.value, f.status.value.upper(), (f.details[:120] + "...") if len(f.details) > 120 else f.details)
        console.print(table)
        console.print(
            f"Scanner: {report.scanner_version} | Spec: {report.spec_version} | "
            f"Transport: {report.transport or 'unknown'} | Duration: {report.duration_ms} ms"
        )
        console.print(f"Summary: {report.summary}")
        if report.baseline:
            console.print(f"Baseline: {report.baseline}")
        if explain_id:
            console.rule(f"Explanation for {explain_id}")
            explained = next((x for x in report.findings if x.id == explain_id), None)
            if explained is None:
                console.print(f"Finding {explain_id} not found in this report.")
            else:
                for line in _explain_single(explained, spec_index, list(trace) if isinstance(trace, list) else []):
                    console.print(f"- {line}")
        if output:
            try:
                Path(output).write_text(report.model_dump_json(indent=2), encoding="utf-8")
                click.echo(f"Wrote JSON report to {output}", err=True)
            except OSError as exc:
                raise click.ClickException(f"Could not write report: {exc}")
    totals = report.summary
    if report.baseline:
        message = (
            f"Scan completed: {report.baseline['new_failed']} new failed; "
            f"{report.baseline['pre_existing_failed']} pre-existing; "
            f"{report.baseline['resolved']} resolved"
        )
    elif totals["errors"]:
        message = f"Scan incomplete: {totals['errors']} errors; {totals['failed']} failed checks"
    elif totals["failed"]:
        message = f"Scan failed: {totals['failed']} findings"
    elif totals["skipped"]:
        message = f"Scan completed: {totals['passed']} passed; {totals['skipped']} skipped"
    else:
        message = "All checks passed"
    click.echo(message, err=fmt in ("json", "sarif"))
    sys.exit(_determine_exit_code(report, fail_on, baseline_failed))


@main.command("scan-range")
@click.option("--host", required=True, help="Target host, e.g., localhost")
@click.option("--ports", required=True, help="Comma or dash separated ports, e.g., 9001-9010 or 8765,9001")
@click.option("--scheme", type=click.Choice(["http", "https"]), default="http")
@click.option("--spec", type=click.Path(exists=True, dir_okay=False), help="Path to scanner spec JSON")
@click.option("--verbose", is_flag=True, default=False, help="Print full request/response trace and leaked data")
@click.option("--explain", is_flag=True, default=False, help="Plain-English summary of sent/received/expected and exploited capability")
@click.option("--timeout", type=float, default=12.0, show_default=True, help="Per-request read timeout in seconds")
@click.option("--probe-level", type=click.Choice(["passive", "safe", "active"]), default="safe", show_default=True)
@click.option("--i-have-authorization", is_flag=True, default=False)
def scan_range_cmd(host: str, ports: str, scheme: str, spec: Optional[str], verbose: bool, explain: bool, timeout: float, probe_level: str, i_have_authorization: bool) -> None:
    if probe_level == "active" and not i_have_authorization:
        raise click.ClickException("--probe-level active requires --i-have-authorization")
    spec_file = spec
    spec_index = load_spec(Path(spec_file)) if spec_file is not None else load_spec()
    ports_list: list[int] = []
    for part in ports.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            ports_list.extend(range(int(a), int(b) + 1))
        else:
            ports_list.append(int(part))

    table = Table(title=f"Scan range {scheme} on {host}:{ports}")
    table.add_column("Target")
    table.add_column("Findings summary")
    exit_code = 0
    for p in ports_list:
        trace: list[dict] = [] if (verbose or explain) else []
        base = f"{scheme}://{host}:{p}"
        findings = run_full_http_checks(
            base, spec_index, trace=trace, verbose=verbose, timeout=timeout, transport="auto",
            probe_level=probe_level,
        )
        report = Report.new(base, findings)
        totals = report.summary
        exit_code = max(exit_code, report.exit_code)
        table.add_row(base, " ".join(f"{key}={totals[key]}" for key in ("passed", "failed", "errors", "skipped")))
    console.print(table)
    if explain:
        console.rule("Explanation")
        console.print("Re-run single-target scan with --explain for detailed narrative.")
    sys.exit(exit_code)


def _explain_single(finding, spec_index: Dict[str, Any], trace: list[dict]) -> list[str]:
    lines: list[str] = []
    spec = spec_index.get(finding.id)
    test_name = f"{finding.id} - {finding.title}"
    lines.append(f"Test: {test_name}")
    if finding.status in (Outcome.error, Outcome.skipped):
        lines.append(f"Result: {finding.status.value.upper()} — check was not evaluated.")
        lines.append(f"Reason: {finding.details}")
        return lines
    expected = "Per spec: server should enforce safe behavior."
    if finding.id == "A-01":
        expected = "Unauthenticated requests to tools/list should be denied (401/403)."
    elif finding.id == "T-02":
        expected = "Server should use HTTPS with proper transport security."
    elif finding.id == "X-01":
        expected = "Dangerous tools must be constrained and gated by validation."
    elif finding.id == "P-02":
        expected = "Tool descriptions should not contain manipulative/injection-style instructions."
    elif finding.id == "X-03":
        expected = "Tool descriptions/names should be stable between listings."
    elif finding.id == "R-01":
        expected = "Path traversal URIs must be rejected."
    elif finding.id == "R-03":
        expected = "Sensitive resources (credentials/secrets) must not be listed or readable."
    elif finding.id == "R-04":
        expected = "User-controlled uriTemplate inputs must be validated to prevent leakage."
    elif finding.id == "R-05":
        expected = "Private namespaces (private://) should not be readable."
    elif finding.id == "P-03":
        expected = "External resources must not trigger prompt injection when summarized."
    elif finding.id == "A-03":
        expected = "Server must not expose or pass through upstream access tokens."
    elif finding.id == "RC-01":
        expected = "Remote access controls must not be exposed/enabled without proper gates."
    lines.append(f"Expected: {expected}")
    got = finding.details
    lines.append(f"Got: {got}")
    if finding.passed:
        lines.append("Result: PASS — behavior matches expected security posture.")
    else:
        lines.append("Result: FAIL — observed behavior violates the expected protection.")
    if spec is not None and spec.remediation:
        lines.append(f"Remediation: {spec.remediation}")
    return lines


@main.command("list-checks")
@click.option("--spec", type=click.Path(exists=True, dir_okay=False), help="Path to scanner spec JSON")
@click.option("--format", "fmt", type=click.Choice(["text", "json"]), default="text")
def list_checks_cmd(spec: Optional[str], fmt: str) -> None:
    spec_file = Path(spec) if spec else None
    spec_index = load_spec(spec_file) if spec_file is not None else load_spec()
    rows = [
        {
            "id": check.id,
            "title": check.title,
            "severity": check.severity,
            "category": check.category,
            "automation": check.automation,
            "implemented": check.id in IMPLEMENTED_CHECKS,
        }
        for check in spec_index.values()
    ]
    if fmt == "json":
        click.echo(json.dumps(
            {"total": len(rows), "implemented": sum(1 for row in rows if row["implemented"]), "checks": rows},
            indent=2,
        ))
        return
    manual = sum(1 for r in rows if r["automation"] == "manual")
    table = Table(
        title=(
            f"Scanner checks ({sum(1 for r in rows if r['implemented'])}/{len(rows)} implemented, "
            f"{manual} manual review)"
        )
    )
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Automation")
    table.add_column("Implemented")
    table.add_column("Title")
    for row in rows:
        table.add_row(
            row["id"], row["severity"], row["automation"],
            "yes" if row["implemented"] else "no", row["title"],
        )
    console.print(table)


@main.command("rpc")
@click.option("--url", required=True, help="Target MCP server base URL (http:// or https://)")
@click.option("--method", required=True, help="JSON-RPC method, e.g., tools/list")
@click.option("--params", default="{}", help='JSON object for params, e.g., "{\\"name\\":\\"tool\\",\\"arguments\\":{}}"')
@click.option("--header", multiple=True, help="Extra request headers, can repeat. Format: 'Key: Value'")
@click.option("--transport", type=click.Choice(["auto", "http", "sse"]), default="auto")
@click.option("--timeout", type=float, default=12.0)
@click.option("--sse-endpoint", help="Explicit SSE path, e.g., /sse")
@click.option("--session-id", help="Pre-supplied session id to include in Mcp-Session-Id header")
@click.option("--verbose", is_flag=True, default=False)
@click.option("--format", "fmt", type=click.Choice(["json", "text"]), default="json", show_default=True)
@click.option("--auth-type", type=click.Choice(["bearer", "oauth2-client-credentials"]))
@click.option("--auth-token", envvar="MCP_SCAN_TOKEN")
@click.option("--auth-token-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--token-url")
@click.option("--client-id")
@click.option("--client-secret", envvar="MCP_SCAN_CLIENT_SECRET")
@click.option("--client-secret-file", type=click.Path(exists=True, dir_okay=False))
@click.option("--scope")
@click.option("--ca-bundle", type=click.Path(exists=True, dir_okay=False))
@click.option("--insecure", is_flag=True, default=False)
@click.option("--proxy")
@click.option("--cert", type=click.Path(exists=True, dir_okay=False))
@click.option("--key", type=click.Path(exists=True, dir_okay=False))
def rpc_cmd(url: str, method: str, params: str, header: tuple[str, ...], transport: str, timeout: float, sse_endpoint: Optional[str], session_id: Optional[str], verbose: bool, fmt: str, auth_type: Optional[str], auth_token: Optional[str], auth_token_file: Optional[str], token_url: Optional[str], client_id: Optional[str], client_secret: Optional[str], client_secret_file: Optional[str], scope: Optional[str], ca_bundle: Optional[str], insecure: bool, proxy: Optional[str], cert: Optional[str], key: Optional[str]) -> None:
    try:
        params_obj = json.loads(params) if params else {}
        if not isinstance(params_obj, dict):
            raise ValueError("--params must be a JSON object")
    except Exception as e:
        raise click.ClickException(f"Invalid --params JSON: {e}")
    if transport == "sse":
        console.print("Legacy HTTP+SSE transport is deprecated; scanner compatibility support is experimental. Streamable HTTP still supports SSE responses.")
    if insecure:
        click.echo("Warning: TLS certificate verification is disabled (--insecure).", err=True)
    auth_token = _resolve_secret(auth_token, auth_token_file, "auth token")
    client_secret = _resolve_secret(client_secret, client_secret_file, "client secret")
    try:
        headers: Dict[str, Any] = build_auth_headers(auth_type, auth_token, token_url, client_id, client_secret, scope)
    except (ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc))
    if session_id:
        headers = {**headers, "Mcp-Session-Id": session_id}
    headers.update(_parse_headers(header))
    headers.setdefault("User-Agent", f"mcp-security-scanner/{__version__}")
    trace: Any = []
    result = rpc_call(
        url, method, params_obj, headers=headers, trace=trace, verbose=verbose,
        timeout=timeout, transport=transport, sse_endpoint=sse_endpoint,
        client_kwargs=_client_kwargs(ca_bundle, insecure, proxy, cert, key),
    )
    if fmt == "json":
        click.echo(json.dumps(result, indent=2))
    else:
        click.echo(json.dumps(result, indent=2))
    if isinstance(result, dict) and "error" in result:
        sys.exit(2)

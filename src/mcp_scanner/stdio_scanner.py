from __future__ import annotations

import json
import queue
import shlex
import subprocess
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, List, Optional

from . import __version__, security_checks
from .models import Finding, Outcome, Report, Severity
from .spec import SpecCheck, skip_details

_ACTIVE_ONLY = frozenset({"X-02", "A-03", "KF-02", "RC-01", "L-01", "X-04"})
_PASSIVE_SKIPPED = frozenset({"R-01", "R-02", "R-03", "P-03"})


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


def _unevaluated(spec: SpecCheck, status: Outcome, details: str) -> Finding:
    return Finding(
        id=spec.id, title=spec.title, category=spec.category,
        severity=Severity(spec.severity), status=status, details=details,
        remediation=spec.remediation, references=spec.references,
    )


class StdioClient:
    def __init__(self, cmd: str, timeout: float = 12.0) -> None:
        self.cmd = cmd
        self.timeout = timeout
        self._next_id = 0
        self._stdout_queue: Optional[queue.Queue] = None
        self._stderr_tail: deque[str] = deque(maxlen=100)
        args = shlex.split(cmd)

        try:
            self.proc = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except FileNotFoundError as e:
            raise RuntimeError(f"Command not found: {args[0]}. Error: {e}")
        except Exception as e:
            raise RuntimeError(f"Failed to start command '{cmd}': {e}")

        # Give the process a moment to start and check if it's still running
        time.sleep(0.1)
        if self.proc.poll() is not None:
            stderr_output = self._stderr_text()
            raise RuntimeError(
                f"Command '{cmd}' exited immediately with code {self.proc.returncode}. Stderr: {stderr_output}"
            )
        # Only real processes have usable pipes; unit tests pass mock objects.
        if type(self.proc).__module__ == "subprocess" and type(self.proc).__name__ == "Popen":
            self._start_readers()

    def _start_readers(self) -> None:
        out_queue: queue.Queue = queue.Queue(maxsize=1000)
        self._stdout_queue = out_queue

        def drain_stdout() -> None:
            try:
                assert self.proc.stdout is not None
                for line in self.proc.stdout:
                    try:
                        out_queue.put(line, timeout=1.0)
                    except queue.Full:
                        pass
            except Exception:
                pass
            finally:
                try:
                    out_queue.put(None, timeout=1.0)
                except Exception:
                    pass

        def drain_stderr() -> None:
            try:
                assert self.proc.stderr is not None
                for line in self.proc.stderr:
                    self._stderr_tail.append(line.rstrip("\n"))
            except Exception:
                pass

        for target in (drain_stdout, drain_stderr):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()

    def _stderr_text(self) -> str:
        if getattr(self, "_stderr_tail", None):
            return "\n".join(self._stderr_tail)
        stderr = getattr(self.proc, "stderr", None)
        if stderr is not None:
            try:
                return stderr.read()
            except Exception:
                return ""
        return ""

    def stderr_text(self) -> str:
        """Return the currently captured server stderr."""
        return self._stderr_text()

    def _send(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.proc.poll() is not None:
            return {
                "error": "process_died",
                "exit_code": self.proc.returncode,
                "stderr": self._stderr_text(),
            }
        if self.proc.stdin is None or self.proc.stdout is None:
            return {"error": "stdio_unavailable", "message": "stdin/stdout pipes not available"}
        try:
            self.proc.stdin.write(json.dumps(payload) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            return {"error": "write_failed", "message": f"Failed to write to process: {e}"}
        return None

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> Optional[Dict[str, Any]]:
        """Send a JSON-RPC notification (no id, no response expected)."""
        error = self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})
        return error

    def _read_line(self, deadline: Optional[float] = None) -> tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Read one line from stdout, honoring the configured timeout for real processes."""
        out_queue = getattr(self, "_stdout_queue", None)
        if out_queue is not None:
            wait = getattr(self, "timeout", 12.0)
            if deadline is not None:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    return None, {"error": "no_response", "message": "Timed out waiting for response"}
            try:
                line = out_queue.get(timeout=wait)
            except queue.Empty:
                return None, {
                    "error": "no_response",
                    "message": f"Timed out after {getattr(self, 'timeout', 12.0)}s waiting for response",
                }
            if line is None:
                return None, {"error": "no_response", "message": "Process returned no data (likely crashed)"}
            return line, None
        stdout = self.proc.stdout
        if stdout is None:
            return None, {"error": "stdio_unavailable", "message": "stdout pipe not available"}
        try:
            line = stdout.readline()
        except Exception as e:
            return None, {"error": "read_failed", "message": f"Failed to read from process: {e}"}
        if not line:
            return None, {"error": "no_response", "message": "Process returned no data (likely crashed)"}
        return line, None

    def send_recv(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a JSON-RPC request and return the matching response or a transport error dict."""
        if self.proc.poll() is not None:
            return {
                "error": "process_died",
                "exit_code": self.proc.returncode,
                "stderr": self._stderr_text(),
            }
        if self.proc.stdin is None or self.proc.stdout is None:
            return {"error": "stdio_unavailable", "message": "stdin/stdout pipes not available"}

        self._next_id = getattr(self, "_next_id", 0) + 1
        request_id = self._next_id
        error = self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        if error:
            return error

        has_queue = getattr(self, "_stdout_queue", None) is not None
        deadline = time.monotonic() + getattr(self, "timeout", 12.0)
        while True:
            if time.monotonic() >= deadline:
                return {"error": "no_response", "message": "Timed out waiting for matching response"}
            line, read_error = self._read_line(deadline)
            if read_error:
                return read_error
            assert line is not None
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                return {"error": "non-json", "raw": line.strip()}
            if not isinstance(parsed, dict):
                return {"error": "non-json", "raw": line.strip()}
            if not has_queue:
                # Mocked readline tests return the response for the only request.
                return parsed
            # Ignore server notifications/requests and stale responses (for
            # example a reply to notifications/initialized from naive servers).
            if "id" in parsed and parsed.get("id") == request_id:
                return parsed
            if "id" not in parsed and "method" in parsed:
                continue

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            # Terminate before closing stdout/stderr: background reader threads
            # may otherwise hold the pipe lock and block close().
            self.proc.terminate()
            time.sleep(0.1)
            if self.proc.poll() is None:
                self.proc.kill()  # Force kill if still running
        except Exception:
            pass  # Ignore errors during termination
        try:
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()
        except Exception:
            pass


def _is_process_error(resp: Any) -> bool:
    """Check if response indicates a process/communication error (not MCP protocol error)."""
    if not isinstance(resp, dict):
        return True
    if "error" in resp:
        error = resp.get("error")
        return isinstance(error, str) and error in security_checks.STDIO_TRANSPORT_ERRORS
    return False


class _ProbeBudget:
    def __init__(self, probe_level: str, max_probes: int, throttle: float,
                 log: Optional[List[Dict[str, Any]]] = None) -> None:
        self.level = probe_level
        self.max_probes = max_probes
        self.throttle = throttle
        self.log = log
        self.count = 0

    @property
    def active(self) -> bool:
        return self.level == "active"

    def take(self, method: str, params: Dict[str, Any]) -> None:
        self.count += 1
        if self.count > self.max_probes:
            raise security_checks.ProbeError(f"probe budget exhausted ({self.max_probes} requested)")
        if self.throttle > 0:
            time.sleep(self.throttle)
        if self.log is not None:
            self.log.append({"transport": "stdio", "method": method, "params": params})


def run_checks_stdio(
    cmd: str,
    spec_index: dict[str, SpecCheck],
    timeout: float = 12.0,
    probe_level: str = "safe",
    max_probes: int = 500,
    throttle: float = 0.0,
    probe_log: Optional[List[Dict[str, Any]]] = None,
    known_secrets: Optional[List[str]] = None,
) -> list[Finding]:
    if probe_level not in ("passive", "safe", "active"):
        raise ValueError(f"Unsupported probe level: {probe_level}")
    findings: list[Finding] = []
    budget = _ProbeBudget(probe_level, max_probes, throttle, probe_log)

    try:
        client = StdioClient(cmd, timeout=timeout)
    except RuntimeError as e:
        base = spec_index.get("BASE-01")
        if base:
            findings.append(_unevaluated(base, Outcome.error, f"Command failed to start: {e}"))
        return findings

    def gate(check_id: str) -> Optional[str]:
        if check_id in _ACTIVE_ONLY and not budget.active:
            return (
                "Skipped: this check invokes tools and requires --probe-level active "
                "(with --i-have-authorization)"
            )
        if probe_level == "passive" and check_id in _PASSIVE_SKIPPED:
            return "Skipped: probes disabled at probe level passive"
        return None

    def run_check(check_id: str, fn: Callable[[SpecCheck], Finding], *, static: bool = False) -> None:
        check = spec_index.get(check_id)
        if not check:
            return
        if not static:
            reason = gate(check_id)
            if reason:
                findings.append(_unevaluated(check, Outcome.skipped, reason))
                return
        try:
            findings.append(fn(check))
        except security_checks.ProbeError as exc:
            findings.append(_unevaluated(check, Outcome.error, f"transport failure: {exc}"))
        except Exception as exc:  # noqa: BLE001
            findings.append(_unevaluated(check, Outcome.error, f"{type(exc).__name__}: {exc}"))

    def checked_send_recv(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        budget.take(method, dict(params))
        resp = client.send_recv(method, params)
        if _is_process_error(resp):
            raise security_checks.ProbeError(json.dumps(resp))
        return resp

    try:
        init_params = {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-security-scanner", "version": __version__},
        }
        base = spec_index.get("BASE-01")
        init_resp: Dict[str, Any] = {}
        if base:
            init_resp = client.send_recv("initialize", init_params)
            if _is_process_error(init_resp):
                findings.append(
                    _unevaluated(base, Outcome.error, f"MCP server communication failed: {json.dumps(init_resp)}")
                )
                return findings
            ok = (
                isinstance(init_resp, dict)
                and "result" in init_resp
                and "capabilities" in init_resp.get("result", {})
            )
            findings.append(_finding(base, ok, json.dumps(init_resp), {"initialize": init_resp}))
            if ok:
                client.send_notification("notifications/initialized")

        s01 = spec_index.get("S-01")
        if s01:
            findings.append(security_checks.check_sampling_controls(init_resp, s01))

        tools_list = client.send_recv("tools/list", {})
        if _is_process_error(tools_list):
            for check_id in ["X-01", "P-02", "X-03"]:
                check = spec_index.get(check_id)
                if check:
                    findings.append(
                        _unevaluated(
                            check, Outcome.error,
                            f"Cannot complete check - MCP server died: {json.dumps(tools_list)}",
                        )
                    )
            return findings

        tools = (
            tools_list.get("result", {}).get("tools", []) if isinstance(tools_list, dict) else []
        )
        instructions: Optional[str] = None
        if isinstance(init_resp, dict):
            result_obj = init_resp.get("result")
            if isinstance(result_obj, dict) and isinstance(result_obj.get("instructions"), str):
                instructions = result_obj["instructions"]

        # Static checks
        run_check("X-01", lambda spec: security_checks.check_dangerous_capabilities(tools, spec), static=True)
        run_check(
            "P-02", lambda spec: security_checks.check_prompt_injection_heuristics(tools, spec, instructions=instructions),
            static=True,
        )

        # X-03 needs a second listing; a transport failure must not become a diff/pass.
        x03 = spec_index.get("X-03")
        if x03:
            tools_list2 = client.send_recv("tools/list", {})
            if _is_process_error(tools_list2):
                findings.append(
                    _unevaluated(x03, Outcome.error, f"Second tools/list failed: {json.dumps(tools_list2)}")
                )
            else:
                tools2 = (
                    tools_list2.get("result", {}).get("tools", [])
                    if isinstance(tools_list2, dict) else []
                )
                findings.append(security_checks.check_tool_stability(tools, tools2, x03))

        # Resource probes (safe/passive gated per check)
        run_check("R-01", lambda spec: security_checks.check_resource_traversal(checked_send_recv, spec))
        run_check("R-02", lambda spec: security_checks.check_resource_access_control(checked_send_recv, spec))

        resources: List[Dict[str, Any]] = []
        resources_error: Optional[str] = None
        if spec_index.get("R-03") or spec_index.get("P-03"):
            res_list = client.send_recv("resources/list", {})
            if _is_process_error(res_list):
                resources_error = json.dumps(res_list)
            elif isinstance(res_list, dict):
                resources = res_list.get("result", {}).get("resources", [])

        def resource_check(check_id: str, fn: Callable[[SpecCheck], Finding]) -> None:
            check = spec_index.get(check_id)
            if not check:
                return
            reason = gate(check_id)
            if reason:
                findings.append(_unevaluated(check, Outcome.skipped, reason))
            elif resources_error is not None:
                findings.append(_unevaluated(check, Outcome.error, f"resources/list failed: {resources_error}"))
            else:
                run_check(check_id, fn)

        resource_check(
            "R-03",
            lambda spec: security_checks.check_sensitive_resource_exposure(resources, checked_send_recv, spec),
        )

        run_check("X-02", lambda spec: security_checks.check_injection_fuzzing(tools, checked_send_recv, spec))
        a03 = spec_index.get("A-03")
        kf02 = spec_index.get("KF-02")
        if a03:
            run_check("A-03", lambda spec: security_checks.check_token_passthrough(checked_send_recv, spec))
            if kf02:
                primary = next(finding for finding in findings if finding.id == a03.id)
                findings.append(
                    security_checks.derive_token_passthrough_finding(primary, kf02)
                )
        elif kf02:
            run_check("KF-02", lambda spec: security_checks.check_token_passthrough(checked_send_recv, spec))
        run_check(
            "L-01",
            lambda spec: security_checks.check_audit_log_leakage(
                tools, checked_send_recv, client.stderr_text, spec,
                known_secrets=known_secrets,
            ),
        )
        run_check(
            "X-04",
            lambda spec: security_checks.check_rate_limit_controls(
                tools,
                lambda name: (
                    None,
                    {},
                    checked_send_recv("tools/call", {"name": name, "arguments": {}}),
                ),
                spec,
            ),
        )
        resource_check(
            "P-03",
            lambda spec: security_checks.check_indirect_prompt_injection(
                resources, tools, checked_send_recv, spec, allow_tool_calls=budget.active
            ),
        )
        run_check(
            "RC-01",
            lambda spec: security_checks.check_remote_access_control_exposure(tools, checked_send_recv, spec),
        )

    finally:
        client.close()

    return findings


def get_stdio_health(cmd: str, timeout: float = 12.0) -> dict[str, Any]:
    """Get health information from stdio MCP server (similar to HTTP health check)"""
    health = {
        "target": f"stdio:{cmd}",
        "transport": "stdio",
        "initialize": {},
        "tools": [],
        "prompts": [],
        "resources": [],
    }
    try:
        client = StdioClient(cmd, timeout=timeout)
    except RuntimeError as e:
        health["error"] = f"Failed to start: {e}"
        return health

    try:
        init_resp = client.send_recv("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-security-scanner", "version": __version__},
        })
        health["initialize"] = init_resp
        if _is_process_error(init_resp):
            health["error"] = f"Communication failed: {init_resp}"
            return health
        client.send_notification("notifications/initialized")

        tools_resp = client.send_recv("tools/list", {})
        if not _is_process_error(tools_resp):
            health["tools"] = tools_resp.get("result", {}).get("tools", [])
        prompts_resp = client.send_recv("prompts/list", {})
        if not _is_process_error(prompts_resp):
            health["prompts"] = prompts_resp.get("result", {}).get("prompts", [])
        resources_resp = client.send_recv("resources/list", {})
        if not _is_process_error(resources_resp):
            health["resources"] = resources_resp.get("result", {}).get("resources", [])
    except Exception as e:
        health["error"] = f"Unexpected error: {e}"
    finally:
        try:
            client.close()
        except Exception:
            pass
    return health


def scan_stdio(
    cmd: str,
    spec_index: dict[str, SpecCheck],
    *,
    timeout: float = 12.0,
    probe_level: str = "safe",
    max_probes: int = 500,
    throttle: float = 0.0,
    probe_log: Optional[List[Dict[str, Any]]] = None,
    known_secrets: Optional[List[str]] = None,
    started_at: Any = None,
    spec_version: Optional[str] = None,
    spec_sha256: Optional[str] = None,
) -> Report:
    findings = run_checks_stdio(
        cmd, spec_index, timeout=timeout, probe_level=probe_level,
        max_probes=max_probes, throttle=throttle, probe_log=probe_log,
        known_secrets=known_secrets,
    )
    # Reports must be explicit about declared-but-unimplemented checks.
    emitted = {f.id for f in findings}
    for check_id, check in spec_index.items():
        if check_id not in emitted:
            findings.append(
                _unevaluated(
                    check, Outcome.skipped,
                    skip_details(check, "Check not implemented for the stdio transport"),
                )
            )
    return Report.new(
        target=f"stdio:{cmd}",
        findings=findings,
        started_at=started_at,
        transport="stdio",
        probes=probe_log,
        spec_version=spec_version,
        spec_sha256=spec_sha256,
    )

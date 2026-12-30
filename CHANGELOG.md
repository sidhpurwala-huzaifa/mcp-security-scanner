# Changelog

## 0.1.6 - 2026-12-30

### Added

- `--probe-level {passive,safe,active}` with `--i-have-authorization`,
  `--max-probes`, `--throttle`, and probe logging; the safe default does not
  execute tool payloads.
- SARIF 2.1.0 output (`--format sarif`), `--fail-on` severity thresholds,
  `--baseline` / `--write-baseline`, and `mcp-scan list-checks`.
- Report metadata (`scanner_version`, `spec_version`, `spec_sha256`,
  `transport`, `duration_ms`, `probes`, `baseline`) and a report JSON Schema.
- Structured per-finding `evidence` where available.
- KF-04 unauthenticated remote server check, derived from A-01's
  credential-free probe without sending an extra request.
- KF-02 token pass-through exposure check, derived from A-03's active
  upstream-access probe on both HTTP and stdio without a duplicate tool call.
- L-01 audit-log leakage check for stdio: invokes a read-only tool and
  inspects captured stderr for secrets without writing raw log text or secret
  values into reports; HTTP reports the check as not observable.
- A-04 per-tool authorization safe subset: unauthenticated invocation of
  read-only tools via a credential-free HTTP client, reported as partial
  coverage (full scoped-RBAC and stdio remain out of scope).
- X-04 rate-limit/cost-control probe: active bounded burst against a read-only
  tool on HTTP and stdio, reporting 429/limit headers or response hints and
  treating a completed burst with no limit signal as a low-confidence failure.
- S-01 sampling-capability detection on HTTP and stdio, always reported as
  partial/unevaluated for HIL, rate-limit, and model-selection controls.
- Manual-review classification for SC-01, SC-02, and KF-01: reports use a
  distinct manual-review reason, and `list-checks` exposes each check's
  `automation` category.
- Auth token/secret environment variables and file inputs; TLS CA, client
  certificate, proxy, and custom header options for scan/RPC.
- Pagination support for list methods and `resources/templates/list` for R-04.
- Timeout, stderr draining, spec-shaped initialization, and
  `notifications/initialized` for stdio; transport failures are reported as
  errors instead of passes.
- Issue/PR templates, SECURITY/CONTRIBUTING docs, Dependabot, PyPI publishing,
  composite GitHub Action, and CI matrix (Python 3.10–3.13) with lint, type,
  audit, and coverage gates.

### Fixed

- A-01 unauthenticated probe no longer sends caller credentials.
- `--session-id` is preserved for HTTP/SSE sessions.
- T-01 Origin probes use the real MCP endpoint; T-03 accepts 404 invalid-session.
- A-02 skips non-OAuth servers and validates PKCE/endpoint metadata.
- Declared-but-unimplemented checks are reported as skipped.
- Report duration is measured correctly; target URLs and credentials are redacted.
- `rpc` exits non-zero on errors.
- Packaged spec is valid JSON and validated at load time; optional test-server
  dependencies moved to the `server` extra.
- Removed unused WebSocket/SSE scanner modules and the `websockets` dependency.

# Contributing

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[server,dev]"
```

## Checks before opening a PR

```bash
ruff check src tests
mypy src
bandit -q -r src/mcp_scanner -ll
python -m pytest tests/ -q --cov=src/mcp_scanner --cov-report=term
```

Please add tests for behavior changes, especially when touching transport,
redaction, probe outcome classification, or report schema fields.

## Checklist design

Checks are declared in `src/mcp_scanner/scanner_specs.json`. Checks that are
declared but not implemented are reported as `skipped` by design; run
`mcp-scan list-checks` to see coverage. When implementing a check:

- add it to `IMPLEMENTED_CHECKS` in `src/mcp_scanner/spec.py`;
- include transport-safe outcome handling (`error`/`skipped`, never a false pass);
- add unit/integration coverage.

## Pull requests

Use the pull request template, keep changes focused, and describe any change to
reporting output or CLI flags. By contributing you agree that your
contributions are licensed under the project's LICENSE.

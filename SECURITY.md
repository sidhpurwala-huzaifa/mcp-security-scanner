# Security Policy

## Reporting a vulnerability

Please do not open a public issue for suspected vulnerabilities in the scanner.
Report them privately to the maintainer (contact `huzaifas@redhat.com`) or use
GitHub's private vulnerability reporting if it is enabled for this repository.

Include:

- a description of the issue and its impact;
- reproduction steps or a minimal proof of concept;
- affected version/commit and Python version;
- whether credentials or scanned targets may be exposed.

We will acknowledge receipt and coordinate a disclosure timeline.

## Scope

This policy covers the scanner itself (`mcp_scanner`, CLI, transports,
redaction, and report handling). The bundled `insecure_mcp_server` is
deliberately vulnerable and exists only for local testing; do not deploy it.

## Rules of engagement

Only scan systems you own or are explicitly authorized to test. The default
`--probe-level safe` avoids mutating tool calls; `--probe-level active`
requires `--i-have-authorization` and executes exploitation-style probes.
Support for authorized scanning is documented in the README.

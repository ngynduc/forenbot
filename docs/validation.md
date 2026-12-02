# Validation

Validated locally on 2026-12-01:

```text
uv run pytest -q -rs
78 passed

uv run ruff check src tests
All checks passed!
```

The suite covers malformed model calls, missing configuration, SSH failures,
archive passwords and traversal, extraction limits, read-only evidence, network
isolation, command timeouts, complete-output search, interrupted recovery,
idempotent MCP retry, provenance dependencies, duplicate prevention, real
agent-browser login/submission/resume against a local site, and a complete mock
investigation through accepted answer and synchronized run completion.
It also covers manual-review proposal export with no browser or CyberDefenders
client while asserting that Forenotes start, evidence, observation, and completion
writes are idempotent. A separate test covers explicit `--no-forenotes` behavior.

The Bubblewrap tests exercised the host kernel rather than a mock. The browser
test used Chromium with `--no-sandbox` because this controller disables Chromium
user namespaces; production keeps that opt-in off by default. SIFT analysis never
falls back to unsandboxed execution.

The real environment preflight verifies the configured model, Forenotes case,
SIFT parsers, and Bubblewrap isolation before an investigation begins.

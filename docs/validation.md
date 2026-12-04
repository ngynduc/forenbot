# Validation

Validated locally on 2026-12-04:

```text
uv run pytest -q
94 passed

uv run ruff check src tests
All checks passed!
```

The suite covers malformed model calls, missing configuration, SSH failures,
archive passwords and traversal, extraction limits, read-only evidence, network
isolation, command timeouts, complete-output search, interrupted recovery, idempotent MCP
retry, provenance dependencies, duplicate prevention, and manual-review proposal
export while asserting that Forenotes start, evidence, observation, and
completion writes are idempotent. A separate test covers explicit
`--no-forenotes` behavior. The Bubblewrap tests exercise the host kernel rather
than a mock. SIFT analysis never falls back to unsandboxed execution.

The real environment preflight verifies the configured model, Forenotes case,
SIFT parsers, and Bubblewrap isolation before an investigation begins.

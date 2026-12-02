# Forenbot

Python CLI for evidence-backed forensic lab investigations on a dedicated SIFT
VM. The default local workflow stores proposed answers and their provenance for
manual review. An optional connected workflow can use CyberDefenders and
Forenotes when explicitly configured.

## Setup

Local solving requires Python 3.11+ and `uv`. Use an unprivileged SIFT account
with key-based SSH and a verified known-hosts entry. Provision tools before
investigations; Forenbot never installs them. The optional connected workflow
also requires `agent-browser` and Chromium.

```bash
uv sync --extra dev
cp .env.example .env
chmod 600 .env
# Edit .env locally. Verify the SSH fingerprint out of band before adding it.
cp examples/lab-info.example.json lab-info.json
# Paste the complete scenario and questions into lab-info.json.
uv run forenbot doctor --local
uv run forenbot solve --lab-info ./lab-info.json --evidence ./BYOVD-Hive0163.zip
# Or use an archive that is already on SIFT:
uv run forenbot solve --lab-info ./lab-info.json \
  --remote-evidence /cases/BYOVD-Hive0163/BYOVD-Hive0163.zip
uv run forenbot status
uv run forenbot trace RUN_ID --limit 100
uv run forenbot answers RUN_ID
uv run forenbot answers RUN_ID --json
```

The manual-review workflow never opens CyberDefenders, requests an OTP, or
submits an answer. It does start a Forenotes investigation by default and
synchronizes supported observations and notes to the configured case/incident.
Use `--no-forenotes` only when an entirely local run is explicitly required.
Live assistant messages, tool arguments, bounded results, and Forenotes IDs are
shown by default; pass `--quiet` to suppress them. `trace` reviews the same saved
audit trail after a run.
For the optional connected workflow:

```bash
uv run forenbot doctor
uv run forenbot run --lab-url https://cyberdefenders.org/blueteam-ctf-challenges/LAB/ \
  --evidence ./BYOVD-Hive0163.zip --case 'Demo'
uv run forenbot resume RUN_ID
```

`doctor --local` reports missing artifact parsers, checks sandbox isolation,
verifies model tool calls, and discovers the actual MCP schemas and case match.
It performs no Forenotes writes and submits no answers.
Use `--case-id` when case names are ambiguous, and `--incident-id` for an existing
incident when timeline, entity, or draft-finding records are needed.
Both options also work with `resume` when a selection is still pending.

Runs checkpoint on limits, MFA/CAPTCHA, uncertain browser feedback, or service
failures. Resolve the checkpoint and resume using the same local data directory.
For a login challenge, use the named browser session printed in the checkpoint
with `agent-browser --session NAME --headed open LOGIN_URL`, then resume.
Do not share browser session data or the encryption key.

Default limits are four cumulative active hours, 300 model turns, 600 seconds per
analysis command, and three distinct evidence-backed submissions per question.
Increase the relevant `.env` limits before resuming a run stopped by a limit.
`status` reports locally proposed or connected accepted questions, pending notes,
and the stop reason.
Exit code 0 means success, 2 means setup/error, and 3 means checkpoint/partial.

## Validation

```bash
uv run pytest
uv run ruff check .
uv run pytest -m browser       # real agent-browser against a local fixture site
uv run pytest -m sandbox       # real Bubblewrap; requires unprivileged namespaces
```

Tests use generated harmless data, mock HTTP services, and a local login site.
The real ZIP is never decrypted by tests. A local run is ready for manual review
when every question has a proposed answer with recorded supporting evidence.

See [setup](docs/setup.md), [architecture](docs/architecture.md), and
[validation results](docs/validation.md).

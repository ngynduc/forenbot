# Forenbot

Python CLI for evidence-backed forensic lab investigations on a dedicated SIFT
VM. It stores proposed answers and their provenance for manual review, and syncs
investigation records to Forenotes.

## Use the skills from any AI harness

The investigation skills live in [plugins/dfir-investigator](plugins/dfir-investigator):
a harness-agnostic plugin (Agent Skills / Agent Plugins format, plus Claude Code
and Gemini CLI manifests). The plugin also declares `forenbot mcp`, a stdio MCP
server that gives any harness Forenbot's SIFT sandbox tools: the agent runs on
your machine and analyses evidence on SIFT over SSH. `forenbot solve` loads the
same skills and drives the model itself.

## Setup

Requires Linux, Python 3.11+ and `uv` on the controller, and a SIFT VM reached
by an unprivileged account with key-based SSH and a verified known-hosts entry.
Install the SIFT tools first ([SIFT tools](docs/setup.md#sift-tools)); Forenbot
never installs them.

```bash
uv sync --extra dev
cp .env.example .env
chmod 600 .env
# Edit .env locally. Verify the SSH fingerprint out of band before adding it.
cp examples/lab-info.example.json lab-info.json
# Paste the complete scenario and questions into lab-info.json.
uv run forenbot doctor
uv run forenbot solve --lab-info ./lab-info.json --evidence ./evidence.zip
# Or use an archive that is already on SIFT:
uv run forenbot solve --lab-info ./lab-info.json \
  --remote-evidence /cases/case01/evidence.zip
# Or a disk image, memory image or folder on SIFT, used in place (read-only, not copied):
uv run forenbot solve --lab-info ./lab-info.json --evidence-path /cases/host01/disk.E01
uv run forenbot status
uv run forenbot trace RUN_ID --limit 100
uv run forenbot answers RUN_ID
uv run forenbot answers RUN_ID --json
```

### Triage an incident without a question list

A lab supplies questions; a real incident starts from an alert. `triage` asks the
standard scoping questions (scope, initial access, execution, persistence,
credentials, lateral movement, command and control, data impact, activity
window, what is still active, indicators to block) plus the incident's open
Forenotes tasks, and runs them through the same evidence-backed loop:

```bash
uv run forenbot triage --alert "EDR: ransomware note on FS-01 at 03:12 UTC" \
  --evidence-path /cases/fs01/disk.E01
# Only some questions, alert from a file, no Forenotes sync:
uv run forenbot triage --alert-file ./alert.txt --question initial-access \
  --question persistence --remote-evidence /cases/fs01/triage.zip --no-forenotes
```

A question the evidence cannot answer is answered "none found", citing what was
searched, so `answers.json` doubles as a gap list.

Forenbot never submits answers. `solve` starts a Forenotes investigation and
synchronizes supported observations and notes to the configured case/incident;
pass `--no-forenotes` for an entirely local run. Live assistant messages, tool
arguments, bounded results and Forenotes IDs are shown by default; `--quiet`
suppresses them. `trace` reviews the saved audit trail.

`doctor` reports the parsers found on SIFT, checks sandbox isolation,
verifies model tool calls, and discovers the MCP schemas and case match. It
performs no Forenotes writes.
Use `--case-id` when case names are ambiguous, and `--incident-id` for an existing
incident when timeline, entity, or draft-finding records are needed.

Runs checkpoint on limits or service failures. Fix the cause, then
`uv run forenbot resume RUN_ID` with the same local data directory.

Default limits are four cumulative active hours, 300 model turns and 600 seconds
per analysis command. Increase them in `.env` before resuming a stopped run.
`status` reports proposed questions, pending notes and the stop reason.
Exit code 0 means success, 2 means setup/error, and 3 means checkpoint/partial.
`.forenbot/` is local state and is not tracked by Git.

## Validation

```bash
uv run pytest
uv run ruff check .
uv run pytest -m sandbox       # real Bubblewrap; requires unprivileged namespaces
```

Tests use generated harmless data and mock HTTP services.
The real ZIP is never decrypted by tests. A local run is ready for manual review
when every question has a proposed answer with recorded supporting evidence.

See [setup](docs/setup.md), [architecture](docs/architecture.md), and
[validation results](docs/validation.md).

## Timeline correction

Forenotes 0.2.8 and later date a confirmed finding's timeline event from the
finding's activity time or its observations' `observedAt`, which Forenbot sends
from each observation's cited event time. Events with no such time are marked
*unverified*. For those, and for runs synced to older Forenotes versions (which
use the confirmation time), run `forenbot sync-timeline <run_id>`, review the
printed times (edit `eventTime` in the plan file if wrong), then repeat with
`--apply`. It sets the event time and Raw Evidence Ref from the cited evidence.

# Controller and SIFT setup

Install controller dependencies with `uv sync --extra dev`. The controller and
SIFT require Linux for locking and sandbox validation. `agent-browser` and
Chromium are needed only for the optional connected workflow.

If the desktop's runtime directory is unavailable, set
`FORENBOT_BROWSER_SOCKET_DIR` to a short private writable directory. Browser auth
and encrypted session storage still use agent-browser's standard user directory.
On an isolated lab controller where Chromium reports `No usable sandbox`, you
can explicitly set `FORENBOT_BROWSER_NO_SANDBOX=true`. This disables Chromium's
own sandbox only; the required SIFT analysis sandbox is always enforced.

For manual-review solving, configure the model endpoint, SIFT SSH connection,
archive password, and Forenotes endpoint/token. Browser values are unnecessary.
Endpoint URLs must be
HTTPS, except loopback HTTP for local labs. The model base URL includes the API
prefix (for example `/v1`); Forenbot appends `/chat/completions`. The model must
support Chat Completions function tools. Secrets never enter the model context.

Copy `examples/lab-info.example.json` and paste the complete lab description and
questions into it. Question IDs must be unique. The optional `format` field tells
the investigator the expected answer form.

```bash
uv run forenbot doctor --local
uv run forenbot solve --lab-info ./lab-info.json \
  --evidence ./BYOVD-Hive0163.zip
# Use this instead when the ZIP is already on SIFT:
uv run forenbot solve --lab-info ./lab-info.json \
  --remote-evidence /cases/BYOVD-Hive0163/BYOVD-Hive0163.zip
uv run forenbot answers RUN_ID
uv run forenbot answers RUN_ID --json
uv run forenbot trace RUN_ID --limit 100
```

This path never opens CyberDefenders, requests an OTP, or submits an answer. By
default it starts an investigation in the configured Forenotes case and syncs
supported records. Pass `--no-forenotes` for an explicitly offline run. It writes
the review artifact to
`.forenbot/runs/RUN_ID/answers.json` with reasoning, observations, artifact
hashes, record identifiers, command IDs, and cited output excerpts.

Use a dedicated, unprivileged SSH account. Place the private key and verified
known-hosts file on the controller. Password authentication, automatic host-key
acceptance, SSH agent forwarding, and root SSH are not supported. The remote
workspace must have space for the archive, extracted evidence, and outputs.

Provision SIFT with Python 3.11+, Bubblewrap supporting `--disable-userns`, and
unprivileged user namespaces. The worker exposes only `/usr`, `/bin`, `/sbin`,
`/lib`, `/lib64`, a minimal `/etc`, read-only evidence, and case outputs. Tools
installed only under a user's home or `/opt` are deliberately unavailable. Put
approved tools in `/usr/local` or wrap them there before running `doctor`.

The sandbox's `/work` directory persists within one run so derived files can be
used by later commands; `/previous/<command_id>` exposes prior command outputs
read-only.

The preflight requires at least one installed tool for each artifact family:

| Artifact | Supported commands/modules |
| --- | --- |
| Windows event logs | `evtx_dump.py`, `evtx_dump`, Python `Evtx` |
| Registry | `reglookup`, `rip.pl`, Python `Registry` |
| Prefetch | `prefetch`, `sccainfo`, Python `pyscca` |
| Shortcuts | `lnkinfo`, Python `LnkParse3` or `pylnk` |
| Filesystem metadata | `fls`, `istat` |
| Static binaries | `file`, `strings`, `objdump` |

`pyzipper` on SIFT is needed only for AES-encrypted ZIP entries; standard
ZipCrypto is supported with Python's standard library. No malware execution or
detonation tooling is provided. Arbitrary analysis commands are confined by the
OS sandbox; the agent policy permits static parsing only. This is not a VM
boundary: use a disposable, patched SIFT lab without unrelated secrets.

Create a **read-write** token for the existing Forenotes demo case. Set its
Streamable HTTP endpoint and token; Forenbot discovers schemas at startup.
Duplicate case names checkpoint with the matching IDs for explicit selection.
Optional incident IDs must belong to the selected case. The existing MCP only
allows findings in draft state. Forenbot writes only through the discovered MCP
tools and scopes every write to the selected case, incident, and investigation run.

## Optional connected browser adapter

Authentication uses the agent-browser encrypted auth vault and a named session.
Encrypted checkpoints in `.forenbot/browser-state/` explicitly restore session
state after restarts. Credentials go to `auth save` via stdin for the password. MFA,
CAPTCHA, access failures, unknown question layouts, and ambiguous feedback pause
the run. Resume first reconciles the site's accepted state. An interrupted
submission without definitive feedback is never automatically repeated.

The default DOM adapter uses explicit question containers (`[data-question-id]`
or `.question-card`) and answer/submit/status controls. Authenticated production
markup has not been verified. If it differs, create a local JSON file and set
`FORENBOT_BROWSER_ADAPTER` to its path. Keys are CSS selectors relative to each
question, except `question`, `login_*`, and `challenge`:

```json
{
  "question": "[data-question-id]",
  "question_id_attribute": "data-question-id",
  "prompt": ".question-text",
  "answer": "input[name=answer]",
  "submit": "button[type=submit]",
  "feedback": ".feedback",
  "format": ".answer-format",
  "accepted": "[data-status=accepted]",
  "rejected": "[data-status=rejected]",
  "login_username": "input[type=email]",
  "login_password": "input[type=password]",
  "login_submit": "button[type=submit]",
  "challenge": "iframe[src*='captcha'], input[autocomplete=one-time-code]"
}
```

The adapter never accepts model-authored JavaScript or arbitrary navigation.
Allowlist additional required login/CDN hosts explicitly in configuration.
No lab archive downloads, walkthrough searches, or guessed answer sweeps occur.

For an MFA checkpoint, load your local configuration and open the same session:

```bash
set -a
source .env
set +a
export AGENT_BROWSER_ENCRYPTION_KEY="$FORENBOT_BROWSER_ENCRYPTION_KEY"
# Set AGENT_BROWSER_SOCKET_DIR to FORENBOT_BROWSER_SOCKET_DIR if configured.
agent-browser --session forenbot-RUN_ID --session-name forenbot-RUN_ID \
  --state .forenbot/browser-state/forenbot-RUN_ID.json.enc \
  --headed open "$FORENBOT_LOGIN_URL"
# Complete the challenge in the browser, then save and close before resuming.
agent-browser --session forenbot-RUN_ID state save \
  .forenbot/browser-state/forenbot-RUN_ID.json
agent-browser --session forenbot-RUN_ID close
uv run forenbot resume RUN_ID
```

## Recovery and local records

`.forenbot/state.sqlite3` is the run journal. `runs/RUN_ID/` stores complete tool
outputs, generated scripts, model exchanges, the evidence manifest, questions,
and answer exports. Connected runs also store encrypted browser checkpoints.
Files are private by default. Back up this directory as sensitive case data;
outputs may contain evidence. Only bounded excerpts reach the model.

Forenotes writes are persisted before transmission, with stable idempotency keys
and exact payloads. Temporary failures retry the same payload; dependent writes
wait for their parent IDs. Authentication or schema errors checkpoint. Never
edit queued payloads to repair a conflict; correct the cause and resume.

If a command is interrupted, it is marked interrupted and its partial output is
retained. The remote worker has its own timeout and process-group kill. A live
remote command is not replayed on resume. A local run completes after every
question has an evidence-backed proposal. A connected run additionally requires
accepted answers and an empty Forenotes outbox.

With Forenotes enabled and an incident selected, the controller writes one
answer draft per proposed or accepted question, with its answer and supporting
observations. Resume reconciles earlier submissions before the next model turn.
An older draft can be reused when its title explicitly identifies the question
and answer. The observation tool also accepts cited hostnames, usernames and
indicators for the incident. Entity values must occur in the citation excerpt.

The agent can use `journal` to record the question, source checked, result or
gap, and next step. The latest entry for each question survives context resets
and resume. Use `history(kind="journal")` in the model tools for older entries.

### SIFT skills and Forenotes memory

Every investigation loads the packaged skills from `src/forenbot/skills/`
and receives the installed parser names from the latest SIFT preflight.
The four skills cover source selection, Windows artifacts, static file
inspection and recording evidence in Forenotes.

With Forenotes enabled, the agent starts with up to eight recent observations
and, for a selected incident, eight tasks. Its `read_forenotes` tool can page
through the incident's observations, tasks, entities, relationships, timeline,
findings and hypotheses. Without an incident, provenance reads use the current
investigation run. The controller supplies scope and validates MCP schemas.

For a notable result, the agent uses `observe` with the method, question,
artifact, command ID and exact output excerpt. It can record a directed
relationship by citing a passage showing both named entities and their action.
The controller resolves the endpoints in the selected incident and writes the
link after the supported observation. The observation preserves the link's
evidence. In offline mode the observation retains the same data locally.
A journal entry with `follow_up=true` also creates an incident task when
Forenotes and an incident are available.

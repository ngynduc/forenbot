# Controller and SIFT setup

Install controller dependencies with `uv sync --extra dev`. The controller and
SIFT require Linux for locking and sandbox validation.

Configure the model endpoint, SIFT SSH connection,
archive password, and Forenotes endpoint/token.
Endpoint URLs must be
HTTPS, except loopback HTTP for local labs. The model base URL includes the API
prefix (for example `/v1`); Forenbot appends `/chat/completions`. The model must
support Chat Completions function tools. Secrets never enter the model context.

Copy `examples/lab-info.example.json` and paste the complete lab description and
questions into it. Question IDs must be unique. The optional `format` field tells
the investigator the expected answer form.

```bash
uv run forenbot doctor
uv run forenbot solve --lab-info ./lab-info.json \
  --evidence ./evidence.zip
# Use this instead when the ZIP is already on SIFT:
uv run forenbot solve --lab-info ./lab-info.json \
  --remote-evidence /cases/case01/evidence.zip
# Or use a disk image, memory image or folder on SIFT in place (read-only, hashed, not copied):
uv run forenbot solve --lab-info ./lab-info.json \
  --evidence-path /cases/case01/disk.E01
uv run forenbot answers RUN_ID
uv run forenbot answers RUN_ID --json
uv run forenbot trace RUN_ID --limit 100
```

Forenbot never submits answers. By default `solve` starts an investigation in the configured Forenotes case and syncs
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
`/lib`, `/lib64`, `/opt`, a minimal `/etc`, read-only evidence, and case outputs.
Tools installed under a user's home are deliberately unavailable.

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

## SIFT tools

Run on the SIFT VM as the SSH account Forenbot uses. The sandbox sees `/usr`,
`/bin`, `/lib*` and `/opt` read-only, never `/home`, so nothing may live there.

SIFT already ships most artifact parsers. Install the sandbox and any gaps:

```bash
sudo apt install bubblewrap sleuthkit binutils file
java -version   # Ghidra needs a JDK 21+ under /usr; install one if missing
```

Reverse engineering tools (optional; needed for the `decompile` tool and binary
questions). Entry points go in `/opt/forenbot/bin`, extra Python modules in
`/opt/forenbot/pylib`:

```bash
sudo mkdir -p /opt/forenbot/bin /opt/forenbot/pylib
sudo chown -R "$USER": /opt/forenbot

export UV_TOOL_DIR=/opt/forenbot/uv-tools UV_TOOL_BIN_DIR=/opt/forenbot/bin
for p in speakeasy-emulator flare-floss flare-capa; do
  uv tool install --python /usr/bin/python3.12 "$p"
done
uv pip install --python /usr/bin/python3.12 --target /opt/forenbot/pylib \
  unicorn capstone lief pyghidra r2pipe
```

Run `uv` without `sudo`, and keep `--python`: a uv-downloaded Python lives under
`/home` and breaks inside the sandbox.

Download [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) and
a [rizin](https://github.com/rizinorg/rizin/releases) static build, unpack them
to `/opt`, then link them (adjust the versions):

```bash
ln -sf /opt/rizin/bin/rizin /opt/ghidra_12.2_PUBLIC/support/analyzeHeadless /opt/forenbot/bin/
```

Versions seen working (Ubuntu 24.04): Temurin JDK 25, speakeasy 2.1.0, floss 3.2.0, capa 10.0.0, Ghidra 12.2,
pyghidra 3.2.0, rizin 0.9.1. Allow 8 GB RAM for Ghidra.

Verify from the controller; the output lists the tools found per family:

```bash
uv run forenbot doctor
```

## Recovery and local records

`.forenbot/state.sqlite3` is the run journal. `runs/RUN_ID/` stores complete tool
outputs, generated scripts, model exchanges, the evidence manifest, questions,
and answer exports.
Files are private by default. Back up this directory as sensitive case data;
outputs may contain evidence. Only bounded excerpts reach the model.

Forenotes writes are persisted before transmission, with stable idempotency keys
and exact payloads. Temporary failures retry the same payload; dependent writes
wait for their parent IDs. Authentication or schema errors checkpoint. Never
edit queued payloads to repair a conflict; correct the cause and resume.

If a command is interrupted, it is marked interrupted and its partial output is
retained. The remote worker has its own timeout and process-group kill. A live
remote command is not replayed on resume. A run completes after every
question has an evidence-backed proposal.

With Forenotes enabled and an incident selected, the controller writes one
answer draft per proposed question, with its answer and supporting
observations. Resume reconciles earlier proposals before the next model turn.
An older draft can be reused when its title explicitly identifies the question
and answer. The observation tool also accepts cited hostnames, usernames and
indicators for the incident. Entity values must occur in the citation excerpt.

The agent can use `journal` to record the question, source checked, result or
gap, and next step. The latest entry for each question survives context resets
and resume. Use `history(kind="journal")` in the model tools for older entries.

### SIFT skills and Forenotes memory

Every investigation loads the packaged skills from `src/forenbot/skills/`
and receives the installed parser names from the latest SIFT preflight.
The skills cover source selection, Windows artifacts, static file
inspection, unpacking and decompiling, and recording evidence in Forenotes.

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

# dfir-investigator

Harness-agnostic skills for digital forensics and incident response. The skills
follow the [Agent Skills](https://agentskills.io) `SKILL.md` format and the
plugin follows the [Agent Plugins 1.0](https://github.com/agentplugins/agent-plugins-spec)
layout, with extra manifests for Claude Code and Gemini CLI. Nothing in it is
tied to Forenbot, SIFT, a particular lab or a particular model.

| Skill | Use for |
| --- | --- |
| `dfir-investigation` | The method every other skill plugs into: evidence handling, question framing, corroboration, citations, negative results. |
| `windows-artifacts` | Event logs, registry, execution traces, NTFS, user activity, persistence. |
| `linux-artifacts` | Auth and system logs, shell history, cron and systemd persistence, packages, file times. |
| `memory-forensics` | Volatility 3 triage of RAM captures. |
| `network-forensics` | PCAP and network log analysis with tshark and Zeek. |
| `file-triage` | Static identification of executables, scripts, documents, archives. |
| `malware-reverse-engineering` | Unpacking, decompiling and configuration extraction. |
| `forenotes-casebook` | Recording a provenance chain in [Forenotes](https://github.com/ngynduc/forenotes) over MCP. |

The skills describe what to do, not which tool API to call. Analysis can run
in two ways:

- **Remote SIFT (recommended).** The plugin declares the `forenbot-sift` MCP
  server. The agent runs on your machine and reaches a SIFT workstation over
  SSH. Commands run there in a network-less Bubblewrap sandbox with read-only
  evidence, every output is stored on your machine, and `verify_citation`
  checks each cited excerpt against it. Model keys and the Forenotes token never
  touch the SIFT VM. See [Set up remote SIFT](#set-up-remote-sift).
- **Local shell.** Without that server the agent uses the harness's own command
  execution, wherever the harness runs. The rules still apply, but nothing
  enforces them.

Forensic tools (The Sleuth Kit, python-evtx, regipy, Volatility 3, tshark,
Ghidra ...) are not bundled; SIFT has most of them.

## Install

### Claude Code

```bash
/plugin marketplace add ngynduc/forenbot
/plugin install dfir-investigator@forenbot
```

### Agent Plugins clients (Codex, Cursor, VS Code, GitHub Copilot ...)

Install the `plugins/dfir-investigator` folder with the client's plugin
installer; `plugin.json` at its root is the portable manifest.

### Gemini CLI

```bash
git clone https://github.com/ngynduc/forenbot
gemini extensions install ./forenbot/plugins/dfir-investigator
```

### Any harness that reads a skills folder

```bash
plugins/dfir-investigator/scripts/install-skills.sh            # ~/.agents/skills (Codex and others)
plugins/dfir-investigator/scripts/install-skills.sh .agents/skills   # one repository only
```

These two routes do not register the MCP server. Add it with the harness's own
command, for example `codex mcp add forenbot-sift -- forenbot mcp`, or as a stdio
server with command `forenbot` and argument `mcp`.

### Harnesses without skill support

Use the whole set as a system prompt or context file:

```bash
plugins/dfir-investigator/scripts/print-prompt.sh > dfir-investigator.md
```

## Set up remote SIFT

1. Prepare SIFT as in [Forenbot setup](../../docs/setup.md#sift-tools): an
   unprivileged account with key-based SSH, Bubblewrap and the parsers.
2. Install Forenbot on the machine that runs your agent harness, so that
   `forenbot` is on `PATH`:

   ```bash
   uv tool install git+https://github.com/ngynduc/forenbot
   ```

3. Write `~/.config/forenbot/env` (mode 600). Verify the SSH host key out of
   band before adding it to `known_hosts`.

   ```env
   FORENBOT_SSH_HOST=sift.lab.internal
   FORENBOT_SSH_USER=analyst
   FORENBOT_SSH_KEY=~/.ssh/sift_ed25519
   FORENBOT_SSH_KNOWN_HOSTS=~/.ssh/known_hosts
   # Only for password-protected evidence archives:
   FORENBOT_ARCHIVE_PASSWORD=
   ```

   Workspaces and command outputs are kept in `~/.local/share/forenbot` unless
   `FORENBOT_DATA_DIR` says otherwise.

4. Install the plugin (above). The harness starts `forenbot mcp` itself. Ask
   the agent to run `sift_check`; it reports the sandbox checks and the
   installed parser families.

`open_evidence` takes one of:

- `path`: a disk image (E01, raw, split raw), memory image, PCAP or evidence
  folder already on SIFT. It is used in place: mounted read-only at
  `/evidence`, nothing copied, and opening only lists files with size and
  modification time, so it is fast. A file is hashed (SHA-256) the first time a
  citation names it, which for a large image takes a while (up to
  `FORENBOT_ATTACH_TIMEOUT` seconds, six hours by default). Opening again or
  citing refuses a file whose size or modification time changed. Files are
  extracted from an image into `/work` with The Sleuth Kit (`fls`, `icat`,
  `tsk_recover`). The SSH user needs read access to the evidence.
- `remote_archive`: a ZIP on SIFT, copied into the workspace and extracted.
- `archive`: a ZIP on your machine, uploaded and extracted.
 `forenbot mcp` serves one harness at a time per data
directory, and it does not run alongside `forenbot solve` on the same data
directory.

| Tool | Purpose |
| --- | --- |
| `sift_check` | Connect, verify sandbox isolation, list parsers. |
| `open_evidence` | Open a disk image, memory image or folder in place, or extract a ZIP; returns `workspace_id`. |
| `list_workspaces` | Workspaces opened earlier. |
| `inventory` | Evidence paths, sizes, SHA-256. |
| `run_command` / `run_python` | Sandboxed analysis; returns `command_id` and bounded excerpts. |
| `decompile` | Ghidra decompilation in the sandbox. |
| `search_output` | Search a command's complete stored output. |
| `list_commands` | Earlier commands in a workspace. |
| `verify_citation` | Prove an excerpt is in a command's output and the artifact is in the manifest. |

## Keep notes in Forenotes without reminders

Harnesses follow project instructions more reliably than skills they may or
may not load. Put [CLAUDE.md](CLAUDE.md) (Claude Code) or the identical
[AGENTS.md](AGENTS.md) (Codex, Cursor, Copilot and others) in the folder you
run the investigation from. Gemini CLI loads `AGENTS.md` from the extension
automatically. They tell the agent to record observations and entities as it
goes, to keep one finding per question, to link entities once you confirm a
finding, and to re-read the case before each new direction.

## Connect Forenotes (optional)

`forenotes-casebook` needs the Forenotes MCP server; without it the skills keep
a local `casebook.md`. Enable MCP and create a token as described in the
[Forenotes MCP guide](https://github.com/ngynduc/forenotes/blob/main/docs/MCP.md),
then add the server in your harness. The URL and token are per deployment, so
the plugin does not ship them.

```bash
# Claude Code
claude mcp add --transport http forenotes https://forenotes.example.com/mcp \
  --header "Authorization: Bearer $FORENOTES_MCP_TOKEN"

# Gemini CLI
gemini mcp add --transport http forenotes https://forenotes.example.com/mcp \
  --header "Authorization: Bearer $FORENOTES_MCP_TOKEN"
```

```toml
# Codex (~/.codex/config.toml)
[mcp_servers.forenotes]
url = "https://forenotes.example.com/mcp"
bearer_token_env_var = "FORENOTES_MCP_TOKEN"
```

Other clients take the JSON form from the Forenotes MCP guide.

## Safety

The skills tell the agent to keep evidence read-only, treat evidence content as
untrusted, never run samples natively and never contact indicators. Through
`forenbot-sift` the sandbox enforces the first three. A harness can still run
commands in its own shell on your machine, so keep evidence off that machine
and restrict the harness's own shell where it allows. For a fully automated
run, `forenbot solve` drives the model itself with the same sandbox and stricter
checks.

## Writing or changing a skill

Keep skills generic: describe artifacts, methods and checks that apply to any
case. Never add a fact, string, constant or answer learned from a particular
lab or incident. Keep each `SKILL.md` short and move detail into
`references/`. The Forenbot test suite fails if a known lab answer appears in
the skills.

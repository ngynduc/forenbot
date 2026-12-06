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

The skills describe what to do, not which tool API to call, so the harness only
needs a way to run commands on the analysis host. Forensic tools themselves
(The Sleuth Kit, python-evtx, regipy, Volatility 3, tshark, Ghidra ...) are not
bundled; a SIFT workstation or REMnux has most of them.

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

### Harnesses without skill support

Use the whole set as a system prompt or context file:

```bash
plugins/dfir-investigator/scripts/print-prompt.sh > dfir-investigator.md
```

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
untrusted, never run samples natively and never contact indicators. A plugin
cannot enforce that: run the agent on an isolated analysis host, mount evidence
read-only and restrict its network. [Forenbot](../../README.md) is one harness
that enforces these rules with a sandbox and citation checks.

## Writing or changing a skill

Keep skills generic: describe artifacts, methods and checks that apply to any
case. Never add a fact, string, constant or answer learned from a particular
lab or incident. Keep each `SKILL.md` short and move detail into
`references/`. The Forenbot test suite fails if a known lab answer appears in
the skills.

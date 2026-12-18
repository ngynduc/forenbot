# Architecture

`cli` validates configuration and renders progress. `triage` builds lab info from
the standard incident-scoping questions and open Forenotes tasks, so an incident
without a question list runs through the same controller as a lab. `controller` owns the single
model-tool loop and checkpoints. `store` persists runs, questions, candidates,
proposals, commands, observations, local notes, and the Forenotes outbox
in SQLite.
`model` implements Chat Completions tool handling. `mcp` discovers and validates Forenotes schemas and synchronizes records.
`sift` handles verified SSH/SFTP; the self-contained `remote` worker checks and
extracts archives and executes analysis in Bubblewrap.

The model receives untrusted question text, evidence excerpts, and notes, never
credentials. It can run sandboxed shell/Python, search archived command output,
record supported observations, propose local answers, and create supported
hypotheses or incident records. It cannot invoke controller shell,
browse websites, install tools, or mutate arbitrary Forenotes cases.

The controller enforces the investigation lifecycle instead of relying only on
prompt wording: repeated analysis must produce an observation, each new
observation is followed by an investigation note, and each candidate is
immediately proposed. A rejected citation returns the model to
focused analysis so an invalid forced observation cannot loop indefinitely.

An observation must cite a manifest artifact, its hash, a record ID or offset,
and a completed command output containing a verbatim supporting excerpt.
Candidates reference observations. Local proposals are exported to `answers.json`
for manual review and never sent to a website.
This enforces provenance, not semantic truth: the operator still checks each
local answer against the lab site.

The model's skills come from `plugins/dfir-investigator/skills` (shipped in the
wheel as `forenbot/skills`). They are generic; `model.ADAPTER` maps them to
Forenbot's tools and paths.

The `decompile` tool runs `ghidra_decompile.py` (pyghidra) in the same sandbox,
so its output is a citable command record. `timeline` backs `sync-timeline`, and
`render` formats text for the Forenotes view.

Each SIFT run has a persistent writable `/work` directory for derived files and
safe working copies. Evidence remains read-only at `/evidence`; immutable command
outputs remain available at `/previous/<command_id>`.

The transport uses MCP `2025-06-18` initialization, supported by the configured
Forenotes endpoint, with JSON and SSE response decoding and schema discovery.
References: [MCP transport specification](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-06-18/basic/transports.mdx),
[Bubblewrap options](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html).

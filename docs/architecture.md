# Architecture

`cli` validates configuration and renders progress. `controller` owns the single
model-tool loop and checkpoints. `store` persists runs, questions, candidates,
proposals, commands, observations, local notes, and the Forenotes outbox
in SQLite.
`model` implements Chat Completions tool handling. Manual-review mode does not
construct a browser, but uses MCP by default to synchronize investigation records.
In connected mode, `browser` additionally performs fixed agent-browser operations.
`mcp` discovers and validates Forenotes schemas in both default workflows.
`sift` handles verified SSH/SFTP; the self-contained `remote` worker checks and
extracts archives and executes analysis in Bubblewrap.

The model receives untrusted question text, evidence excerpts, and notes, never
credentials. It can run sandboxed shell/Python, search archived command output,
record supported observations, propose local answers, and create supported
hypotheses or incident records. Connected mode can also submit answers. It cannot invoke controller shell,
navigate arbitrary websites, install tools, or mutate arbitrary Forenotes cases.

The controller enforces the investigation lifecycle instead of relying only on
prompt wording: repeated analysis must produce an observation, each new
observation is followed by an investigation note, and each candidate is
immediately proposed or submitted. A rejected citation returns the model to
focused analysis so an invalid forced observation cannot loop indefinitely.

An observation must cite a manifest artifact, its hash, a record ID or offset,
and a completed command output containing a verbatim supporting excerpt.
Candidates reference observations. Local proposals are exported to `answers.json`
for manual review and never sent to a website. In connected mode, a rejected
answer requires a new observation from analysis performed after rejection;
duplicate guesses are rejected locally.
This enforces provenance, not semantic truth: the operator still checks each
local answer against the lab site.

Each SIFT run has a persistent writable `/work` directory for derived files and
safe working copies. Evidence remains read-only at `/evidence`; immutable command
outputs remain available at `/previous/<command_id>`.

The transport uses MCP `2025-06-18` initialization, supported by the configured
Forenotes endpoint, with JSON and SSE response decoding and schema discovery.
References: [MCP transport specification](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-06-18/basic/transports.mdx),
[Bubblewrap options](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html).

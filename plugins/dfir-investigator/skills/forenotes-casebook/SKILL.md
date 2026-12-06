---
name: forenotes-casebook
description: Persist an investigation to a Forenotes case through its MCP server (run, evidence, observations, hypotheses, timeline, entities, links, tasks, draft findings). Use when a Forenotes MCP server is connected, or to read what other investigators already recorded.
---

# Forenotes casebook

Forenotes is a DFIR case notebook with an MCP interface. Its server also sends
writing instructions; follow them for wording and layout. If no Forenotes tools
are available, keep the same structure in a local `casebook.md` instead.

## Find the case

1. `list_cases({ query })` with the case or client name the user gave. Several
   plausible matches: ask the user before writing. Use the returned `id`.
2. `list_incidents({ caseId, query })` when the work belongs to an incident.
3. Read before you work: `search_case`, `get_observations`, `get_hypotheses`,
   `get_timeline`, `get_entities`, `get_relationships`, `get_findings`,
   `get_tasks`. Page with `offset`/`limit` while `hasMore` is true. Records
   from other investigators are leads: verify them against the evidence before
   relying on them.

Never invent IDs. Use only IDs returned by the server.

Come back to these reads during the work, not only at the start: before
choosing the next step, after a dead end, and every few commands. The recorded
observations, hypotheses and tasks show what is settled and what was already
ruled out, which is what keeps the investigation from drifting.

## Write the provenance chain

Every write takes an `idempotencyKey`. Build it from stable parts (for example
`<run>:<kind>:<local id>`) so a retry returns the original record instead of a
duplicate.

1. `start_investigation_run` for the case.
2. `register_evidence` for each source you analyse: name, type, an opaque
   source locator (path on the analysis host), SHA-256 and size.
3. `create_observation` for each verified fact, citing at least one evidence
   ID. In the text: the fact first, then *Method:* (tool, field, record ID or
   offset, command) and the verbatim excerpt, then *Uncertainty:*.
4. `create_hypothesis` for an inference, citing the observations that support
   it and saying how to confirm or refute it.
5. `add_timeline_event` for a dated event, using the timestamp shown in the
   cited excerpt (normalised to UTC, original kept in the text).
6. `create_entity` as soon as a host, account or indicator turns up, taken
   literally from cited output (set the specific indicator type: sha256,
   domain, ip, url, file path ...). `link_entities` only when a record explicitly shows the
   relationship, such as a logon event naming both a host and an account; a
   list of unrelated names is not a relationship.
7. `create_task` for a gap worth handing to another investigator: what is
   missing, what was covered, the next source to try.
8. One question, one finding. `create_draft_finding` once observations
   answer a question: title `<question> — <answer>`, conclusion first, then
   reasoning, with `severity` and `confidence`. If that question already has a
   finding, `update_draft_finding` instead. Findings stay drafts; a human
   confirms them.
9. When a finding is confirmed (the user says so, or `get_findings` shows
   `status: confirmed`), `link_entities` from the finding (`sourceType`
   `finding`) to each system, account and indicator entity in its supporting
   observations: `observed_on` for hosts, `used_account` for accounts,
   `contains_ioc` for the indicator that is the answer, `references` for other
   indicators. Never link an unconfirmed finding. Links need an active run.
10. `complete_investigation_run` when you stop, with a summary of answers,
   open gaps and failed approaches.

Corrections go through the matching `update_*` tool; Forenotes keeps the
before/after audit. There are no delete tools.

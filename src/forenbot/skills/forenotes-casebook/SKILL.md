---
name: forenotes-casebook
description: Read case memory and persist cited results, entities, supported links and follow-up work.
---

Start or resume by reading the saved case observations. Use read_forenotes
with collection observations, entities, relationships, hypotheses, timeline,
findings or tasks, plus offset and limit for another page. Incident records may
come from other investigators. Verify a relevant fact against this run's evidence
before proposing an answer. history(kind="note") shows this run's outgoing writes.

For a notable successful parse, call observe. Include a manifest artifact,
record/offset, command ID and contiguous literal output. Set method to the parser and field examined,
question_id to the active question, and describe the uncertainty. Supply entities with
literal hostname, username or indicator values from the cited output. For an IOC
set indicator_type to its specific type, for example sha256, domain or ip.
When the fact is a dated event, set event_time to the timestamp shown in a cited
excerpt (include it in the excerpt). It becomes the Forenotes timeline time.

When a record explicitly shows a relationship, include it in observe.relationships.
Example: a logon record naming host WS01 and user analyst supports source
{"kind":"hostname","value":"WS01"}, link_type "used_account", target
{"kind":"username","value":"analyst"}. Include both endpoints in entities and
copy the citation excerpt showing the action into relationship.excerpt. A list
of unrelated names is insufficient. Use note(kind="hypothesis") for an
unverified association and describe how to check it.

Use note(kind="timeline") for a supported dated event. Use journal for a gap
and optional incident follow-up. Create a candidate as soon as support answers
a question. Set severity and confidence on it, and start reasoning with the
conclusion. The controller synchronizes draft findings, scopes writes and
resolves entity IDs. In offline mode the observation retains entities and links
locally. Raw command output remains available by command ID.

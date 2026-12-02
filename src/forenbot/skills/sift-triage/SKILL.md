---
name: sift-triage
description: Select a source, reuse previous SIFT results, and pivot after a negative search.
---

Start with one question and the fact needed to answer it. Review question_journal,
forenotes_memory, and available SIFT parsers in sift_tools. Use read_forenotes for
another page of case records when available. Treat saved records as leads.
Use history and search_output to recover the command ID and exact excerpt of a
previous result. Check inventory for the original artifact path and SHA-256.

Choose the smallest relevant source. Use analyze for an installed CLI or python
for an installed parser module. Probe an unlisted dependency once if necessary.
In /work keep derived tables with original paths, record IDs and time zones.
Print a few matching records. Inspect stderr as well as stdout when a shell
pipeline exits zero. Reuse a completed parse across questions.

After a verified result that answers a question, identifies an entity, establishes
a relationship or narrows the incident timeline, call observe immediately.
Record the method, question and limitations. A repeated file listing or tool
version belongs in local history. For an exhausted source call journal with
its coverage, missing fact and a different next source. Set follow_up=true
when the next step is worth retaining as an incident task for other investigators.

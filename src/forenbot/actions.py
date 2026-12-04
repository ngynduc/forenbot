import hashlib
import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from forenbot.casebook import existing_entity, read_page, sync_follow_up
from forenbot.errors import Checkpoint, ToolError
from forenbot.remote.archive import sha256
from forenbot.store import now
from forenbot.timeline import utc


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Inventory(Arguments):
    contains: str = ""
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=100)


class Analyze(Arguments):
    command: str = Field(min_length=1, max_length=20000)


class Decompile(Arguments):
    path: str = Field(pattern="^/(evidence|work|previous)/", max_length=2000)
    targets: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Function address (0x...), function or import name, or string text; "
        "imports and strings decompile the functions that reference them. "
        "Empty lists imports and functions. For code reported outside any function, "
        "pass its start address.",
    )


class History(Inventory):
    kind: str = Field(pattern="^(command|observation|candidate|submission|note|journal)$")


class Python(Arguments):
    script: str = Field(min_length=1, max_length=50000)


class SearchOutput(Arguments):
    command_id: str
    contains: str = ""
    stream: str = Field(default="stdout", pattern="^(stdout|stderr)$")
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=100)


def clip(limit: int):
    # Overlong free text is truncated instead of failing the whole tool call.
    return BeforeValidator(lambda value: value[:limit] if isinstance(value, str) else value)


class Citation(BaseModel):
    # Extra keys (e.g. artifact_sha256, which the controller fills in) are ignored, not rejected.
    model_config = ConfigDict(extra="ignore")
    artifact_path: str = Field(min_length=1)
    record_or_offset: str = Field(default="see excerpt", min_length=1)
    command_id: str
    excerpt: str | None = Field(default=None, min_length=8, max_length=4000)
    line: int | None = Field(
        default=None,
        ge=1,
        description="Output line number from search_output; the controller copies that line "
        "as the excerpt. Use instead of excerpt to avoid retyping.",
    )
    stream: str = Field(default="stdout", pattern="^(stdout|stderr)$")

    @model_validator(mode="after")
    def excerpt_or_line(self):
        if self.excerpt is None and self.line is None:
            raise ValueError("Provide excerpt or line")
        return self


class EntityRef(Arguments):
    kind: Literal["hostname", "username", "indicator"]
    value: str = Field(min_length=1, max_length=500)


class Entity(EntityRef):
    indicator_type: str | None = Field(default=None, min_length=1, max_length=80)


class Relationship(Arguments):
    source: EntityRef
    target: EntityRef
    link_type: Literal["used_account", "observed_on", "contains_ioc", "related_to"]
    excerpt: str = Field(min_length=8, max_length=4000)


class ReadForenotes(Arguments):
    collection: Literal["entities", "relationships", "timeline", "tasks",
                        "observations", "hypotheses", "findings"]
    limit: int = Field(default=10, ge=1, le=50)
    offset: int = Field(default=0, ge=0)


class Journal(Arguments):
    follow_up: bool = False
    question_id: str
    source_checked: Annotated[str, clip(500)] = Field(min_length=1, max_length=500)
    result_or_gap: Annotated[str, clip(1000)] = Field(min_length=1, max_length=1000)
    next_step: Annotated[str, clip(500)] = Field(min_length=1, max_length=500)
    # Other questions waiting on the same gap; skipped with this one when its focus ends.
    blocks: list[str] = Field(default_factory=list, max_length=50)


class Observation(Arguments):
    question_id: str | None = None
    method: str | None = Field(default=None, min_length=1, max_length=300)
    relationships: list[Relationship] = Field(default_factory=list, max_length=20)
    entities: list[Entity] = Field(default_factory=list, max_length=20)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=10000)
    uncertainty: str = Field(min_length=1, max_length=2000)
    event_time: str | None = Field(
        default=None,
        max_length=40,
        description="When the observed event happened (ISO 8601, UTC unless offset given), "
        "copied from a cited excerpt. Omit for static facts and file compile times.",
    )
    citations: list[Citation] = Field(min_length=1, max_length=10)


class Candidate(Arguments):
    question_id: str
    answer: str = Field(min_length=1, max_length=1000)
    reasoning: str = Field(min_length=1, max_length=5000)
    severity: Literal["critical", "high", "medium", "low"] | None = Field(
        default=None, description="Incident severity of this finding."
    )
    confidence: Literal["high", "medium", "low"] | None = Field(
        default=None, description="Confidence that the evidence supports the answer."
    )
    observation_ids: list[str] = Field(min_length=1, max_length=20)


class Submit(Arguments):
    candidate_id: str


class Note(Arguments):
    kind: str = Field(pattern="^(hypothesis|timeline|entity|draft_finding)$")
    observation_ids: list[str] = Field(min_length=1, max_length=20)
    fields: dict


class Pause(Arguments):
    reason: str = Field(min_length=1, max_length=5000)


SCOPE_FIELDS = {"runId", "idempotencyKey", "caseId", "incidentId", "observationIds"}


DEFINITIONS = {
    "read_forenotes": (ReadForenotes, "Read a page from the selected Forenotes case or incident."),
    "journal": (Journal, "Record a question-specific search, result or gap, and next step."),
    "inventory": (Inventory, "List manifest evidence paths, sizes and SHA-256 hashes."),
    "history": (
        History,
        "Search saved commands, observations, candidates, submissions or MCP notes.",
    ),
    "analyze": (Analyze, "Run a static-analysis shell command in the SIFT sandbox."),
    "decompile": (
        Decompile,
        "Ghidra decompiler for a native binary (PE, ELF, Mach-O, dumped image). Use for any "
        "question about what code does. Analysis is cached per sample.",
    ),
    "python": (Python, "Run your generated static-analysis Python script in the SIFT sandbox."),
    "search_output": (
        SearchOutput,
        "Search the complete archived command output; literal substring.",
    ),
    "observe": (Observation, "Record a verified observation with artifact and output citations."),
    "candidate": (Candidate, "Persist an evidence-supported candidate answer for a question."),
    "submit": (
        Submit,
        "Submit a recorded candidate; requires support and enforces attempt limits.",
    ),
    "note": (
        Note,
        "Record a supported hypothesis, timeline, entity or draft finding using MCP fields.",
    ),
    "checkpoint": (Pause, "Pause with evidence gaps and failed approaches when unable to proceed."),
}


def tool_schemas(local_mode: bool = False, forenotes_enabled: bool = True) -> list[dict]:
    definitions = dict(DEFINITIONS)
    if not forenotes_enabled:
        definitions.pop("read_forenotes")
    if local_mode:
        definitions.pop("submit")
        definitions["propose_answer"] = (
            Submit,
            "Store an evidence-supported candidate answer locally for operator review.",
        )
        if not forenotes_enabled:
            definitions["note"] = (
                Note,
                "Store a supported hypothesis, timeline, entity, or draft finding locally.",
            )
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": description,
                "parameters": arguments.model_json_schema(),
            },
        }
        for name, (arguments, description) in definitions.items()
    ]


def contains_excerpt(path: Path, text: str) -> bool:
    tail = ""
    with path.open(errors="replace") as handle:
        while chunk := handle.read(65536):
            combined = tail + chunk
            if text in combined:
                return True
            tail = combined[-len(text) :]
    return False


NORMALIZED_MATCH_BYTES = 32 * 1024**2


def resolve_excerpt(path: Path, excerpt: str | None, line: int | None) -> str | None:
    """Return the literal output text a citation refers to, or None when absent."""
    if line is not None:
        with path.open(errors="replace") as handle:
            for number, text in enumerate(handle, 1):
                if number == line:
                    text = text.rstrip("\r\n")[:4000]
                    return text if len(text) >= 8 else None
        return None
    assert excerpt is not None
    if contains_excerpt(path, excerpt):
        return excerpt
    tokens = excerpt.split()
    # shortcut: whitespace-tolerant match loads the output in memory; skipped above 32 MiB.
    if not tokens or path.stat().st_size > NORMALIZED_MATCH_BYTES:
        return None
    pattern = r"\s+".join(re.escape(token) for token in tokens)
    match = re.search(pattern, path.read_text(errors="replace"))
    return match.group(0) if match else None


class Actions:
    def __init__(self, controller):
        self.c = controller
        self.store, self.run_id = controller.store, controller.run_id

    def dispatch(self, name: str, raw: str) -> dict:
        definitions = dict(DEFINITIONS)
        if self.c.local_mode:
            definitions.pop("submit")
            definitions["propose_answer"] = (Submit, "")
        if name not in definitions:
            raise ToolError("Unknown tool")
        try:
            args = definitions[name][0].model_validate_json(raw)
        except ValidationError as exc:
            errors = [{"path": list(e["loc"]), "error": e["msg"]} for e in exc.errors()]
            raise ToolError("Malformed tool arguments: " + json.dumps(errors)) from exc
        return getattr(self, "submit" if name == "propose_answer" else name)(args)

    def journal(self, args: Journal) -> dict:
        if args.question_id not in self.c.questions:
            raise ToolError("Unknown question ID")
        if unknown := set(args.blocks) - set(self.c.questions):
            raise ToolError(f"Unknown question ID in blocks: {sorted(unknown)}")
        if (
            args.follow_up
            and self.c.forenotes_enabled
            and self.c.incident_id
            and "create_task" not in self.c.mcp.tools
        ):
            raise ToolError(
                "Forenotes create_task unavailable; journal locally with follow_up=false"
            )
        entry = args.model_dump(exclude_defaults=True)
        record_id = self.store.add(self.run_id, "journal", entry)
        sync_follow_up(self.c, entry)
        return {"journal_id": record_id, "next_question": self.c.next_question()}

    def read_forenotes(self, args: ReadForenotes) -> dict:
        return read_page(self.c, args.collection, args.limit, args.offset)

    def inventory(self, args: Inventory) -> dict:
        files = [
            f for f in self.c.manifest["files"] if args.contains.casefold() in f["path"].casefold()
        ]
        return {"total": len(files), "items": files[args.offset : args.offset + args.limit]}

    def analyze(self, args: Analyze) -> dict:
        return self.c.sift.execute(
            self.store, self.run_id, command=args.command, timeout=self.c.remaining_command_time()
        )

    def decompile(self, args: Decompile) -> dict:
        script = files("forenbot").joinpath("ghidra_decompile.py").read_text()
        header = f"SAMPLE = {args.path!r}\nTARGETS = {args.targets!r}\n"
        return self.c.sift.execute(
            self.store,
            self.run_id,
            script=header + script,
            timeout=self.c.remaining_command_time(),
        )

    def history(self, args: History) -> dict:
        records = (
            self.store.writes(self.run_id)
            if args.kind == "note"
            and self.c.forenotes_enabled
            else self.store.records(self.run_id, args.kind)
        )
        matches = [
            record
            for record in records
            if args.contains.casefold() in json.dumps(record).casefold()
        ]
        return {"total": len(matches), "items": matches[args.offset : args.offset + args.limit]}

    def python(self, args: Python) -> dict:
        return self.c.sift.execute(
            self.store, self.run_id, script=args.script, timeout=self.c.remaining_command_time()
        )

    def search_output(self, args: SearchOutput) -> dict:
        record = self.store.record(self.run_id, args.command_id, "command")["data"]
        path = self.store.run_dir(self.run_id) / record[args.stream]
        items, matches = [], 0
        with path.open(errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                if args.contains.casefold() in line.casefold():
                    if matches >= args.offset and len(items) < args.limit:
                        column = max(0, line.casefold().find(args.contains.casefold()) - 200)
                        items.append(
                            {
                                "line": number,
                                "column": column,
                                "text": line[column : column + 2000].rstrip(),
                                "truncated": column > 0 or len(line) > column + 2000,
                            }
                        )
                    matches += 1
        return {"matches": matches, "items": items}

    def observe(self, args: Observation) -> dict:
        if args.question_id is not None and args.question_id not in self.c.questions:
            raise ToolError("Unknown question ID")
        manifest = {f["path"]: f for f in self.c.manifest["files"]}
        citations = []
        for citation in args.citations:
            artifact_path = citation.artifact_path
            if artifact_path.startswith("/evidence/"):
                artifact_path = artifact_path[len("/evidence/") :]
            artifact_path = artifact_path.removeprefix("./")
            artifact = manifest.get(artifact_path)
            if not artifact:
                suffix = "/" + artifact_path
                matches = [item for path, item in manifest.items() if path.endswith(suffix)]
                if len(matches) == 1:
                    artifact = matches[0]
                    artifact_path = artifact["path"]
            if not artifact:
                raise ToolError(
                    "Citation must reference an actual manifest artifact; use inventory to copy "
                    "the path (the /evidence/ prefix is optional)"
                )
            try:
                command = self.store.record(self.run_id, citation.command_id, "command")
            except ToolError as exc:
                recent = [
                    item["id"] for item in self.store.records(self.run_id, "command")[-5:]
                ]
                raise ToolError(
                    "Unknown command ID; copy the exact command_id returned by analyze/python. "
                    "Recent command IDs: " + ", ".join(recent)
                ) from exc
            # A non-zero exit (grep without match, broken pipe) still leaves verifiable output.
            if command["data"]["status"] != "completed":
                raise ToolError("Citations require a completed analysis command")
            output = self.store.run_dir(self.run_id) / command["data"][citation.stream]
            digest = sha256(output)
            if digest != command["data"][citation.stream + "_sha256"]:
                raise Checkpoint("Archived command output changed; provenance verification failed")
            excerpt = resolve_excerpt(output, citation.excerpt, citation.line)
            if excerpt is None:
                raise ToolError(
                    "Cited excerpt is not present in the recorded command output; call "
                    "search_output with this exact command_id and cite its line number "
                    "(line) or copy a contiguous literal substring without elisions"
                )
            citations.append(
                {
                    **citation.model_dump(exclude={"line"}),
                    "excerpt": excerpt,
                    "artifact_path": artifact_path,
                    "artifact_sha256": artifact["sha256"],
                    "output_sha256": digest,
                    "output_reference": output.name,
                    "command_created": command["created"],
                }
            )
        endpoints = {(entity.kind, entity.value) for entity in args.entities}
        if len(endpoints) != len(args.entities):
            raise ToolError("Specify each entity only once")
        if (
            args.relationships
            and self.c.forenotes_enabled
            and self.c.incident_id
            and "link_entities" not in self.c.mcp.tools
        ):
            raise ToolError("This Forenotes server does not advertise link_entities")
        for edge in args.relationships:
            if edge.source == edge.target or any(
                (ref.kind, ref.value) not in endpoints for ref in (edge.source, edge.target)
            ):
                raise ToolError("A relationship requires two distinct entities on this observation")
        # Unverified entities and edges are dropped, not fatal: rejecting the whole observation
        # cost a turn per retry (26 of 93 observe calls in run 8db7f497).
        excerpts = [cite["excerpt"] for cite in citations]
        entities = [e for e in args.entities if any(e.value in x for x in excerpts)]
        kept = {(e.kind, e.value) for e in entities}
        relationships = [
            edge
            for edge in args.relationships
            if {(edge.source.kind, edge.source.value), (edge.target.kind, edge.target.value)}
            <= kept
            and edge.source.value in edge.excerpt
            and edge.target.value in edge.excerpt
            and any(edge.excerpt in x for x in excerpts)
        ]
        dropped = [e.value for e in args.entities if (e.kind, e.value) not in kept]
        edges_dropped = len(args.relationships) - len(relationships)
        # Same rule as entities: an event time must be readable in a cited excerpt.
        stamp = (args.event_time or "")[:19].replace("T", " ")
        event_time = args.event_time
        if not (utc(event_time or "") and any(stamp in x.replace("T", " ") for x in excerpts)):
            event_time = None
        args = args.model_copy(
            update={"entities": entities, "relationships": relationships, "event_time": event_time}
        )
        data = {**args.model_dump(), "citations": citations}
        record_id = self.store.add(self.run_id, "observation", data)
        self.c.sync_observation(record_id)
        saved = self.store.record(self.run_id, record_id, "observation")["data"]
        return {
            "observation_id": record_id,
            "forenotes_observation_id": saved.get("remote_id"),
            "entities_recorded": len(args.entities)
            if self.c.forenotes_enabled and self.c.incident_id
            else 0,
            **({"entities_dropped_not_in_excerpt": dropped} if dropped else {}),
            **({"relationships_dropped": edges_dropped} if edges_dropped else {}),
            **({"event_time_dropped_not_in_excerpt": True} if stamp and not event_time else {}),
        }

    def supported(self, ids: list[str]) -> list[dict]:
        records = [self.store.record(self.run_id, record_id, "observation") for record_id in ids]
        for record in records:
            if not record["data"].get("remote_id"):
                self.c.sync_observation(record["id"])
        return [self.store.record(self.run_id, r["id"], "observation") for r in records]

    def candidate(self, args: Candidate) -> dict:
        if args.question_id not in self.c.questions:
            raise ToolError("Unknown question ID")
        self.supported(args.observation_ids)
        if args.answer != args.answer.strip() or any(c in args.answer for c in "\r\n\x00"):
            raise ToolError("Answer must be a single trimmed line matching the displayed format")
        record_id = self.store.add(self.run_id, "candidate", args.model_dump())
        return {"candidate_id": record_id}

    def submit(self, args: Submit) -> dict:
        candidate = self.store.record(self.run_id, args.candidate_id, "candidate")["data"]
        supported = self.supported(candidate["observation_ids"])
        question_id = candidate["question_id"]
        question = self.c.questions[question_id]
        if self.c.local_mode:
            previous = [
                item
                for item in self.store.records(self.run_id, "submission")
                if item["data"]["question_id"] == question_id
                and item["data"]["status"] == "proposed"
            ]
            if previous:
                raise ToolError("A local answer is already proposed for this question")
            submission_id = self.store.add(
                self.run_id,
                "submission",
                {
                    "candidate_id": args.candidate_id,
                    "question_id": question_id,
                    "answer": candidate["answer"],
                    "reasoning": candidate["reasoning"],
                    "observation_ids": candidate["observation_ids"],
                    "status": "proposed",
                    "finished": now(),
                },
            )
            self.c.questions[question_id]["status"] = "proposed"
            self.c.save_local_questions()
            return {"submission_id": submission_id, "status": "proposed_locally"}
        self.c.reconcile(self.c.browser.questions())
        question = self.c.questions[question_id]
        if question["status"] == "accepted":
            return {"status": "accepted", "source": "website reconciliation"}
        attempts = [
            r
            for r in self.store.records(self.run_id, "submission")
            if r["data"]["question_id"] == question_id and r["data"]["status"] != "not_sent"
        ]
        if any(r["data"]["status"] == "submitting" for r in attempts):
            raise Checkpoint("Previous submission has uncertain outcome; inspect the website")
        if len(attempts) >= self.c.settings.max_submissions:
            raise Checkpoint("Submission limit reached for question " + question_id)
        if any(r["data"]["answer"].casefold() == candidate["answer"].casefold() for r in attempts):
            raise ToolError("Duplicate answer prevented; review evidence rather than retry guesses")
        rejected = [r for r in attempts if r["data"]["status"] == "rejected"]
        if rejected:
            cutoff = rejected[-1]["data"]["finished"]
            if not any(
                citation["command_created"] > cutoff
                for obs in supported
                for citation in obs["data"]["citations"]
            ):
                raise ToolError(
                    "Rejected answer requires new analysis and a new supporting observation"
                )
        data = {
            "candidate_id": args.candidate_id,
            "question_id": question_id,
            "answer": candidate["answer"],
            "status": "submitting",
            "baseline": {"status": question["status"], "feedback": question.get("feedback", "")},
        }
        submission_id = self.store.add(self.run_id, "submission", data)
        try:
            result = self.c.browser.submit(question_id, candidate["answer"])
        except ToolError as exc:
            self.store.replace(
                self.run_id,
                submission_id,
                {
                    **data,
                    "status": "not_sent",
                    "finished": now(),
                    "reason": str(exc),
                },
            )
            raise
        data.update(status=result["status"], feedback=result["feedback"], finished=now())
        self.store.replace(self.run_id, submission_id, data)
        self.c.reconcile(self.c.browser.questions())
        return {
            "submission_id": submission_id,
            "status": data["status"],
            "feedback": data["feedback"],
        }

    def note(self, args: Note) -> dict:
        observations = self.supported(args.observation_ids)
        if not self.c.forenotes_enabled:
            record_id = self.store.add(
                self.run_id,
                "note",
                {
                    **args.model_dump(),
                    "observation_ids": [item["id"] for item in observations],
                },
            )
            return {"local_note_id": record_id, "kind": args.kind}
        tool = {
            "hypothesis": "create_hypothesis",
            "timeline": "add_timeline_event",
            "entity": "create_entity",
            "draft_finding": "create_draft_finding",
        }[args.kind]
        if SCOPE_FIELDS & args.fields.keys():
            raise ToolError("Scope and provenance fields are supplied by the controller")
        payload = {**args.fields, "runId": self.c.remote_run_id}
        if args.kind in {"hypothesis", "draft_finding"}:
            payload["observationIds"] = [r["data"]["remote_id"] for r in observations]
        else:
            support = "\n\nSupported observations:\n" + json.dumps(
                [{"localId": r["id"], "forenotesId": r["data"]["remote_id"]} for r in observations]
            )
            field = "notes" if args.kind == "entity" else "description"
            payload[field] = str(payload.get(field, "")) + support
        if args.kind != "hypothesis":
            if not self.c.incident_id:
                raise ToolError("This note requires an explicitly selected existing incident")
            payload["incidentId"] = self.c.incident_id
        elif self.c.incident_id:
            payload["incidentId"] = self.c.incident_id
        self.c.mcp.validate(tool, {**payload, "idempotencyKey": "validation"})
        if args.kind == "entity" and (prior := existing_entity(self.c, payload)):
            return {"tool": tool, "result": prior, "existing": True}
        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        result = self.c.outbox.write("note:" + key, tool, payload)
        return {"tool": tool, "result": result}

    def checkpoint(self, args: Pause) -> dict:
        raise Checkpoint(args.reason)

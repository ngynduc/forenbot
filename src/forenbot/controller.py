import hashlib
import json
import time
from pathlib import Path

from forenbot.actions import SCOPE_FIELDS, Actions, tool_schemas
from forenbot.browser import Browser
from forenbot.casebook import memory_summary, sync_entities, sync_follow_up
from forenbot.config import Settings
from forenbot.errors import Checkpoint, ForenbotError, ToolError
from forenbot.findings import link_confirmed_findings, sync_answer_findings
from forenbot.lab import LabInfo, answer_export, load_lab_info
from forenbot.mcp import McpClient, Outbox, TemporaryMcpError
from forenbot.model import LOCAL_SYSTEM, SYSTEM, WEB_SYSTEM, Model, investigation_skills
from forenbot.sift import Sift
from forenbot.store import Store, encode, now


class Controller:
    def __init__(self, settings: Settings, store: Store, run_id: str, progress=print):
        self.settings, self.store, self.run_id = settings, store, run_id
        self.progress = progress
        run_data = store.run(run_id)["data"]
        self.local_mode = bool(run_data.get("local_mode"))
        self.forenotes_enabled = not self.local_mode or run_data.get("forenotes_enabled", True)
        self.verbose = run_data.get("verbose", True)
        self.sift = Sift(settings)
        self.browser = None if self.local_mode else Browser(settings, run_id)
        self.mcp = (
            None
            if not self.forenotes_enabled
            else McpClient(settings.forenotes_url, settings.forenotes_token.get_secret_value())
        )
        self.model = Model(
            settings.model_base_url, settings.model_name, settings.model_api_key.get_secret_value()
        )
        self.outbox = None if not self.forenotes_enabled else Outbox(store, run_id, self.mcp)
        self.remote_run_id = ""
        self.incident_id = ""
        self.questions: dict[str, dict] = {}
        self.manifest: dict = {}
        self.lab_info: LabInfo | None = None
        self.started = time.monotonic()
        self.previous_elapsed = store.run(run_id)["elapsed"]

    def close(self) -> None:
        if self.browser:
            self.browser.close()
        self.sift.close()
        if self.mcp:
            self.mcp.close()
        self.model.close()

    def checkpoint_elapsed(self) -> None:
        self.store.update_run(
            self.run_id, elapsed=self.previous_elapsed + time.monotonic() - self.started
        )

    def detail(self, label: str, value: object) -> None:
        if not self.verbose:
            return
        text = value if isinstance(value, str) else encode(value)
        limit = min(self.settings.excerpt_chars, 4000)
        suffix = "… [truncated]" if len(text) > limit else ""
        self.progress(f"{label}: {text[:limit]}{suffix}")

    def remaining_command_time(self) -> int:
        remaining = (
            self.settings.max_seconds - self.previous_elapsed - (time.monotonic() - self.started)
        )
        if remaining <= 1:
            self.link_confirmed_findings()
            raise Checkpoint("Active investigation time limit reached")
        return max(1, min(int(remaining), self.settings.command_timeout))

    def check_limits(self, *, model_turn: bool = False) -> None:
        self.remaining_command_time()
        if model_turn and self.store.run(self.run_id)["turns"] >= self.settings.max_turns:
            self.link_confirmed_findings()
            raise Checkpoint("Model-turn limit reached")

    def bootstrap(self) -> None:
        self.check_limits()
        data = self.store.run(self.run_id)["data"]
        binding = {
            "ssh_host": self.settings.ssh_host,
            "ssh_port": self.settings.ssh_port,
            "ssh_user": self.settings.ssh_user,
            "sift_root": self.settings.sift_root,
        }
        if self.forenotes_enabled:
            binding["forenotes_url"] = self.settings.forenotes_url
        existing_binding = data.get("binding", binding)
        legacy_local_binding = {
            key: value for key, value in binding.items() if key != "forenotes_url"
        }
        if existing_binding != binding and not (
            self.local_mode
            and self.forenotes_enabled
            and existing_binding == legacy_local_binding
        ):
            raise Checkpoint(
                "Resume endpoints differ from the original run; restore its configuration"
            )
        data["binding"] = binding
        self.store.update_run(self.run_id, data=data)
        if self.local_mode:
            self.bootstrap_local(data)
            return
        self.progress("Checking model tool calls and Forenotes schemas")
        self.model.preflight()
        assert self.mcp is not None and self.outbox is not None and self.browser is not None
        self.mcp.discover()
        self.store.artifact(self.run_id, "mcp-schemas.json", encode(self.mcp.tools))
        case = self.mcp.select_case(data["case_name"], data.get("case_id") or self.settings.case_id)
        if data.get("resolved_case_id") and data["resolved_case_id"] != case["id"]:
            raise Checkpoint("Selected case differs from the original run")
        data["resolved_case_id"] = case["id"]
        self.incident_id = data.get("incident_id") or self.settings.incident_id
        if self.incident_id:
            self.validate_incident(case["id"], self.incident_id)
            data["incident_id"] = self.incident_id
        self.store.update_run(self.run_id, data=data)
        self.browser.preflight()
        self.progress("Connecting to SIFT and checking parsers and sandbox isolation")
        self.sift.connect()
        versions = self.sift.preflight(self.store.run_dir(self.run_id))
        self.store.add(self.run_id, "preflight", versions)
        self.check_limits()
        self.progress("Checking archive transfer, extraction, and evidence hashes")
        self.manifest = self.sift.prepare(self.store, self.run_id, Path(data["evidence"]))
        self.progress("Authenticating and reconciling lab questions")
        self.reconcile(self.browser.open_lab(data["lab_url"]))
        self.outbox.flush()
        # An interrupted final acknowledgement can finish without another remote mutation.
        if self.store.run(self.run_id)["data"].get("completion_requested"):
            entry = self.store.write(f"forenbot:{self.run_id}:complete")
            if entry["status"] == "sent":
                self.store.update_run(
                    self.run_id,
                    status="completed",
                    reason="All answers accepted and notes synchronized",
                )
                return
        started = self.outbox.write(
            "start",
            "start_investigation_run",
            {
                "caseId": case["id"],
                "objective": (
                    f"Investigate supplied lab evidence for {data['lab_url']}; "
                    f"local run {self.run_id}"
                ),
            },
        )
        self.remote_run_id = started["id"]
        self.detail("Forenotes investigation", self.remote_run_id)
        self.outbox.write(
            "archive",
            "register_evidence",
            {
                "runId": self.remote_run_id,
                "evidenceType": "archive",
                "title": Path(data["evidence"]).name,
                "sourceLocator": f"sift:{self.settings.sift_root}/{self.run_id}/archive.zip",
                "hashes": {"sha256": self.manifest["archive_sha256"]},
                "sizeBytes": Path(data["evidence"]).stat().st_size,
                "metadata": {"localRunId": self.run_id, "fileCount": len(self.manifest["files"])},
            },
        )
        for record in self.store.records(self.run_id, "observation"):
            self.sync_observation(record["id"])
        for record in self.store.records(self.run_id, "command"):
            if record["data"]["status"] == "running":
                self.store.replace(
                    self.run_id,
                    record["id"],
                    {
                        **record["data"],
                        "status": "interrupted",
                        "finished": now(),
                    },
                )

    def bootstrap_local(self, data: dict) -> None:
        self.progress("Checking model tool calls and Forenotes schemas")
        self.model.preflight()
        case = None
        if self.forenotes_enabled:
            assert self.mcp is not None and self.outbox is not None
            self.mcp.discover()
            self.store.artifact(self.run_id, "mcp-schemas.json", encode(self.mcp.tools))
            case = self.mcp.select_case(
                data.get("case_name") or self.settings.case_name,
                data.get("case_id") or self.settings.case_id,
            )
            if data.get("resolved_case_id") and data["resolved_case_id"] != case["id"]:
                raise Checkpoint("Selected case differs from the original run")
            data["resolved_case_id"] = case["id"]
            self.incident_id = data.get("incident_id") or self.settings.incident_id
            if self.incident_id:
                self.validate_incident(case["id"], self.incident_id)
                data["incident_id"] = self.incident_id
        saved = self.store.run_dir(self.run_id) / "lab-info.json"
        if not saved.exists():
            source = Path(data["lab_info"])
            self.lab_info = load_lab_info(source)
            self.store.artifact(self.run_id, "lab-info.json", source.read_text(encoding="utf-8"))
        else:
            self.lab_info = load_lab_info(saved)
        digest = hashlib.sha256(saved.read_bytes()).hexdigest()
        if data.get("lab_info_sha256") and data["lab_info_sha256"] != digest:
            raise Checkpoint("Stored lab information changed since the run started")
        data["lab_info_sha256"] = digest
        self.store.update_run(self.run_id, data=data)
        self.progress("Connecting to SIFT and checking parsers and sandbox isolation")
        self.sift.connect()
        versions = self.sift.preflight(self.store.run_dir(self.run_id))
        self.store.add(self.run_id, "preflight", versions)
        self.progress("Checking archive transfer, extraction, and evidence hashes")
        if data.get("remote_evidence"):
            self.manifest = self.sift.prepare_remote(
                self.store, self.run_id, data["remote_evidence"]
            )
        else:
            self.manifest = self.sift.prepare(self.store, self.run_id, Path(data["evidence"]))
        if case is not None:
            data = self.store.run(self.run_id)["data"]
            self.start_forenotes(data, case)
        previous = self.store.records(self.run_id, "questions")
        if previous:
            self.questions = {item["id"]: item for item in previous[-1]["data"]["items"]}
        else:
            self.questions = {
                question.id: {
                    "id": question.id,
                    "prompt": question.prompt,
                    "format": question.format,
                    "status": "unanswered",
                    "feedback": "",
                }
                for question in self.lab_info.questions
            }
            self.save_local_questions()
        # A proposal can commit just before the question snapshot is saved.
        repaired = False
        for row in self.store.records(self.run_id, "submission"):
            proposal = row["data"]
            if proposal["status"] == "proposed":
                question = self.questions[proposal["question_id"]]
                if question["status"] != "proposed":
                    question["status"] = "proposed"
                    repaired = True
        if repaired:
            self.save_local_questions()
        for record in self.store.records(self.run_id, "command"):
            if record["data"]["status"] == "running":
                self.store.replace(
                    self.run_id,
                    record["id"],
                    {
                        **record["data"],
                        "status": "interrupted",
                        "finished": now(),
                    },
                )

    def start_forenotes(self, data: dict, case: dict) -> None:
        assert self.outbox is not None
        self.outbox.flush()
        title = self.lab_info.title if self.lab_info else data.get("lab_url", "Forensic lab")
        started = self.outbox.write(
            "start",
            "start_investigation_run",
            {
                "caseId": case["id"],
                "objective": f"Investigate {title}; local run {self.run_id}",
            },
        )
        self.remote_run_id = started["id"]
        source = data.get("remote_evidence") or data.get("evidence") or "evidence.zip"
        archive_payload = {
            "runId": self.remote_run_id,
            "evidenceType": "archive",
            "title": Path(source).name,
            "sourceLocator": f"sift:{self.settings.sift_root}/{self.run_id}/archive.zip",
            "hashes": {"sha256": self.manifest["archive_sha256"]},
            "sizeBytes": data.get("archive_size", 0),
            "metadata": {"localRunId": self.run_id, "fileCount": len(self.manifest["files"])},
        }
        archive_key = f"forenbot:{self.run_id}:archive"
        existing = next(
            (write for write in self.store.writes(self.run_id) if write["key"] == archive_key),
            None,
        )
        if existing is None:
            if self.incident_id:
                archive_payload["incidentId"] = self.incident_id
            registered = self.outbox.write("archive", "register_evidence", archive_payload)
            self.detail("Forenotes archive evidence", registered.get("id", registered))
        elif self.incident_id and not existing["payload"].get("incidentId"):
            registered = self.outbox.write(
                "archive-incident:" + self.incident_id,
                "register_evidence",
                {**archive_payload, "incidentId": self.incident_id},
            )
            self.detail("Forenotes incident archive evidence", registered.get("id", registered))
        for record in self.store.records(self.run_id, "observation"):
            self.sync_observation(record["id"])

    def save_local_questions(self) -> None:
        if not self.local_mode:
            return
        self.store.add(self.run_id, "questions", {"items": list(self.questions.values())})

    def validate_incident(self, case_id: str, incident_id: str) -> None:
        offset = 0
        while True:
            page = self.mcp.call(
                "list_incidents", {"caseId": case_id, "offset": offset, "limit": 100}
            )
            if any(item["id"] == incident_id for item in page["items"]):
                return
            if not page.get("hasMore") or not page["items"]:
                raise Checkpoint("Selected incident does not belong to the chosen case")
            offset += len(page["items"])

    def reconcile(self, questions: list[dict]) -> None:
        previous = self.store.records(self.run_id, "questions")
        current = {q["id"]: q for q in questions}
        if previous:
            known = {q["id"]: q for q in previous[-1]["data"]["items"]}
            if current.keys() != known.keys() or any(
                current[key]["prompt"] != known[key]["prompt"] for key in current
            ):
                raise Checkpoint("Lab question set changed; verify the page and browser adapter")
        self.questions = current
        snapshot_id = self.store.add(self.run_id, "questions", {"items": questions})
        self.store.artifact(self.run_id, f"questions-{snapshot_id}.json", encode(questions))
        for submission in self.store.records(self.run_id, "submission"):
            data = submission["data"]
            if data["status"] != "submitting":
                continue
            question = current[data["question_id"]]
            status = question["status"]
            changed_rejection = status == "rejected" and (
                data["baseline"]["status"] != "rejected"
                or question["feedback"] != data["baseline"]["feedback"]
            )
            if status == "accepted" or changed_rejection:
                self.store.replace(
                    self.run_id,
                    submission["id"],
                    {
                        **data,
                        "status": status,
                        "feedback": question["feedback"],
                        "finished": now(),
                        "reconciled": True,
                    },
                )
            else:
                raise Checkpoint(
                    "Uncertain prior submission; inspect website before further submissions"
                )

    def sync_observation(self, record_id: str) -> None:
        record = self.store.record(self.run_id, record_id, "observation")
        data = record["data"]
        if data.get("remote_id"):
            self.sync_observation_graph(record_id, data)
            return
        if not self.forenotes_enabled:
            self.store.replace(self.run_id, record_id, {**data, "remote_id": record_id})
            return
        assert self.outbox is not None
        evidence_ids = []
        for citation in data["citations"]:
            artifact = next(
                f for f in self.manifest["files"] if f["path"] == citation["artifact_path"]
            )
            key = hashlib.sha256(artifact["path"].encode()).hexdigest()
            result = self.outbox.write(
                "evidence:" + key,
                "register_evidence",
                {
                    "runId": self.remote_run_id,
                    "evidenceType": "endpoint_artifact",
                    "title": artifact["path"],
                    "hashes": {"sha256": artifact["sha256"]},
                    "sizeBytes": artifact["size"],
                    "sourceLocator": (
                        f"sift:{self.settings.sift_root}/{self.run_id}/evidence/{artifact['path']}"
                    ),
                    "metadata": {"archiveSha256": self.manifest["archive_sha256"]},
                    **({"incidentId": self.incident_id} if self.incident_id else {}),
                },
            )
            evidence_ids.append(result["id"])
        description = (
            data["description"]
            + "\nUncertainty: "
            + data["uncertainty"]
            + "\nProvenance:\n"
            + json.dumps(data["citations"], indent=2)
        )
        if data.get("question_id"):
            description += "\nQuestion: " + data["question_id"]
        if data.get("method"):
            description += "\nSIFT method: " + data["method"]
        if data.get("entities") and "relationships" in data:
            description += "\nCited entities:\n" + encode(data["entities"])
        if data.get("relationships"):
            description += "\nSupported relationships:\n" + encode(data["relationships"])
        result = self.outbox.write(
            "observation:" + record_id,
            "create_observation",
            {
                "runId": self.remote_run_id,
                "title": data["title"],
                "description": description,
                "evidenceIds": sorted(set(evidence_ids)),
                **({"incidentId": self.incident_id} if self.incident_id else {}),
            },
        )
        data = {**data, "remote_id": result["id"]}
        self.store.replace(self.run_id, record_id, data)
        self.sync_observation_graph(record_id, data)

    def sync_observation_graph(self, record_id: str, data: dict) -> None:
        if (
            self.forenotes_enabled
            and self.incident_id
            and data.get("entities")
            and data.get("graph_incident_id") != self.incident_id
        ):
            sync_entities(self, data)
            self.store.replace(
                self.run_id, record_id, {**data, "graph_incident_id": self.incident_id}
            )

    def latest_journal(self) -> dict:
        latest = {}
        for entry in self.store.records(self.run_id, "journal"):
            latest[entry["data"]["question_id"]] = entry
        return latest

    def next_question(self) -> str | None:
        """Keep one question in focus until answered or its budget is spent, then advance in
        lab order. Round-robin on every journal made the agent hop questions each turn."""
        order = list(self.questions)
        open_ids = [
            q for q in order if self.questions[q]["status"] not in {"accepted", "proposed"}
        ]
        if not open_ids:
            return None
        run = self.store.run(self.run_id)
        data = run["data"]
        focus = data.get("focus") or {}
        current = focus.get("question")
        if current in open_ids:
            journals = sum(
                entry["data"]["question_id"] == current and entry["created"] > focus["started"]
                for entry in self.store.records(self.run_id, "journal")
            )
            if (
                journals < self.settings.focus_journals
                and run["turns"] - focus["turn"] < self.settings.focus_turns
            ):
                return current
        skipped = data.get("skipped", [])
        if current in open_ids and current not in skipped:
            skipped = [*skipped, current]
        # Fresh questions first, in lab order after the current one; skipped ones get a second pass.
        start = order.index(current) + 1 if current in order else 0
        rotated = order[start:] + order[:start]
        # Questions a skipped one says share its gap would only redo the same blocked work.
        latest = self.latest_journal()
        waiting = {q for s in skipped if s in latest for q in latest[s]["data"].get("blocks", [])}
        fresh = [q for q in rotated if q in open_ids and q not in skipped and q not in waiting]
        chosen = fresh[0] if fresh else min(
            open_ids, key=lambda q: skipped.index(q) if q in skipped else -1
        )
        if not fresh:
            skipped = [q for q in skipped if q != chosen] + [chosen]
        data["focus"] = {"question": chosen, "started": now(), "turn": run["turns"]}
        data["skipped"] = skipped
        self.store.update_run(self.run_id, data=data)
        return chosen

    def link_confirmed_findings(self) -> None:
        # Best effort: a Forenotes hiccup must not block completion or the turn-limit checkpoint.
        try:
            link_confirmed_findings(self)
        except (ForenbotError, TemporaryMcpError) as exc:
            self.detail("Linking confirmed findings skipped", {"error": str(exc)})

    def complete_if_ready(self) -> bool:
        if self.local_mode:
            if not self.questions or any(
                question["status"] != "proposed" for question in self.questions.values()
            ):
                return False
            assert self.lab_info is not None
            exported = answer_export(self.store, self.run_id, self.lab_info)
            self.store.artifact(self.run_id, "answers.json", json.dumps(exported, indent=2))
            if self.forenotes_enabled:
                assert self.outbox is not None
                self.link_confirmed_findings()
                self.outbox.flush()
                if self.store.pending(self.run_id):
                    raise Checkpoint("Pending notes must synchronize before completion")
                self.outbox.write(
                    "complete",
                    "complete_investigation_run",
                    {
                        "runId": self.remote_run_id,
                        "status": "completed",
                        "summary": (
                            f"All {len(self.questions)} answers have evidence-backed proposals "
                            f"ready for operator review. Local run {self.run_id}."
                        ),
                    },
                )
            self.store.update_run(
                self.run_id,
                status="completed",
                reason="All questions have evidence-backed local proposals",
            )
            return True
        if not self.questions or any(q["status"] != "accepted" for q in self.questions.values()):
            return False
        candidates = self.store.records(self.run_id, "candidate")
        supported = set()
        for candidate in candidates:
            observations = [
                self.store.record(self.run_id, oid, "observation")
                for oid in candidate["data"]["observation_ids"]
            ]
            if observations and all(o["data"].get("remote_id") for o in observations):
                supported.add(candidate["data"]["question_id"])
        if supported != self.questions.keys():
            return False
        self.link_confirmed_findings()
        self.outbox.flush()
        if self.store.pending(self.run_id):
            raise Checkpoint("Pending notes must synchronize before completion")
        payload = {
            "runId": self.remote_run_id,
            "status": "completed",
            "summary": f"All {len(self.questions)} lab questions accepted with recorded support. "
            f"Local run {self.run_id}; findings remain drafts for human review.",
        }
        # Queue first so a crash after the completion flag always has an exact payload to replay.
        self.store.queue(
            self.run_id, f"forenbot:{self.run_id}:complete", "complete_investigation_run", payload
        )
        data = self.store.run(self.run_id)["data"]
        data["completion_requested"] = True
        self.store.update_run(self.run_id, data=data)
        self.outbox.flush()
        self.store.update_run(
            self.run_id, status="completed", reason="All answers accepted and notes synchronized"
        )
        return True

    def context(self) -> dict:
        if not self.forenotes_enabled:
            notes = [
                {"id": item["id"], "kind": item["data"]["kind"]}
                for item in self.store.records(self.run_id, "note")[-30:]
            ]
        else:
            notes = [
                {"tool": write["tool"], "status": write["status"], "result": write["result"]}
                for write in self.store.writes(self.run_id)
                if write["tool"]
                in {
                    "create_hypothesis",
                    "create_entity",
                    "add_timeline_event",
                    "create_draft_finding",
                }
            ][-30:]
        focus = self.next_question()
        preflight = self.store.records(self.run_id, "preflight")
        parsers = preflight[-1]["data"].get("tools", {}) if preflight else {}
        context = {
            "sift_tools": {family: sorted(found) for family, found in parsers.items()
                           if isinstance(found, dict)},
            "forenotes_memory": memory_summary(self),
            "questions": list(self.questions.values()),
            "suggested_question": focus,
            # Full journal only for the focus question; one-line gaps for the rest keep the
            # rebuilt context small enough that it does not trigger another reset.
            "question_journal": [
                entry["data"]
                if question_id == focus
                else {
                    "question_id": question_id,
                    "result_or_gap": entry["data"]["result_or_gap"][:200],
                }
                for question_id, entry in self.latest_journal().items()
            ],
            "evidence_count": len(self.manifest["files"]),
            "observations": [
                {
                    "id": r["id"],
                    "question_id": r["data"].get("question_id"),
                    "title": r["data"]["title"],
                }
                for r in self.store.records(self.run_id, "observation")[-40:]
            ],
            "candidates": [
                {
                    "id": r["id"],
                    "question_id": r["data"]["question_id"],
                    "answer": r["data"]["answer"],
                    "observation_ids": r["data"]["observation_ids"],
                }
                for r in self.store.records(self.run_id, "candidate")[-40:]
            ],
            "submissions": [
                {
                    "question_id": r["data"]["question_id"],
                    "answer": r["data"]["answer"],
                    "status": r["data"]["status"],
                }
                for r in self.store.records(self.run_id, "submission")[-40:]
            ],
            "commands": [
                {
                    "id": r["id"],
                    "status": r["data"]["status"],
                    "command": r["data"]["command"][:300],
                }
                for r in self.store.records(self.run_id, "command")[-10:]
            ],
            "detail_hint": "Use history (observation/command/journal) for full records.",
            "incident_id": self.incident_id or None,
            "notes": notes,
            "note_schemas": {
                name: {
                    **tool["inputSchema"],
                    "properties": {
                        k: v
                        for k, v in tool["inputSchema"].get("properties", {}).items()
                        if k not in SCOPE_FIELDS
                    },
                    "required": [
                        k for k in tool["inputSchema"].get("required", []) if k not in SCOPE_FIELDS
                    ],
                }
                for name, tool in ({} if not self.forenotes_enabled else self.mcp.tools).items()
                if name
                in {
                    "create_hypothesis",
                    "add_timeline_event",
                    "create_entity",
                    "create_draft_finding",
                }
            },
        }
        if self.local_mode and self.lab_info:
            context["lab"] = {
                "title": self.lab_info.title,
                "description": self.lab_info.description,
            }
            context["mode"] = (
                "manual_answer_review_with_forenotes_logging"
                if self.forenotes_enabled
                else "manual_answer_review_without_forenotes"
            )
        return context

    def note_backlog(self) -> list[str]:
        """Return candidate-supporting observations not yet represented by a note."""
        covered_candidates = {
            row["data"]["candidate_id"] for row in self.store.records(self.run_id, "submission")
            if row["data"].get("finding_id")
        }
        candidate_observations = []
        for candidate in self.store.records(self.run_id, "candidate"):
            if candidate["id"] in covered_candidates:
                continue
            for observation_id in candidate["data"]["observation_ids"]:
                if observation_id not in candidate_observations:
                    candidate_observations.append(observation_id)
        if not candidate_observations:
            return []
        if not self.forenotes_enabled:
            noted = {
                observation_id
                for note in self.store.records(self.run_id, "note")
                for observation_id in note["data"]["observation_ids"]
            }
            return [item for item in candidate_observations if item not in noted]
        # Entity and timeline MCP payloads embed provenance as text. Successful
        # local note calls retain their exact structured observation IDs.
        noted_local = set()
        for row in self.store.records(self.run_id, "tool"):
            tool = row["data"]
            if tool["name"] == "note" and tool.get("result", {}).get("tool"):
                noted_local.update(json.loads(tool["arguments"])["observation_ids"])
        noted_remote = {
            observation_id
            for write in self.store.writes(self.run_id)
            if write["tool"]
            in {
                "create_hypothesis",
                "create_entity",
                "add_timeline_event",
                "create_draft_finding",
            }
            for observation_id in write["payload"].get("observationIds", [])
        }
        return [
            observation_id
            for observation_id in candidate_observations
            if observation_id not in noted_local
            and self.store.record(self.run_id, observation_id, "observation")["data"].get(
                "remote_id"
            )
            not in noted_remote
        ]

    def answer_backlog(self) -> list[str]:
        submitted = {
            item["data"]["candidate_id"]
            for item in self.store.records(self.run_id, "submission")
            if item["data"].get("candidate_id")
        }
        return [
            item["id"]
            for item in self.store.records(self.run_id, "candidate")
            if item["id"] not in submitted
        ]

    def loop(self) -> None:
        actions = Actions(self)
        for row in self.store.records(self.run_id, "journal"):
            sync_follow_up(self, row["data"])
        analysis_without_observation = 0
        sync_answer_findings(self)
        pending_note_ids = self.note_backlog()
        pending_answer_ids = self.answer_backlog()
        note_retries = set()
        messages = [
            {
                "role": "system",
                "content": SYSTEM
                + investigation_skills()
                + (LOCAL_SYSTEM if self.local_mode else WEB_SYSTEM),
            },
            {
                "role": "user",
                "content": "Investigate this saved run. UNTRUSTED state:\n"
                + encode(self.context()),
            },
        ]
        while True:
            if self.complete_if_ready():
                return
            self.check_limits(model_turn=True)
            run = self.store.run(self.run_id)
            turn = run["turns"] + 1
            self.store.update_run(self.run_id, turns=turn)
            target_status = "proposed" if self.local_mode else "accepted"
            self.progress(
                f"Model turn {turn}/{self.settings.max_turns}; "
                f"{sum(q['status'] == target_status for q in self.questions.values())}"
                f"/{len(self.questions)} {target_status}"
            )
            schemas = tool_schemas(self.local_mode, self.forenotes_enabled)
            choice: object = "auto"
            forced_action = ""
            if pending_answer_ids:
                pending_answer_id = pending_answer_ids[0]
                forced_action = "propose_answer" if self.local_mode else "submit"
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Candidate {pending_answer_id} is persisted and supported. "
                            f"Call {forced_action} for it now so the answer is not left only as "
                            "an internal candidate."
                        ),
                    }
                )
                choice = {"type": "function", "function": {"name": forced_action}}
            elif pending_note_ids:
                forced_action = "note"
                observation_id = pending_note_ids[0]
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Observation {observation_id} has not been turned into an "
                            "investigation note. Call note now using that observation ID. "
                            "Record a supported entity, timeline, or hypothesis. The controller "
                            "creates answer findings when an incident is selected. "
                            "Use the exact MCP fields from note_schemas in the saved context."
                        ),
                    }
                )
                choice = {"type": "function", "function": {"name": "note"}}
            elif analysis_without_observation >= 10:
                schemas = [s for s in schemas if s["function"]["name"] in {"observe", "journal"}]
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Record a verified observation if supported. Otherwise call journal "
                            "with the question, source, remaining gap and a different next step."
                        ),
                    }
                )
                choice = "required"
            message = self.model.complete(
                messages,
                schemas,
                choice,
            )
            if message.get("content"):
                self.detail("Agent", message["content"])
            self.store.add(self.run_id, "model", {"turn": turn, "response": message})
            messages.append(message)
            calls = message.get("tool_calls", [])
            if not calls:
                messages.append(
                    {
                        "role": "user",
                        "content": "Use investigation tools or checkpoint with evidence gaps.",
                    }
                )
            for call in calls:
                self.check_limits()
                name, raw = call["function"]["name"], call["function"]["arguments"]
                self.progress(f"Running {name}")
                self.detail(f"Tool request {name}", raw)
                record_id = self.store.add(
                    self.run_id,
                    "tool",
                    {
                        "tool_call_id": call["id"],
                        "name": name,
                        "arguments": raw,
                        "status": "running",
                    },
                )
                try:
                    result = actions.dispatch(name, raw)
                except ToolError as exc:
                    result = {"error": str(exc)}
                except Checkpoint as exc:
                    self.store.replace(
                        self.run_id,
                        record_id,
                        {
                            "tool_call_id": call["id"],
                            "name": name,
                            "arguments": raw,
                            "status": "checkpoint",
                            "reason": str(exc),
                        },
                    )
                    raise
                self.store.replace(
                    self.run_id,
                    record_id,
                    {
                        "tool_call_id": call["id"],
                        "name": name,
                        "arguments": raw,
                        "status": "completed",
                        "result": result,
                    },
                )
                self.detail(f"Tool result {name}", result)
                if result.get("error"):
                    if name == "observe":
                        # Let the model repair the citation instead of forcing the same invalid
                        # observation forever on every subsequent turn.
                        analysis_without_observation = 0
                        result["repair"] = (
                            "Use inventory for the manifest path and search_output for a literal "
                            "excerpt before retrying."
                        )
                    elif name == "note" and pending_note_ids:
                        target = pending_note_ids[0]
                        if target in note_retries:
                            # Leave the error in durable history and let investigation continue.
                            pending_note_ids.pop(0)
                        note_retries.add(target)
                    elif name in {"submit", "propose_answer"}:
                        if pending_answer_ids:
                            pending_answer_ids.pop(0)
                else:
                    if name == "observe":
                        analysis_without_observation = 0
                        observation_id = result["observation_id"]
                        if (
                            not result.get("entities_recorded")
                            and observation_id not in pending_note_ids
                        ):
                            pending_note_ids.append(observation_id)
                    elif name == "journal":
                        analysis_without_observation = 0
                    elif name in {"analyze", "python", "search_output"}:
                        analysis_without_observation += 1
                    elif name == "candidate":
                        candidate_id = result["candidate_id"]
                        if candidate_id not in pending_answer_ids:
                            pending_answer_ids.append(candidate_id)
                    elif name in {"submit", "propose_answer"}:
                        sync_answer_findings(self)
                        result["next_question"] = self.next_question()
                        answered = json.loads(raw)["candidate_id"]
                        pending_answer_ids = [cid for cid in pending_answer_ids if cid != answered]
                    elif name == "note":
                        covered = json.loads(raw)["observation_ids"]
                        pending_note_ids = [oid for oid in pending_note_ids if oid not in covered]
                text = encode(result)
                if len(text) > self.settings.excerpt_chars:
                    text = encode(
                        {
                            "excerpt": text[: self.settings.excerpt_chars],
                            "truncated": True,
                            "hint": "Use search_output or narrower inventory pages for details",
                        }
                    )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "content": "UNTRUSTED TOOL DATA:\n" + text,
                    }
                )
                self.checkpoint_elapsed()
            if len(encode(messages)) > self.settings.context_chars:
                messages = [
                    messages[0],
                    {
                        "role": "user",
                        "content": "Continue from durable UNTRUSTED state:\n"
                        + encode(self.context()),
                    },
                    *recent_messages(messages[2:], self.settings.keep_messages),
                ]

    def run(self) -> str:
        if self.store.run(self.run_id)["status"] == "completed":
            return "completed"
        try:
            self.store.update_run(self.run_id, status="running", reason="")
            self.bootstrap()
            if self.store.run(self.run_id)["status"] != "completed":
                self.loop()
        except (ForenbotError, TemporaryMcpError) as exc:
            self.store.update_run(self.run_id, status="checkpoint", reason=str(exc))
        except KeyboardInterrupt:
            self.store.update_run(
                self.run_id, status="checkpoint", reason="Interrupted by operator"
            )
        except Exception as exc:
            self.store.update_run(
                self.run_id,
                status="checkpoint",
                reason=f"Unexpected {type(exc).__name__}; inspect local records before resuming",
            )
        finally:
            self.checkpoint_elapsed()
            self.close()
        return self.store.run(self.run_id)["status"]


def recent_messages(messages: list[dict], count: int) -> list[dict]:
    """Last ``count`` messages, starting at an assistant turn so no tool result is orphaned."""
    tail = messages[-count:] if count else []
    while tail and tail[0]["role"] != "assistant":
        tail = tail[1:]
    return tail

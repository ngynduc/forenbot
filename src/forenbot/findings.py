import re

from forenbot.casebook import link_finding_entities
from forenbot.render import finding_text


def mentions(title: str, value: str) -> bool:
    return bool(re.search(r"(?<!\w)" + re.escape(value) + r"(?!\w)", title, re.I))


def sync_answer_findings(controller) -> None:
    """Publish supported proposals and accepted submissions after a turn or resume."""
    if not controller.forenotes_enabled or not controller.incident_id:
        return
    store, run_id = controller.store, controller.run_id
    submissions = [
        row
        for row in store.records(run_id, "submission")
        if row["data"]["status"] in {"accepted", "proposed"} and not row["data"].get("finding_id")
    ]
    if not submissions:
        return
    existing = [
        write
        for write in store.writes(run_id)
        if write["tool"] == "create_draft_finding"
        and write["status"] == "sent"
        and write["payload"].get("incidentId") == controller.incident_id
        and write["payload"].get("runId") == controller.remote_run_id
    ]
    for row in submissions:
        data = row["data"]
        question_id = data["question_id"]
        candidate = store.record(run_id, data["candidate_id"], "candidate")["data"]
        key = f"answer-finding:{question_id}"
        # Older model-authored findings have no structured question ID. Reuse only
        # an unambiguous title naming both the question and its answer.
        matches = [
            w
            for w in existing
            if mentions(w["payload"].get("title", ""), question_id)
            and mentions(w["payload"].get("title", ""), data["answer"])
            and sum(mentions(w["payload"].get("title", ""), q) for q in controller.questions) == 1
        ]
        if len(matches) == 1:
            result = matches[0]["result"]
        else:
            observation_ids = [
                store.record(run_id, oid, "observation")["data"]["remote_id"]
                for oid in candidate["observation_ids"]
            ]
            result = controller.outbox.write(
                key,
                "create_draft_finding",
                {
                    "runId": controller.remote_run_id,
                    "incidentId": controller.incident_id,
                    "observationIds": observation_ids,
                    "title": f"{question_id} — {data['answer']}",
                    "description": finding_text(
                        question_id,
                        controller.questions[question_id]["prompt"],
                        data["status"],
                        data["answer"],
                        candidate["reasoning"],
                    ),
                    **{k: candidate[k] for k in ("severity", "confidence") if candidate.get(k)},
                },
            )
        store.replace(run_id, row["id"], {**data, "finding_id": result["id"]})


def link_confirmed_findings(controller) -> None:
    """At run end, link cited entities only to findings the operator confirmed in Forenotes.
    Must run before complete_investigation_run: link_entities needs an active run."""
    # remote_run_id is empty until bootstrap starts the Forenotes run.
    if not (controller.forenotes_enabled and controller.incident_id and controller.remote_run_id):
        return
    if not {"get_findings", "link_entities"} <= set(controller.mcp.tools):
        return
    store, run_id = controller.store, controller.run_id
    case_id = store.run(run_id)["data"].get("resolved_case_id")
    confirmed, offset = set(), 0
    while True:
        rows = controller.mcp.call(
            "get_findings",
            {
                "caseId": case_id,
                "incidentId": controller.incident_id,
                "runId": controller.remote_run_id,
                "limit": 100,
                "offset": offset,
            },
        ).get("items", [])
        confirmed |= {row["id"] for row in rows if row.get("status") == "confirmed"}
        if len(rows) < 100:
            break
        offset += len(rows)
    for row in store.records(run_id, "submission"):
        data = row["data"]
        if data.get("finding_id") not in confirmed:
            continue
        candidate = store.record(run_id, data["candidate_id"], "candidate")["data"]
        cited = [
            store.record(run_id, oid, "observation")["data"] for oid in candidate["observation_ids"]
        ]
        link_finding_entities(controller, data["finding_id"], cited, data["answer"])

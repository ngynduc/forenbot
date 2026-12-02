import re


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
                    "description": (
                        controller.questions[question_id]["prompt"]
                        + f"\nAnswer ({data['status']}): {data['answer']}\n"
                        + candidate["reasoning"]
                    ),
                },
            )
        store.replace(run_id, row["id"], {**data, "finding_id": result["id"]})

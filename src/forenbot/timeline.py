"""Correct the timeline events Forenotes creates when a finding is confirmed.

Forenotes stamps them with the confirmation time and no evidence reference.
"""

import re
import uuid
from datetime import UTC, datetime

from forenbot.errors import Checkpoint
from forenbot.store import Store

TIMESTAMP = re.compile(
    r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?"
)


def utc(text: str) -> str | None:
    """Forensic timestamps without a zone (EVTX, Sysmon) are UTC."""
    try:
        moment = datetime.fromisoformat(text.strip().replace(" UTC", "Z"))
    except ValueError:
        return None
    moment = moment.replace(tzinfo=moment.tzinfo or UTC).astimezone(UTC)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def evidence_for(observations: list[dict]) -> tuple[str | None, str, str]:
    """Return (event time, where that time came from, raw evidence reference)."""
    stated, found, refs = [], [], []
    for observation in observations:
        for cite in observation["citations"]:
            ref = f"{cite['artifact_path']} @ {cite['record_or_offset']}"
            if ref not in refs:
                refs.append(ref)
            found += [(t, ref) for m in TIMESTAMP.findall(cite["excerpt"]) if (t := utc(m))]
        if t := utc(observation.get("event_time") or ""):
            stated.append((t, "observation: " + observation["title"]))
    # The agent's stated event time beats timestamps scraped from excerpts.
    time, source = min(stated or found, default=(None, ""))
    return time, source, "\n".join(refs)


def pages(mcp, tool: str, args: dict):
    offset = 0
    while True:
        rows = mcp.call(tool, {**args, "limit": 100, "offset": offset}).get("items", [])
        yield from rows
        if len(rows) < 100:
            return
        offset += len(rows)


def build_plan(store: Store, run_id: str, mcp, previous: list[dict]) -> list[dict]:
    """One entry per promoted event of this run; operator-edited times in previous win."""
    data = store.run(run_id)["data"]
    case_id, incident_id = data.get("resolved_case_id"), data.get("incident_id")
    if not (case_id and incident_id):
        raise Checkpoint("This run has no Forenotes case and incident")
    events = {
        row["sourceFindingId"]: row
        for row in pages(mcp, "get_timeline", {"caseId": case_id, "incidentId": incident_id})
        if row.get("sourceFindingId")
    }
    edited = {entry["timelineEventId"]: entry for entry in previous}
    plan = []
    for row in store.records(run_id, "submission"):
        finding = row["data"]
        event = events.pop(finding.get("finding_id"), None)
        if not event:
            continue
        candidate = store.record(run_id, finding["candidate_id"], "candidate")["data"]
        time, source, ref = evidence_for(
            [
                store.record(run_id, oid, "observation")["data"]
                for oid in candidate["observation_ids"]
            ]
        )
        prior = edited.get(event["id"], {})
        plan.append(
            {
                "question": finding["question_id"],
                "title": event.get("title", ""),
                "timelineEventId": event["id"],
                "currentTime": event.get("eventTime"),
                "eventTime": prior.get("eventTime", time),
                "timeFrom": prior.get("timeFrom", source),
                "rawEvidenceRef": ref,
            }
        )
    return plan


def apply_plan(store: Store, run_id: str, mcp, plan: list[dict]) -> int:
    data = store.run(run_id)["data"]
    nonce = uuid.uuid4().hex
    key = f"forenbot:{run_id}:timeline:{nonce}"
    # Validate every time before opening a remote run.
    for entry in plan:
        if entry["eventTime"] and not utc(entry["eventTime"]):
            raise Checkpoint(f"{entry['question']}: invalid eventTime {entry['eventTime']!r}")
    remote = mcp.call(
        "start_investigation_run",
        {
            "caseId": data["resolved_case_id"],
            "objective": f"Correct timeline events; local run {run_id}",
            "idempotencyKey": key + ":start",
        },
    )["id"]
    status = "failed"
    try:
        for entry in plan:
            mcp.call(
                "update_timeline_event",
                {
                    "runId": remote,
                    "incidentId": data["incident_id"],
                    "timelineEventId": entry["timelineEventId"],
                    "rawEvidenceRef": entry["rawEvidenceRef"],
                    **({"eventTime": utc(entry["eventTime"])} if entry["eventTime"] else {}),
                    "idempotencyKey": f"{key}:{entry['timelineEventId']}",
                },
            )
        status = "completed"
    finally:
        mcp.call(
            "complete_investigation_run",
            {"runId": remote, "status": status, "idempotencyKey": key + ":complete"},
        )
    return len(plan)

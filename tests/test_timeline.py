from forenbot.timeline import apply_plan, build_plan, evidence_for


def observation(excerpt, event_time=None):
    cite = {"artifact_path": "Sysmon.evtx", "record_or_offset": "1", "excerpt": excerpt}
    return {"title": "t", "event_time": event_time, "citations": [cite]}


class Mcp:
    def __init__(self):
        self.calls = []

    def call(self, tool, args):
        self.calls.append((tool, args))
        if tool == "get_timeline":
            return {"items": [{"id": "e1", "sourceFindingId": "f1", "eventTime": "now"}]}
        return {"id": "remote"}


def test_evidence_time_and_reference():
    time, _, ref = evidence_for(
        [observation("at 2026-05-04 08:00:26.567005 and 2026-05-04 07:56:43.261")]
    )
    assert time == "2026-05-04T07:56:43.261Z" and ref == "Sysmon.evtx @ 1"
    assert evidence_for([observation("no time")])[0] is None
    stated = observation("built 2025-01-01 00:00:00", "2026-05-04T14:00:00+07:00")
    assert evidence_for([stated])[0] == "2026-05-04T07:00:00.000Z"


def test_plan_keeps_edit_and_updates_event(store, run_id):
    data = store.run(run_id)["data"]
    store.update_run(run_id, data={**data, "resolved_case_id": "c", "incident_id": "i"})
    oid = store.add(run_id, "observation", observation("2026-05-04 07:56:43"))
    cid = store.add(run_id, "candidate", {"observation_ids": [oid]})
    store.add(run_id, "submission", {"question_id": "q1", "candidate_id": cid, "finding_id": "f1"})
    mcp = Mcp()
    plan = build_plan(store, run_id, mcp, [])
    plan[0]["eventTime"] = "2026-05-04 09:00:00"
    plan = build_plan(store, run_id, mcp, plan)
    assert apply_plan(store, run_id, mcp, plan) == 1
    update = next(args for tool, args in mcp.calls if tool == "update_timeline_event")
    assert update["eventTime"] == "2026-05-04T09:00:00.000Z"
    assert update["rawEvidenceRef"] == "Sysmon.evtx @ 1"
    assert mcp.calls[-1][1]["status"] == "completed"

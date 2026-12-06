import json

import pytest

from forenbot.actions import Actions, tool_schemas
from forenbot.casebook import memory_summary, sync_follow_up
from forenbot.errors import Checkpoint, ToolError
from tests.helpers import make_controller, observation_args


@pytest.fixture
def case(config, store, run_id):
    controller, server = make_controller(config, store, run_id)
    controller.bootstrap()
    controller.incident_id = "fixture-incident"
    yield controller, Actions(controller), server
    controller.close()


def logon(actions, monkeypatch):
    text = "Record 123: Account analyst logged on at host WS01"

    def output(payload, timeout, stdout, stderr):
        stdout.write_text(text)
        stderr.write_text("")
        return 0

    monkeypatch.setattr(actions.c.sift, "_request", output)
    command = actions.dispatch("analyze", json.dumps({"command": "cat /evidence/events.txt"}))
    args = observation_args(command["command_id"])
    args["citations"][0].update(excerpt=text, record_or_offset="123")
    host = {"kind": "hostname", "value": "WS01"}
    user = {"kind": "username", "value": "analyst"}
    args.update(
        title="Logon on WS01",
        description=text,
        question_id="q1",
        method="EVTX EventData",
        entities=[host, user],
        relationships=[
            {"source": host, "target": user, "link_type": "used_account", "excerpt": text}
        ],
    )
    return args


def test_observation_graph_resumes_after_interrupted_link(case, monkeypatch):
    c, actions, server = case
    args = logon(actions, monkeypatch)
    send = c.outbox.send

    def interrupt(entry):
        if entry["tool"] == "link_entities":
            raise Checkpoint("interrupted")
        return send(entry)

    monkeypatch.setattr(c.outbox, "send", interrupt)
    with pytest.raises(Checkpoint, match="interrupted"):
        actions.dispatch("observe", json.dumps(args))
    obs = c.store.records(c.run_id, "observation")[0]
    assert len(c.store.pending(c.run_id)) == 1
    monkeypatch.setattr(c.outbox, "send", send)
    c.outbox.flush()
    c.sync_observation(obs["id"])
    c.sync_observation(obs["id"])
    entities = actions.dispatch("read_forenotes", '{"collection":"entities"}')
    rows = actions.dispatch("read_forenotes", '{"collection":"relationships"}')["items"]
    assert len(rows) == 1
    assert rows[0]["sourceId"] == entities["systems"][0]["id"]
    assert rows[0]["targetId"] == entities["accounts"][0]["id"]
    assert rows[0]["linkType"] == "used_account"
    summary = memory_summary(c)
    assert summary[0]["title"] == "Logon on WS01"
    description = actions.dispatch("read_forenotes", '{"collection":"observations"}')["items"][0][
        "description"
    ]
    assert "Method: EVTX EventData" in description and "Question: q1" in description
    assert "used_account" in description
    assert c.store.pending(c.run_id) == []


def test_existing_incident_graph_is_reused(case, monkeypatch):
    c, actions, server = case
    for kind, field, value in [("system", "hostname", "WS01"), ("account", "username", "analyst")]:
        server.writes[kind] = (
            "create_entity",
            {"incidentId": c.incident_id, "entityType": kind, field: value},
            {"id": kind},
        )
    server.writes["old-edge"] = (
        "link_entities",
        {
            "incidentId": c.incident_id,
            "sourceType": "system",
            "sourceId": "system",
            "targetType": "account",
            "targetId": "account",
            "linkType": "used_account",
        },
        {"id": "edge"},
    )
    actions.dispatch("observe", json.dumps(logon(actions, monkeypatch)))
    assert not any(
        w["tool"] in {"create_entity", "link_entities"} for w in c.store.writes(c.run_id)
    )


def test_unsupported_edge_is_dropped_without_link_write(case, monkeypatch):
    c, actions, server = case
    args = logon(actions, monkeypatch)
    args["relationships"][0]["excerpt"] = "No event connecting WS01 to analyst"
    result = actions.dispatch("observe", json.dumps(args))
    assert result["relationships_dropped"] == 1
    assert not any(name == "link_entities" for name, _, _ in server.writes.values())


def test_journal_follow_up_and_scoped_reads(case):
    c, actions, server = case
    entry = {
        "question_id": "q1",
        "source_checked": "security.evtx",
        "result_or_gap": "Log starts late",
        "next_step": "Check archived channel",
        "follow_up": True,
    }
    actions.dispatch("journal", json.dumps(entry))
    sync_follow_up(c, entry)
    assert len(actions.dispatch("read_forenotes", '{"collection":"tasks"}')["items"]) == 1
    assert memory_summary(c)[0]["collection"] == "tasks"
    c.incident_id = ""
    with pytest.raises(ToolError, match="incident"):
        actions.dispatch("read_forenotes", '{"collection":"entities"}')
    actions.dispatch("read_forenotes", '{"collection":"observations","offset":2}')
    read = server.calls[-1]["params"]["arguments"]
    assert read == {
        "caseId": server.cases[0]["id"],
        "runId": c.remote_run_id,
        "limit": 10,
        "offset": 2,
    }
    with pytest.raises(ToolError, match="Malformed"):
        actions.dispatch("read_forenotes", '{"collection":"entities","incidentId":"another"}')
    c.forenotes_enabled = False
    assert "read_forenotes" not in [t["function"]["name"] for t in tool_schemas(False)]
    with pytest.raises(ToolError, match="unavailable"):
        actions.dispatch("read_forenotes", '{"collection":"observations"}')


def test_model_receives_packaged_skills_parser_inventory_and_remote_memory(case):
    c, _, server = case
    c.store.add(c.run_id, "preflight", {"tools": {"event_logs": {"Evtx": {"versions": {}}}}})
    server.writes["operator-observation"] = (
        "create_observation",
        {"incidentId": c.incident_id, "title": "Operator checked log coverage"},
        {"id": "operator-observation"},
    )

    class CaptureModel:
        def complete(self, messages, tools, choice):
            system = messages[0]["content"]
            for skill in (
                "dfir-investigation",
                "windows-artifacts",
                "file-triage",
                "malware-reverse-engineering",
            ):
                assert f"name: {skill}" in system
            state = json.loads(messages[1]["content"].split("\n", 1)[1])
            assert state["sift_tools"] == {"event_logs": ["Evtx"]}
            assert state["forenotes_memory"][0]["title"] == "Operator checked log coverage"
            assert "read_forenotes" in {t["function"]["name"] for t in tools}
            raise Checkpoint("captured model input")

        def close(self):
            pass

    c.model.close()
    c.model = CaptureModel()
    with pytest.raises(Checkpoint, match="captured model input"):
        c.loop()

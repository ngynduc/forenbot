import json

import pytest

from forenbot.actions import Actions, tool_schemas
from forenbot.errors import Checkpoint, ToolError
from tests.helpers import make_controller, observation_args


@pytest.fixture
def ready(config, store, run_id):
    controller, server = make_controller(config, store, run_id)
    controller.bootstrap()
    yield controller, Actions(controller), server
    controller.close()


def call(actions, name, args):
    return actions.dispatch(name, json.dumps(args))


def support(actions):
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    return call(actions, "observe", observation_args(command["command_id"]))["observation_id"]


def candidate(actions, observation_id, answer="fixture.sys"):
    return call(
        actions,
        "candidate",
        {
            "question_id": "q1",
            "answer": answer,
            "reasoning": "Driver named in event",
            "observation_ids": [observation_id],
        },
    )["candidate_id"]


def test_malformed_and_unknown_calls_cannot_execute(ready):
    controller, actions, _ = ready
    for name, raw in [
        ("analyze", "{"),
        ("analyze", '{"command":"ls","escape":true}'),
        ("controller_shell", '{"command":"ls"}'),
    ]:
        with pytest.raises(ToolError):
            actions.dispatch(name, raw)
    assert controller.store.records(controller.run_id, "command") == []


def test_provenance_rejects_invented_artifact_excerpt_and_cross_run(ready):
    controller, actions, _ = ready
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    args = observation_args(command["command_id"])
    args["citations"][0]["artifact_path"] = "invented.evtx"
    with pytest.raises(ToolError, match="manifest"):
        call(actions, "observe", args)
    args = observation_args(command["command_id"])
    args["citations"][0]["excerpt"] = "Invented unsupported claim"
    with pytest.raises(ToolError, match="not present"):
        call(actions, "observe", args)
    other = controller.store.create_run({})
    foreign_id = controller.store.add(other, "observation", {"remote_id": "fake"})
    with pytest.raises(ToolError, match="Unknown"):
        candidate(actions, foreign_id)


def test_observation_has_complete_provenance_in_forenotes(ready):
    _, actions, server = ready
    observation_id = support(actions)
    assert observation_id
    writes = list(server.writes.values())
    observation = next(args for name, args, result in writes if name == "create_observation")
    assert observation["evidenceIds"]
    for expected in [
        "events.txt",
        "EventID 7045",
        "artifact_sha256",
        "output_sha256",
        "Uncertainty",
    ]:
        assert expected in observation["description"]


def test_observation_accepts_absolute_evidence_path_and_stores_manifest_path(ready):
    controller, actions, _ = ready
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    args = observation_args(command["command_id"])
    args["citations"][0]["artifact_path"] = "/evidence/events.txt"
    observation_id = call(actions, "observe", args)["observation_id"]
    saved = controller.store.record(controller.run_id, observation_id, "observation")
    assert saved["data"]["citations"][0]["artifact_path"] == "events.txt"


def test_incident_scopes_artifact_and_observation_writes(ready):
    controller, actions, server = ready
    incident_id = "980b8a60-ec00-4268-9b0b-a862c8fbaa24"
    controller.incident_id = incident_id
    support(actions)

    writes = list(server.writes.values())
    artifact = [
        args
        for name, args, _ in writes
        if name == "register_evidence" and args.get("title") == "events.txt"
    ][-1]
    observation = [args for name, args, _ in writes if name == "create_observation"][-1]
    assert artifact["incidentId"] == incident_id
    assert observation["incidentId"] == incident_id


def test_output_tamper_blocks_observation(ready):
    controller, actions, _ = ready
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    (controller.store.run_dir(controller.run_id) / command["stdout"]).write_text("modified")
    with pytest.raises(Checkpoint, match="changed"):
        call(actions, "observe", observation_args(command["command_id"]))


def test_rejection_requires_new_analysis_prevents_duplicates_and_limits(ready):
    controller, actions, _ = ready
    obs = support(actions)
    wrong = candidate(actions, obs, "wrong.sys")
    assert call(actions, "submit", {"candidate_id": wrong})["status"] == "rejected"
    with pytest.raises(ToolError, match="Duplicate"):
        call(actions, "submit", {"candidate_id": wrong})
    corrected = candidate(actions, obs)
    with pytest.raises(ToolError, match="new analysis"):
        call(actions, "submit", {"candidate_id": corrected})
    controller.settings.max_submissions = 1
    with pytest.raises(Checkpoint, match="limit"):
        call(actions, "submit", {"candidate_id": corrected})
    controller.settings.max_submissions = 3
    new_obs = support(actions)
    verified = candidate(actions, new_obs)
    assert call(actions, "submit", {"candidate_id": verified})["status"] == "accepted"
    assert controller.browser.submissions == ["wrong.sys", "fixture.sys"]


def test_note_scope_cannot_be_overridden_and_drafts_need_incident(ready):
    controller, actions, server = ready
    obs = support(actions)
    with pytest.raises(ToolError, match="Scope"):
        call(
            actions,
            "note",
            {"kind": "hypothesis", "observation_ids": [obs], "fields": {"runId": "foreign"}},
        )
    with pytest.raises(ToolError, match="incident"):
        call(
            actions,
            "note",
            {"kind": "draft_finding", "observation_ids": [obs], "fields": {"title": "fixture"}},
        )
    result = call(
        actions,
        "note",
        {
            "kind": "hypothesis",
            "observation_ids": [obs],
            "fields": {"title": "fixture", "description": "supported"},
        },
    )
    assert result["tool"] == "create_hypothesis"
    controller.incident_id = "fixture-incident"
    result = call(
        actions,
        "note",
        {"kind": "draft_finding", "observation_ids": [obs], "fields": {"title": "fixture"}},
    )
    assert result["result"]["status"] == "draft"


def test_search_complete_outputs_with_pagination(ready):
    controller, actions, _ = ready
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    path = controller.store.run_dir(controller.run_id) / command["stdout"]
    path.write_text("\n".join("event " + str(i) for i in range(200)))
    result = call(
        actions,
        "search_output",
        {"command_id": command["command_id"], "contains": "event", "offset": 150, "limit": 2},
    )
    assert result["matches"] == 200
    assert [item["line"] for item in result["items"]] == [151, 152]


def test_search_finds_match_beyond_excerpt_in_long_line(ready):
    controller, actions, _ = ready
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    path = controller.store.run_dir(controller.run_id) / command["stdout"]
    path.write_text("x" * 50000 + "target.sys" + "x" * 50000)
    result = call(
        actions,
        "search_output",
        {
            "command_id": command["command_id"],
            "contains": "target.sys",
        },
    )
    assert "target.sys" in result["items"][0]["text"]
    assert result["items"][0]["column"] == 49800


def test_input_format_error_does_not_consume_submission_attempt(ready, monkeypatch):
    controller, actions, _ = ready
    obs = support(actions)
    cid = candidate(actions, obs)
    original = controller.browser.submit

    def invalid(*args):
        raise ToolError("Answer does not match the site's input format")

    monkeypatch.setattr(controller.browser, "submit", invalid)
    with pytest.raises(ToolError, match="format"):
        call(actions, "submit", {"candidate_id": cid})
    assert (
        controller.store.records(controller.run_id, "submission")[-1]["data"]["status"]
        == "not_sent"
    )
    monkeypatch.setattr(controller.browser, "submit", original)
    assert call(actions, "submit", {"candidate_id": cid})["status"] == "accepted"


def test_history_recovers_prior_tool_and_note_ids(ready):
    _, actions, _ = ready
    obs = support(actions)
    call(
        actions,
        "note",
        {
            "kind": "hypothesis",
            "observation_ids": [obs],
            "fields": {"title": "fixture hypothesis", "description": "supported"},
        },
    )
    records = call(actions, "history", {"kind": "observation", "contains": "driver"})
    assert records["items"][0]["id"] == obs
    notes = call(actions, "history", {"kind": "note", "contains": "create_hypothesis"})
    assert notes["items"][0]["result"]["id"]


def test_local_mode_exposes_propose_but_not_submit(ready):
    controller, actions, _ = ready
    controller.local_mode = True
    schemas = {item["function"]["name"] for item in tool_schemas(True)}
    assert "propose_answer" in schemas
    assert "submit" not in schemas
    with pytest.raises(ToolError, match="Unknown"):
        actions.dispatch("submit", '{"candidate_id":"missing"}')


def test_cited_entity_sync_is_repeatable_and_schema_is_model_scoped(ready):
    controller, actions, server = ready
    controller.incident_id = "fixture-incident"
    command = call(actions, "analyze", {"command": "cat /evidence/events.txt"})
    args = observation_args(command["command_id"])
    args["entities"] = [{"kind": "indicator", "value": "invented.sys"}]
    with pytest.raises(ToolError, match="verbatim"):
        call(actions, "observe", args)
    args["entities"][0]["value"] = "fixture.sys"
    obs = call(actions, "observe", args)["observation_id"]
    controller.sync_observation(obs)
    call(actions, "observe", args)
    entities = [args for name, args, _ in server.writes.values() if name == "create_entity"]
    assert len(entities) == 1
    assert entities[0]["value"] == "fixture.sys"
    assert entities[0]["incidentId"] == controller.incident_id
    schema = controller.context()["note_schemas"]["create_entity"]
    assert "incidentId" not in schema["properties"]
    assert "entityType" in schema["required"]


def test_question_journal_rotates_and_survives_context_rebuild(ready):
    controller, actions, _ = ready
    controller.questions["q2"] = {**controller.questions["q1"], "id": "q2"}
    entry = {
        "question_id": "q1",
        "source_checked": "events.txt",
        "result_or_gap": "Missing hostname",
        "next_step": "Check inventory",
    }
    with pytest.raises(ToolError, match="Unknown question"):
        call(actions, "journal", {**entry, "question_id": "invalid"})
    assert call(actions, "journal", entry)["next_question"] == "q2"
    assert controller.context()["question_journal"] == [entry]
    assert call(actions, "history", {"kind": "journal"})["total"] == 1

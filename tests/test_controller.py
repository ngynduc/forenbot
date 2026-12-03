import json

import httpx
import pytest

from forenbot.actions import Actions
from forenbot.controller import Controller
from forenbot.errors import Checkpoint
from forenbot.mcp import McpClient, Outbox
from forenbot.model import Model
from forenbot.store import Store
from tests.helpers import FakeSift, make_controller, observation_args
from tests.mock_mcp import MockMcp
from tests.test_actions import candidate, support


def install_model(controller, start_step=0, fail_at=None):
    state = {"step": start_step}

    def handler(request):
        request_body = json.loads(request.content)
        assert "mcp-secret" not in str(request_body)
        forced = request_body["tool_choice"]
        forced_name = forced["function"]["name"] if isinstance(forced, dict) else ""
        if forced_name == "preflight_echo":
            name, args = "preflight_echo", {"value": "forenbot-probe"}
        elif forced_name == "note":
            obs = controller.store.records(controller.run_id, "observation")[-1]
            name, args = (
                "note",
                {
                    "kind": "hypothesis",
                    "observation_ids": [obs["id"]],
                    "fields": {"title": "Fixture lead", "description": "Supported lead"},
                },
            )
        elif forced_name in {"submit", "propose_answer"}:
            item = controller.store.records(controller.run_id, "candidate")[-1]
            name, args = forced_name, {"candidate_id": item["id"]}
        elif forced_name == "observe":
            command = controller.store.records(controller.run_id, "command")[-1]
            name, args = "observe", observation_args(command["id"])
        else:
            step = state["step"]
            if step == fail_at:
                return httpx.Response(503)
            state["step"] += 1
            if step == 0:
                name, args = "analyze", "{"
            elif step == 1:
                name, args = "analyze", {"command": "cat /evidence/events.txt"}
            elif step == 2:
                command = controller.store.records(controller.run_id, "command")[-1]
                name, args = "observe", observation_args(command["id"])
            elif step == 3:
                obs = controller.store.records(controller.run_id, "observation")[-1]
                name, args = (
                    "candidate",
                    {
                        "question_id": "q1",
                        "answer": "fixture.sys",
                        "reasoning": "Verified driver",
                        "observation_ids": [obs["id"]],
                    },
                )
            else:
                item = controller.store.records(controller.run_id, "candidate")[-1]
                name = "propose_answer" if controller.local_mode else "submit"
                args = {"candidate_id": item["id"]}
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "tool_calls": [
                                {
                                    "id": "call-" + str(state["step"]),
                                    "type": "function",
                                    "function": {
                                        "name": name,
                                        "arguments": args
                                        if isinstance(args, str)
                                        else json.dumps(args),
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    controller.model.close()
    controller.model = Model(
        "http://127.0.0.1/v1",
        "fixture",
        "model-secret",
        httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_full_mock_investigation_tool_loop_and_mcp_completion(config, store, run_id):
    controller, server = make_controller(config, store, run_id)
    install_model(controller)
    assert controller.run() == "completed"
    assert controller.browser.submissions == ["fixture.sys"]
    assert store.run(run_id)["turns"] == 6
    assert store.pending(run_id) == []
    writes = list(server.writes.values())
    assert writes[-1][0] == "complete_investigation_run"
    assert writes[-1][1]["status"] == "completed"
    assert store.records(run_id, "tool")[0]["data"]["result"]["error"]


def test_interrupted_model_run_recovers_without_duplicate_notes(config, store, run_id):
    controller, server = make_controller(config, store, run_id)
    install_model(controller, fail_at=3)
    assert controller.run() == "checkpoint"
    assert "503" in store.run(run_id)["reason"]
    assert len(store.records(run_id, "observation")) == 1
    before_writes = len(server.writes)
    reopened = Store(store.root)
    resumed, _ = make_controller(config, reopened, run_id, server, controller.browser)
    install_model(resumed, start_step=3)
    assert resumed.run() == "completed"
    assert len(server.writes) == before_writes + 1  # Only completion is new.
    assert len(reopened.records(run_id, "command")) == 1
    assert resumed.browser.submissions == ["fixture.sys"]
    reopened.close()


def test_ambiguous_submission_stops_and_accepted_state_reconciles(config, store, run_id):
    controller, _ = make_controller(config, store, run_id)
    controller.bootstrap()
    submission_id = store.add(
        run_id,
        "submission",
        {
            "question_id": "q1",
            "answer": "fixture.sys",
            "status": "submitting",
            "baseline": {"status": "unanswered", "feedback": ""},
        },
    )
    with pytest.raises(Checkpoint, match="Uncertain"):
        controller.reconcile(controller.browser.questions())
    controller.browser.question["status"] = "accepted"
    controller.reconcile(controller.browser.questions())
    assert store.record(run_id, submission_id)["data"]["reconciled"]
    assert controller.browser.submissions == []
    controller.close()


def test_turn_and_time_limits_survive_resume(config, store, run_id):
    store.update_run(run_id, turns=config.max_turns)
    controller, _ = make_controller(config, store, run_id)
    with pytest.raises(Checkpoint, match="turn"):
        controller.check_limits(model_turn=True)
    controller.previous_elapsed = config.max_seconds
    with pytest.raises(Checkpoint, match="time"):
        controller.remaining_command_time()
    controller.close()


def test_completion_requires_support_even_if_site_already_accepted(config, store, run_id):
    controller, server = make_controller(config, store, run_id)
    controller.bootstrap()
    controller.questions["q1"]["status"] = "accepted"
    assert not controller.complete_if_ready()
    actions = Actions(controller)
    obs = support(actions)
    candidate(actions, obs)
    assert controller.complete_if_ready()
    assert not store.pending(run_id)
    controller.close()


def test_endpoint_changes_block_resume(config, store, run_id):
    controller, _ = make_controller(config, store, run_id)
    controller.bootstrap()
    config.ssh_host = "different.invalid"
    with pytest.raises(Checkpoint, match="endpoints differ"):
        controller.bootstrap()
    controller.close()


def test_single_controller_lock_and_private_state(store):
    other = Store(store.root)
    with store.lock():
        with pytest.raises(Checkpoint, match="Another controller"), other.lock():
            pass
    assert store.root.stat().st_mode & 0o077 == 0
    assert (store.root / "state.sqlite3").stat().st_mode & 0o077 == 0
    other.close()


def test_resume_after_remote_completion_before_local_ack(config, store, run_id, monkeypatch):
    controller, server = make_controller(config, store, run_id)
    install_model(controller)
    original_update = store.update_run
    interrupted = False

    def fail_once(identifier, **kwargs):
        nonlocal interrupted
        if kwargs.get("status") == "completed" and not interrupted:
            interrupted = True
            raise KeyboardInterrupt
        return original_update(identifier, **kwargs)

    monkeypatch.setattr(store, "update_run", fail_once)
    assert controller.run() == "checkpoint"
    assert store.run(run_id)["data"]["completion_requested"]
    writes = len(server.writes)
    resumed, _ = make_controller(config, store, run_id, server, controller.browser)
    assert resumed.run() == "completed"
    assert len(server.writes) == writes
    assert resumed.browser.submissions == ["fixture.sys"]


def test_running_commands_recover_as_interrupted_without_replay(config, store, run_id):
    command_id = store.add(run_id, "command", {"command": "old command", "status": "running"})
    controller, _ = make_controller(config, store, run_id)
    controller.bootstrap()
    assert store.record(run_id, command_id)["data"]["status"] == "interrupted"
    assert len(store.records(run_id, "command")) == 1
    controller.close()


def test_analysis_budget_forces_observation(config, store, run_id):
    controller, _ = make_controller(config, store, run_id)
    controller.bootstrap()

    class BudgetModel:
        def __init__(self):
            self.calls = 0
            self.choices = []

        def complete(self, messages, tools, choice="auto"):
            self.choices.append(choice)
            self.calls += 1
            if self.calls <= 10:
                name = "analyze"
                args = {"command": "cat /evidence/events.txt"}
            elif self.calls == 11:
                command = store.records(run_id, "command")[-1]
                name = "observe"
                args = observation_args(command["id"])
            elif self.calls == 12:
                observation = store.records(run_id, "observation")[-1]
                name = "note"
                args = {
                    "kind": "hypothesis",
                    "observation_ids": [observation["id"]],
                    "fields": {"title": "Budget lead", "description": "Supported"},
                }
            else:
                name = "checkpoint"
                args = {"reason": "budget test complete"}
            return {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": f"budget-{self.calls}",
                        "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)},
                    }
                ],
            }

        def close(self):
            pass

    controller.model.close()
    model = BudgetModel()
    controller.model = model
    with pytest.raises(Checkpoint, match="budget test complete"):
        controller.loop()
    assert model.choices[9] == "auto"
    assert model.choices[10] == "required"
    assert model.choices[11] == {"type": "function", "function": {"name": "note"}}
    assert len(store.records(run_id, "observation")) == 1
    controller.close()


def test_local_solve_uses_forenotes_without_browser(config, store, tmp_path):
    lab_info = tmp_path / "lab.json"
    lab_info.write_text(
        json.dumps(
            {
                "title": "Fixture lab",
                "description": "Complete local context",
                "questions": [{"id": "q1", "prompt": "Which driver?", "format": "filename.sys"}],
            }
        )
    )
    archive = tmp_path / "evidence.zip"
    archive.write_bytes(b"fixture archive")
    local_run = store.create_run(
        {
            "local_mode": True,
            "lab_info": str(lab_info),
            "evidence": str(archive),
            "binding": {
                "ssh_host": config.ssh_host,
                "ssh_port": config.ssh_port,
                "ssh_user": config.ssh_user,
                "sift_root": config.sift_root,
            },
        }
    )
    controller = Controller(config, store, local_run, progress=lambda _: None)
    assert controller.browser is None
    assert controller.mcp is not None
    assert controller.outbox is not None
    controller.sift.close()
    controller.sift = FakeSift(config)
    controller.mcp.close()
    server = MockMcp()
    controller.mcp = McpClient(
        config.forenotes_url,
        "mcp-secret",
        httpx.Client(transport=httpx.MockTransport(server)),
    )
    controller.outbox = Outbox(store, local_run, controller.mcp)
    install_model(controller)
    assert controller.run() == "completed", store.run(local_run)["reason"]
    write_tools = [item["tool"] for item in store.writes(local_run)]
    assert write_tools[0:2] == ["start_investigation_run", "register_evidence"]
    assert "create_observation" in write_tools
    assert write_tools[-1] == "complete_investigation_run"
    exported = json.loads((store.run_dir(local_run) / "answers.json").read_text())
    assert exported["answers"][0]["answer"] == "fixture.sys"
    assert exported["answers"][0]["observations"][0]["citations"]
    tool_names = [item["data"]["name"] for item in store.records(local_run, "tool")]
    assert "propose_answer" in tool_names
    assert "submit" not in tool_names


def test_local_solve_can_explicitly_disable_forenotes(config, store, tmp_path):
    lab_info = tmp_path / "lab.json"
    lab_info.write_text(
        json.dumps(
            {
                "title": "Fixture lab",
                "description": "Complete local context",
                "questions": [{"id": "q1", "prompt": "Which driver?"}],
            }
        )
    )
    archive = tmp_path / "evidence.zip"
    archive.write_bytes(b"fixture archive")
    local_run = store.create_run(
        {
            "local_mode": True,
            "forenotes_enabled": False,
            "lab_info": str(lab_info),
            "evidence": str(archive),
        }
    )
    controller = Controller(config, store, local_run, progress=lambda _: None)
    assert controller.browser is None
    assert controller.mcp is None
    assert controller.outbox is None
    controller.close()


def test_resume_finds_one_draft_per_answer_with_shared_evidence(config, store, run_id):
    from forenbot.findings import sync_answer_findings

    controller, server = make_controller(config, store, run_id)
    controller.bootstrap()
    controller.incident_id = "fixture-incident"
    actions = Actions(controller)
    obs = support(actions)
    controller.questions["q11"] = {**controller.questions["q1"], "id": "q11"}
    # Both answers use the same evidence and value. Only q11 has an old draft.
    actions.dispatch(
        "note",
        json.dumps(
            {
                "kind": "draft_finding",
                "observation_ids": [obs],
                "fields": {"title": "Q11 driver identified as fixture.sys"},
            }
        ),
    )
    for question_id in ("q1", "q11"):
        cid = actions.dispatch(
            "candidate",
            json.dumps(
                {
                    "question_id": question_id,
                    "observation_ids": [obs],
                    "answer": "fixture.sys",
                    "reasoning": "Driver recorded in event",
                }
            ),
        )["candidate_id"]
        store.add(
            run_id,
            "submission",
            {
                "question_id": question_id,
                "candidate_id": cid,
                "answer": "fixture.sys",
                "status": "proposed",
            },
        )
    sync_answer_findings(controller)
    sync_answer_findings(controller)
    drafts = [args for name, args, _ in server.writes.values() if name == "create_draft_finding"]
    assert len(drafts) == 2
    assert drafts[-1]["title"] == "q1 — fixture.sys"
    assert drafts[-1]["observationIds"] == drafts[0]["observationIds"]
    assert len({s["data"]["finding_id"] for s in store.records(run_id, "submission")}) == 2
    controller.close()


def test_only_confirmed_findings_get_entity_links(config, store, run_id):
    from forenbot.findings import link_confirmed_findings, sync_answer_findings

    controller, server = make_controller(config, store, run_id)
    controller.bootstrap()
    controller.incident_id = "fixture-incident"
    actions = Actions(controller)
    command = actions.dispatch("analyze", json.dumps({"command": "cat /evidence/events.txt"}))
    args = observation_args(command["command_id"])
    args["entities"] = [{"kind": "indicator", "value": "fixture.sys"}]
    obs = actions.dispatch("observe", json.dumps(args))["observation_id"]
    cid = actions.dispatch(
        "candidate",
        json.dumps(
            {
                "question_id": "q1",
                "observation_ids": [obs],
                "answer": "fixture.sys",
                "reasoning": "Driver recorded in event",
            }
        ),
    )["candidate_id"]
    store.add(
        run_id,
        "submission",
        {"question_id": "q1", "candidate_id": cid, "answer": "fixture.sys", "status": "proposed"},
    )
    sync_answer_findings(controller)
    finding = store.records(run_id, "submission")[-1]["data"]["finding_id"]

    def finding_links():
        return [
            a
            for name, a, _ in server.writes.values()
            if name == "link_entities" and a["sourceType"] == "finding"
        ]

    # A draft gets no links, even at run end.
    link_confirmed_findings(controller)
    assert finding_links() == []
    # Operator confirms in Forenotes; the end-of-run pass links once, repeatably.
    next(r for n, _, r in server.writes.values() if r["id"] == finding)["status"] = "confirmed"
    link_confirmed_findings(controller)
    link_confirmed_findings(controller)
    links = finding_links()
    assert len(links) == 1
    assert (links[0]["sourceId"], links[0]["targetType"]) == (finding, "indicator")
    assert links[0]["linkType"] == "contains_ioc"
    controller.close()


def test_finding_link_type_by_entity_role():
    from forenbot.casebook import finding_link_type

    assert finding_link_type("hostname", "WS01", "x") == "observed_on"
    assert finding_link_type("username", "jmartin", "x") == "used_account"
    assert finding_link_type("indicator", "16.16.200.35", "16.16.200.35") == "contains_ioc"
    assert finding_link_type("indicator", "update.js", "update.js (MintLoader)") == "contains_ioc"
    assert finding_link_type("indicator", "C:\\T\\K4MYLE3I.DLL", "k4myle3i.dll") == "contains_ioc"
    assert finding_link_type("indicator", "node.exe", "k4myle3i.dll") == "references"


def test_recent_messages_never_start_with_orphan_tool_result():
    from forenbot.controller import recent_messages

    messages = [
        {"role": "assistant", "tool_calls": [{"id": "a"}]},
        {"role": "tool", "tool_call_id": "a"},
        {"role": "tool", "tool_call_id": "a"},
        {"role": "assistant", "tool_calls": [{"id": "b"}]},
        {"role": "tool", "tool_call_id": "b"},
    ]
    assert recent_messages(messages, 4) == messages[3:]
    assert recent_messages(messages, 5) == messages
    assert recent_messages(messages, 0) == []

import httpx
import pytest

from forenbot.errors import Checkpoint, ToolError
from forenbot.mcp import McpClient, Outbox
from forenbot.store import Store
from tests.mock_mcp import CASE_ID, MockMcp


def connect(server, token="mcp-secret"):
    client = McpClient(
        "http://127.0.0.1/mcp", token, httpx.Client(transport=httpx.MockTransport(server))
    )
    client.discover()
    return client


def test_discover_json_and_sse():
    for sse in [False, True]:
        server = MockMcp()
        server.sse = sse
        client = connect(server)
        assert server.calls[0]["params"]["protocolVersion"] == "2025-06-18"
        assert "create_observation" in client.tools
        assert client.select_case("Demo")["id"] == CASE_ID
        client.close()


def test_auth_failure_does_not_echo_token():
    with pytest.raises(Checkpoint, match="authentication") as error:
        connect(MockMcp(), "secret-never-log")
    assert "secret-never-log" not in str(error.value)


def test_ambiguous_case_requires_explicit_selection_across_pages():
    server = MockMcp()
    server.cases.append({"id": "second", "caseName": "Demo"})
    client = connect(server)
    with pytest.raises(Checkpoint, match="--case-id"):
        client.select_case("Demo")
    assert client.select_case("Demo", "second")["id"] == "second"


def test_schema_validation_and_provenance(store, run_id):
    client = connect(MockMcp())
    outbox = Outbox(store, run_id, client)
    with pytest.raises(ToolError, match="Invalid"):
        outbox.write("bad", "create_observation", {"runId": "run", "evidenceIds": []})
    assert store.pending(run_id) == []
    with pytest.raises(Checkpoint, match="provenance"):
        outbox.write(
            "bad-support",
            "create_observation",
            {
                "runId": "run",
                "title": "fixture",
                "description": "fixture",
                "evidenceIds": ["nonexistent"],
            },
        )
    assert len(store.pending(run_id)) == 1


def test_lost_response_retries_exact_payload_without_duplicate(store, run_id):
    server = MockMcp()
    client = connect(server)
    outbox = Outbox(store, run_id, client)
    server.lose_response = True
    payload = {"caseId": CASE_ID, "objective": "fixture"}
    result = outbox.write("start", "start_investigation_run", payload)
    assert len(server.writes) == 1
    assert store.write(f"forenbot:{run_id}:start")["attempts"] == 2
    assert outbox.write("start", "start_investigation_run", payload) == result
    with pytest.raises(Checkpoint, match="Idempotency"):
        outbox.write("start", "start_investigation_run", {**payload, "objective": "different"})


def test_pending_writes_survive_process_restart(store, run_id):
    server = MockMcp()
    client = connect(server)
    outbox = Outbox(store, run_id, client)
    server.unavailable = True
    with pytest.raises(Checkpoint, match="queued"):
        outbox.write(
            "start", "start_investigation_run", {"caseId": CASE_ID, "objective": "fixture"}
        )
    persisted = store.pending(run_id)[0]["payload"]
    reopened = Store(store.root)
    server.unavailable = False
    Outbox(reopened, run_id, client).flush()
    assert reopened.pending(run_id) == []
    assert next(iter(server.writes.values()))[1] == persisted
    reopened.close()

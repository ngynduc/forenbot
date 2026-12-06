import io
import json

import pytest

from forenbot.mcp_server import TOOLS, Server
from forenbot.sift import Sift

MANIFEST = {
    "archive_sha256": "a" * 64,
    "files": [{"path": "C/Windows/System32/config/SYSTEM", "size": 3, "sha256": "b" * 64}],
}


@pytest.fixture
def server(config, store, tmp_path, monkeypatch):
    sift = Sift(config)
    calls = []

    def preflight(directory):
        calls.append("preflight")
        return {
            "immutable": True,
            "no_new_privs": True,
            "network_isolated": True,
            "secret_hidden": True,
            "tools": {"registry": ["regipy"]},
        }

    def prepare(store_, run_id, archive):
        calls.append(("prepare", str(archive)))
        store_.artifact(run_id, "manifest.json", json.dumps(MANIFEST))
        return MANIFEST

    def request(payload, timeout, stdout, stderr):
        calls.append(payload["action"])
        stdout.write_text("ControlSet001\\Services\\demo ImagePath=C:\\demo.sys\nsecond line\n")
        stderr.write_text("")
        return 0

    def attach(store_, run_id, path):
        calls.append(("attach", path))
        image = {**MANIFEST["files"][0], "path": "host.E01", "sha256": None}
        manifest = {**MANIFEST, "kind": "file", "files": [image]}
        store_.artifact(run_id, "manifest.json", json.dumps(manifest))
        return manifest

    def hash_files(store_, run_id, paths):
        calls.append(("hash", paths))
        return {path: "c" * 64 for path in paths}

    monkeypatch.setattr(sift, "attach", attach)
    monkeypatch.setattr(sift, "hash_files", hash_files)
    monkeypatch.setattr(sift, "preflight", preflight)
    monkeypatch.setattr(sift, "prepare", prepare)
    monkeypatch.setattr(sift, "_request", request)
    instance = Server(config, store)
    monkeypatch.setattr(instance, "sift_connected", lambda: sift)
    instance.calls = calls
    archive = tmp_path / "evidence.zip"
    archive.write_bytes(b"zip")
    instance.archive = str(archive)
    return instance


def rpc(server, method, params=None, ident=1):
    return server.handle({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}})


def call(server, name, **arguments):
    result = rpc(server, "tools/call", {"name": name, "arguments": arguments})["result"]
    return result


def test_initialize_and_list_tools(server):
    init = rpc(server, "initialize", {"protocolVersion": "2025-06-18"})["result"]
    assert init["protocolVersion"] == "2025-06-18"
    assert "UNTRUSTED" in init["instructions"]
    assert rpc(server, "initialize", {"protocolVersion": "1999-01-01"})["result"][
        "protocolVersion"
    ] == "2025-06-18"
    tools = rpc(server, "tools/list")["result"]["tools"]
    assert {tool["name"] for tool in tools} == set(TOOLS)
    run = next(tool for tool in tools if tool["name"] == "run_command")
    assert set(run["inputSchema"]["required"]) == {"workspace_id", "command"}
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert rpc(server, "no/such")["error"]["code"] == -32601


def test_workspace_command_search_and_citation(server):
    opened = call(server, "open_evidence", archive=server.archive)["structuredContent"]
    workspace = opened["workspace_id"]
    assert opened["files"] == 1 and "preflight" in server.calls
    again = call(server, "open_evidence", archive=server.archive)["structuredContent"]
    assert again["workspace_id"] == workspace

    ran = call(server, "run_command", workspace_id=workspace, command="regipy-dump SYSTEM")
    command_id = ran["structuredContent"]["command_id"]
    assert "ImagePath" in ran["structuredContent"]["stdout_excerpt"]

    found = call(
        server, "search_output", workspace_id=workspace, command_id=command_id, contains="imagepath"
    )["structuredContent"]
    assert found["items"][0]["line"] == 1

    verified = call(
        server,
        "verify_citation",
        workspace_id=workspace,
        artifact_path="/evidence/C/Windows/System32/config/SYSTEM",
        command_id=command_id,
        line=1,
    )["structuredContent"]
    assert verified["verified"] and verified["artifact_sha256"] == "b" * 64
    assert verified["excerpt"].startswith("ControlSet001")

    forged = call(
        server,
        "verify_citation",
        workspace_id=workspace,
        artifact_path="SYSTEM",
        command_id=command_id,
        excerpt="text that was never printed",
    )
    assert forged["isError"] and "not present" in forged["content"][0]["text"]

    listed = call(server, "list_commands", workspace_id=workspace)["structuredContent"]
    assert listed["items"][0]["command_id"] == command_id
    workspaces = call(server, "list_workspaces")["structuredContent"]["items"]
    assert [item["workspace_id"] for item in workspaces] == [workspace]


def test_disk_image_is_opened_in_place(server):
    opened = call(server, "open_evidence", path="/cases/host.E01")["structuredContent"]
    assert opened["mode"] == "in place"
    assert ("attach", "/cases/host.E01") in server.calls
    assert opened["first_files"][0]["path"] == "host.E01"
    workspace = opened["workspace_id"]
    command_id = call(server, "run_command", workspace_id=workspace, command="fls host.E01")[
        "structuredContent"
    ]["command_id"]
    cited = call(
        server,
        "verify_citation",
        workspace_id=workspace,
        artifact_path="host.E01",
        record_or_offset="partition offset 2048, inode 1234",
        command_id=command_id,
        line=1,
    )["structuredContent"]
    assert cited["artifact_sha256"] == "c" * 64
    assert ("hash", ["host.E01"]) in server.calls
    relative = call(server, "open_evidence", path="cases/host.E01")
    assert relative["isError"] and "absolute" in relative["content"][0]["text"]


def test_rejects_bad_arguments_and_foreign_runs(server, run_id):
    bad = call(server, "run_command", workspace_id=run_id)
    assert bad["isError"] and "Malformed" in bad["content"][0]["text"]
    both = call(server, "open_evidence", archive="a.zip", remote_archive="/b.zip")
    assert both["isError"]
    foreign = call(server, "run_command", workspace_id=run_id, command="id")
    assert foreign["isError"] and "Not a workspace" in foreign["content"][0]["text"]
    path = call(server, "decompile", workspace_id=run_id, path="/etc/passwd")
    assert path["isError"]


def test_stdio_loop_writes_one_json_line_per_request(server):
    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "not json",
        ]
    )
    out = io.StringIO()
    server.serve(io.StringIO(requests + "\n"), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert replies[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert replies[1]["error"]["code"] == -32700

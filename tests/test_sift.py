import json
import subprocess
from unittest.mock import MagicMock

import paramiko
import pytest

from forenbot.errors import Checkpoint
from forenbot.remote import sandbox
from forenbot.sift import Sift, excerpt


def test_ssh_rejects_unknown_hosts_and_auth_failure(config, monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(paramiko, "SSHClient", lambda: client)
    sift = Sift(config)
    assert isinstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)
    client.connect.side_effect = paramiko.AuthenticationException("private authentication details")
    with pytest.raises(Checkpoint, match="SSH failed") as error:
        sift.connect()
    assert "private authentication details" not in str(error.value)
    assert client.connect.call_args.kwargs["allow_agent"] is False
    assert client.connect.call_args.kwargs["look_for_keys"] is False


def test_complete_outputs_bounded_excerpts_and_recorded_timeout(config, store, run_id, monkeypatch):
    sift = Sift(config)

    def request(payload, timeout, stdout, stderr):
        assert timeout == config.command_timeout + 30
        stdout.write_text("x" * 20000)
        stderr.write_text("timed out")
        return 124

    monkeypatch.setattr(sift, "_request", request)
    result = sift.execute(store, run_id, command="sleep 1000")
    assert result["exit_code"] == 124
    assert result["stdout_excerpt_truncated"]
    assert len(result["stdout_excerpt"]) == config.excerpt_chars
    output = store.run_dir(run_id) / result["stdout"]
    assert output.stat().st_size == 20000
    assert store.records(run_id, "command")[0]["data"]["status"] == "completed"


def test_disconnected_command_preserves_partial_output(config, store, run_id, monkeypatch):
    sift = Sift(config)

    def request(payload, timeout, stdout, stderr):
        stdout.write_text("partial")
        raise Checkpoint("SSH disconnected")

    monkeypatch.setattr(sift, "_request", request)
    with pytest.raises(Checkpoint):
        sift.execute(store, run_id, script="print('safe')")
    record = store.records(run_id, "command")[0]
    assert record["data"]["status"] == "interrupted"
    assert (store.run_dir(run_id) / record["data"]["stdout"]).read_text() == "partial"
    assert (store.run_dir(run_id) / (record["id"] + ".py")).exists()


def test_excerpt_handles_multibyte_boundaries(tmp_path):
    out, err = tmp_path / "out", tmp_path / "err"
    out.write_text("日本語" * 100)
    err.write_text("")
    result = excerpt(out, err, 10)
    assert len(result["stdout_excerpt"]) == 10
    assert result["stdout_excerpt_truncated"]


@pytest.fixture
def sandbox_paths(tmp_path):
    evidence, output = tmp_path / "evidence", tmp_path / "output"
    evidence.mkdir()
    output.mkdir()
    (evidence / "canary").write_text("unchanged")
    probe = subprocess.run(
        sandbox.sandbox_argv(evidence, output) + ["/bin/true"],
        capture_output=True,
        text=True,
    )
    if probe.returncode:
        pytest.skip("OS sandbox unavailable: " + probe.stderr.strip())
    return evidence, output


@pytest.mark.sandbox
def test_os_enforced_immutability_network_and_privilege_boundaries(sandbox_paths):
    evidence, output = sandbox_paths
    script = r"""
import json, pathlib, socket, os
try:
    pathlib.Path('/evidence/canary').write_text('altered')
    readonly = False
except OSError:
    readonly = True
try:
    socket.create_connection(('1.1.1.1', 443), timeout=.1)
    network = True
except OSError:
    network = False
status = pathlib.Path('/proc/self/status').read_text()
pathlib.Path('/work/result').write_text('allowed')
print(json.dumps({'readonly': readonly, 'network': network,
 'no_new_privs': 'NoNewPrivs:\t1' in status,
 'home_hidden': not pathlib.Path('/home').exists(),
 'secret_missing': 'FORENBOT_MODEL_API_KEY' not in os.environ}))
"""
    (output / "probe.py").write_text(script)
    process = subprocess.run(
        sandbox.sandbox_argv(evidence, output) + ["python3", "/work/probe.py"],
        capture_output=True,
        text=True,
        check=True,
    )
    result = json.loads(process.stdout)
    assert result == {
        "readonly": True,
        "network": False,
        "no_new_privs": True,
        "home_hidden": True,
        "secret_missing": True,
    }
    assert (evidence / "canary").read_text() == "unchanged"
    assert (output / "result").read_text() == "allowed"


@pytest.mark.sandbox
def test_remote_timeout_kills_command_tree(sandbox_paths):
    evidence, output = sandbox_paths
    assert sandbox.execute(evidence, output, "sleep 20 & wait", 1, 1024 * 1024) == 124


@pytest.mark.sandbox
def test_work_directory_persists_when_reused_across_commands(sandbox_paths):
    evidence, workspace = sandbox_paths
    assert sandbox.execute(evidence, workspace, "printf derived > /work/result", 5, 1024) == 0
    assert sandbox.execute(evidence, workspace, "test -f /work/result", 5, 1024) == 0


def test_sandbox_failure_is_not_replaced_with_unsandboxed_execution(config, tmp_path, monkeypatch):
    sift = Sift(config)
    monkeypatch.setattr(
        sift,
        "json_request",
        lambda *args: {
            "immutable": True,
            "no_new_privs": True,
            "network_isolated": False,
            "secret_hidden": True,
            "tools": {},
        },
    )
    with pytest.raises(Checkpoint, match="boundary"):
        sift.preflight(tmp_path)


def test_missing_parser_is_reported_before_investigation(config, tmp_path, monkeypatch):
    sift = Sift(config)
    monkeypatch.setattr(
        sift,
        "json_request",
        lambda *args: {
            "immutable": True,
            "no_new_privs": True,
            "network_isolated": True,
            "secret_hidden": True,
            "tools": {"prefetch": {}},
        },
    )
    with pytest.raises(Checkpoint, match="prefetch"):
        sift.preflight(tmp_path)


@pytest.mark.sandbox
def test_attached_disk_image_is_read_only_inside_the_sandbox(sandbox_paths, tmp_path):
    _, output = sandbox_paths
    image = tmp_path / "host.raw"
    image.write_bytes(b"\x00" * 512)
    script = r"""
import json, pathlib
image = pathlib.Path('/evidence/host.raw')
try:
    image.write_bytes(b'x')
    readonly = False
except OSError:
    readonly = True
try:
    pathlib.Path('/evidence/new').write_text('x')
    created = True
except OSError:
    created = False
print(json.dumps({"size": image.stat().st_size, "readonly": readonly, "created": created,
                  "listing": sorted(p.name for p in pathlib.Path('/evidence').iterdir())}))
"""
    (output / "probe.py").write_text(script)
    result = subprocess.run(
        sandbox.sandbox_argv(image, output) + ["python3", "/work/probe.py"],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout)
    assert data == {"size": 512, "readonly": True, "created": False, "listing": ["host.raw"]}
    assert image.read_bytes() == b"\x00" * 512

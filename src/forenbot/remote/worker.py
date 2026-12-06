"""Trusted SSH entrypoint. Requests arrive on stdin; never from the model directly."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from archive import (
    attach,
    attached_source,
    extract,
    hash_attached,
    inspect_remote_source,
    stage_remote_source,
)
from sandbox import execute

PROBE = r"""
import importlib.util, importlib.metadata, json, os, pathlib, shutil, socket, subprocess
families = {
    "event_logs": (["evtx_dump.py", "evtx_dump"], ["Evtx"]),
    "registry": (["reglookup", "rip.pl"], ["Registry", "dfwinreg"]),
    "prefetch": (["prefetch", "sccainfo"], ["pyscca"]),
    "shortcuts": (["lnkinfo"], ["LnkParse3", "pylnk"]),
    "filesystem": (["fls", "istat"], []),
    "static_binary": (["file", "strings", "objdump", "sha256sum"], ["pefile"]),
    "reverse_engineering": (
        ["speakeasy", "floss", "capa", "rizin", "r2", "analyzeHeadless"],
        ["speakeasy", "unicorn", "capstone", "lief", "pyghidra", "r2pipe"],
    ),
}
available = {}
for family, (commands, modules) in families.items():
    tools = {}
    for command in commands:
        path = shutil.which(command)
        if path:
            try:
                p = subprocess.run([path, "--version"], capture_output=True, timeout=3)
                version = (p.stdout + p.stderr).decode(errors="replace")[:1000]
            except Exception:
                version = "version flag unavailable"
            tools[command] = {"path": path, "version": version}
    for module in modules:
        if importlib.util.find_spec(module):
            distributions = importlib.metadata.packages_distributions().get(module, [])
            tools[module] = {"versions": {d: importlib.metadata.version(d) for d in distributions}}
    available[family] = tools
immutable = False
try:
    pathlib.Path("/evidence/canary").write_text("changed")
except OSError:
    immutable = True
no_privs = "NoNewPrivs:\t1" in pathlib.Path("/proc/self/status").read_text()
net_lines = pathlib.Path("/proc/net/dev").read_text().splitlines()[2:]
net_devices = [line.split(":")[0].strip() for line in net_lines]
network_isolated = set(net_devices) <= {"lo"}
secret_hidden = not pathlib.Path("/home").exists() and not pathlib.Path("/run").exists()
print(json.dumps({"tools": available, "immutable": immutable, "no_new_privs": no_privs,
                  "network_isolated": network_isolated, "secret_hidden": secret_hidden}))
"""


def preflight(root: Path) -> int:
    if os.getuid() == 0:
        raise ValueError("Root SIFT accounts are not supported")
    if not shutil.which("bwrap"):
        raise ValueError("Bubblewrap is missing")
    if sys.version_info < (3, 11):  # noqa: UP036 -- worker is copied to an independent host
        raise ValueError("SIFT requires Python 3.11 or newer")
    with tempfile.TemporaryDirectory(prefix="probe-", dir=root) as directory:
        base = Path(directory)
        evidence, output = base / "evidence", base / "output"
        evidence.mkdir()
        output.mkdir()
        (evidence / "canary").write_text("original")
        script = output / "probe.py"
        script.write_text(PROBE)
        return execute(evidence, output, "python3 /work/probe.py", 45, 1024**2)


def main() -> int:
    os.umask(0o077)
    request = json.load(sys.stdin)
    root = Path(request["root"])
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or root.stat().st_uid != os.getuid():
        raise ValueError("SIFT root must be owned by the dedicated SSH user")
    root.chmod(0o700)
    action = request["action"]
    if action == "preflight":
        return preflight(root)
    run_id = request["run_id"]
    if len(run_id) != 32 or any(c not in "0123456789abcdef" for c in run_id):
        raise ValueError("Invalid run ID")
    case = root / run_id
    case.mkdir(exist_ok=True, mode=0o700)
    if action == "space":
        print(json.dumps({"free": shutil.disk_usage(case).free}))
    elif action == "inspect_remote":
        print(json.dumps(inspect_remote_source(request["path"], request["limits"])))
    elif action == "stage_remote":
        stage_remote_source(request["path"], case, request["sha256"], request["limits"])
        print(json.dumps({"staged": True}))
    elif action == "attach":
        print(json.dumps(attach(case, request["path"], request["limits"])))
    elif action == "hash":
        print(json.dumps(hash_attached(case, request["paths"])))
    elif action == "extract":
        print(json.dumps(extract(case, request["password"], request["sha256"], request["limits"])))
    elif action == "execute":
        command_id = request["command_id"]
        if len(command_id) != 32 or any(c not in "0123456789abcdef" for c in command_id):
            raise ValueError("Invalid command ID")
        outputs = case / "outputs"
        outputs.mkdir(exist_ok=True, mode=0o700)
        workspace = case / "workspace"
        workspace.mkdir(exist_ok=True, mode=0o700)
        command = request["command"]
        if request.get("script") is not None:
            script_name = f"analysis-{command_id}.py"
            (workspace / script_name).write_text(request["script"])
            command = f"python3 /work/{script_name}"
        return execute(
            attached_source(case) or case / "evidence",
            workspace,
            command,
            request["timeout"],
            request["max_output"],
            outputs,
        )
    else:
        raise ValueError("Unknown worker action")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        # Passwords and request payloads must never appear in diagnostic output.
        print(f"Worker failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)

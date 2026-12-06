import hashlib
import json
import shlex
import time
import uuid
from pathlib import Path

import paramiko

from forenbot.config import Settings
from forenbot.errors import Checkpoint, ForenbotError
from forenbot.remote.archive import inspect_archive, sha256
from forenbot.store import Store, now

# Reported to the agent when present; their absence does not block a run.
OPTIONAL_FAMILIES = {"reverse_engineering"}


class Sift:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.client = paramiko.SSHClient()
        try:
            self.client.load_host_keys(str(Path(settings.ssh_known_hosts).expanduser()))
        except (paramiko.SSHException, OSError) as exc:
            raise ForenbotError("SSH known-hosts file is missing or invalid") from exc
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.worker = ""

    def connect(self) -> None:
        try:
            self.client.connect(
                self.settings.ssh_host,
                port=self.settings.ssh_port,
                username=self.settings.ssh_user,
                key_filename=str(Path(self.settings.ssh_key).expanduser()),
                look_for_keys=False,
                allow_agent=False,
                timeout=20,
                auth_timeout=20,
                banner_timeout=20,
            )
            self._install_worker()
        except (paramiko.SSHException, OSError) as exc:
            raise Checkpoint(
                "SSH failed: verify connectivity, private key, account, and known-host fingerprint"
            ) from exc

    def close(self) -> None:
        self.client.close()

    def _install_worker(self) -> None:
        source = Path(__file__).parent / "remote"
        files = {
            name: (source / name).read_bytes() for name in ("archive.py", "sandbox.py", "worker.py")
        }
        digest = hashlib.sha256(b"".join(files.values())).hexdigest()[:20]
        root = self.settings.sift_root
        folder = f"{root}/worker-{digest}"
        with self.client.open_sftp() as sftp:
            current = ""
            for part in root.strip("/").split("/"):
                current += "/" + part
                try:
                    sftp.stat(current)
                except FileNotFoundError:
                    sftp.mkdir(current, mode=0o700)
            try:
                sftp.mkdir(folder, mode=0o700)
            except OSError:
                sftp.stat(folder)
            for name, content in files.items():
                with sftp.open(f"{folder}/{name}", "wb") as handle:
                    handle.write(content)
                sftp.chmod(f"{folder}/{name}", 0o600)
        self.worker = f"{folder}/worker.py"

    def _request(self, payload: dict, timeout: int, stdout: Path, stderr: Path) -> int:
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            raise Checkpoint("SSH connection lost")
        channel = transport.open_session(timeout=20)
        command = shlex.join([self.settings.sift_python, self.worker])
        started = time.monotonic()
        count = 0
        try:
            channel.exec_command(command)
            channel.sendall(json.dumps({"root": self.settings.sift_root, **payload}).encode())
            channel.shutdown_write()
            with stdout.open("wb") as out, stderr.open("wb") as err:
                while True:
                    for ready, receive, handle in (
                        (channel.recv_ready, channel.recv, out),
                        (channel.recv_stderr_ready, channel.recv_stderr, err),
                    ):
                        if ready():
                            chunk = receive(65536)
                            handle.write(chunk)
                            count += len(chunk)
                    if count > self.settings.max_output_bytes:
                        raise Checkpoint(
                            "Command output exceeded disk limit; partial output retained"
                        )
                    if (
                        channel.exit_status_ready()
                        and not channel.recv_ready()
                        and not channel.recv_stderr_ready()
                    ):
                        return channel.recv_exit_status()
                    if time.monotonic() - started > timeout:
                        raise Checkpoint("SSH command deadline exceeded; partial output retained")
                    if not transport.is_active():
                        raise Checkpoint("SSH disconnected; partial output retained")
                    time.sleep(0.01)
        except (paramiko.SSHException, OSError) as exc:
            raise Checkpoint("SSH execution failed; partial outputs retained") from exc
        finally:
            channel.close()

    def json_request(self, payload: dict, directory: Path, name: str, timeout: int = 90) -> dict:
        out, err = directory / f"{name}.stdout", directory / f"{name}.stderr"
        code = self._request(payload, timeout, out, err)
        if code:
            raise Checkpoint(f"SIFT {name} failed (exit {code}); inspect {err}")
        try:
            return json.loads(out.read_text())
        except (ValueError, OSError) as exc:
            raise Checkpoint(f"Invalid SIFT response; inspect {out}") from exc

    def preflight(self, directory: Path) -> dict:
        result = self.json_request({"action": "preflight"}, directory, "sift-preflight")
        checks = ("immutable", "no_new_privs", "network_isolated", "secret_hidden")
        if not all(result.get(key) is True for key in checks):
            raise Checkpoint("SIFT sandbox boundary checks failed; inspect sift-preflight.stdout")
        missing = [
            family
            for family, found in result["tools"].items()
            if not found and family not in OPTIONAL_FAMILIES
        ]
        if missing:
            raise Checkpoint("Missing SIFT artifact parsers: " + ", ".join(missing))
        return result

    def prepare(self, store: Store, run_id: str, archive: Path) -> dict:
        directory = store.run_dir(run_id)
        limits = {
            "max_bytes": self.settings.max_archive_bytes,
            "max_files": self.settings.max_archive_files,
            "max_ratio": self.settings.max_expansion_ratio,
        }
        try:
            entries = inspect_archive(archive, **limits)
        except (ValueError, OSError) as exc:
            raise ForenbotError("Unsafe or unreadable archive: " + str(exc)) from exc
        digest = sha256(archive)
        data = store.run(run_id)["data"]
        if data.get("archive_sha256") and data["archive_sha256"] != digest:
            raise Checkpoint("Local archive changed since the run started")
        data["archive_sha256"] = digest
        data["archive_size"] = archive.stat().st_size
        store.update_run(run_id, data=data)
        space = self.json_request({"action": "space", "run_id": run_id}, directory, "space")
        remote = f"{self.settings.sift_root}/{run_id}/archive.zip"
        with self.client.open_sftp() as sftp:
            try:
                sftp.stat(remote)
            except FileNotFoundError:
                required = (
                    archive.stat().st_size + sum(e.file_size for e in entries) + 256 * 1024**2
                )
                if space["free"] < required:
                    raise Checkpoint("Insufficient free space on SIFT") from None
                upload = remote + ".upload-" + uuid.uuid4().hex
                try:
                    sftp.put(str(archive), upload)
                    sftp.chmod(upload, 0o400)
                    sftp.rename(upload, remote)
                finally:
                    try:
                        sftp.remove(upload)
                    except FileNotFoundError:
                        pass
        manifest = self.json_request(
            {
                "action": "extract",
                "run_id": run_id,
                "sha256": digest,
                "limits": limits,
                "password": self.settings.archive_password.get_secret_value(),
            },
            directory,
            "extract",
            timeout=3600,
        )
        store.artifact(run_id, "manifest.json", json.dumps(manifest))
        return manifest

    def prepare_remote(self, store: Store, run_id: str, remote_path: str) -> dict:
        directory = store.run_dir(run_id)
        limits = {
            "max_bytes": self.settings.max_archive_bytes,
            "max_files": self.settings.max_archive_files,
            "max_ratio": self.settings.max_expansion_ratio,
        }
        inspected = self.json_request(
            {"action": "inspect_remote", "run_id": run_id, "path": remote_path, "limits": limits},
            directory,
            "inspect-remote",
            timeout=600,
        )
        digest = inspected["sha256"]
        data = store.run(run_id)["data"]
        if data.get("archive_sha256") and data["archive_sha256"] != digest:
            raise Checkpoint("Remote archive changed since the run started")
        data["archive_sha256"] = digest
        data["archive_size"] = inspected["archive_size"]
        store.update_run(run_id, data=data)
        space = self.json_request({"action": "space", "run_id": run_id}, directory, "space")
        required = inspected["archive_size"] + inspected["expanded_size"] + 256 * 1024**2
        if space["free"] < required:
            raise Checkpoint("Insufficient free space on SIFT")
        self.json_request(
            {
                "action": "stage_remote",
                "run_id": run_id,
                "path": remote_path,
                "sha256": digest,
                "limits": limits,
            },
            directory,
            "stage-remote",
            timeout=1200,
        )
        manifest = self.json_request(
            {
                "action": "extract",
                "run_id": run_id,
                "sha256": digest,
                "limits": limits,
                "password": self.settings.archive_password.get_secret_value(),
            },
            directory,
            "extract",
            timeout=3600,
        )
        store.artifact(run_id, "manifest.json", json.dumps(manifest))
        return manifest

    def attach(self, store: Store, run_id: str, remote_path: str) -> dict:
        """Use a file or folder already on SIFT in place (read-only, hashed, not copied)."""
        directory = store.run_dir(run_id)
        manifest = self.json_request(
            {
                "action": "attach",
                "run_id": run_id,
                "path": remote_path,
                "limits": {"max_files": self.settings.max_archive_files},
            },
            directory,
            "attach",
            timeout=self.settings.attach_timeout,
        )
        data = store.run(run_id)["data"]
        if data.get("archive_sha256") and data["archive_sha256"] != manifest["archive_sha256"]:
            raise Checkpoint("Evidence on SIFT changed since the run started")
        data["archive_sha256"] = manifest["archive_sha256"]
        data["archive_size"] = sum(item["size"] for item in manifest["files"])
        store.update_run(run_id, data=data)
        store.artifact(run_id, "manifest.json", json.dumps(manifest))
        return manifest

    def hash_files(self, store: Store, run_id: str, paths: list[str]) -> dict:
        """Hash in-place evidence files on first use; returns {path: sha256}."""
        directory = store.run_dir(run_id)
        digests = self.json_request(
            {"action": "hash", "run_id": run_id, "paths": paths},
            directory,
            "hash",
            timeout=self.settings.attach_timeout,
        )
        local = directory / "manifest.json"
        manifest = json.loads(local.read_text())
        for item in manifest["files"]:
            if item["path"] in digests:
                item["sha256"] = digests[item["path"]]
        store.artifact(run_id, "manifest.json", json.dumps(manifest))
        return digests

    def execute(
        self,
        store: Store,
        run_id: str,
        *,
        command: str = "",
        script: str | None = None,
        timeout: int | None = None,
    ) -> dict:
        command_id = uuid.uuid4().hex
        directory = store.run_dir(run_id)
        out, err = directory / f"{command_id}.stdout", directory / f"{command_id}.stderr"
        seconds = min(timeout or self.settings.command_timeout, self.settings.command_timeout)
        data = {
            "command": command if script is None else f"python3 /work/analysis-{command_id}.py",
            "script": script,
            "started": now(),
            "status": "running",
            "timeout": seconds,
            "stdout": out.name,
            "stderr": err.name,
        }
        store.add(run_id, "command", data, command_id)
        if script is not None:
            store.artifact(run_id, f"{command_id}.py", script)
        try:
            code = self._request(
                {
                    "action": "execute",
                    "run_id": run_id,
                    "command_id": command_id,
                    "command": command,
                    "script": script,
                    "timeout": seconds,
                    "max_output": self.settings.max_output_bytes,
                },
                seconds + 30,
                out,
                err,
            )
            data.update(status="completed", exit_code=code)
        except BaseException:
            data.update(status="interrupted")
            raise
        finally:
            data["finished"] = now()
            for path in (out, err):
                if path.exists():
                    data[path.suffix[1:] + "_sha256"] = sha256(path)
            store.replace(run_id, command_id, data)
        return {"command_id": command_id, **data, **excerpt(out, err, self.settings.excerpt_chars)}


def excerpt(stdout: Path, stderr: Path, limit: int) -> dict:
    result = {}
    for label, path in (("stdout_excerpt", stdout), ("stderr_excerpt", stderr)):
        with path.open("r", errors="replace") as handle:
            text = handle.read(limit + 1)
        result[label] = text[:limit]
        result[label + "_truncated"] = len(text) > limit
    return result

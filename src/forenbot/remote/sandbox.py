import os
import resource
import signal
import subprocess
from pathlib import Path


def sandbox_argv(evidence: Path, output: Path, previous: Path | None = None) -> list[str]:
    args = [
        "bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--assert-userns-disabled",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
    ]
    for directory in ("/usr", "/bin", "/sbin", "/lib", "/lib64"):
        if Path(directory).exists():
            args += ["--ro-bind", directory, directory]
    args += ["--dir", "/etc"]
    for filename in ("/etc/ld.so.cache", "/etc/localtime"):
        if Path(filename).exists():
            args += ["--ro-bind", filename, filename]
    args += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(evidence),
        "/evidence",
        "--bind",
        str(output),
        "/work",
    ]
    if previous:
        args += ["--ro-bind", str(previous), "/previous"]
    args += [
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--chdir",
        "/work",
    ]
    return args


def restrict(timeout: int, max_output: int) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (max_output, max_output))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    # RLIMIT_NPROC counts this user's processes across the host and can prevent
    # namespace creation. Use VM/cgroup quotas for aggregate process limits.
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))


def execute(
    evidence: Path,
    output: Path,
    command: str,
    timeout: int,
    max_output: int,
    previous: Path | None = None,
) -> int:
    args = sandbox_argv(evidence, output, previous) + ["/bin/sh", "-c", command]
    process = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        preexec_fn=lambda: restrict(timeout, max_output),
    )
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        return 124

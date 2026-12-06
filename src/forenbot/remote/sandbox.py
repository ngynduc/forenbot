import os
import resource
import signal
import subprocess
from pathlib import Path

# Analyst tools live outside /home (hidden from the sandbox): entry points in
# /opt/forenbot/bin, extra Python modules in /opt/forenbot/pylib.
TOOLS = Path("/opt/forenbot")


def tool_env() -> list[str]:
    env = {
        "PATH": f"{TOOLS}/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin",
        # No /etc/passwd in the sandbox; getpass.getuser() (floss/vivisect) reads these first.
        "USER": "analyst",
        "LOGNAME": "analyst",
        # Fewer glibc arenas keep threaded tools (JVM) inside the RLIMIT_AS cap in restrict().
        "MALLOC_ARENA_MAX": "2",
    }
    if (TOOLS / "pylib").is_dir():
        env["PYTHONPATH"] = str(TOOLS / "pylib")
    # /usr/bin/java resolves through /etc/alternatives, which is not mounted.
    java = Path("/usr/bin/java").resolve()
    if java.is_file() and java.is_relative_to("/usr"):
        env["JAVA_HOME"] = str(java.parent.parent)
        env["PATH"] = f"{java.parent}:{env['PATH']}"
        # Default JVM reservations exceed the 4 GiB address-space limit; measured to fit Ghidra.
        env["JAVA_TOOL_OPTIONS"] = (
            "-XX:CompressedClassSpaceSize=256m -XX:ReservedCodeCacheSize=128m "
            "-XX:MaxMetaspaceSize=512m"
        )
        env["GHIDRA_HEADLESS_MAXMEM"] = "1536M"
    headless = (TOOLS / "bin" / "analyzeHeadless").resolve()
    if headless.is_file():
        env["GHIDRA_INSTALL_DIR"] = str(headless.parent.parent)
    return [arg for name, value in env.items() for arg in ("--setenv", name, value)]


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
    for directory in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"):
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
    ]
    # A single attached file (for example a disk image) appears as /evidence/<name>.
    if evidence.is_file():
        args += [
            "--tmpfs",
            "/evidence",
            "--ro-bind",
            str(evidence),
            f"/evidence/{evidence.name}",
            "--remount-ro",
            "/evidence",
        ]
    else:
        args += ["--ro-bind", str(evidence), "/evidence"]
    args += [
        "--bind",
        str(output),
        "/work",
    ]
    if previous:
        args += ["--ro-bind", str(previous), "/previous"]
    args += tool_env()
    args += [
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

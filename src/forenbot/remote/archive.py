import hashlib
import json
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(name: str) -> str:
    path = PurePosixPath(name)
    if (
        not name
        or "\\" in name
        or "\x00" in name
        or ":" in name
        or path.is_absolute()
        or ".." in path.parts
        or str(path) == "."
    ):
        raise ValueError("Unsafe archive path")
    return str(path)


def inspect_archive(path: Path, max_bytes: int, max_files: int, max_ratio: int) -> list:
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
    if len(entries) > max_files:
        raise ValueError("Archive entry count exceeds limit")
    total = 0
    seen = set()
    for entry in entries:
        name = safe_name(entry.filename)
        if name.casefold() in seen:
            raise ValueError("Duplicate archive path")
        seen.add(name.casefold())
        mode = entry.external_attr >> 16
        if stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise ValueError("Archive links and special files are forbidden")
        total += entry.file_size
        if total > max_bytes or entry.file_size > max(1, entry.compress_size) * max_ratio:
            raise ValueError("Archive expansion exceeds limit")
    return entries


def inspect_remote_source(path_text: str, limits: dict) -> dict:
    path = Path(path_text)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError("Remote evidence must be an absolute path without traversal")
    try:
        status = path.lstat()
    except OSError as exc:
        raise ValueError("Remote evidence is unavailable") from exc
    if path.is_symlink() or not stat.S_ISREG(status.st_mode):
        raise ValueError("Remote evidence must be a regular file, not a link")
    entries = inspect_archive(path, **limits)
    return {
        "sha256": sha256(path),
        "archive_size": status.st_size,
        "expanded_size": sum(entry.file_size for entry in entries),
        "file_count": len(entries),
    }


def stage_remote_source(source_text: str, case: Path, expected_hash: str, limits: dict) -> None:
    source = Path(source_text)
    inspected = inspect_remote_source(source_text, limits)
    if inspected["sha256"] != expected_hash:
        raise ValueError("Remote evidence changed after inspection")
    case.mkdir(exist_ok=True, mode=0o700)
    target = case / "archive.zip"
    if target.exists():
        if sha256(target) != expected_hash:
            raise ValueError("Existing case belongs to different evidence")
        return
    temporary = case / "archive.upload"
    try:
        with source.open("rb") as input_file, temporary.open("xb") as output_file:
            shutil.copyfileobj(input_file, output_file, 1024 * 1024)
        if sha256(temporary) != expected_hash:
            raise ValueError("Remote evidence changed while staging")
        temporary.chmod(0o400)
        temporary.rename(target)
    finally:
        if temporary.exists():
            temporary.unlink()


def verify_manifest(case: Path, expected_hash: str) -> dict:
    manifest = json.loads((case / "manifest.json").read_text())
    if manifest["archive_sha256"] != expected_hash:
        raise ValueError("Existing case belongs to different evidence")
    root = case / "evidence"
    actual = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("Evidence contains an unexpected link")
        if path.is_file():
            actual.add(path.relative_to(root).as_posix())
    if actual != {item["path"] for item in manifest["files"]}:
        raise ValueError("Evidence inventory changed")
    for item in manifest["files"]:
        if sha256(root / safe_name(item["path"])) != item["sha256"]:
            raise ValueError("Evidence hash changed")
    return manifest


def extract(case: Path, password: str, expected_hash: str, limits: dict) -> dict:
    archive_path = case / "archive.zip"
    if sha256(archive_path) != expected_hash:
        raise ValueError("Transferred archive checksum mismatch")
    if (case / "manifest.json").exists():
        return verify_manifest(case, expected_hash)
    if (case / "evidence").exists():
        raise ValueError("Incomplete extraction exists; inspect the dedicated SIFT case workspace")
    entries = inspect_archive(archive_path, **limits)
    required = sum(entry.file_size for entry in entries)
    if shutil.disk_usage(case).free < required + 256 * 1024**2:
        raise ValueError("Insufficient SIFT disk space for extraction and reserve")
    zip_class = zipfile.ZipFile
    if any(entry.compress_type == 99 for entry in entries):
        try:
            import pyzipper
        except ImportError as exc:
            raise ValueError("AES archive requires preinstalled pyzipper on SIFT") from exc
        zip_class = pyzipper.AESZipFile
    staging = Path(tempfile.mkdtemp(prefix="extract-", dir=case))
    manifest = {"archive_sha256": expected_hash, "files": []}
    total = 0
    try:
        with zip_class(archive_path) as archive:
            archive.setpassword(password.encode())
            for entry in archive.infolist():
                name = safe_name(entry.filename)
                target = staging / name
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                count = 0
                with archive.open(entry) as source, target.open("xb") as destination:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        count += len(chunk)
                        total += len(chunk)
                        if count > entry.file_size or total > limits["max_bytes"]:
                            raise ValueError("Actual archive expansion exceeds limit")
                        digest.update(chunk)
                        destination.write(chunk)
                if count != entry.file_size:
                    raise ValueError("Archive entry size mismatch")
                target.chmod(0o400)
                manifest["files"].append(
                    {
                        "path": name,
                        "size": count,
                        "sha256": digest.hexdigest(),
                    }
                )
        for directory, _, _ in os.walk(staging, topdown=False):
            Path(directory).chmod(0o500)
        staging.rename(case / "evidence")
        temporary = case / "manifest.tmp"
        temporary.write_text(json.dumps(manifest))
        temporary.chmod(0o400)
        temporary.rename(case / "manifest.json")
        archive_path.chmod(0o400)
        return manifest
    except Exception:
        if staging.exists():
            for directory, _, _ in os.walk(staging):
                Path(directory).chmod(0o700)
            shutil.rmtree(staging)
        raise

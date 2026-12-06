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


def attached_source(case: Path) -> Path | None:
    """The in-place evidence path for a case opened with attach, or None for an archive case."""
    marker = case / "source.json"
    if not marker.exists():
        return None
    return Path(json.loads(marker.read_text())["path"])


def _attach_files(source: Path, max_files: int) -> tuple[list[tuple[str, Path]], int]:
    if source.is_file():
        return [(source.name, source)], 0
    files, skipped = [], 0
    for directory, subdirectories, names in os.walk(source, followlinks=False):
        subdirectories.sort()
        for name in sorted(names):
            path = Path(directory) / name
            status = path.lstat()
            if not stat.S_ISREG(status.st_mode):
                skipped += 1  # links, sockets and devices are not evidence files here
                continue
            files.append((path.relative_to(source).as_posix(), path))
            if len(files) > max_files:
                raise ValueError("Evidence file count exceeds limit")
    return files, skipped


def attach(case: Path, path_text: str, limits: dict) -> dict:
    """Use a file or folder that already exists on SIFT as read-only evidence, without copying.

    Opening only lists files with size and modification time; a file is hashed the first
    time it is cited (see hash_attached). Reopening refuses a source whose files changed.
    """
    source = Path(path_text)
    if not source.is_absolute() or ".." in source.parts or source == Path("/"):
        raise ValueError("Evidence path must be absolute without traversal")
    try:
        status = source.lstat()
    except OSError as exc:
        raise ValueError("Evidence path is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not (
        stat.S_ISREG(status.st_mode) or stat.S_ISDIR(status.st_mode)
    ):
        raise ValueError("Evidence path must be a regular file or a directory, not a link")
    resolved = source.resolve()
    if resolved == case.parent or case.parent in resolved.parents:
        raise ValueError("Evidence must live outside the Forenbot working root")
    if (case / "evidence").exists() or (case / "archive.zip").exists():
        raise ValueError("Workspace already holds archive evidence")
    files, skipped = _attach_files(source, limits["max_files"])
    manifest_path = case / "manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        if manifest.get("source") != str(source):
            raise ValueError("Workspace belongs to different evidence")
        recorded = {item["path"]: item for item in manifest["files"]}
        if set(recorded) != {name for name, _ in files}:
            raise ValueError("Evidence inventory changed since it was opened")
        for name, path in files:
            _unchanged(path, recorded[name])
        return manifest
    entries = []
    for name, path in files:
        current = path.stat()
        entries.append(
            {"path": name, "size": current.st_size, "sha256": None, "mtime_ns": current.st_mtime_ns}
        )
    listing = json.dumps([[e["path"], e["size"], e["mtime_ns"]] for e in entries]).encode()
    manifest = {
        "source": str(source),
        "kind": "file" if source.is_file() else "directory",
        # Identifies this listing (names, sizes, times); file contents are hashed lazily.
        "archive_sha256": hashlib.sha256(listing).hexdigest(),
        "skipped_non_regular": skipped,
        "files": entries,
    }
    marker = case / "source.json"
    marker.write_text(json.dumps({"path": str(source)}))
    marker.chmod(0o400)
    _write_manifest(case, manifest)
    return manifest


def _unchanged(path: Path, item: dict) -> None:
    current = path.stat()
    if current.st_size != item["size"] or current.st_mtime_ns != item["mtime_ns"]:
        raise ValueError(f"Evidence file changed since it was opened: {item['path']}")


def _write_manifest(case: Path, manifest: dict) -> None:
    temporary = case / "manifest.tmp"
    if temporary.exists():
        temporary.unlink()
    temporary.write_text(json.dumps(manifest))
    temporary.chmod(0o400)
    temporary.rename(case / "manifest.json")


def hash_attached(case: Path, names: list[str]) -> dict:
    """Hash attached evidence files on first use and record the digests in the manifest."""
    source = attached_source(case)
    if source is None:
        raise ValueError("Workspace evidence was not attached in place")
    manifest = json.loads((case / "manifest.json").read_text())
    recorded = {item["path"]: item for item in manifest["files"]}
    result = {}
    for name in names:
        item = recorded.get(name)
        if item is None:
            raise ValueError("Unknown evidence file")
        path = source if manifest["kind"] == "file" else source / safe_name(name)
        if path.is_symlink():
            raise ValueError("Evidence contains an unexpected link")
        _unchanged(path, item)
        if item["sha256"] is None:
            digest = sha256(path)
            _unchanged(path, item)  # changed while hashing
            item["sha256"] = digest
        result[name] = item["sha256"]
    _write_manifest(case, manifest)
    return result

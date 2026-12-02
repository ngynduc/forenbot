import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest
import pyzipper

from forenbot.remote.archive import (
    extract,
    inspect_archive,
    inspect_remote_source,
    safe_name,
    sha256,
    stage_remote_source,
)

LIMITS = {"max_bytes": 1024 * 1024, "max_files": 50, "max_ratio": 1000}


@pytest.mark.parametrize(
    "name", ["../escape", "/absolute", "C:/windows", "a\\b", "a/../../b", "", "."]
)
def test_reject_unsafe_paths(name):
    with pytest.raises(ValueError, match="Unsafe"):
        safe_name(name)


def test_reject_archive_traversal_and_symlink(tmp_path):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("../escape", "no")
    with pytest.raises(ValueError, match="Unsafe"):
        inspect_archive(archive, **LIMITS)
    with zipfile.ZipFile(archive, "w") as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "/etc/passwd")
    with pytest.raises(ValueError, match="links"):
        inspect_archive(archive, **LIMITS)


@pytest.mark.parametrize("limit", [{"max_files": 1}, {"max_bytes": 1}, {"max_ratio": 1}])
def test_expansion_limits(tmp_path, limit):
    archive = tmp_path / "large.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", "A" * 10000)
        z.writestr("b.txt", "B" * 10000)
    with pytest.raises(ValueError, match="limit"):
        inspect_archive(archive, **{**LIMITS, **limit})


def test_casefold_duplicate_paths(tmp_path):
    archive = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("file.txt", "a")
        z.writestr("FILE.txt", "b")
    with pytest.raises(ValueError, match="Duplicate"):
        inspect_archive(archive, **LIMITS)


def test_remote_source_is_inspected_and_staged_without_links(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("evidence.txt", "fixture")
    inspected = inspect_remote_source(str(source), LIMITS)
    assert inspected["file_count"] == 1
    assert inspected["expanded_size"] == len("fixture")

    case = tmp_path / "case"
    stage_remote_source(str(source), case, inspected["sha256"], LIMITS)
    assert sha256(case / "archive.zip") == inspected["sha256"]
    assert (case / "archive.zip").stat().st_mode & 0o222 == 0

    link = tmp_path / "linked.zip"
    link.symlink_to(source)
    with pytest.raises(ValueError, match="regular file"):
        inspect_remote_source(str(link), LIMITS)


@pytest.fixture(params=["aes", "zipcrypto"])
def encrypted_case(tmp_path, request):
    case = tmp_path / "case"
    case.mkdir()
    archive = case / "archive.zip"
    if request.param == "aes":
        with pyzipper.AESZipFile(archive, "w", encryption=pyzipper.WZ_AES) as z:
            z.setpassword(b"fixture-password")
            z.writestr("events.txt", "EventID=7045 driver=fixture.sys")
    else:
        if not shutil.which("zip"):
            pytest.skip("zip command required to generate ZipCrypto fixture")
        source = tmp_path / "events.txt"
        source.write_text("EventID=7045 driver=fixture.sys")
        subprocess.run(
            ["zip", "-j", "-P", "fixture-password", str(archive), str(source)],
            check=True,
            capture_output=True,
        )
    yield case
    for directory, _, _ in os.walk(case):
        Path(directory).chmod(0o700)


def test_encrypted_extraction_and_resume_verification(encrypted_case):
    digest = sha256(encrypted_case / "archive.zip")
    result = extract(encrypted_case, "fixture-password", digest, LIMITS)
    artifact = encrypted_case / "evidence/events.txt"
    assert result["files"][0]["sha256"] == sha256(artifact)
    assert artifact.stat().st_mode & 0o222 == 0
    assert extract(encrypted_case, "fixture-password", digest, LIMITS) == result
    artifact.chmod(0o600)
    artifact.write_text("tampered")
    with pytest.raises(ValueError, match="hash changed"):
        extract(encrypted_case, "fixture-password", digest, LIMITS)


def test_wrong_password_leaves_no_partial_evidence(encrypted_case):
    with pytest.raises((RuntimeError, ValueError)):
        extract(encrypted_case, "incorrect", sha256(encrypted_case / "archive.zip"), LIMITS)
    assert not (encrypted_case / "evidence").exists()
    assert not list(encrypted_case.glob("extract-*"))


def test_transfer_checksum_and_disk_space(encrypted_case, monkeypatch):
    with pytest.raises(ValueError, match="checksum"):
        extract(encrypted_case, "fixture-password", "0" * 64, LIMITS)
    monkeypatch.setattr(shutil, "disk_usage", lambda _: type("Disk", (), {"free": 1})())
    with pytest.raises(ValueError, match="disk space"):
        extract(encrypted_case, "fixture-password", sha256(encrypted_case / "archive.zip"), LIMITS)

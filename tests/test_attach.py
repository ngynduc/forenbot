import json
import os

import pytest

from forenbot.remote.archive import attach, attached_source, hash_attached, sha256
from forenbot.remote.sandbox import sandbox_argv

LIMITS = {"max_files": 10}


@pytest.fixture
def root(tmp_path):
    root = tmp_path / "forenbot-root"
    case = root / ("a" * 32)
    case.mkdir(parents=True)
    return case


def test_folder_is_listed_in_place_and_hashed_on_first_use(root, tmp_path):
    source = tmp_path / "triage"
    (source / "C" / "Windows").mkdir(parents=True)
    (source / "C" / "Windows" / "SYSTEM").write_bytes(b"regf")
    (source / "notes.txt").write_text("collected")
    (source / "outside").symlink_to("/etc/passwd")
    manifest = attach(root, str(source), LIMITS)
    assert manifest["kind"] == "directory" and manifest["skipped_non_regular"] == 1
    files = {item["path"]: item for item in manifest["files"]}
    assert set(files) == {"C/Windows/SYSTEM", "notes.txt"}
    assert all(item["sha256"] is None for item in files.values())  # nothing read yet
    assert attached_source(root) == source
    assert not (root / "evidence").exists()  # nothing copied

    digests = hash_attached(root, ["notes.txt"])
    assert digests == {"notes.txt": sha256(source / "notes.txt")}
    reopened = {item["path"]: item for item in attach(root, str(source), LIMITS)["files"]}
    assert reopened["notes.txt"]["sha256"] == digests["notes.txt"]
    assert reopened["C/Windows/SYSTEM"]["sha256"] is None
    with pytest.raises(ValueError, match="Unknown evidence file"):
        hash_attached(root, ["../outside"])

    (source / "notes.txt").write_text("tampered!")
    os.utime(source / "notes.txt", ns=(1, 1))
    with pytest.raises(ValueError, match="changed since it was opened"):
        attach(root, str(source), LIMITS)
    with pytest.raises(ValueError, match="changed since it was opened"):
        hash_attached(root, ["notes.txt"])


def test_single_disk_image_appears_by_name(root, tmp_path):
    image = tmp_path / "host.E01"
    image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00")
    manifest = attach(root, str(image), LIMITS)
    assert manifest["kind"] == "file"
    assert manifest["files"][0]["path"] == "host.E01"
    assert hash_attached(root, ["host.E01"]) == {"host.E01": sha256(image)}
    argv = sandbox_argv(image, tmp_path)
    position = argv.index("/evidence/host.E01")
    assert argv[position - 4 : position + 3] == [
        "--tmpfs",
        "/evidence",
        "--ro-bind",
        str(image),
        "/evidence/host.E01",
        "--remount-ro",
        "/evidence",
    ]


def test_attach_refuses_unsafe_sources(root, tmp_path):
    with pytest.raises(ValueError, match="absolute"):
        attach(root, "relative/path", LIMITS)
    with pytest.raises(ValueError, match="absolute"):
        attach(root, "/", LIMITS)
    link = tmp_path / "link.E01"
    link.symlink_to(tmp_path)
    with pytest.raises(ValueError, match="not a link"):
        attach(root, str(link), LIMITS)
    with pytest.raises(ValueError, match="outside the Forenbot working root"):
        attach(root, str(root.parent), LIMITS)
    many = tmp_path / "many"
    many.mkdir()
    for index in range(11):
        (many / str(index)).write_text("x")
    with pytest.raises(ValueError, match="count exceeds"):
        attach(root, str(many), LIMITS)
    assert not (root / "manifest.json").exists()


def test_attach_refuses_a_different_source_for_the_same_workspace(root, tmp_path):
    first, second = tmp_path / "one.raw", tmp_path / "two.raw"
    first.write_bytes(b"1")
    second.write_bytes(b"2")
    attach(root, str(first), LIMITS)
    with pytest.raises(ValueError, match="different evidence"):
        attach(root, str(second), LIMITS)
    assert json.loads((root / "source.json").read_text())["path"] == str(first)

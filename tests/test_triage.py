import json

import pytest
from typer.testing import CliRunner

from forenbot import cli
from forenbot.lab import load_lab_info
from forenbot.triage import NONE_FOUND, TRIAGE_QUESTIONS, triage_lab


def test_triage_lab_asks_the_standard_scoping_questions():
    lab = triage_lab("Ransomware on FS-01", "EDR alert: mass file renames on FS-01")
    assert [q.id for q in lab.questions] == [q[0] for q in TRIAGE_QUESTIONS]
    assert all(NONE_FOUND in q.format for q in lab.questions)
    assert "EDR alert: mass file renames on FS-01" in lab.description
    assert "not hints" in lab.description


def test_triage_lab_selects_questions_and_rejects_unknown_ones():
    lab = triage_lab("T", "", include=["initial-access", "persistence"])
    assert [q.id for q in lab.questions] == ["initial-access", "persistence"]
    with pytest.raises(ValueError, match="Unknown triage questions: nope"):
        triage_lab("T", "", include=["nope"])


def test_open_tasks_become_questions_and_closed_ones_do_not():
    tasks = [
        {
            "id": "3f2a9c1e-0000-4000-8000-000000000001",
            "title": "Check VPN logs",
            "status": "todo",
            "description": "Look for the contractor account",
        },
        {"id": "3f2a9c1e-0000-4000-8000-000000000002", "title": "Same", "status": "in_progress"},
        {"id": "x", "title": "Finished", "status": "done"},
        {"id": "y", "title": "", "status": "todo"},
    ]
    lab = triage_lab("T", "", tasks=tasks, include=["scope"])
    ids = [q.id for q in lab.questions]
    assert ids == ["scope", "task-3f2a9c1e", "task-3f2a9c1e-2"]
    assert "Check VPN logs" in lab.questions[1].prompt
    assert "contractor account" in lab.questions[1].prompt


def test_triage_command_writes_lab_info_and_starts_a_run(monkeypatch, config, tmp_path):
    started = {}
    monkeypatch.setattr(cli, "settings", lambda: config)
    monkeypatch.setattr(
        cli, "start_run", lambda cfg, lab, *rest: started.update(lab=lab, rest=rest)
    )
    alert = tmp_path / "alert.txt"
    alert.write_text("Phishing report from finance")
    result = CliRunner().invoke(
        cli.app,
        ["triage", "--alert-file", str(alert), "--remote-evidence", "/cases/c1/triage.zip",
         "--no-forenotes", "--question", "initial-access", "--question", "indicators"],
    )
    assert result.exit_code == 0, result.stdout
    lab = load_lab_info(started["lab"])
    assert [q.id for q in lab.questions] == ["initial-access", "indicators"]
    assert "Phishing report from finance" in lab.description
    assert json.loads(started["lab"].read_text())["title"] == "Incident triage"


def test_triage_command_requires_exactly_one_evidence_source(monkeypatch, config):
    monkeypatch.setattr(cli, "settings", lambda: config)
    result = CliRunner().invoke(cli.app, ["triage", "--no-forenotes"])
    assert result.exit_code == 2
    assert "exactly one" in result.stdout

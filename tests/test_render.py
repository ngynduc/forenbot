import json

from forenbot.render import finding_text, observation_text


def test_observation_evidence_is_a_flat_table_with_literal_excerpt():
    cite = {"excerpt": "C:\\_a ``` b", "record_or_offset": "1", "artifact_path": "a.evtx",
            "command_id": "c", "output_sha256": "x"}
    text = observation_text({"description": "d", "uncertainty": "u", "citations": [cite]})
    rows = json.JSONDecoder().raw_decode(text.split("Evidence:\n")[1])[0]
    assert list(rows[0]) == ["excerpt", "record", "artifact"]
    assert rows[0]["excerpt"] == "C\\:\\\\\\_a \\`\\`\\` b"


def test_finding_leads_with_answer():
    assert finding_text("q1", "Which?", "proposed", "x.sys", "why").startswith("Answer (proposed):")

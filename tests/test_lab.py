import json

import pytest

from forenbot.errors import ForenbotError
from forenbot.lab import load_lab_info


def test_load_complete_lab_info(tmp_path):
    path = tmp_path / "lab.json"
    path.write_text(
        json.dumps(
            {
                "title": "Lab",
                "description": "Full scenario",
                "questions": [
                    {"id": "q1", "prompt": "First question", "format": "filename"},
                    {"id": "q2", "prompt": "Second question"},
                ],
            }
        )
    )
    lab = load_lab_info(path)
    assert lab.questions[1].format == ""


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"title": "Lab", "questions": []},
        {"title": "Lab", "questions": [{"id": "bad id", "prompt": "Question"}]},
        {
            "title": "Lab",
            "questions": [
                {"id": "q1", "prompt": "One"},
                {"id": "q1", "prompt": "Two"},
            ],
        },
    ],
)
def test_reject_invalid_lab_info(tmp_path, payload):
    path = tmp_path / "lab.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ForenbotError, match="lab-info.example.json"):
        load_lab_info(path)


def test_local_configuration_does_not_require_browser_or_forenotes(config):
    config.browser_username = ""
    config.browser_password = ""
    config.browser_encryption_key = ""
    config.forenotes_url = ""
    config.forenotes_token = ""
    config.validate_local_required()

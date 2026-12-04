import json

import pytest

from forenbot.config import Settings
from forenbot.store import Store


@pytest.fixture
def config(tmp_path):
    key, known = tmp_path / "key", tmp_path / "known_hosts"
    key.write_text("fixture-key")
    known.write_text("")
    return Settings(
        _env_file=None,
        data_dir=tmp_path / "state",
        model_base_url="http://127.0.0.1:9000/v1",
        model_name="fixture",
        model_api_key="model-secret",
        ssh_host="sift.invalid",
        ssh_user="analyst",
        ssh_key=str(key),
        ssh_known_hosts=str(known),
        archive_password="fixture-password",
        forenotes_url="http://127.0.0.1:9001/mcp",
        forenotes_token="mcp-secret",
    )


@pytest.fixture
def store(tmp_path):
    instance = Store(tmp_path / "state")
    yield instance
    instance.close()


@pytest.fixture
def run_id(store, tmp_path):
    archive = tmp_path / "safe.zip"
    archive.write_bytes(b"fixture archive")
    lab_info = tmp_path / "fixture-lab.json"
    question = {"id": "q1", "prompt": "Which driver?", "format": "filename.sys"}
    lab_info.write_text(
        json.dumps({"title": "Fixture", "description": "Fixture", "questions": [question]})
    )
    return store.create_run(
        {
            "local_mode": True,
            "lab_info": str(lab_info),
            "evidence": str(archive),
            "case_name": "Demo",
            "case_id": "",
            "incident_id": "",
        }
    )

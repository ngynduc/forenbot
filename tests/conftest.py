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
        browser_username="fixture@example.test",
        browser_password="fixture-password",
        browser_encryption_key="ab" * 32,
        browser_allowed_domains="127.0.0.1,localhost",
        login_url="http://127.0.0.1/login",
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
    return store.create_run(
        {
            "lab_url": "http://127.0.0.1/lab",
            "evidence": str(archive),
            "case_name": "Demo",
            "case_id": "",
            "incident_id": "",
        }
    )

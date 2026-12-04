import json

import httpx
import pytest
from typer.testing import CliRunner

from forenbot.cli import app
from forenbot.config import Settings, validate_url
from forenbot.errors import Checkpoint, ForenbotError
from forenbot.model import Model


def test_missing_configuration_is_explicit_and_secret_safe(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 2
    assert "FORENBOT_MODEL_BASE_URL" in result.stdout
    assert "FORENBOT_SSH_HOST" in result.stdout


def test_valid_configuration_and_rejected_root(config):
    config.validate_solve_required()
    config.ssh_user = "root"
    with pytest.raises(ForenbotError, match="unprivileged"):
        config.validate_solve_required()


@pytest.mark.parametrize(
    "url", ["http://example.com", "file:///etc/passwd", "https://user:pass@host"]
)
def test_insecure_endpoint(url):
    with pytest.raises(ForenbotError):
        validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8001/v1",
        "http://192.168.0.10:20128/v1",
        "http://100.64.0.1:8000/v1",
    ],
)
def test_private_http_endpoint(url):
    validate_url(url)


def test_secrets_hidden_from_settings_repr(config):
    assert "model-secret" not in repr(config)
    assert "mcp-secret" not in repr(config)
    assert Settings(_env_file=None).max_seconds == 14400


def test_model_preflight_tool_call():
    def handler(request):
        body = json.loads(request.content)
        assert request.url.path == "/v1/chat/completions"
        assert body["tool_choice"]["function"]["name"] == "preflight_echo"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "tool_calls": [
                                {
                                    "id": "1",
                                    "type": "function",
                                    "function": {
                                        "name": "preflight_echo",
                                        "arguments": '{"value":"forenbot-probe"}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    Model(
        "http://127.0.0.1/v1",
        "fixture",
        "secret",
        httpx.Client(transport=httpx.MockTransport(handler)),
    ).preflight()


@pytest.mark.parametrize(
    "message",
    [
        {"role": "assistant", "content": "I cannot call tools"},
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "1",
                    "type": "function",
                    "function": {
                        "name": "preflight_echo",
                        "arguments": "invalid JSON",
                    },
                }
            ],
        },
        {"role": "tool", "content": "wrong role"},
    ],
)
def test_model_rejects_unsupported_or_malformed_tool_calls(message):
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, json={"choices": [{"message": message}]})
    )
    with pytest.raises(Checkpoint):
        Model(
            "http://127.0.0.1", "fixture", "secret", httpx.Client(transport=transport)
        ).preflight()


def test_model_auth_error_is_redacted():
    transport = httpx.MockTransport(lambda _: httpx.Response(401, text="secret-echo"))
    with pytest.raises(Checkpoint, match="401") as error:
        Model(
            "http://127.0.0.1", "fixture", "secret", httpx.Client(transport=transport)
        ).preflight()
    assert "secret-echo" not in str(error.value)

import shutil
import tempfile
import uuid
from contextlib import suppress

import pytest

from forenbot.browser import Browser
from forenbot.errors import Checkpoint
from tests.mock_site import MockSite


@pytest.fixture
def site():
    server = MockSite().start()
    yield server
    server.close()


@pytest.mark.browser
def test_real_browser_login_questions_feedback_and_resume(config, site):
    if not shutil.which("agent-browser"):
        pytest.skip("agent-browser is not installed")
    config.login_url = site.url + "/login"
    config.browser_no_sandbox = True
    sockets = tempfile.TemporaryDirectory(prefix="fb-")
    config.browser_socket_dir = sockets.name
    run_id = "test-" + uuid.uuid4().hex
    browser = Browser(config, run_id)
    try:
        browser.preflight()
        questions = browser.open_lab(site.url + "/lab")
        assert questions[0]["id"] == "q1"
        assert questions[0]["format"] == "filename.sys"
        assert site.logins == 1
        encrypted = browser.state_path.with_suffix(".json.enc")
        assert encrypted.exists()
        assert b"fixture=session" not in encrypted.read_bytes()
        assert not browser.state_path.exists()
        assert browser.submit("q1", "wrong.sys")["status"] == "rejected"
        assert browser.submit("q1", "fixture.sys")["status"] == "accepted"
        browser.close()
        resumed = Browser(config, run_id)
        try:
            assert resumed.open_lab(site.url + "/lab")[0]["status"] == "accepted"
            assert site.logins == 1
            assert resumed.submit("q1", "fixture.sys")["status"] == "accepted"
            assert site.submissions == ["wrong.sys", "fixture.sys"]
            site.challenge = True
            with pytest.raises(Checkpoint, match="MFA/CAPTCHA"):
                resumed.open_lab(site.url + "/lab")
        finally:
            resumed.close()
    finally:
        with suppress(Checkpoint):
            browser.call("auth", "delete", browser.session)
        browser.close()
        sockets.cleanup()


def test_external_navigation_is_blocked(config):
    browser = Browser(config, "fixture")
    with pytest.raises(Checkpoint, match="allowed domains"):
        browser.check_url("https://walkthrough.example/lab")


def test_model_and_mcp_credentials_not_in_browser_environment(config):
    browser = Browser(config, "fixture")
    assert "model-secret" not in browser.env.values()
    assert "mcp-secret" not in browser.env.values()
    assert browser.env["AGENT_BROWSER_ENCRYPTION_KEY"] == "ab" * 32

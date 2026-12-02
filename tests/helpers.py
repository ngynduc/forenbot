import httpx

from forenbot.controller import Controller
from forenbot.mcp import McpClient, Outbox
from forenbot.model import Model
from forenbot.remote.archive import sha256
from forenbot.sift import Sift
from forenbot.store import encode
from tests.mock_mcp import MockMcp

QUESTION = {
    "id": "q1",
    "prompt": "Which driver?",
    "format": "filename.sys",
    "status": "unanswered",
    "feedback": "",
}
EVENT = "EventID=7045 driver=fixture.sys"


class FakeBrowser:
    def __init__(self):
        self.question = dict(QUESTION)
        self.submissions = []

    def preflight(self):
        pass

    def open_lab(self, url):
        return self.questions()

    def questions(self):
        return [dict(self.question)]

    def submit(self, question_id, answer):
        self.submissions.append(answer)
        self.question["status"] = "accepted" if answer == "fixture.sys" else "rejected"
        self.question["feedback"] = self.question["status"] + str(len(self.submissions))
        return dict(self.question)

    def close(self):
        pass


class FakeSift:
    execute = Sift.execute

    def __init__(self, config):
        self.settings = config

    def connect(self):
        pass

    def preflight(self, directory):
        return {"tools": {"fixture-parser": "1.0"}}

    def prepare(self, store, run_id, archive):
        result = {
            "archive_sha256": sha256(archive),
            "files": [
                {
                    "path": "events.txt",
                    "sha256": "a" * 64,
                    "size": len(EVENT),
                }
            ],
        }
        store.artifact(run_id, "manifest.json", encode(result))
        return result

    def prepare_remote(self, store, run_id, remote_path):
        assert remote_path.startswith("/")
        result = {
            "archive_sha256": "b" * 64,
            "files": [
                {
                    "path": "events.txt",
                    "sha256": "a" * 64,
                    "size": len(EVENT),
                }
            ],
        }
        store.artifact(run_id, "manifest.json", encode(result))
        return result

    def _request(self, payload, timeout, stdout, stderr):
        stdout.write_text(EVENT)
        stderr.write_text("")
        return 0

    def close(self):
        pass


def make_controller(config, store, run_id, server=None, browser=None):
    c = Controller(config, store, run_id, progress=lambda _: None)
    c.sift.close()
    c.mcp.close()
    c.model.close()
    c.sift = FakeSift(config)
    c.browser = browser or FakeBrowser()
    server = server or MockMcp()
    c.mcp = McpClient(
        config.forenotes_url, "mcp-secret", httpx.Client(transport=httpx.MockTransport(server))
    )
    c.outbox = Outbox(store, run_id, c.mcp)
    c.model = Model(
        config.model_base_url,
        "fixture",
        "model-secret",
        httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(500))),
    )
    c.model.preflight = lambda: None
    return c, server


def observation_args(command_id):
    return {
        "title": "Driver service",
        "description": EVENT,
        "uncertainty": "Fixture only",
        "citations": [
            {
                "artifact_path": "events.txt",
                "record_or_offset": "EventID 7045",
                "command_id": command_id,
                "excerpt": EVENT,
            }
        ],
    }

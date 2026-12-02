import fnmatch
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from forenbot.config import Settings, validate_url
from forenbot.errors import Checkpoint, ToolError


class Adapter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = "[data-question-id], .question-card"
    question_id_attribute: str = "data-question-id"
    prompt: str = ".question-text, [data-question-text]"
    answer: str = "input[name=answer], input[type=text]"
    submit: str = "button[type=submit]"
    feedback: str = ".feedback, [role=status]"
    format: str = ".answer-format"
    accepted: str = "[data-status=accepted], .answer-correct"
    rejected: str = "[data-status=rejected], .answer-incorrect"
    login_username: str = "input[type=email], input[name=username]"
    login_password: str = "input[type=password]"
    login_submit: str = "button[type=submit]"
    challenge: str = "iframe[src*='captcha'], input[autocomplete=one-time-code]"


# Fixed read-only DOM program. Neither page text nor model text becomes executable code.
READ_PAGE = r"""(() => {
const a = ADAPTER;
const visible = e => !!e && !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
const text = e => e ? e.innerText.trim() : '';
const selector = e => {
  const parts = [];
  while (e && e.nodeType === 1) {
    const index = [...e.parentNode.children].indexOf(e) + 1;
    parts.unshift(CSS.escape(e.localName) + ':nth-child(' + index + ')');
    e = e.parentElement;
  }
  return parts.join(' > ');
};
const blocks = [...document.querySelectorAll(a.question)];
return {
  url: location.href,
  challenge: [...document.querySelectorAll(a.challenge)].some(visible),
  login: [...document.querySelectorAll(a.login_password)].some(visible),
  questions: blocks.map((e, index) => {
    if (!visible(e)) return null;
    const input = e.querySelector(a.answer);
    const accepted = e.matches(a.accepted) || [...e.querySelectorAll(a.accepted)].some(visible);
    const rejected = e.matches(a.rejected) || [...e.querySelectorAll(a.rejected)].some(visible);
    return {
      id: e.getAttribute(a.question_id_attribute) || e.id || '',
      index,
      prompt: text(e.querySelector(a.prompt)),
      format: text(e.querySelector(a.format)) || (input && input.placeholder) || '',
      pattern: (input && input.pattern) || '',
      status: accepted ? 'accepted' : rejected ? 'rejected' : 'unanswered',
      feedback: text(e.querySelector(a.feedback)),
      answer_count: e.querySelectorAll(a.answer).length,
      answer_valid: input ? input.checkValidity() : false,
      submit_count: e.querySelectorAll(a.submit).length,
      answer_selector: selector(input),
      submit_selector: selector(e.querySelector(a.submit))
    };
  }).filter(Boolean)
};
})()"""


class Browser:
    def __init__(self, settings: Settings, run_id: str):
        self.settings = settings
        self.session = f"forenbot-{run_id}"
        self.active = False
        self.state_path = settings.data_dir.resolve() / "browser-state" / f"{self.session}.json"
        self.adapter = Adapter()
        if settings.browser_adapter:
            self.adapter = Adapter.model_validate_json(Path(settings.browser_adapter).read_text())
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("FORENBOT_", "AGENT_BROWSER_"))
            and key in {"PATH", "HOME", "DISPLAY", "XDG_RUNTIME_DIR", "LANG", "TMPDIR"}
        }
        self.env.update(
            {
                "AGENT_BROWSER_ENCRYPTION_KEY": settings.browser_encryption_key.get_secret_value(),
                "AGENT_BROWSER_ALLOWED_DOMAINS": settings.browser_allowed_domains,
                "AGENT_BROWSER_CONTENT_BOUNDARIES": "1",
                "AGENT_BROWSER_DEFAULT_TIMEOUT": "20000",
            }
        )

        if settings.browser_socket_dir:
            self.env["AGENT_BROWSER_SOCKET_DIR"] = settings.browser_socket_dir
        if settings.browser_no_sandbox:
            self.env["AGENT_BROWSER_ARGS"] = "--no-sandbox"

    def call(self, *args: str, stdin: str | None = None) -> object:
        launch = []
        encrypted = Path(str(self.state_path) + ".enc")
        if not self.active and encrypted.exists() and args[0] == "open":
            launch = ["--state", str(encrypted)]
        try:
            result = subprocess.run(
                [
                    "agent-browser",
                    "--session",
                    self.session,
                    "--session-name",
                    self.session,
                    "--json",
                    *launch,
                    *args,
                ],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=45,
                env=self.env,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise Checkpoint(f"Browser unavailable or timed out; session {self.session}") from exc
        # Auth diagnostics may contain personal data, so only safe generic errors escape.
        if result.returncode:
            diagnostic = result.stdout + result.stderr
            if "Socket directory" in diagnostic:
                raise Checkpoint(
                    "Browser socket directory unavailable; set FORENBOT_BROWSER_SOCKET_DIR"
                )
            if "No usable sandbox" in diagnostic:
                raise Checkpoint(
                    "Chromium sandbox unavailable; see docs/setup.md for isolated labs"
                )
            if "Read-only file system" in diagnostic or "Permission denied" in diagnostic:
                raise Checkpoint("Browser cannot write its auth/session storage on this controller")
            raise Checkpoint(f"Browser action failed; inspect session {self.session}")
        try:
            response = json.loads(result.stdout)
            if not response.get("success", False):
                raise Checkpoint(f"Browser action failed; inspect session {self.session}")
            if args[0] in {"open", "eval", "fill", "click"}:
                self.active = True
            return response.get("data", {})
        except ValueError as exc:
            raise Checkpoint("Browser returned invalid JSON") from exc

    def preflight(self) -> None:
        if not shutil.which("agent-browser"):
            raise Checkpoint("agent-browser is not installed")
        if not self.settings.browser_encryption_key.get_secret_value():
            raise Checkpoint("Encrypted browser state requires a configured encryption key")
        self.check_url(self.settings.login_url)

    def check_url(self, url: str) -> None:
        validate_url(url)
        hostname = urlparse(url).hostname or ""
        domains = [s.strip() for s in self.settings.browser_allowed_domains.split(",")]
        if not any(
            fnmatch.fnmatchcase(hostname, domain)
            or domain.startswith("*.")
            and hostname == domain[2:]
            for domain in domains
        ):
            raise Checkpoint("Browser URL is outside configured allowed domains")

    def page(self) -> dict:
        script = READ_PAGE.replace("ADAPTER", self.adapter.model_dump_json(), 1)
        data = self.call("eval", "--stdin", stdin=script)
        page = data.get("result", data)
        if isinstance(page, str):
            page = json.loads(page)
        if not isinstance(page, dict) or "questions" not in page:
            raise Checkpoint("Browser returned an unknown question layout")
        self.check_url(page["url"])
        if page["challenge"]:
            raise Checkpoint(f"MFA/CAPTCHA needs attention in browser session {self.session}")
        return page

    def open_lab(self, url: str) -> list[dict]:
        self.check_url(url)
        self.call("open", url)
        page = self.page()
        if page["login"]:
            a = self.adapter
            self.call(
                "auth",
                "save",
                self.session,
                "--url",
                self.settings.login_url,
                "--username",
                self.settings.browser_username,
                "--password-stdin",
                "--username-selector",
                a.login_username,
                "--password-selector",
                a.login_password,
                "--submit-selector",
                a.login_submit,
                stdin=self.settings.browser_password.get_secret_value(),
            )
            self.call("auth", "login", self.session)
            page = self.page()
            if page["login"]:
                raise Checkpoint(
                    f"Login/access requires attention in browser session {self.session}"
                )
            self.call("open", url)
        questions = self.questions()
        self.save_state()
        return questions

    def save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.state_path.parent.chmod(0o700)
        self.call("state", "save", str(self.state_path))
        encrypted = Path(str(self.state_path) + ".enc")
        if self.state_path.exists() or not encrypted.is_file():
            raise Checkpoint("Browser failed to save encrypted session state")
        encrypted.chmod(0o600)

    def questions(self) -> list[dict]:
        page = self.page()
        if page["login"]:
            raise Checkpoint("Browser session expired; resume to authenticate")
        questions = page["questions"]
        ids = [question["id"] for question in questions]
        if (
            not questions
            or any(not q["id"] or not q["prompt"] for q in questions)
            or len(set(ids)) != len(ids)
        ):
            raise Checkpoint("Question extraction incomplete; configure the browser adapter")
        return questions

    def submit(self, question_id: str, answer: str) -> dict:
        current = self.questions()
        matches = [q for q in current if q["id"] == question_id]
        if len(matches) != 1:
            raise ToolError("Question no longer exists")
        question = matches[0]
        if question["status"] == "accepted":
            return question
        if question["answer_count"] != 1 or question["submit_count"] != 1:
            raise Checkpoint("Answer controls are ambiguous; inspect browser adapter")
        self.call("fill", question["answer_selector"], answer)
        refreshed = next(q for q in self.questions() if q["id"] == question_id)
        if refreshed["prompt"] != question["prompt"]:
            raise Checkpoint("Question changed while filling the answer")
        if refreshed["status"] == "accepted":
            return refreshed
        if not refreshed["answer_valid"]:
            raise ToolError("Answer does not match the site's input format")
        if refreshed["submit_count"] != 1:
            raise Checkpoint("Submit control changed while filling the answer")
        self.call("click", refreshed["submit_selector"])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            latest = next((q for q in self.questions() if q["id"] == question_id), None)
            if latest and latest["status"] == "accepted":
                return latest
            if (
                latest
                and latest["status"] == "rejected"
                and (question["status"] != "rejected" or latest["feedback"] != question["feedback"])
            ):
                return latest
            time.sleep(0.25)
        raise Checkpoint("Submission feedback uncertain; reconcile before any further submission")

    def close(self) -> None:
        if not self.active:
            return
        try:
            self.save_state()
        except Checkpoint:
            pass
        try:
            self.call("close")
        except Checkpoint:
            pass
        finally:
            self.active = False

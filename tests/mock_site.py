import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

LOGIN = """<!doctype html><title>Fixture login</title><form method=post action=/login>
<label>Email<input type=email name=email></label>
<label>Password<input type=password name=password></label>
<button type=submit>Log in</button></form>"""


class MockSite:
    def __init__(self):
        self.status = "unanswered"
        self.feedback = ""
        self.submissions = []
        self.logins = 0
        self.challenge = False
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, text, status=200, headers=None):
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(text.encode())

            def do_GET(self):
                if self.path == "/login":
                    self.respond(LOGIN)
                elif "fixture=session" not in self.headers.get("Cookie", ""):
                    self.respond("", 302, {"Location": "/login"})
                elif state.challenge:
                    self.respond('<label>MFA<input autocomplete="one-time-code"></label>')
                else:
                    self.respond(state.lab())

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
                if self.path == "/login":
                    args = parse_qs(body)
                    if args.get("password") != ["fixture-password"]:
                        self.respond(LOGIN, 403)
                        return
                    state.logins += 1
                    self.respond(
                        "",
                        302,
                        {"Set-Cookie": "fixture=session; Path=/; HttpOnly", "Location": "/lab"},
                    )
                elif self.path == "/submit":
                    answer = json.loads(body)["answer"]
                    state.submissions.append(answer)
                    state.status = "accepted" if answer == "fixture.sys" else "rejected"
                    state.feedback = state.status + ": attempt " + str(len(state.submissions))
                    self.respond(json.dumps({"status": state.status, "feedback": state.feedback}))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def lab(self):
        return f"""<!doctype html><title>Safe fixture lab</title>
<section data-question-id="hidden" style="display:none"></section>
<section data-question-id="q1" data-status="{self.status}">
<h2 class="question-text">Which driver is named in the fixture event?</h2>
<span class="answer-format">filename.sys</span>
<form><input name="answer" type="text"><button type="submit">Submit</button></form>
<p class="feedback">{self.feedback}</p></section>
<script>
document.querySelector('form').onsubmit = async e => {{
  e.preventDefault();
  const answer = document.querySelector('input').value;
  const response = await fetch('/submit', {{method:'POST',body:JSON.stringify({{answer}})}});
  const result = await response.json();
  document.querySelector('[data-question-id=q1]').dataset.status = result.status;
  document.querySelector('.feedback').textContent = result.feedback;
}};
</script>"""

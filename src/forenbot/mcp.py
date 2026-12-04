import json
import time

import httpx
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from forenbot.errors import Checkpoint, ToolError
from forenbot.store import Store


class TemporaryMcpError(Exception):
    pass


class McpClient:
    def __init__(self, url: str, token: str, client: httpx.Client | None = None):
        self.url = url
        self.client = client or httpx.Client(timeout=60, follow_redirects=False)
        self.headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
        }
        self.tools: dict[str, dict] = {}
        self.instructions = ""
        self.counter = 0

    def close(self) -> None:
        self.client.close()

    def rpc(self, method: str, params: dict, notification: bool = False) -> dict:
        self.counter += 1
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            request["id"] = self.counter
        try:
            response = self.client.post(self.url, headers=self.headers, json=request)
        except httpx.TransportError as exc:
            raise TemporaryMcpError("Forenotes transport unavailable") from exc
        if response.status_code in {408, 429, 500, 502, 503, 504}:
            raise TemporaryMcpError("Forenotes temporarily unavailable")
        if response.status_code in {401, 403}:
            raise Checkpoint("Forenotes authentication or permission failed")
        if response.is_error:
            raise Checkpoint(f"Forenotes HTTP error {response.status_code}")
        if session := response.headers.get("mcp-session-id"):
            self.headers["Mcp-Session-Id"] = session
        if notification:
            return {}
        try:
            if "text/event-stream" in response.headers.get("content-type", ""):
                messages = []
                for block in response.text.replace("\r\n", "\n").split("\n\n"):
                    data = "\n".join(
                        line[5:].lstrip() for line in block.splitlines() if line.startswith("data:")
                    )
                    if data:
                        messages.append(json.loads(data))
                body = next(item for item in messages if item.get("id") == self.counter)
            else:
                body = response.json()
            if body.get("id") != self.counter:
                raise ValueError("Mismatched response ID")
            if "error" in body:
                raise Checkpoint("Forenotes rejected the MCP request")
            return body["result"]
        except (ValueError, KeyError, StopIteration, TypeError) as exc:
            raise Checkpoint("Malformed MCP response") from exc

    def discover(self) -> dict:
        init = self.rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "forenbot", "version": "0.1.0"},
            },
        )
        self.headers["MCP-Protocol-Version"] = init["protocolVersion"]
        self.instructions = str(init.get("instructions") or "")[:4000]
        self.rpc("notifications/initialized", {}, notification=True)
        params = {}
        seen = set()
        while True:
            result = self.rpc("tools/list", params)
            for tool in result["tools"]:
                Draft202012Validator.check_schema(tool["inputSchema"])
                self.tools[tool["name"]] = tool
            cursor = result.get("nextCursor")
            if not cursor:
                break
            if cursor in seen:
                raise Checkpoint("MCP tool pagination did not advance")
            seen.add(cursor)
            params = {"cursor": cursor}
        required = {
            "list_cases",
            "start_investigation_run",
            "register_evidence",
            "create_observation",
            "create_hypothesis",
            "complete_investigation_run",
        }
        if not required <= self.tools.keys():
            raise Checkpoint("Forenotes is missing required investigation tools")
        return self.tools

    def validate(self, name: str, arguments: dict) -> None:
        if name not in self.tools:
            raise ToolError("Tool not available in discovered Forenotes schema")
        try:
            Draft202012Validator(
                self.tools[name]["inputSchema"], format_checker=FormatChecker()
            ).validate(arguments)
        except ValidationError as exc:
            raise ToolError(f"Invalid Forenotes payload for {name}: {exc.message}") from exc

    def call(self, name: str, arguments: dict) -> dict:
        self.validate(name, arguments)
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        structured = result.get("structuredContent")
        if result.get("isError"):
            error = (structured or {}).get("error", {})
            if error.get("status") in {429, 500, 502, 503, 504} or error.get("code") == "internal":
                raise TemporaryMcpError("Forenotes write temporarily failed")
            raise Checkpoint(
                f"Forenotes rejected {name}: {json.dumps(error)[:500]}; "
                "check permissions, schema, and provenance"
            )
        if structured is None:
            try:
                structured = json.loads(
                    next(block["text"] for block in result["content"] if block["type"] == "text")
                )
            except (KeyError, StopIteration, ValueError) as exc:
                raise Checkpoint("MCP tool returned no structured result") from exc
        return structured

    def select_case(self, name: str, selected_id: str = "") -> dict:
        matches, offset = [], 0
        query = "" if selected_id else name
        while True:
            page = self.call("list_cases", {"query": query, "limit": 100, "offset": offset})
            matches.extend(page["items"])
            if not page.get("hasMore"):
                break
            if not page["items"]:
                raise Checkpoint("Case pagination did not advance")
            offset += len(page["items"])
        if selected_id:
            matches = [item for item in matches if item["id"] == selected_id]
        if len(matches) != 1:
            choices = [{"id": item["id"], "caseName": item["caseName"]} for item in matches]
            raise Checkpoint(
                "Select an existing demo case with --case-id. Matches: " + json.dumps(choices)
            )
        return matches[0]


class Outbox:
    def __init__(self, store: Store, run_id: str, mcp: McpClient):
        self.store, self.run_id, self.mcp = store, run_id, mcp

    def send(self, entry: dict) -> dict:
        if entry["status"] == "sent":
            return entry["result"]
        for attempt in range(3):
            self.store.write_attempt(entry["key"])
            try:
                result = self.mcp.call(entry["tool"], entry["payload"])
                self.store.written(entry["key"], result)
                return result
            except TemporaryMcpError:
                if attempt == 2:
                    raise Checkpoint(
                        "Forenotes unavailable; exact write queued for resume"
                    ) from None
                time.sleep(0.2 * 2**attempt)
        raise AssertionError("unreachable")

    def write(self, suffix: str, tool: str, payload: dict) -> dict:
        key = f"forenbot:{self.run_id}:{suffix}"
        self.mcp.validate(tool, {**payload, "idempotencyKey": key})
        return self.send(self.store.queue(self.run_id, key, tool, payload))

    def flush(self) -> None:
        for entry in self.store.pending(self.run_id):
            self.send(entry)

import json
import uuid

import httpx

CASE_ID = "0d762fb3-612f-4a73-a31d-9380190dc6b7"


def schema(name, required, properties=None):
    return {
        "name": name,
        "description": "Fixture " + name,
        "inputSchema": {
            "type": "object",
            "properties": {key: {} for key in required} | (properties or {}),
            "required": required,
        },
    }


SCHEMAS = [
    schema("list_cases", [], {"query": {"type": "string"}, "offset": {}, "limit": {}}),
    *[
        schema("get_" + name, ["caseId"])
        for name in (
            "observations",
            "findings",
            "hypotheses",
            "entities",
            "relationships",
            "timeline",
            "tasks",
        )
    ],
    schema(
        "link_entities",
        [
            "runId",
            "incidentId",
            "idempotencyKey",
            "sourceId",
            "sourceType",
            "targetId",
            "targetType",
            "linkType",
        ],
    ),
    schema("create_task", ["runId", "incidentId", "idempotencyKey", "title"]),
    schema("list_incidents", ["caseId"]),
    schema("start_investigation_run", ["caseId", "objective", "idempotencyKey"]),
    schema("register_evidence", ["runId", "title", "evidenceType", "idempotencyKey"]),
    schema(
        "create_observation",
        ["runId", "title", "description", "evidenceIds", "idempotencyKey"],
        {
            "evidenceIds": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            "observedAt": {"type": "string"},
        },
    ),
    schema(
        "create_hypothesis", ["runId", "title", "description", "observationIds", "idempotencyKey"]
    ),
    schema("complete_investigation_run", ["runId", "status", "idempotencyKey"]),
    schema("create_draft_finding", ["runId", "incidentId", "observationIds", "idempotencyKey"]),
    schema("add_timeline_event", ["runId", "incidentId", "eventTime", "title", "idempotencyKey"]),
    schema("create_entity", ["runId", "incidentId", "entityType", "idempotencyKey"]),
]


class MockMcp:
    def __init__(self):
        self.writes = {}
        self.entities = {}
        self.calls = []
        self.cases = [{"id": CASE_ID, "caseName": "Demo"}]
        self.lose_response = False
        self.unavailable = False
        self.sse = False

    def __call__(self, request):
        if request.headers.get("authorization") != "Bearer mcp-secret":
            return httpx.Response(401)
        if self.unavailable:
            return httpx.Response(503)
        body = json.loads(request.content)
        self.calls.append(body)
        method = body["method"]
        params = body.get("params", {})
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": SCHEMAS}
        else:
            name, args = params["name"], params["arguments"]
            if name == "list_cases":
                offset = args.get("offset", 0)
                result = {
                    "items": self.cases[offset : offset + 1],
                    "hasMore": offset + 1 < len(self.cases),
                }
            elif name.startswith("get_"):
                group_tools = {
                    "observations": "create_observation",
                    "findings": "create_draft_finding",
                    "hypotheses": "create_hypothesis",
                    "timeline": "add_timeline_event",
                    "tasks": "create_task",
                    "entities": "create_entity",
                    "relationships": "link_entities",
                }
                group = name.removeprefix("get_")
                rows = [
                    {**payload, **res}
                    for tool, payload, res in self.writes.values()
                    if tool == group_tools[group]
                    and all(payload.get(k) == args[k] for k in ("incidentId", "runId") if k in args)
                ]
                rows = rows[args["offset"] : args["offset"] + args["limit"]]
                if group == "entities":
                    result = {
                        key: [r for r in rows if r["entityType"] == kind]
                        for key, kind in (
                            ("systems", "system"),
                            ("accounts", "account"),
                            ("indicators", "indicator"),
                        )
                    }
                else:
                    result = {"items": rows}
            elif name == "list_incidents":
                result = {"items": [], "hasMore": False}
            else:
                key = args["idempotencyKey"]
                if key in self.writes:
                    prior_name, prior_args, result = self.writes[key]
                    if (prior_name, prior_args) != (name, args):
                        return self.error(body["id"], "conflict")
                else:
                    if (
                        name == "create_entity"
                        and args.get("entityType") == "indicator"
                        and not args.get("indicatorType")
                    ):
                        return self.error(body["id"], "indicatorType is required")
                    refs = args.get("evidenceIds", []) + args.get("observationIds", [])
                    if any(ref not in self.entities for ref in refs):
                        return self.error(body["id"], "provenance")
                    result = {"id": str(uuid.uuid4()), "status": args.get("status", "active")}
                    if name == "create_draft_finding":
                        result["status"] = "draft"
                    self.writes[key] = (name, args, result)
                    self.entities[result["id"]] = name
                    if self.lose_response:
                        self.lose_response = False
                        raise httpx.ReadTimeout("Response lost after server commit")
            result = {"structuredContent": result, "content": []}
        response = {"jsonrpc": "2.0", "id": body["id"], "result": result}
        if self.sse:
            return httpx.Response(
                200,
                text="event: message\ndata: " + json.dumps(response) + "\n\n",
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(200, json=response)

    @staticmethod
    def error(request_id, message):
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "isError": True,
                    "structuredContent": {"error": {"status": 409, "message": message}},
                },
            },
        )

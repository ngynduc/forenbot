"""Scoped Forenotes reads and replayable investigation writes."""

import hashlib

from forenbot.errors import Checkpoint, ToolError
from forenbot.store import encode

INCIDENT_COLLECTIONS = {"entities", "relationships", "timeline", "tasks"}
COLLECTIONS = INCIDENT_COLLECTIONS | {"observations", "hypotheses", "findings"}
ENTITY_FIELDS = {
    "hostname": ("system", "systems", "hostname"),
    "username": ("account", "accounts", "username"),
    "indicator": ("indicator", "indicators", "value"),
}


def read_page(c, collection: str, limit: int, offset: int) -> dict:
    if not c.forenotes_enabled or collection not in COLLECTIONS:
        raise ToolError("Forenotes collection unavailable")
    case_id = c.store.run(c.run_id)["data"].get("resolved_case_id")
    if not case_id:
        raise ToolError("Select a Forenotes case before reading case records")
    args = {"caseId": case_id, "limit": limit, "offset": offset}
    if c.incident_id:
        args["incidentId"] = c.incident_id
    elif collection in INCIDENT_COLLECTIONS:
        raise ToolError("Select an incident to read this collection")
    else:
        args["runId"] = c.remote_run_id
    return c.mcp.call("get_" + collection, args)


def memory_summary(c) -> list[dict]:
    if not c.forenotes_enabled or "get_observations" not in c.mcp.tools:
        return []
    summary = []
    collections = ["observations"]
    if c.incident_id and "get_tasks" in c.mcp.tools:
        collections.append("tasks")
    for collection in collections:
        rows = read_page(c, collection, 8, 0).get("items", [])
        summary.extend(
            {
                "collection": collection,
                "id": row["id"],
                "title": str(row.get("title", ""))[:300],
                "description": str(row.get("description") or "")[:400],
                "status": row.get("status"),
            }
            for row in rows
        )
    return summary


def digest(parts: list) -> str:
    return hashlib.sha256(encode(parts).encode()).hexdigest()


def incident_entities(c):
    offset = 0
    while True:
        page = read_page(c, "entities", 100, offset)
        count = 0
        for kind, (_, group, field) in ENTITY_FIELDS.items():
            for row in page.get(group, []):
                yield (kind, row.get(field)), row
                count += 1
        if count < 100:
            return
        offset += count


def existing_entity(c, payload: dict) -> dict | None:
    """Forenotes rejects a second entity with the same value in one incident; reuse the first."""
    kind = next(k for k, v in ENTITY_FIELDS.items() if v[0] == payload["entityType"])
    field = ENTITY_FIELDS[kind][2]
    value = payload.get(field)
    if not value:
        return None
    for w in c.store.writes(c.run_id):
        p = w["payload"]
        if (
            w["tool"] == "create_entity"
            and w["status"] == "sent"
            and p.get("incidentId") == payload["incidentId"]
            and p.get("entityType") == payload["entityType"]
            and p.get(field) == value
        ):
            return w["result"]
    if "get_entities" in c.mcp.tools:
        for identity, row in incident_entities(c):
            if identity == (kind, value):
                return row
    return None


def sync_entities(c, observation: dict) -> dict:
    """Create or reuse the observation's entities and edges; return {(kind, value): id}."""
    if not c.forenotes_enabled or not c.incident_id or not observation.get("entities"):
        return {}
    writes = {w["key"]: w for w in c.store.writes(c.run_id)}
    ids = {}
    incident_rows = None
    for entity in observation["entities"]:
        kind, value = entity["kind"], entity["value"]
        identity = (kind, value)
        parts = [c.incident_id, kind, value]
        indicator_type = entity.get("indicator_type") if kind == "indicator" else None
        if indicator_type:
            parts.append(indicator_type)
        suffix = "entity:" + digest(parts)
        prior = writes.get(f"forenbot:{c.run_id}:{suffix}")
        if prior:
            ids[identity] = c.outbox.send(prior)["id"]
            continue
        # On older MCP servers only the local outbox is available for deduplication.
        if incident_rows is None:
            incident_rows = list(incident_entities(c)) if "get_entities" in c.mcp.tools else []
        matches = [row for identity_key, row in incident_rows if identity_key == identity]
        if kind == "indicator" and entity.get("indicator_type"):
            matches = [r for r in matches if r.get("indicatorType") == entity["indicator_type"]]
        if len(matches) > 1:
            raise Checkpoint(
                "Multiple incident entities match a cited value; reconcile before resume"
            )
        if matches:
            ids[identity] = matches[0]["id"]
            continue
        entity_type, _, field = ENTITY_FIELDS[kind]
        payload = {
            "runId": c.remote_run_id,
            "incidentId": c.incident_id,
            "entityType": entity_type,
            field: value,
            ("description" if kind == "indicator" else "notes"): (
                "Supported observation: " + observation["remote_id"]
            ),
        }
        if kind == "indicator":
            payload["indicatorType"] = entity.get("indicator_type") or "other"
        ids[identity] = c.outbox.write(suffix, "create_entity", payload)["id"]

    known_links = None
    for edge in observation.get("relationships", []):
        payload = {
            "runId": c.remote_run_id,
            "incidentId": c.incident_id,
            "linkType": edge["link_type"],
        }
        for side in ("source", "target"):
            kind, value = edge[side]["kind"], edge[side]["value"]
            payload[side + "Id"] = ids[kind, value]
            payload[side + "Type"] = ENTITY_FIELDS[kind][0]
        suffix = "relationship:" + digest([payload])
        if f"forenbot:{c.run_id}:{suffix}" not in writes and "get_relationships" in c.mcp.tools:
            if known_links is None:
                known_links = set()
                offset = 0
                while True:
                    rows = read_page(c, "relationships", 100, offset).get("items", [])
                    known_links.update(link_identity(row) for row in rows)
                    if len(rows) < 100:
                        break
                    offset += len(rows)
            if link_identity(payload) in known_links:
                continue
        c.outbox.write(suffix, "link_entities", payload)
    return ids


def finding_link_type(kind: str, value: str, answer: str) -> str:
    """Role of a cited entity in an answer finding: hosts and accounts by kind; an IOC is
    the finding's own indicator only when it matches the answer, else context."""
    if kind == "hostname":
        return "observed_on"
    if kind == "username":
        return "used_account"
    value, answer = value.casefold(), answer.casefold()
    return "contains_ioc" if value in answer or answer in value else "references"


def link_finding_entities(c, finding_id: str, observations: list[dict], answer: str) -> None:
    """Forenotes findings carry no entity field; attach cited entities as graph links."""
    for observation in observations:
        for (kind, value), entity_id in sync_entities(c, observation).items():
            payload = {
                "runId": c.remote_run_id,
                "incidentId": c.incident_id,
                "sourceType": "finding",
                "sourceId": finding_id,
                "targetType": ENTITY_FIELDS[kind][0],
                "targetId": entity_id,
                "linkType": finding_link_type(kind, value, answer),
            }
            c.outbox.write("finding-entity:" + digest([payload]), "link_entities", payload)


def link_identity(row: dict) -> tuple:
    def endpoint(side):
        kind = row[side + "Type"]
        return ("ioc" if kind == "indicator" else kind, row[side + "Id"])

    return endpoint("source"), row["linkType"], endpoint("target")


def sync_follow_up(c, entry: dict) -> None:
    if not c.forenotes_enabled or not c.incident_id or not entry.get("follow_up"):
        return
    payload = {
        "runId": c.remote_run_id,
        "incidentId": c.incident_id,
        "title": f"{entry['question_id']} — {entry['next_step']}",
        "description": f"Source checked: {entry['source_checked']}\nGap: {entry['result_or_gap']}",
    }
    c.outbox.write("follow-up:" + digest([payload]), "create_task", payload)

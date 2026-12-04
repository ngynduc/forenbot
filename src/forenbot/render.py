"""Lay out text the way the Forenotes investigation view renders it.

JSON starts on its own line, a list of flat objects with at most five keys becomes a
table, and every string cell is rendered as Markdown.
"""

import json
import re
import string

PUNCTUATION = re.compile("([" + re.escape(string.punctuation) + "])")


def literal(text: str) -> str:
    """Escape evidence text so it renders verbatim. A code fence is not enough: the view
    still pulls out any line starting with a bracket as JSON, even inside a fence."""
    lines = (line.strip() for line in text.splitlines())
    return "\\\n".join(PUNCTUATION.sub(r"\\\1", line) for line in lines if line)


def block(label: str, rows: list[dict]) -> str:
    return f"{label}:\n" + json.dumps(rows, indent=2, ensure_ascii=False)


def observation_text(data: dict) -> str:
    parts = [data["description"], "Uncertainty: " + data["uncertainty"]]
    if data.get("method"):
        parts.append("Method: " + data["method"])
    if data.get("question_id"):
        parts.append("Question: " + data["question_id"])
    parts.append(
        block(
            "Evidence",
            [
                {
                    "excerpt": literal(c["excerpt"]),
                    "record": literal(c["record_or_offset"]),
                    "artifact": literal(c["artifact_path"]),
                }
                for c in data["citations"]
            ],
        )
    )
    parts.append(
        block(
            "Provenance",
            [
                {key: c.get(key, "") for key in ("command_id", "artifact_sha256", "output_sha256")}
                for c in data["citations"]
            ],
        )
    )
    if data.get("entities") and "relationships" in data:
        parts.append(
            block(
                "Cited entities",
                [
                    {"kind": e["kind"], "value": literal(e["value"])}
                    | ({"type": e["indicator_type"]} if e.get("indicator_type") else {})
                    for e in data["entities"]
                ],
            )
        )
    if data.get("relationships"):
        parts.append(
            block(
                "Supported relationships",
                [
                    {
                        "source": literal(r["source"]["value"]),
                        "link": r["link_type"],
                        "target": literal(r["target"]["value"]),
                        "excerpt": literal(r["excerpt"]),
                    }
                    for r in data["relationships"]
                ],
            )
        )
    return "\n\n".join(parts)


def finding_text(question_id: str, prompt: str, status: str, answer: str, reasoning: str) -> str:
    """Conclusion first, then the support, then the question it answers."""
    return "\n\n".join(
        [
            f"Answer ({status}): {literal(answer)}",
            reasoning,
            f"Question: {question_id} — {prompt}",
        ]
    )

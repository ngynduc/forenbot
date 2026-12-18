"""Incident-response triage: the questions a responder asks when no one has written any.

A lab hands Forenbot its questions. A real incident starts from an alert or a lead, and the
responder has to scope it: what was hit, how the attacker got in and stayed, where they went,
what they took, and what to block now. ``triage_lab`` turns that standard scoping set (plus any
open Forenotes tasks) into the same lab-info format ``solve`` uses, so the controller, the
provenance rules and the Forenotes sync stay the same.

The questions are generic on purpose (see tests/test_decompile.py: no lab answers in prompts).
"""

import re

from forenbot.lab import LabInfo, LabQuestion

NONE_FOUND = (
    "If the evidence shows none, answer 'none found' and cite the command output that shows "
    "what you searched."
)

TRIAGE_QUESTIONS: tuple[tuple[str, str, str], ...] = (
    (
        "scope",
        "Which hosts and accounts in the evidence show attacker activity?",
        "host or account; first suspicious activity (UTC); one line each",
    ),
    (
        "initial-access",
        "How and when did the attacker first get in?",
        "technique; UTC time; source (IP, sender, file or service)",
    ),
    (
        "execution",
        "What attacker programs, scripts or commands ran?",
        "path or command line; UTC time; host",
    ),
    (
        "persistence",
        "What did the attacker set up to keep access?",
        "mechanism; location (key, path, task or service name); UTC time",
    ),
    (
        "credentials",
        "Which credentials or privileges did the attacker obtain or abuse?",
        "account or secret; how obtained or used; UTC time",
    ),
    (
        "lateral-movement",
        "Did the attacker move to or reach other systems?",
        "source -> destination; method; UTC time",
    ),
    (
        "command-and-control",
        "What external infrastructure did the attacker communicate with?",
        "IP or domain; protocol and port; first and last seen (UTC)",
    ),
    (
        "data-impact",
        "What data was accessed, staged, exfiltrated, encrypted or destroyed?",
        "data or path; action; destination if any; UTC time",
    ),
    (
        "activity-window",
        "What are the earliest and latest attacker activity times in the evidence?",
        "earliest UTC; latest UTC; artifact for each",
    ),
    (
        "still-active",
        "What attacker access was still active when the evidence was collected?",
        "process, session, persistence or account; why it is live; what to contain first",
    ),
    (
        "indicators",
        "Which indicators should responders block or hunt for?",
        "type: value (hash, domain, IP, URL, path, registry key); one per line",
    ),
)


def triage_lab(
    title: str,
    scenario: str,
    tasks: list[dict] | None = None,
    include: list[str] | None = None,
) -> LabInfo:
    """Build lab info from the standard scoping questions, open tasks and the alert or lead."""
    selected = [q for q in TRIAGE_QUESTIONS if not include or q[0] in include]
    if include and (unknown := set(include) - {q[0] for q in TRIAGE_QUESTIONS}):
        raise ValueError(f"Unknown triage questions: {', '.join(sorted(unknown))}")
    questions = [
        LabQuestion(id=qid, prompt=prompt, format=f"{fmt}. {NONE_FOUND}")
        for qid, prompt, fmt in selected
    ]
    used = {q.id for q in questions}
    for task in tasks or []:
        question = task_question(task, used)
        if question:
            questions.append(question)
            used.add(question.id)
    description = (
        "Incident-response triage. Scope the incident from the evidence; the questions are the "
        "standard scoping set, not hints about this case.\n\n"
        f"Alert or lead:\n{scenario.strip() or 'Not supplied.'}"
    )
    return LabInfo(title=title, description=description, questions=questions)


def task_question(task: dict, used: set[str]) -> LabQuestion | None:
    """An open Forenotes investigation task becomes one more question."""
    if task.get("status") in {"done", "blocked"}:
        return None
    title = str(task.get("title") or "").strip()
    if not title:
        return None
    base = "task-" + (re.sub(r"[^A-Za-z0-9]", "", str(task.get("id") or ""))[:8] or "x")
    qid, n = base, 2
    while qid in used:
        qid, n = f"{base}-{n}", n + 1
    detail = str(task.get("description") or "").strip()
    prompt = f"Open task from the case: {title}" + (f"\n\n{detail}" if detail else "")
    return LabQuestion(id=qid, prompt=prompt[:20_000], format=f"Concise answer. {NONE_FOUND}")

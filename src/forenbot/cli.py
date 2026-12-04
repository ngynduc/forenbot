import json
import os
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table
from rich.text import Text

from forenbot.browser import Browser
from forenbot.config import Settings, validate_url
from forenbot.controller import Controller
from forenbot.errors import ForenbotError
from forenbot.lab import answer_export, load_lab_info
from forenbot.mcp import McpClient, TemporaryMcpError
from forenbot.model import Model
from forenbot.sift import Sift
from forenbot.store import Store, encode
from forenbot.timeline import apply_plan, build_plan

app = typer.Typer(
    no_args_is_help=True,
    help="Investigate forensic labs on SIFT with evidence-backed local answers.",
)
console = Console(markup=False)


def settings() -> Settings:
    os.umask(0o077)
    try:
        return Settings()
    except ValidationError as exc:
        fields = ", ".join(".".join(map(str, e["loc"])) for e in exc.errors())
        console.print("Invalid configuration fields: " + fields)
        raise typer.Exit(2) from None


def fail(error: Exception) -> None:
    console.print(str(error))
    raise typer.Exit(2)


@app.command()
def doctor(
    local: Annotated[bool, typer.Option(help="Check manual-review solve requirements")] = False,
):
    """Check configuration, model tools, MCP discovery, SSH and sandbox parsers."""
    config = settings()
    sift = mcp = model = None
    try:
        if local:
            config.validate_solve_required()
        else:
            config.validate_required()
        config.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory = config.data_dir / "doctor"
        directory.mkdir(exist_ok=True, mode=0o700)
        if not local:
            Browser(config, "doctor").preflight()
        console.print("Checking model tool calls")
        model = Model(
            config.model_base_url, config.model_name, config.model_api_key.get_secret_value()
        )
        model.preflight()
        console.print("Discovering Forenotes schemas and case")
        mcp = McpClient(config.forenotes_url, config.forenotes_token.get_secret_value())
        mcp.discover()
        (directory / "mcp-schemas.json").write_text(encode(mcp.tools))
        case = mcp.select_case(config.case_name, config.case_id)
        console.print(f"Case: {case['caseName']} ({case['id']})")
        console.print("Checking SIFT SSH, artifact tools, and OS sandbox")
        sift = Sift(config)
        sift.connect()
        result = sift.preflight(directory)
        for family, tools in result["tools"].items():
            console.print(f"  {family}: {', '.join(tools)}")
        if local:
            console.print(
                "Manual-review preflight passed. No browser was used; Forenotes is ready."
            )
        else:
            console.print(
                "Preflight passed. Browser login is checked when opening the selected lab."
            )
    except (ForenbotError, TemporaryMcpError, OSError) as exc:
        fail(exc)
    finally:
        for service in (sift, mcp, model):
            if service:
                service.close()


def execute(config: Settings, store: Store, run_id: str) -> None:
    try:
        with store.lock():
            console.print(f"Run: {run_id}")
            with console.status("Preparing investigation") as progress:

                def activity(message: str) -> None:
                    progress.update(Text(message))  # spinner parses str as markup
                    console.print(message)

                result = Controller(config, store, run_id, activity).run()
            row = store.run(run_id)
            console.print(f"{result}: {row['reason']}")
            console.print(f"Records: {store.run_dir(run_id)}")
        if result != "completed":
            raise typer.Exit(3)
    except ForenbotError as exc:
        store.update_run(run_id, status="checkpoint", reason=str(exc))
        fail(exc)
    finally:
        store.close()


@app.command()
def run(
    lab_url: Annotated[str, typer.Option(help="Selected CyberDefenders lab URL")],
    evidence: Annotated[Path, typer.Option(exists=True, dir_okay=False, resolve_path=True)],
    case: Annotated[str, typer.Option(help="Existing demo case name")],
    case_id: Annotated[str, typer.Option(help="Explicit case ID if name is ambiguous")] = "",
    incident_id: Annotated[
        str, typer.Option(help="Existing incident for timeline/entities/findings")
    ] = "",
    verbose: Annotated[
        bool, typer.Option("--verbose/--quiet", help="Show bounded agent and tool details")
    ] = True,
):
    """Create and investigate a new run using the supplied local archive."""
    config = settings()
    try:
        config.validate_required()
        validate_url(lab_url)
        Browser(config, "preflight").check_url(lab_url)
    except ForenbotError as exc:
        fail(exc)
    store = Store(config.data_dir)
    run_id = store.create_run(
        {
            "lab_url": lab_url,
            "evidence": str(evidence),
            "case_name": case,
            "case_id": case_id,
            "incident_id": incident_id,
            "verbose": verbose,
        }
    )
    execute(config, store, run_id)


@app.command()
def solve(
    lab_info: Annotated[
        Path,
        typer.Option(
            exists=True,
            dir_okay=False,
            resolve_path=True,
            help="JSON file containing lab context and questions",
        ),
    ],
    evidence: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, resolve_path=True, help="Local evidence ZIP"),
    ] = None,
    remote_evidence: Annotated[
        str | None,
        typer.Option(help="Absolute evidence ZIP path already present on SIFT"),
    ] = None,
    forenotes: Annotated[
        bool,
        typer.Option("--forenotes/--no-forenotes", help="Synchronize investigation records"),
    ] = True,
    verbose: Annotated[
        bool, typer.Option("--verbose/--quiet", help="Show bounded agent and tool details")
    ] = True,
):
    """Solve supplied questions and store evidence-backed proposals locally."""
    config = settings()
    try:
        if forenotes:
            config.validate_solve_required()
        else:
            config.validate_local_required()
        load_lab_info(lab_info)
        if bool(evidence) == bool(remote_evidence):
            raise ForenbotError("Provide exactly one of --evidence or --remote-evidence")
        if remote_evidence:
            parts = Path(remote_evidence).parts
            if not remote_evidence.startswith("/") or ".." in parts or remote_evidence == "/":
                raise ForenbotError(
                    "--remote-evidence must be an absolute SIFT path without traversal"
                )
    except ForenbotError as exc:
        fail(exc)
    store = Store(config.data_dir)
    run_id = store.create_run(
        {
            "local_mode": True,
            "forenotes_enabled": forenotes,
            "case_name": config.case_name,
            "case_id": config.case_id,
            "incident_id": config.incident_id,
            "verbose": verbose,
            "lab_info": str(lab_info),
            **({"evidence": str(evidence)} if evidence else {}),
            **({"remote_evidence": remote_evidence} if remote_evidence else {}),
        }
    )
    execute(config, store, run_id)


@app.command()
def resume(
    run_id: str,
    case_id: Annotated[
        str, typer.Option(help="Explicit choice after ambiguous case discovery")
    ] = "",
    incident_id: Annotated[str, typer.Option(help="Existing incident for additional notes")] = "",
    verbose: Annotated[
        bool, typer.Option("--verbose/--quiet", help="Show bounded agent and tool details")
    ] = True,
):
    """Resume a checkpointed local or connected investigation."""
    config = settings()
    try:
        store = Store(config.data_dir)
        row = store.run(run_id)
        if row["data"].get("local_mode"):
            if row["data"].get("forenotes_enabled", True):
                config.validate_solve_required()
            else:
                config.validate_local_required()
        else:
            config.validate_required()
        data = row["data"]
        data["verbose"] = verbose
        for field, value in (("case_id", case_id), ("incident_id", incident_id)):
            if not value:
                continue
            original = data.get("resolved_case_id" if field == "case_id" else field)
            if original and original != value:
                raise ForenbotError(
                    "Cannot change the selected case or incident on an existing run"
                )
            data[field] = value
        if case_id or incident_id:
            with store.lock():
                store.update_run(run_id, data=data)
    except ForenbotError as exc:
        fail(exc)
    execute(config, store, run_id)


@app.command()
def trace(
    run_id: str,
    limit: Annotated[int, typer.Option(min=1, max=1000, help="Most recent events")] = 100,
    full: Annotated[bool, typer.Option(help="Show up to the configured excerpt limit")] = False,
):
    """Show saved assistant messages, tool requests, and bounded results."""
    config = settings()
    store = Store(config.data_dir)
    try:
        store.run(run_id)
        events = store.events(run_id, ("model", "tool"))[-limit:]
        width = config.excerpt_chars if full else min(config.excerpt_chars, 2000)
        for event in events:
            data = event["data"]
            if event["kind"] == "model":
                response = data.get("response", {})
                content = response.get("content") or ""
                calls = [call["function"]["name"] for call in response.get("tool_calls", [])]
                console.rule(f"Model turn {data.get('turn')}")
                if content:
                    console.print(content[:width] + ("…" if len(content) > width else ""))
                if calls:
                    console.print("Tool choices: " + ", ".join(calls))
                continue
            console.rule("Tool " + str(data.get("name", "unknown")))
            console.print("Status: " + str(data.get("status", "unknown")))
            arguments = str(data.get("arguments", ""))
            console.print(
                "Arguments: " + arguments[:width] + ("…" if len(arguments) > width else "")
            )
            result = encode(data.get("result", {"reason": data.get("reason", "")}))
            console.print("Result: " + result[:width] + ("…" if len(result) > width else ""))
    except ForenbotError as exc:
        fail(exc)
    finally:
        store.close()


@app.command()
def answers(
    run_id: str,
    as_json: Annotated[bool, typer.Option("--json", help="Print the complete JSON export")] = False,
):
    """Review locally proposed answers and their evidence references."""
    store = Store(settings().data_dir)
    try:
        row = store.run(run_id)
        if not row["data"].get("local_mode"):
            raise ForenbotError("answers is only available for local solve runs")
        lab = load_lab_info(store.run_dir(run_id) / "lab-info.json")
        exported = answer_export(store, run_id, lab)
        store.artifact(run_id, "answers.json", json.dumps(exported, indent=2))
        if as_json:
            console.print_json(data=exported)
            return
        table = Table("Question", "Status", "Proposed answer", "Support")
        for item in exported["answers"]:
            support = str(len(item.get("observations", []))) + " observation(s)"
            table.add_row(item["question_id"], item["status"], item.get("answer", ""), support)
        console.print(table)
        console.print(f"Complete provenance: {store.run_dir(run_id) / 'answers.json'}")
    except ForenbotError as exc:
        fail(exc)
    finally:
        store.close()


@app.command("sync-timeline")
def sync_timeline(
    run_id: str,
    apply: Annotated[bool, typer.Option(help="Write the reviewed plan to Forenotes")] = False,
):
    """Set evidence times and references on timeline events of confirmed findings."""
    config = settings()
    store = Store(config.data_dir)
    mcp = None
    try:
        config.validate_solve_required()
        path = store.run_dir(run_id) / "timeline-plan.json"
        previous = json.loads(path.read_text()) if path.exists() else []
        if apply and not previous:
            raise ForenbotError("Run without --apply first and review the plan")
        mcp = McpClient(config.forenotes_url, config.forenotes_token.get_secret_value())
        mcp.discover()
        with store.lock():
            if apply:
                count = apply_plan(store, run_id, mcp, previous)
                console.print(f"Updated {count} timeline event(s).")
                return
            plan = build_plan(store, run_id, mcp, previous)
            store.artifact(run_id, path.name, json.dumps(plan, indent=2))
        table = Table("Question", "Current time", "New time", "Time taken from")
        for entry in plan:
            table.add_row(
                entry["question"],
                str(entry["currentTime"]),
                entry["eventTime"] or "(none: time unchanged)",
                entry["timeFrom"],
            )
        console.print(table)
        console.print(f"Review or edit eventTime in {path}, then add --apply.")
    except (ForenbotError, TemporaryMcpError, ValueError) as exc:
        fail(exc)
    finally:
        if mcp:
            mcp.close()
        store.close()


@app.command()
def status():
    """Show saved runs without connecting to external services."""
    store = Store(settings().data_dir)
    try:
        rows = store.runs()
        if not rows:
            console.print("No saved investigation runs.")
            return
        table = Table("Run ID", "Mode", "Status", "Resolved", "Turns", "Pending notes", "Reason")
        for row in rows:
            snapshots = store.records(row["id"], "questions")
            questions = snapshots[-1]["data"]["items"] if snapshots else []
            local = bool(row["data"].get("local_mode"))
            target = "proposed" if local else "accepted"
            resolved = sum(q["status"] == target for q in questions)
            table.add_row(
                row["id"],
                (
                    "manual+Forenotes"
                    if local and row["data"].get("forenotes_enabled", True)
                    else "manual-local"
                    if local
                    else "connected"
                ),
                row["status"],
                f"{resolved}/{len(questions)}",
                str(row["turns"]),
                str(len(store.pending(row["id"]))),
                row["reason"],
            )
        console.print(table)
    finally:
        store.close()


if __name__ == "__main__":
    app()

import fcntl
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from forenbot.errors import Checkpoint, ToolError


def now() -> str:
    return datetime.now(UTC).isoformat()


def encode(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class Store:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        self.db = sqlite3.connect(self.root / "state.sqlite3")
        (self.root / "state.sqlite3").chmod(0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY, created TEXT NOT NULL, updated TEXT NOT NULL,
                status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', data TEXT NOT NULL,
                turns INTEGER NOT NULL DEFAULT 0, elapsed REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS records (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                kind TEXT NOT NULL, created TEXT NOT NULL, data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS records_run ON records(run_id, kind);
            CREATE TABLE IF NOT EXISTS outbox (
                key TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                tool TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL,
                result TEXT, attempts INTEGER NOT NULL DEFAULT 0
            );
        """)

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def lock(self):
        with (self.root / "controller.lock").open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Checkpoint("Another controller is using this data directory") from exc
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def create_run(self, data: dict) -> str:
        run_id = uuid.uuid4().hex
        with self.db:
            self.db.execute(
                "INSERT INTO runs(id,created,updated,status,data) VALUES(?,?,?,?,?)",
                (run_id, now(), now(), "created", encode(data)),
            )
        self.run_dir(run_id).mkdir(parents=True, mode=0o700)
        return run_id

    def run_dir(self, run_id: str) -> Path:
        if len(run_id) != 32 or any(c not in "0123456789abcdef" for c in run_id):
            raise ToolError("Invalid run ID")
        return self.root / "runs" / run_id

    def run(self, run_id: str) -> dict:
        row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if not row:
            raise ToolError("Run not found")
        return {**dict(row), "data": json.loads(row["data"])}

    def runs(self) -> list[dict]:
        return [
            self.run(r[0]) for r in self.db.execute("SELECT id FROM runs ORDER BY created DESC")
        ]

    def update_run(self, run_id: str, *, data: dict | None = None, **fields) -> None:
        allowed = {"status", "reason", "turns", "elapsed"}
        if not fields.keys() <= allowed:
            raise ValueError("Invalid run fields")
        if data is not None:
            fields["data"] = encode(data)
        fields["updated"] = now()
        with self.db:
            self.db.execute(
                "UPDATE runs SET " + ",".join(f"{k}=?" for k in fields) + " WHERE id=?",
                (*fields.values(), run_id),
            )

    def add(self, run_id: str, kind: str, data: dict, record_id: str | None = None) -> str:
        record_id = record_id or uuid.uuid4().hex
        with self.db:
            self.db.execute(
                "INSERT INTO records VALUES(?,?,?,?,?)",
                (record_id, run_id, kind, now(), encode(data)),
            )
        return record_id

    def record(self, run_id: str, record_id: str, kind: str | None = None) -> dict:
        row = self.db.execute(
            "SELECT * FROM records WHERE id=? AND run_id=?", (record_id, run_id)
        ).fetchone()
        if not row or (kind and row["kind"] != kind):
            raise ToolError(f"Unknown {kind or 'record'} ID")
        return {**dict(row), "data": json.loads(row["data"])}

    def records(self, run_id: str, kind: str) -> list[dict]:
        return [
            {**dict(row), "data": json.loads(row["data"])}
            for row in self.db.execute(
                "SELECT * FROM records WHERE run_id=? AND kind=? ORDER BY rowid", (run_id, kind)
            )
        ]

    def events(self, run_id: str, kinds: tuple[str, ...] = ()) -> list[dict]:
        query = "SELECT * FROM records WHERE run_id=?"
        values: list[object] = [run_id]
        if kinds:
            query += " AND kind IN (" + ",".join("?" for _ in kinds) + ")"
            values.extend(kinds)
        query += " ORDER BY rowid"
        return [
            {**dict(row), "data": json.loads(row["data"])}
            for row in self.db.execute(query, values)
        ]

    def replace(self, run_id: str, record_id: str, data: dict) -> None:
        self.record(run_id, record_id)
        with self.db:
            self.db.execute("UPDATE records SET data=? WHERE id=?", (encode(data), record_id))

    def queue(self, run_id: str, key: str, tool: str, payload: dict) -> dict:
        payload = {**payload, "idempotencyKey": key}
        existing = self.db.execute("SELECT * FROM outbox WHERE key=?", (key,)).fetchone()
        if existing:
            if existing["payload"] != encode(payload) or existing["tool"] != tool:
                raise Checkpoint("Idempotency conflict: a queued write cannot be changed")
        else:
            with self.db:
                self.db.execute(
                    "INSERT INTO outbox(key,run_id,tool,payload,status) VALUES(?,?,?,?,?)",
                    (key, run_id, tool, encode(payload), "pending"),
                )
        return self.write(key)

    def write(self, key: str) -> dict:
        row = dict(self.db.execute("SELECT * FROM outbox WHERE key=?", (key,)).fetchone())
        row["payload"] = json.loads(row["payload"])
        row["result"] = json.loads(row["result"]) if row["result"] else None
        return row

    def pending(self, run_id: str) -> list[dict]:
        return [
            self.write(row[0])
            for row in self.db.execute(
                "SELECT key FROM outbox WHERE run_id=? AND status='pending' ORDER BY rowid",
                (run_id,),
            )
        ]

    def writes(self, run_id: str) -> list[dict]:
        return [
            self.write(row[0])
            for row in self.db.execute(
                "SELECT key FROM outbox WHERE run_id=? ORDER BY rowid", (run_id,)
            )
        ]

    def write_attempt(self, key: str) -> None:
        with self.db:
            self.db.execute("UPDATE outbox SET attempts=attempts+1 WHERE key=?", (key,))

    def written(self, key: str, result: dict) -> None:
        with self.db:
            self.db.execute(
                "UPDATE outbox SET status='sent',result=? WHERE key=?", (encode(result), key)
            )

    def artifact(self, run_id: str, filename: str, content: str) -> Path:
        if Path(filename).name != filename:
            raise ValueError("Artifact filename must be a basename")
        path = self.run_dir(run_id) / filename
        with path.open("w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(path, 0o600)
        return path

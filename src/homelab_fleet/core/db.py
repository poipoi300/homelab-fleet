"""SQLite WAL state store with serialized writes, numbered migrations, and audit log."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

import aiosqlite
from pydantic import BaseModel, ConfigDict, JsonValue

SqlParams = Sequence[Any] | dict[str, Any]


class AuditEntry(BaseModel):
    """One recorded UI, API, CLI, or MCP invocation."""

    model_config = ConfigDict(extra="forbid")

    id: int
    ts: float
    actor: str
    channel: str
    tier: str
    action: str
    summary: str
    outcome: str


AuditListener = Callable[[AuditEntry], None]

MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE kv (
        namespace TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        updated_at REAL NOT NULL,
        PRIMARY KEY (namespace, key)
    );
    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        actor TEXT NOT NULL,
        channel TEXT NOT NULL,
        tier TEXT NOT NULL,
        action TEXT NOT NULL,
        summary TEXT NOT NULL,
        outcome TEXT NOT NULL
    );
    CREATE INDEX audit_log_ts ON audit_log (ts);
    CREATE TABLE enrollment_tokens (
        token_id TEXT PRIMARY KEY,
        node_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        consumed_at REAL,
        revoked_at REAL
    );
    CREATE TABLE approval_tokens (
        token_hash TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL,
        topology_hash TEXT NOT NULL,
        issued_by TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        consumed_at REAL
    );
    """,
)


class Database:
    """One aiosqlite connection in WAL mode with serialized writes."""

    def __init__(self, connection: aiosqlite.Connection, path: Path) -> None:
        self._connection = connection
        self.path = path
        self._writing = asyncio.Lock()
        self._audit_listeners: list[AuditListener] = []

    def on_audit(self, callback: AuditListener) -> None:
        self._audit_listeners.append(callback)

    @classmethod
    async def open(cls, path: Path) -> Database:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = await aiosqlite.connect(path)
        connection.row_factory = sqlite3.Row
        await connection.execute("PRAGMA journal_mode=WAL")
        await connection.execute("PRAGMA synchronous=NORMAL")
        await connection.execute("PRAGMA busy_timeout=5000")
        database = cls(connection, path)
        try:
            await database._migrate()
        except BaseException:
            await connection.close()
            raise
        return database

    async def _migrate(self) -> None:
        async with self._connection.execute("PRAGMA user_version") as cursor:
            row = await cursor.fetchone()
        version = int(row[0]) if row is not None else 0
        for index, script in enumerate(MIGRATIONS[version:], start=version + 1):
            try:
                await self._connection.executescript(f"BEGIN;\n{script}\nPRAGMA user_version = {index};\nCOMMIT;")
            except BaseException:
                await self._connection.rollback()
                raise

    async def close(self) -> None:
        await self._connection.close()

    async def execute(self, sql: str, params: SqlParams = ()) -> int:
        async with self._writing:
            cursor = await self._connection.execute(sql, params)
            await self._connection.commit()
            return cursor.lastrowid or 0

    async def execute_rowcount(self, sql: str, params: SqlParams = ()) -> int:
        async with self._writing:
            cursor = await self._connection.execute(sql, params)
            await self._connection.commit()
            return int(cursor.rowcount)

    async def execute_many(self, sql: str, rows: Iterable[SqlParams]) -> None:
        async with self._writing:
            await self._connection.executemany(sql, rows)
            await self._connection.commit()

    async def fetch_all(self, sql: str, params: SqlParams = ()) -> list[sqlite3.Row]:
        async with self._connection.execute(sql, params) as cursor:
            return list(await cursor.fetchall())

    async def fetch_one(self, sql: str, params: SqlParams = ()) -> sqlite3.Row | None:
        async with self._connection.execute(sql, params) as cursor:
            row: sqlite3.Row | None = await cursor.fetchone()
            return row

    async def kv_get(self, namespace: str, key: str) -> JsonValue | None:
        row = await self.fetch_one("SELECT value FROM kv WHERE namespace = ? AND key = ?", (namespace, key))
        return None if row is None else json.loads(row["value"])

    async def kv_put(self, namespace: str, key: str, value: JsonValue) -> None:
        await self.execute(
            "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (namespace, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (namespace, key, json.dumps(value), time.time()),
        )

    async def kv_delete(self, namespace: str, key: str) -> None:
        await self.execute("DELETE FROM kv WHERE namespace = ? AND key = ?", (namespace, key))

    async def kv_all(self, namespace: str) -> dict[str, JsonValue]:
        rows = await self.fetch_all("SELECT key, value FROM kv WHERE namespace = ?", (namespace,))
        return {str(row["key"]): json.loads(row["value"]) for row in rows}

    async def record_audit(
        self,
        *,
        actor: str,
        channel: str,
        tier: str,
        action: str,
        summary: str,
        outcome: str,
    ) -> AuditEntry:
        ts = time.time()
        entry_id = await self.execute(
            "INSERT INTO audit_log (ts, actor, channel, tier, action, summary, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ts, actor, channel, tier, action, summary, outcome),
        )
        entry = AuditEntry(
            id=entry_id,
            ts=ts,
            actor=actor,
            channel=channel,
            tier=tier,
            action=action,
            summary=summary,
            outcome=outcome,
        )
        for listener in tuple(self._audit_listeners):
            listener(entry)
        return entry

    async def list_audit(self, limit: int = 100) -> list[AuditEntry]:
        rows = await self.fetch_all(
            "SELECT id, ts, actor, channel, tier, action, summary, outcome FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [
            AuditEntry(
                id=int(row["id"]),
                ts=float(row["ts"]),
                actor=str(row["actor"]),
                channel=str(row["channel"]),
                tier=str(row["tier"]),
                action=str(row["action"]),
                summary=str(row["summary"]),
                outcome=str(row["outcome"]),
            )
            for row in rows
        ]

"""SQLite WAL state store with serialized writes, atomic CAS transactions, data_version polling, and audit log."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import sqlite3
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

import aiosqlite
from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

from homelab_fleet.domain.secrets import scrub_identifier, scrub_secrets_in_text
from homelab_fleet.domain.topology import Draft, TopologyGraph, drop_cname_target_ips

SqlParams = Sequence[Any] | dict[str, Any]

_log = logging.getLogger("homelab_fleet")


class TopologyConflictError(Exception):
    """Raised when an atomic topology commit detects a stale revision or concurrent draft edit."""


class ApprovalConsumedError(Exception):
    """Raised when an approval token was already consumed or mismatched inside an atomic commit."""


class EnrollmentError(Exception):
    """Raised when an enrollment token fails verification or atomic consumption."""

    def __init__(self, message: str, *, status: int = 403) -> None:
        safe = scrub_secrets_in_text(message)
        super().__init__(safe)
        self.message = safe
        self.status = status


class AuditEntry(BaseModel):
    """One recorded UI, API, CLI, enroll, or MCP invocation."""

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

SqlMigration = tuple[str, ...]
"""Single SQL statements run in order inside the migration transaction (`execute` runs one at a time)."""

KvMigration = Callable[[str, JsonValue], JsonValue | None]
"""Rewrite one stored `kv` value given its namespace; return None to leave the row unchanged."""


def _canonical(model: type[TopologyGraph] | type[Draft], value: JsonValue) -> JsonValue:
    """Store a rewritten row as the model writes it, so stored-row hashes match the loaded model's hash."""
    try:
        return model.model_validate(value).model_dump(mode="json")
    except ValidationError:
        return value


def _drop_stored_cname_target_ips(namespace: str, value: JsonValue) -> JsonValue | None:
    if namespace == "topology":
        graph, changed = drop_cname_target_ips(value)
        return _canonical(TopologyGraph, graph) if changed else None
    if namespace == "drafts" and isinstance(value, dict):
        graph, changed = drop_cname_target_ips(value.get("graph"))
        return _canonical(Draft, {**value, "graph": graph}) if changed else None
    return None


MIGRATIONS: tuple[SqlMigration | KvMigration, ...] = (
    (
        """
        CREATE TABLE IF NOT EXISTS kv (
            namespace TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY (namespace, key)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            actor TEXT NOT NULL,
            channel TEXT NOT NULL,
            tier TEXT NOT NULL,
            action TEXT NOT NULL,
            summary TEXT NOT NULL,
            outcome TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS audit_log_ts ON audit_log (ts)",
        """
        CREATE TABLE IF NOT EXISTS enrollment_tokens (
            token_id TEXT PRIMARY KEY,
            node_id TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            consumed_at REAL,
            revoked_at REAL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS approval_tokens (
            token_hash TEXT PRIMARY KEY,
            plan_id TEXT NOT NULL,
            topology_hash TEXT NOT NULL,
            issued_by TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            consumed_at REAL
        )
        """,
    ),
    _drop_stored_cname_target_ips,
)


def _canonical_graph_hash(graph_dict: object) -> str:
    canonical = json.dumps(graph_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def canonical_drafts_hash(drafts: dict[str, JsonValue]) -> str:
    """Compute a deterministic SHA-256 digest over all open staged drafts for profile/mixin preflight CAS."""
    canonical = json.dumps(drafts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Database:
    """SQLite WAL state store with isolated reader/writer connections and explicit BEGIN IMMEDIATE transactions."""

    def __init__(self, connection: aiosqlite.Connection, read_connection: aiosqlite.Connection, path: Path) -> None:
        self._connection = connection
        self._read_connection = read_connection
        self.path = path
        self._writing = asyncio.Lock()
        self._reading = asyncio.Lock()
        self._audit_listeners: list[AuditListener] = []

    def on_audit(self, callback: AuditListener) -> None:
        self._audit_listeners.append(callback)

    @classmethod
    async def open(cls, path: Path) -> Database:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        connection = await aiosqlite.connect(path, isolation_level=None)
        connection.row_factory = sqlite3.Row
        read_connection: aiosqlite.Connection | None = None
        try:
            await connection.execute("PRAGMA journal_mode=WAL")
            await connection.execute("PRAGMA synchronous=NORMAL")
            await connection.execute("PRAGMA busy_timeout=5000")
            read_connection = await aiosqlite.connect(path, isolation_level=None)
            read_connection.row_factory = sqlite3.Row
            await read_connection.execute("PRAGMA query_only=ON")
            await read_connection.execute("PRAGMA busy_timeout=5000")
            database = cls(connection, read_connection, path)
            await database._migrate()
            for db_file in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
                if db_file.exists():
                    db_file.chmod(0o600)
        except BaseException:
            if read_connection is not None:
                await read_connection.close()
            await connection.close()
            raise
        return database

    async def _user_version(self) -> int:
        async with self._connection.execute("PRAGMA user_version") as cursor:
            row = await cursor.fetchone()
        version = int(row[0]) if row is not None else 0
        if version < 0 or version > len(MIGRATIONS):
            raise RuntimeError(
                f"database schema user_version {version} is outside supported range 0..{len(MIGRATIONS)}"
            )
        return version

    async def _migrate(self) -> None:
        """Apply pending migrations in one write transaction that re-reads `user_version` under the lock.

        Re-reading inside `BEGIN IMMEDIATE` keeps concurrent opens from re-running steps or moving
        `user_version` backwards.
        """
        if await self._user_version() == len(MIGRATIONS):
            return
        await self._connection.execute("BEGIN IMMEDIATE")
        rewritten: list[str] = []
        try:
            version = await self._user_version()
            if version == len(MIGRATIONS):
                # Another process migrated while this one waited for the lock: write nothing.
                await self._connection.execute("ROLLBACK")
                return
            for step in MIGRATIONS[version:]:
                if isinstance(step, tuple):
                    for statement in step:
                        await self._connection.execute(statement)
                else:
                    rewritten.extend(await self._rewrite_kv(step))
            await self._connection.execute(f"PRAGMA user_version = {len(MIGRATIONS)}")
            await self._connection.execute("COMMIT")
        except BaseException:
            if self._connection.in_transaction:
                await self._connection.execute("ROLLBACK")
            raise
        for label in rewritten:
            _log.warning("schema migration rewrote stored %s", label)

    async def _rewrite_kv(self, migration: KvMigration) -> list[str]:
        """Apply `migration` to every stored `kv` value inside the open transaction; return the rewritten rows."""
        async with self._connection.execute("SELECT namespace, key, value FROM kv ORDER BY namespace, key") as cursor:
            rows = await cursor.fetchall()
        now = time.time()
        rewritten: list[str] = []
        for stored in rows:
            migrated = migration(str(stored["namespace"]), json.loads(stored["value"]))
            if migrated is None:
                continue
            await self._connection.execute(
                "UPDATE kv SET value = ?, updated_at = ? WHERE namespace = ? AND key = ?",
                (json.dumps(migrated), now, stored["namespace"], stored["key"]),
            )
            rewritten.append(f"{stored['namespace']}/{scrub_identifier(str(stored['key']))}")
        return rewritten

    async def close(self) -> None:
        try:
            await self._read_connection.close()
        finally:
            await self._connection.close()

    async def data_version(self) -> int:
        """Return SQLite `PRAGMA data_version`, which increments whenever another process commits."""
        async with self._writing, self._connection.execute("PRAGMA data_version") as cursor:
            row = await cursor.fetchone()
        return int(row[0]) if row is not None else 0

    async def execute(self, sql: str, params: SqlParams = ()) -> int:
        async with self._writing:
            cursor = await self._connection.execute(sql, params)
            return cursor.lastrowid or 0

    async def execute_rowcount(self, sql: str, params: SqlParams = ()) -> int:
        async with self._writing:
            cursor = await self._connection.execute(sql, params)
            return int(cursor.rowcount)

    async def execute_many(self, sql: str, rows: Iterable[SqlParams]) -> None:
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                await self._connection.executemany(sql, rows)
                await self._connection.execute("COMMIT")
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def fetch_all(self, sql: str, params: SqlParams = ()) -> list[sqlite3.Row]:
        async with self._reading, self._read_connection.execute(sql, params) as cursor:
            return list(await cursor.fetchall())

    async def fetch_one(self, sql: str, params: SqlParams = ()) -> sqlite3.Row | None:
        async with self._reading, self._read_connection.execute(sql, params) as cursor:
            row: sqlite3.Row | None = await cursor.fetchone()
            return row

    async def read_planning_snapshot(
        self,
    ) -> tuple[
        JsonValue | None,
        dict[str, JsonValue],
        dict[str, JsonValue],
        dict[str, JsonValue],
        int,
    ]:
        """Atomically read committed topology, drafts, profiles, mixins, and profile version in one WAL snapshot."""
        async with self._reading:
            await self._read_connection.execute("BEGIN")
            try:
                async with self._read_connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as cursor:
                    topo_row = await cursor.fetchone()
                committed: JsonValue | None = None if topo_row is None else json.loads(topo_row["value"])

                async with self._read_connection.execute(
                    "SELECT key, value FROM kv WHERE namespace = 'drafts'"
                ) as cursor:
                    draft_rows = await cursor.fetchall()
                drafts = {str(row["key"]): json.loads(row["value"]) for row in draft_rows}

                async with self._read_connection.execute(
                    "SELECT key, value FROM kv WHERE namespace = 'profiles'"
                ) as cursor:
                    prof_rows = await cursor.fetchall()
                profiles = {str(row["key"]): json.loads(row["value"]) for row in prof_rows}

                async with self._read_connection.execute(
                    "SELECT key, value FROM kv WHERE namespace = 'mixins'"
                ) as cursor:
                    mixin_rows = await cursor.fetchall()
                mixins = {str(row["key"]): json.loads(row["value"]) for row in mixin_rows}

                async with self._read_connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'profiles_meta' AND key = 'version'"
                ) as cursor:
                    ver_row = await cursor.fetchone()
                raw_ver = None if ver_row is None else json.loads(ver_row["value"])
                prof_ver = int(raw_ver) if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) else 0

                await self._read_connection.execute("COMMIT")
                return committed, drafts, profiles, mixins, prof_ver
            except BaseException:
                await self._read_connection.execute("ROLLBACK")
                raise

    async def kv_get(self, namespace: str, key: str) -> JsonValue | None:
        row = await self.fetch_one("SELECT value FROM kv WHERE namespace = ? AND key = ?", (namespace, key))
        return None if row is None else json.loads(row["value"])

    async def kv_put(self, namespace: str, key: str, value: JsonValue) -> None:
        await self.execute(
            "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (namespace, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (namespace, key, json.dumps(value), time.time()),
        )

    async def kv_insert_only(self, namespace: str, key: str, value: JsonValue) -> bool:
        """Atomically insert a new kv row, returning False without overwriting if the key already exists."""
        async with self._writing:
            try:
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?)",
                    (namespace, key, json.dumps(value), time.time()),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    async def update_draft_if_exists(self, draft_id: str, value: JsonValue) -> bool:
        """Update an existing draft row atomically without resurrecting a committed/deleted draft."""
        updated = await self.execute_rowcount(
            "UPDATE kv SET value = ?, updated_at = ? WHERE namespace = 'drafts' AND key = ?",
            (json.dumps(value), time.time(), draft_id),
        )
        return updated == 1

    async def mutate_draft_atomic(
        self,
        draft_id: str,
        mutate: Callable[[JsonValue], JsonValue],
        *,
        expected_draft_hash: str | None = None,
        now: float,
    ) -> JsonValue:
        """Atomically read, validate/mutate, and persist a staged draft inside BEGIN IMMEDIATE."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'drafts' AND key = ?",
                    (draft_id,),
                ) as cursor:
                    row = await cursor.fetchone()
                if row is None:
                    raise TopologyConflictError(f"draft {draft_id!r} was not found or was committed concurrently")
                stored: JsonValue = json.loads(row["value"])
                if expected_draft_hash is not None and isinstance(stored, dict):
                    stored_hash = _canonical_graph_hash(stored.get("graph", {}))
                    if stored_hash != expected_draft_hash:
                        raise TopologyConflictError(
                            f"draft {draft_id!r} changed concurrently "
                            f"(expected {expected_draft_hash}, got {stored_hash})"
                        )
                updated = mutate(stored)
                await self._connection.execute(
                    "UPDATE kv SET value = ?, updated_at = ? WHERE namespace = 'drafts' AND key = ?",
                    (json.dumps(updated), now, draft_id),
                )
                await self._connection.execute("COMMIT")
                return updated
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def kv_delete(self, namespace: str, key: str) -> None:
        await self.execute("DELETE FROM kv WHERE namespace = ? AND key = ?", (namespace, key))

    async def kv_all(self, namespace: str) -> dict[str, JsonValue]:
        rows = await self.fetch_all("SELECT key, value FROM kv WHERE namespace = ?", (namespace,))
        return {str(row["key"]): json.loads(row["value"]) for row in rows}

    async def profile_version(self) -> int:
        """Return the monotonic profile/mixin mutation counter."""
        raw = await self.kv_get("profiles_meta", "version")
        return int(raw) if isinstance(raw, int) else 0

    async def put_profile_or_mixin_atomic(
        self,
        namespace: str,
        key: str,
        value: JsonValue,
        *,
        expected_topology_revision: int | None = None,
        expected_profile_version: int | None = None,
        expected_drafts_hash: str | None = None,
        now: float,
    ) -> int:
        """Atomically verify topology/profile/drafts CAS, persist a profile/mixin entry, and bump version."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                if expected_topology_revision is not None:
                    async with self._connection.execute(
                        "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                    ) as topo_cursor:
                        topo_row = await topo_cursor.fetchone()
                    stored_rev = int(json.loads(topo_row["value"]).get("revision", 0)) if topo_row is not None else 0
                    if stored_rev != expected_topology_revision:
                        raise TopologyConflictError(
                            f"committed topology changed concurrently during profile/mixin preflight "
                            f"(expected revision {expected_topology_revision}, found {stored_rev}); retry"
                        )
                if expected_drafts_hash is not None:
                    async with self._connection.execute(
                        "SELECT key, value FROM kv WHERE namespace = 'drafts'"
                    ) as draft_cursor:
                        draft_rows = await draft_cursor.fetchall()
                    stored_drafts: dict[str, JsonValue] = {str(r["key"]): json.loads(r["value"]) for r in draft_rows}
                    actual_drafts_hash = canonical_drafts_hash(stored_drafts)
                    if actual_drafts_hash != expected_drafts_hash:
                        raise TopologyConflictError(
                            "staged drafts changed concurrently during profile/mixin preflight; retry"
                        )
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'profiles_meta' AND key = 'version'"
                ) as cursor:
                    row = await cursor.fetchone()
                stored_ver = int(json.loads(row["value"])) if row is not None else 0
                if expected_profile_version is not None and stored_ver != expected_profile_version:
                    raise TopologyConflictError(
                        f"profiles/mixins changed concurrently during preflight "
                        f"(expected version {expected_profile_version}, found {stored_ver}); retry"
                    )
                next_ver = stored_ver + 1
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT (namespace, key) DO UPDATE SET "
                    "value = excluded.value, updated_at = excluded.updated_at",
                    (namespace, key, json.dumps(value), now),
                )
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('profiles_meta', 'version', ?, ?) "
                    "ON CONFLICT (namespace, key) DO UPDATE SET "
                    "value = excluded.value, updated_at = excluded.updated_at",
                    (json.dumps(next_ver), now),
                )
                await self._connection.execute("COMMIT")
                return next_ver
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def consume_approval_atomic(
        self,
        *,
        approval_token_hash: str,
        approval_plan_id: str,
        approval_topology_hash: str,
        forbid_actor_norm: str | None = None,
        now: float,
    ) -> None:
        """Atomically burn a single-use approval token inside BEGIN IMMEDIATE before live driver execution."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                where_clauses = [
                    "token_hash = ?",
                    "consumed_at IS NULL",
                    "expires_at >= ?",
                    "plan_id = ?",
                    "topology_hash = ?",
                ]
                params: list[Any] = [now, approval_token_hash, now, approval_plan_id, approval_topology_hash]
                if forbid_actor_norm is not None:
                    where_clauses.append("lower(trim(issued_by)) != ?")
                    params.append(forbid_actor_norm)
                cursor = await self._connection.execute(
                    f"UPDATE approval_tokens SET consumed_at = ? WHERE {' AND '.join(where_clauses)}",
                    params,
                )
                if int(cursor.rowcount) != 1:
                    raise ApprovalConsumedError(
                        "approval token is expired, consumed, same-actor, or does not match plan"
                    )
                await self._connection.execute("COMMIT")
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def commit_topology_atomic(
        self,
        *,
        expected_revision: int,
        next_graph_json: str,
        draft_id: str | None,
        expected_draft_hash: str | None = None,
        expected_profile_version: int | None = None,
        approval_token_hash: str | None = None,
        approval_plan_id: str | None = None,
        approval_topology_hash: str | None = None,
        forbid_actor_norm: str | None = None,
        now: float,
    ) -> int:
        """Atomically verify revision + stored draft hash + profile version, burn approval, commit, delete draft."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as cursor:
                    row = await cursor.fetchone()
                stored_rev = int(json.loads(row["value"]).get("revision", 0)) if row is not None else 0
                if stored_rev != expected_revision:
                    raise TopologyConflictError(
                        f"committed topology is at revision {stored_rev}, expected {expected_revision}"
                    )
                if expected_profile_version is not None:
                    async with self._connection.execute(
                        "SELECT value FROM kv WHERE namespace = 'profiles_meta' AND key = 'version'"
                    ) as prof_cursor:
                        prof_row = await prof_cursor.fetchone()
                    stored_prof_ver = int(json.loads(prof_row["value"])) if prof_row is not None else 0
                    if stored_prof_ver != expected_profile_version:
                        raise TopologyConflictError(
                            f"profiles/mixins changed concurrently after planning "
                            f"(expected version {expected_profile_version}, found {stored_prof_ver}); re-run fleet plan"
                        )
                if draft_id is not None and expected_draft_hash is not None:
                    async with self._connection.execute(
                        "SELECT value FROM kv WHERE namespace = 'drafts' AND key = ?",
                        (draft_id,),
                    ) as draft_cursor:
                        draft_row = await draft_cursor.fetchone()
                    if draft_row is None:
                        raise TopologyConflictError(f"draft {draft_id!r} was removed or already committed")
                    stored_draft = json.loads(draft_row["value"])
                    stored_hash = _canonical_graph_hash(stored_draft.get("graph", {}))
                    if stored_hash != expected_draft_hash:
                        raise TopologyConflictError(
                            f"draft {draft_id!r} changed concurrently after planning "
                            f"(expected hash {expected_draft_hash}, found {stored_hash})"
                        )
                if approval_token_hash is not None:
                    where_clauses = [
                        "token_hash = ?",
                        "consumed_at IS NULL",
                        "expires_at >= ?",
                    ]
                    params: list[Any] = [now, approval_token_hash, now]
                    if approval_plan_id is not None and approval_topology_hash is not None:
                        where_clauses.extend(["plan_id = ?", "topology_hash = ?"])
                        params.extend([approval_plan_id, approval_topology_hash])
                    if forbid_actor_norm is not None:
                        where_clauses.append("lower(trim(issued_by)) != ?")
                        params.append(forbid_actor_norm)
                    update_cursor = await self._connection.execute(
                        f"UPDATE approval_tokens SET consumed_at = ? WHERE {' AND '.join(where_clauses)}",
                        params,
                    )
                    if int(update_cursor.rowcount) != 1:
                        raise ApprovalConsumedError(
                            "approval token is expired, consumed, same-actor, or does not match plan"
                        )
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('topology', 'committed', ?, ?) "
                    "ON CONFLICT (namespace, key) DO UPDATE SET "
                    "value = excluded.value, updated_at = excluded.updated_at",
                    (next_graph_json, now),
                )
                # Revoke active enrollment tokens for deleted, decommissioned, or kind-changed nodes.
                prev_nodes = json.loads(row["value"]).get("nodes", []) if row is not None else []
                next_nodes = json.loads(next_graph_json).get("nodes", [])
                prev_kinds = {
                    str(n["id"]): str((n.get("config") or {}).get("kind", ""))
                    for n in prev_nodes
                    if isinstance(n, dict) and isinstance(n.get("id"), str)
                }
                next_lifecycles = {
                    str(n["id"]): str(n.get("lifecycle", ""))
                    for n in next_nodes
                    if isinstance(n, dict) and isinstance(n.get("id"), str)
                }
                next_kinds = {
                    str(n["id"]): str((n.get("config") or {}).get("kind", ""))
                    for n in next_nodes
                    if isinstance(n, dict) and isinstance(n.get("id"), str)
                }
                deleted_node_ids = set(prev_kinds) - set(next_lifecycles)
                kind_changed_node_ids = {
                    nid for nid, old_kind in prev_kinds.items() if nid in next_kinds and next_kinds[nid] != old_kind
                }
                revoke_node_ids = (
                    deleted_node_ids
                    | kind_changed_node_ids
                    | {nid for nid, lifecycle in next_lifecycles.items() if lifecycle == "decommissioned"}
                )
                clear_enrolled_ids = deleted_node_ids | kind_changed_node_ids
                for revoke_id in sorted(revoke_node_ids):
                    await self._connection.execute(
                        "UPDATE enrollment_tokens SET revoked_at = ? "
                        "WHERE node_id = ? AND consumed_at IS NULL AND revoked_at IS NULL",
                        (now, revoke_id),
                    )
                for clear_id in sorted(clear_enrolled_ids):
                    await self._connection.execute(
                        "DELETE FROM kv WHERE namespace = 'enrolled_nodes' AND key = ?",
                        (clear_id,),
                    )
                if draft_id is not None:
                    await self._connection.execute(
                        "DELETE FROM kv WHERE namespace = 'drafts' AND key = ?",
                        (draft_id,),
                    )
                await self._connection.execute("COMMIT")
                return expected_revision + 1
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def reset_topology_atomic(self, *, build_graph_json: Callable[[int], str], now: float) -> int:
        """Atomically reset committed topology at the next revision, clear drafts, and revoke active tokens."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as cursor:
                    row = await cursor.fetchone()
                stored_rev = int(json.loads(row["value"]).get("revision", 0)) if row is not None else 0
                next_rev = stored_rev + 1
                next_graph_json = build_graph_json(next_rev)
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('topology', 'committed', ?, ?) "
                    "ON CONFLICT (namespace, key) DO UPDATE SET "
                    "value = excluded.value, updated_at = excluded.updated_at",
                    (next_graph_json, now),
                )
                await self._connection.execute("DELETE FROM kv WHERE namespace = 'drafts'")
                await self._connection.execute("DELETE FROM kv WHERE namespace = 'enrolled_nodes'")
                await self._connection.execute(
                    "UPDATE enrollment_tokens SET revoked_at = ? WHERE consumed_at IS NULL AND revoked_at IS NULL",
                    (now,),
                )
                await self._connection.execute("COMMIT")
                return next_rev
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def insert_enrollment_token_atomic(
        self,
        *,
        token_id: str,
        node_id: str,
        token_hash: str,
        created_at: float,
        expires_at: float,
        forbid_live_or_enrolled: bool = False,
        expected_node_kind: str | None = None,
        expected_topology_revision: int | None = None,
        expected_profile_version: int | None = None,
    ) -> None:
        """Atomically verify node existence/lifecycle/kind/CAS state and persist a single-use enrollment token."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as topo_cursor:
                    topo_row = await topo_cursor.fetchone()
                if topo_row is not None:
                    committed_doc = json.loads(topo_row["value"])
                    stored_rev = int(committed_doc.get("revision", 0)) if isinstance(committed_doc, dict) else 0
                    if expected_topology_revision is not None and stored_rev != expected_topology_revision:
                        raise EnrollmentError(
                            f"committed topology changed concurrently during USB bundle mint "
                            f"(expected revision {expected_topology_revision}, found {stored_rev}); retry",
                            status=409,
                        )
                    committed_nodes = committed_doc.get("nodes", []) if isinstance(committed_doc, dict) else []
                    target_node = next(
                        (n for n in committed_nodes if isinstance(n, dict) and n.get("id") == node_id),
                        None,
                    )
                    if target_node is None:
                        raise EnrollmentError(f"unknown node {scrub_identifier(node_id)}", status=404)
                    if expected_node_kind is not None:
                        actual_kind = (target_node.get("config") or {}).get("kind")
                        if actual_kind != expected_node_kind:
                            raise EnrollmentError(
                                f"node {node_id!r} kind changed concurrently from {expected_node_kind!r} "
                                f"to {actual_kind!r}; rebuild USB bundle",
                                status=409,
                            )
                    lifecycle = target_node.get("lifecycle")
                    if lifecycle == "decommissioned":
                        raise EnrollmentError(
                            f"cannot mint USB enrollment bundle for decommissioned node {node_id!r}",
                            status=409,
                        )
                    if forbid_live_or_enrolled and lifecycle == "live":
                        raise EnrollmentError(
                            f"cannot mint USB enrollment bundle for live node {node_id!r} over MCP; "
                            "use interactive UI/CLI or target a planned node",
                            status=403,
                        )
                if expected_profile_version is not None:
                    async with self._connection.execute(
                        "SELECT value FROM kv WHERE namespace = 'profiles_meta' AND key = 'version'"
                    ) as prof_cursor:
                        prof_row = await prof_cursor.fetchone()
                    stored_prof_ver = int(json.loads(prof_row["value"])) if prof_row is not None else 0
                    if stored_prof_ver != expected_profile_version:
                        raise EnrollmentError(
                            f"profiles/mixins changed concurrently during USB bundle mint "
                            f"(expected version {expected_profile_version}, found {stored_prof_ver}); retry",
                            status=409,
                        )
                if forbid_live_or_enrolled:
                    async with self._connection.execute(
                        "SELECT 1 FROM kv WHERE namespace = 'enrolled_nodes' AND key = ?",
                        (node_id,),
                    ) as enr_cursor:
                        if await enr_cursor.fetchone() is not None:
                            raise EnrollmentError(
                                f"cannot mint USB enrollment bundle for already-enrolled node {node_id!r} over MCP; "
                                "use interactive UI/CLI for re-provisioning",
                                status=403,
                            )
                # Supersede any prior active unconsumed enrollment tokens for this node so only one remains live.
                await self._connection.execute(
                    "UPDATE enrollment_tokens SET revoked_at = ? "
                    "WHERE node_id = ? AND consumed_at IS NULL AND revoked_at IS NULL",
                    (created_at, node_id),
                )
                await self._connection.execute(
                    "INSERT INTO enrollment_tokens (token_id, node_id, token_hash, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (token_id, node_id, token_hash, created_at, expires_at),
                )
                await self._connection.execute("COMMIT")
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def reset_node_enrollment_atomic(self, *, node_id: str, now: float) -> tuple[int, bool]:
        """Atomically revoke active enrollment tokens and clear any bound enrollment identity for `node_id`."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as topo_cursor:
                    topo_row = await topo_cursor.fetchone()
                if topo_row is not None:
                    committed_doc = json.loads(topo_row["value"])
                    committed_nodes = committed_doc.get("nodes", []) if isinstance(committed_doc, dict) else []
                    if not any(isinstance(n, dict) and n.get("id") == node_id for n in committed_nodes):
                        raise EnrollmentError(f"unknown node {scrub_identifier(node_id)}", status=404)
                rev_cursor = await self._connection.execute(
                    "UPDATE enrollment_tokens SET revoked_at = ? "
                    "WHERE node_id = ? AND consumed_at IS NULL AND revoked_at IS NULL",
                    (now, node_id),
                )
                del_cursor = await self._connection.execute(
                    "DELETE FROM kv WHERE namespace = 'enrolled_nodes' AND key = ?",
                    (node_id,),
                )
                await self._connection.execute("COMMIT")
                return int(rev_cursor.rowcount), int(del_cursor.rowcount) > 0
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

    async def verify_enrollment_token(self, *, token_hash: str, node_id: str, now: float) -> str:
        """Non-destructively validate an enrollment token before resolving profile state."""
        row = await self.fetch_one(
            "SELECT token_id, node_id, expires_at, consumed_at, revoked_at FROM enrollment_tokens WHERE token_hash = ?",
            (token_hash,),
        )
        if row is None:
            raise EnrollmentError("invalid enrollment token", status=403)
        if str(row["node_id"]) != node_id:
            raise EnrollmentError("enrollment token is bound to a different node", status=403)
        if row["revoked_at"] is not None:
            raise EnrollmentError("enrollment token has been revoked", status=403)
        if row["consumed_at"] is not None:
            raise EnrollmentError("enrollment token has already been used", status=403)
        if float(row["expires_at"]) < now:
            raise EnrollmentError("enrollment token has expired", status=403)
        return str(row["token_id"])

    async def consume_enrollment_atomic(
        self,
        *,
        token_hash: str,
        node_id: str,
        now: float,
        wireguard_public_key: str | None,
    ) -> tuple[str, bool]:
        """Atomically validate and burn a single-use enrollment token and persist any WireGuard public key."""
        async with self._writing:
            await self._connection.execute("BEGIN IMMEDIATE")
            try:
                async with self._connection.execute(
                    "SELECT token_id, node_id, expires_at, consumed_at, revoked_at "
                    "FROM enrollment_tokens WHERE token_hash = ?",
                    (token_hash,),
                ) as cursor:
                    row = await cursor.fetchone()
                if row is None:
                    raise EnrollmentError("invalid enrollment token", status=403)
                if str(row["node_id"]) != node_id:
                    raise EnrollmentError("enrollment token is bound to a different node", status=403)
                if row["revoked_at"] is not None:
                    raise EnrollmentError("enrollment token has been revoked", status=403)
                if row["consumed_at"] is not None:
                    raise EnrollmentError("enrollment token has already been used", status=403)
                if float(row["expires_at"]) < now:
                    raise EnrollmentError("enrollment token has expired", status=403)
                async with self._connection.execute(
                    "SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'"
                ) as topo_cursor:
                    topo_row = await topo_cursor.fetchone()
                if topo_row is not None:
                    committed_doc = json.loads(topo_row["value"])
                    committed_nodes = committed_doc.get("nodes", []) if isinstance(committed_doc, dict) else []
                    target_node = next(
                        (n for n in committed_nodes if isinstance(n, dict) and n.get("id") == node_id),
                        None,
                    )
                    if target_node is None:
                        raise EnrollmentError(f"cannot enroll unknown or deleted node {node_id!r}", status=404)
                    if target_node.get("lifecycle") == "decommissioned":
                        raise EnrollmentError(
                            f"cannot redeem enrollment token for decommissioned node {node_id!r}",
                            status=409,
                        )
                token_id = str(row["token_id"])
                stored_wg = False
                existing_node_wg: str | None = None
                incoming_wg_bytes: bytes | None = None
                canonical_wg: str | None = None
                if wireguard_public_key is not None:
                    try:
                        decoded = base64.b64decode(wireguard_public_key, validate=True)
                    except (binascii.Error, ValueError) as error:
                        raise EnrollmentError("invalid WireGuard public key encoding", status=422) from error
                    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != wireguard_public_key:
                        raise EnrollmentError("wireguard_public_key must be canonical 32-byte base64", status=422)
                    incoming_wg_bytes = decoded
                    canonical_wg = wireguard_public_key
                async with self._connection.execute(
                    "SELECT key, value FROM kv WHERE namespace = 'enrolled_nodes'"
                ) as existing_wg_cursor:
                    enrolled_rows = await existing_wg_cursor.fetchall()
                for enrolled_row in enrolled_rows:
                    existing_doc = json.loads(enrolled_row["value"])
                    existing_key = existing_doc.get("wireguard_public_key") if isinstance(existing_doc, dict) else None
                    enrolled_node_id = str(enrolled_row["key"])
                    if enrolled_node_id == node_id and isinstance(existing_key, str):
                        existing_node_wg = existing_key
                    if incoming_wg_bytes is None or not isinstance(existing_key, str):
                        continue
                    try:
                        existing_bytes = base64.b64decode(existing_key, validate=True)
                    except (binascii.Error, ValueError):
                        existing_bytes = existing_key.encode("utf-8")
                    if enrolled_node_id == node_id and existing_bytes != incoming_wg_bytes:
                        raise EnrollmentError(
                            f"node {node_id!r} already has a bound WireGuard identity and cannot be "
                            "silently re-bound by enrollment",
                            status=409,
                        )
                    if enrolled_node_id != node_id and existing_bytes == incoming_wg_bytes:
                        raise EnrollmentError(
                            f"WireGuard public key is already bound to node {enrolled_node_id!r}",
                            status=409,
                        )
                update_cursor = await self._connection.execute(
                    "UPDATE enrollment_tokens SET consumed_at = ? "
                    "WHERE token_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL",
                    (now, token_hash),
                )
                if int(update_cursor.rowcount) != 1:
                    raise EnrollmentError("enrollment token has already been consumed", status=403)
                final_wg_key = canonical_wg if canonical_wg is not None else existing_node_wg
                record = json.dumps(
                    {
                        "node_id": node_id,
                        "token_id": token_id,
                        "wireguard_public_key": final_wg_key,
                        "enrolled_at": now,
                    }
                )
                await self._connection.execute(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('enrolled_nodes', ?, ?, ?) "
                    "ON CONFLICT (namespace, key) DO UPDATE SET value = excluded.value, "
                    "updated_at = excluded.updated_at",
                    (node_id, record, now),
                )
                stored_wg = canonical_wg is not None
                await self._connection.execute("COMMIT")
                return token_id, stored_wg
            except BaseException:
                await self._connection.execute("ROLLBACK")
                raise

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

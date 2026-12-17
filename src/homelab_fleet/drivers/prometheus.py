"""Fleet-managed Prometheus driver: `/-/ready` health, scrape-target health, and config deploy with rollback."""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from pydantic import JsonValue

from homelab_fleet.domain import topology
from homelab_fleet.domain.monitoring import (
    CONTROL_PLANE_CREDENTIALS_RELPATH,
    PROMETHEUS_COMPOSE_FILENAME,
    PROMETHEUS_CONFIG_FILENAME,
    PROMETHEUS_CONTAINER_CONFIG_DIR,
    render_prometheus_compose,
    render_prometheus_config,
)
from homelab_fleet.domain.planner import PlanStep, PreflightDiagnostic
from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.secrets import scrub_secrets_in_text
from homelab_fleet.domain.topology import FleetNode, NodeKind, PrometheusServerConfig, TopologyGraph
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    CommandRunner,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    StepOutcome,
    host_identity_matches,
    is_verified_local_host,
)
from homelab_fleet.drivers.secret_resolver import SecretResolutionError

_BACKUP_SUFFIX = ".fleet-rollback"
_MAX_TARGETS = 256


def _fmt_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _parse_bind_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(host.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _resolve_probe_target(node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> tuple[str | None, str | None]:
    """Resolve `(base_url, unprobeable_detail)` once so URL selection and `observe` detail cannot drift."""
    cfg = node.config
    assert isinstance(cfg, PrometheusServerConfig)
    is_local = is_verified_local_host(cfg.host_node_id, graph, ctx)
    bind_ip = _parse_bind_ip(cfg.bind_host)
    if bind_ip.is_loopback:
        if is_local:
            return f"http://{_fmt_host(cfg.bind_host)}:{cfg.port}", None
        if ctx.local_host_node_id is None or cfg.host_node_id != ctx.local_host_node_id:
            return None, f"Prometheus binds loopback on remote host {cfg.host_node_id!r}; not probeable"
        return (
            None,
            (
                f"Prometheus binds loopback on {cfg.host_node_id!r}, "
                f"but observed host {ctx.observed_hostname!r} does not match; not probeable"
            ),
        )
    if bind_ip.is_unspecified:
        if is_local:
            return f"http://127.0.0.1:{cfg.port}", None
        host = graph.node_map().get(cfg.host_node_id)
        host_ip = management_ip_of(host) if host is not None else None
        if host_ip:
            target_ip = _parse_bind_ip(host_ip)
            if not target_ip.is_loopback and not target_ip.is_unspecified:
                return f"http://{_fmt_host(host_ip)}:{cfg.port}", None
        return None, f"Prometheus host {cfg.host_node_id!r} has no reachable management IP; not probeable"
    return f"http://{_fmt_host(cfg.bind_host)}:{cfg.port}", None


def prometheus_probe_url(node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> str | None:
    """Return the reachable Prometheus base URL, or None for an unverified loopback or unreachable wildcard bind."""
    return _resolve_probe_target(node, graph, ctx)[0]


def _clean_text(value: object, *, limit: int) -> str:
    return scrub_secrets_in_text(str(value))[:limit] if value is not None else ""


def parse_active_targets(doc: object) -> list[dict[str, JsonValue]]:
    """Reduce a `/api/v1/targets` response to scrubbed `{job, instance, health, last_scrape, ...}` records."""
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), dict):
        return []
    active = doc["data"].get("activeTargets")
    if not isinstance(active, list):
        return []
    targets: list[dict[str, JsonValue]] = []
    for item in active[:_MAX_TARGETS]:
        if not isinstance(item, dict):
            continue
        labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
        assert isinstance(labels, dict)
        health = item.get("health")
        duration = item.get("lastScrapeDuration")
        targets.append(
            {
                "job": _clean_text(labels.get("job") or item.get("scrapePool"), limit=64),
                "instance": _clean_text(labels.get("instance"), limit=128),
                "fleet_node_id": _clean_text(labels.get("fleet_node_id"), limit=63),
                "health": health if health in {"up", "down"} else "unknown",
                "last_scrape": _clean_text(item.get("lastScrape"), limit=40),
                "last_scrape_duration_s": float(duration) if isinstance(duration, int | float) else None,
                "last_error": _clean_text(item.get("lastError"), limit=240),
            }
        )
    targets.sort(key=lambda entry: (str(entry["job"]), str(entry["instance"])))
    return targets


class _ManagedFiles:
    """Atomic writer for the Prometheus config directory with on-disk rollback copies (never in snapshots)."""

    def __init__(self, config_dir: str) -> None:
        self.root = Path(config_dir)
        self.config = self.root / PROMETHEUS_CONFIG_FILENAME
        self.compose = self.root / PROMETHEUS_COMPOSE_FILENAME
        self.credentials = self.root / CONTROL_PLANE_CREDENTIALS_RELPATH

    def all(self) -> tuple[Path, ...]:
        return (self.config, self.compose, self.credentials)

    @staticmethod
    def _backup_of(path: Path) -> Path:
        return path.with_name(path.name + _BACKUP_SUFFIX)

    @staticmethod
    def _write_bytes(path: Path, data: bytes, mode: int, owner: tuple[int, int] | None = None) -> None:
        """Atomically replace `path`; mode and owner go on the open descriptor, so no symlink is ever followed."""
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                if sys.platform != "win32":
                    os.fchmod(fd, mode)
                    if owner is not None:
                        os.fchown(fd, *owner)
                os.fsync(fd)
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)

    def backup(self) -> None:
        """Copy every existing managed file aside so rollback restores the exact previous bytes."""
        as_root = sys.platform != "win32" and os.geteuid() == 0
        for path in self.all():
            backup = self._backup_of(path)
            backup.unlink(missing_ok=True)
            if path.is_file():
                status = path.stat()
                # Rollback renames the backup into place, so it must stay readable by the container's UID.
                owner = (status.st_uid, status.st_gid) if as_root else None
                self._write_bytes(backup, path.read_bytes(), status.st_mode & 0o777, owner)

    def restore(self, *, restored: set[Path] | None = None) -> None:
        """Restore backed-up files; files that did not exist before the apply are removed.

        When `restored` is supplied, paths already in it are skipped and each completed path is added so a retry
        after a mid-loop error never unlinks a file whose backup was already moved back into place.
        """
        for path in self.all():
            if restored is not None and path in restored:
                continue
            backup = self._backup_of(path)
            if backup.is_file():
                backup.replace(path)
            else:
                path.unlink(missing_ok=True)
            if restored is not None:
                restored.add(path)

    def discard_backups(self) -> None:
        """Delete the rollback copies, including the credentials copy, once no rollback can need them."""
        for path in self.all():
            self._backup_of(path).unlink(missing_ok=True)

    def remove(self) -> None:
        """Delete the managed files, their rollback copies, and the directories they leave empty."""
        for path in self.all():
            path.unlink(missing_ok=True)
        self.discard_backups()
        self.remove_empty_dirs()

    def remove_empty_dirs(self) -> None:
        """Remove the secrets directory and the config directory when nothing else is left in them."""
        for directory in (self.credentials.parent, self.root):
            with contextlib.suppress(OSError):
                directory.rmdir()

    def write(
        self,
        *,
        config_text: str,
        compose_text: str,
        credentials: str | None,
        owner: tuple[int, int] | None,
    ) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self._write_bytes(self.config, config_text.encode("utf-8"), 0o644)
        self._write_bytes(self.compose, compose_text.encode("utf-8"), 0o644)
        if credentials is None:
            self.credentials.unlink(missing_ok=True)
            return
        secrets_dir = self.credentials.parent
        secrets_dir.mkdir(mode=0o700, exist_ok=True)
        # Trusts config_dir's owner: chmod follows symlinks, so only the control plane's user may write there.
        secrets_dir.chmod(0o700)
        if owner is not None and sys.platform != "win32":
            os.chown(secrets_dir, *owner, follow_symlinks=False)
        self._write_bytes(self.credentials, credentials.encode("utf-8"), 0o600, owner)

    def config_sha256(self) -> str | None:
        return hashlib.sha256(self.config.read_bytes()).hexdigest() if self.config.is_file() else None


def _managed_files(cfg: PrometheusServerConfig) -> _ManagedFiles:
    """Return the config directory's managed files, refusing paths that resolve outside the managed root."""
    root = Path(topology.PROMETHEUS_CONFIG_ROOT).resolve()
    files = _ManagedFiles(cfg.config_dir)
    config_dir = files.root.resolve()
    if (
        config_dir == root
        or not config_dir.is_relative_to(root)
        or not files.credentials.parent.resolve().is_relative_to(config_dir)
        or any(path.is_symlink() for path in files.all())
    ):
        raise DriverError(f"refusing Prometheus config_dir {cfg.config_dir}: it resolves outside {root}")
    return files


def _credentials_owner(cfg: PrometheusServerConfig) -> tuple[int, int] | None:
    """Return the chown target for the credentials file, failing closed when the container could not read it."""
    if sys.platform == "win32":
        return None
    uid_text, gid_text = cfg.run_as_user.split(":", 1)
    uid, gid = int(uid_text), int(gid_text)
    euid = os.geteuid()
    if euid == 0:
        return uid, gid
    if euid != uid:
        raise DriverError(
            f"refusing to write a 0600 credentials file owned by UID {euid} that Prometheus (run_as_user "
            f"{cfg.run_as_user}) cannot read; set run_as_user to the control plane's UID"
        )
    return None


@dataclass
class _AppliedStep:
    """In-process record of one applied Prometheus step, kept until its rollback succeeds or its run commits."""

    node: FleetNode
    graph: TopologyGraph
    previous: PrometheusServerConfig | None
    stopped: bool = False
    files_restored: bool = False
    restored_paths: set[Path] = field(default_factory=set)


class PrometheusDriver:
    """Deploys rendered prometheus.yml + compose.yaml on the local host and observes `/-/ready` and targets."""

    node_kinds: tuple[NodeKind, ...] = ("prometheus_server",)
    supports_apply: bool = True

    def __init__(self) -> None:
        # step_id -> applied deployment record, kept until rollback succeeds or release_rollback drops it on commit.
        self._applied: dict[str, _AppliedStep] = {}

    async def observe(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, PrometheusServerConfig):
            raise DriverError(f"PrometheusDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        base, unprobeable_detail = _resolve_probe_target(node, graph, ctx)
        if base is None:
            return NodeObservation(
                node_id=node.id,
                status="unknown",
                observed_at=now,
                detail=unprobeable_detail or "Prometheus target is not probeable",
            )
        try:
            async with ctx.http_client() as client:
                ready = await client.get(f"{base}/-/ready")
                if ready.status_code != 200:
                    return NodeObservation(
                        node_id=node.id,
                        status="degraded",
                        observed_at=now,
                        detail=f"Prometheus /-/ready returned HTTP {ready.status_code}",
                        metrics={"ready": False},
                    )
                targets: list[dict[str, JsonValue]] = []
                resp = await client.get(f"{base}/api/v1/targets", params={"state": "active"})
                if resp.status_code == 200:
                    targets = parse_active_targets(resp.json())
        except (httpx.HTTPError, ValueError) as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"Prometheus unreachable: {type(error).__name__}",
            )
        up = sum(1 for target in targets if target["health"] == "up")
        scrape_targets: list[JsonValue] = list(targets)
        return NodeObservation(
            node_id=node.id,
            status="online",
            observed_at=now,
            detail=f"Prometheus ready ({up}/{len(targets)} targets up)",
            listening_ports=[node.config.port],
            metrics={"ready": True, "targets_up": up, "targets_total": len(targets), "scrape_targets": scrape_targets},
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, PrometheusServerConfig):
            raise DriverError(f"PrometheusDriver cannot snapshot node kind {node.kind!r}")
        # File contents stay on disk (`*.fleet-rollback`); only non-secret metadata enters the snapshot.
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="prometheus_server",
            payload={
                "config_dir": node.config.config_dir,
                "compose_project": node.config.compose_project,
                "config_sha256": _ManagedFiles(node.config.config_dir).config_sha256(),
            },
        )

    @staticmethod
    def _check_local_execution(node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> None:
        assert isinstance(node.config, PrometheusServerConfig)
        host_id = node.config.host_node_id
        if ctx.local_host_node_id is None or host_id != ctx.local_host_node_id:
            raise DriverError(
                f"refusing to deploy Prometheus {node.id!r} on remote host {host_id!r} "
                f"(local host is {ctx.local_host_node_id!r}); remote placement is desired-state only"
            )
        if not host_identity_matches(graph.node_map().get(host_id), ctx.observed_hostname):
            raise DriverError(
                f"refusing to deploy Prometheus {node.id!r}: observed host {ctx.observed_hostname!r} "
                f"does not match {host_id!r}"
            )

    @staticmethod
    def _compose_argv(cfg: PrometheusServerConfig, *args: str) -> list[str]:
        compose = str(Path(cfg.config_dir) / PROMETHEUS_COMPOSE_FILENAME)
        return ["docker", "compose", "-p", cfg.compose_project, "-f", compose, *args]

    @staticmethod
    async def _run(ctx: DriverContext, argv: list[str], label: str) -> None:
        rc, _out, err = await ctx.cmd.run(argv, timeout_s=max(ctx.timeout_s, 60.0))
        if rc != 0:
            raise DriverError(f"{label} exited {rc}: {_clean_text(err.strip(), limit=200)}")

    async def _promtool_check(self, cfg: PrometheusServerConfig, ctx: DriverContext) -> None:
        await self._run(
            ctx,
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                cfg.run_as_user,
                "-v",
                f"{cfg.config_dir}:{PROMETHEUS_CONTAINER_CONFIG_DIR}:ro",
                "--entrypoint",
                "promtool",
                cfg.image,
                "check",
                "config",
                f"{PROMETHEUS_CONTAINER_CONFIG_DIR}/{PROMETHEUS_CONFIG_FILENAME}",
            ],
            "promtool check config",
        )

    async def _start_and_reload(self, cfg: PrometheusServerConfig, ctx: DriverContext) -> list[str]:
        await self._run(ctx, self._compose_argv(cfg, "up", "-d"), "docker compose up")
        # SIGHUP reloads prometheus.yml without restarting (a recreated container already read it).
        await self._run(ctx, self._compose_argv(cfg, "kill", "-s", "SIGHUP", "prometheus"), "prometheus reload")
        return [f"compose:up:{cfg.compose_project}", "prometheus:reload"]

    async def _deploy(
        self,
        node: FleetNode,
        graph: TopologyGraph,
        ctx: DriverContext,
        previous: PrometheusServerConfig | None,
    ) -> list[str]:
        """Write, check, start, and reload; on failure restore the files and the previously running stack."""
        cfg = node.config
        assert isinstance(cfg, PrometheusServerConfig)
        credentials: str | None = None
        owner: tuple[int, int] | None = None
        if cfg.control_plane_credentials is not None and cfg.control_plane_url is not None:
            owner = _credentials_owner(cfg)
            try:
                credentials = (await ctx.secrets.resolve(cfg.control_plane_credentials)).reveal()
            except SecretResolutionError as error:
                raise DriverError(f"control plane credentials unavailable: {error}") from error
        files = _managed_files(cfg)
        try:
            files.root.mkdir(parents=True, exist_ok=True)
            files.backup()
            files.write(
                config_text=render_prometheus_config(node, graph),
                compose_text=render_prometheus_compose(node),
                credentials=credentials,
                owner=owner,
            )
        except OSError as error:
            files.restore()
            raise DriverError(
                f"writing Prometheus config under {cfg.config_dir} failed: {type(error).__name__}"
            ) from error
        try:
            await self._promtool_check(cfg, ctx)
        except DriverError:
            files.restore()
            raise
        try:
            changes = [f"files:{cfg.config_dir}"]
            if previous is not None and previous.compose_project != cfg.compose_project:
                # Host networking: the old project must free the port before the renamed one can start.
                await self._run(ctx, self._compose_argv(previous, "down"), "docker compose down")
                changes.append(f"compose:down:{previous.compose_project}")
            return [*changes, *await self._start_and_reload(cfg, ctx)]
        except DriverError as error:
            try:
                await self._recover_after_start(cfg, files, previous, ctx)
            except (DriverError, OSError) as recovery_error:
                raise DriverRecoveryError(
                    f"{error}; restoring the previous stack failed: {recovery_error}"
                    "; Prometheus may be down until the cause is fixed and the plan is applied again"
                ) from error
            raise

    async def _recover_after_start(
        self,
        cfg: PrometheusServerConfig,
        files: _ManagedFiles,
        previous: PrometheusServerConfig | None,
        ctx: DriverContext,
    ) -> None:
        """Undo a deploy that got as far as `compose up`, so the running container matches the restored files.

        The previous files are restored even when a step here fails, so a `DriverRecoveryError` never leaves the
        draft's files on disk.
        """
        same_stack = (
            previous is not None
            and previous.config_dir == cfg.config_dir
            and previous.compose_project == cfg.compose_project
        )
        if same_stack:
            files.restore()
            await self._start_and_reload(cfg, ctx)
            return
        # A new stack location: stop it while its compose file still exists, then bring back the previous stack,
        # which a rename stopped and a same-project move recreated from the new directory.
        try:
            await self._run(ctx, self._compose_argv(cfg, "down"), "docker compose down")
        finally:
            files.restore()
        if previous is not None:
            await self._start_and_reload(previous, ctx)

    async def apply_step(
        self,
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None:
            before = before_graph.node_map().get(step.node_id)
            if before is None or not isinstance(before.config, PrometheusServerConfig) or before.lifecycle != "live":
                return StepOutcome(
                    step_id=step.step_id, node_id=step.node_id, status="skipped", detail="No live Prometheus to stop"
                )
            self._check_local_execution(before, before_graph, ctx)
            await self._run(ctx, self._compose_argv(before.config, "down"), "docker compose down")
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="ok",
                detail="Stopped Prometheus stack (data volume and config kept for rollback)",
                duration_ms=int((time.perf_counter() - started) * 1000),
                changes=[f"compose:down:{before.config.compose_project}"],
            )
        if not isinstance(node.config, PrometheusServerConfig) or node.lifecycle != "live":
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="Prometheus node is not live (desired state only)",
            )
        self._check_local_execution(node, after_graph, ctx)
        before = before_graph.node_map().get(step.node_id)
        previous = (
            before.config
            if before is not None and isinstance(before.config, PrometheusServerConfig) and before.lifecycle == "live"
            else None
        )
        changes = await self._deploy(node, after_graph, ctx, previous)
        self._applied[step.step_id] = _AppliedStep(node, after_graph, previous)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Deployed rendered prometheus.yml and reloaded {node.config.compose_project}",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=changes,
        )

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        before_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        applied = self._applied.get(step.step_id)
        before = before_graph.node_map().get(snapshot.node_id)
        changes: list[str]
        if step.operation == "delete":
            if before is None or not isinstance(before.config, PrometheusServerConfig):
                return self._skipped(step, "Prometheus absent in before_graph")
            self._check_local_execution(before, before_graph, ctx)
            changes = await self._start_and_reload(before.config, ctx)
        elif before is not None and isinstance(before.config, PrometheusServerConfig) and before.lifecycle == "live":
            self._check_local_execution(before, before_graph, ctx)
            changes = await self._undo_moved_stack(before.config, applied, ctx)
            changes.extend(await self._start_and_reload(before.config, ctx))
        elif applied is not None:
            assert isinstance(applied.node.config, PrometheusServerConfig)
            self._check_local_execution(applied.node, applied.graph, ctx)
            changes = []
            if not applied.stopped:
                await self._run(ctx, self._compose_argv(applied.node.config, "down"), "docker compose down")
                applied.stopped = True
                changes.append(f"compose:down:{applied.node.config.compose_project}")
            if not applied.files_restored:
                _managed_files(applied.node.config).restore(restored=applied.restored_paths)
                applied.files_restored = True
                changes.append("files:restored")
        else:
            return self._skipped(step, "No Prometheus deployment recorded for this step")
        self._applied.pop(step.step_id, None)
        return StepOutcome(
            step_id=step.step_id,
            node_id=snapshot.node_id,
            status="rolled_back",
            detail="Restored previous Prometheus config and reloaded",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=changes,
        )

    async def _undo_moved_stack(
        self,
        previous: PrometheusServerConfig,
        applied: _AppliedStep | None,
        ctx: DriverContext,
    ) -> list[str]:
        """Restore the directory the update backed up; stop the new project and drop a new directory it created."""
        if applied is None or not isinstance(applied.node.config, PrometheusServerConfig):
            _managed_files(previous).restore()
            return ["files:restored"]
        deployed = applied.node.config
        moved_dir = deployed.config_dir != previous.config_dir
        changes: list[str] = []
        if (moved_dir or deployed.compose_project != previous.compose_project) and not applied.stopped:
            await self._run(ctx, self._compose_argv(deployed, "down"), "docker compose down")
            applied.stopped = True
            changes.append(f"compose:down:{deployed.compose_project}")
        if not applied.files_restored:
            files = _managed_files(deployed)
            files.restore(restored=applied.restored_paths)
            if moved_dir:
                files.remove_empty_dirs()
            applied.files_restored = True
            changes.append("files:restored")
        return changes

    async def release_rollback(self, step: PlanStep, _ctx: DriverContext) -> None:
        """Forget the step's deployment and delete its `*.fleet-rollback` copies after its run committed.

        A committed `config_dir` move also deletes the old directory's files, credentials included.
        """
        applied = self._applied.pop(step.step_id, None)
        if (
            applied is None
            or not isinstance(applied.node.config, PrometheusServerConfig)
            or applied.stopped
            or applied.files_restored
            or applied.restored_paths
        ):
            return
        cfg, previous = applied.node.config, applied.previous
        _managed_files(cfg).discard_backups()
        if previous is not None and previous.config_dir != cfg.config_dir:
            _managed_files(previous).remove()

    @staticmethod
    def _skipped(step: PlanStep, detail: str) -> StepOutcome:
        return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="skipped", detail=detail)


def scrape_target_records(observation: NodeObservation | None) -> Iterable[dict[str, JsonValue]]:
    """Yield the scrubbed scrape-target records a PrometheusDriver observation carries."""
    raw = observation.metrics.get("scrape_targets") if observation is not None else None
    if isinstance(raw, list):
        yield from (item for item in raw if isinstance(item, dict))


async def promtool_preflight(node: FleetNode, graph: TopologyGraph, cmd: CommandRunner) -> PreflightDiagnostic | None:
    """Run the control plane's `promtool check config` on the rendered config when the binary is available.

    The config is rendered against a scratch root holding a placeholder credentials file, so the check covers
    structure without resolving any secret. Apply re-checks with the promtool shipped in the pinned image.
    """
    binary = shutil.which("promtool")
    if binary is None:
        return PreflightDiagnostic(
            code="PROMETHEUS_PROMTOOL_UNAVAILABLE",
            severity="info",
            message=(
                f"promtool is not on PATH; {node.id!r} prometheus.yml passed schema validation only "
                "(live apply re-checks it with the image's promtool)."
            ),
            node_ids=[node.id],
        )
    with tempfile.TemporaryDirectory(prefix="fleet-promtool-") as scratch:
        root = Path(scratch)
        config_path = root / PROMETHEUS_CONFIG_FILENAME
        config_path.write_text(render_prometheus_config(node, graph, config_root=root.as_posix()), encoding="utf-8")
        placeholder = root / CONTROL_PLANE_CREDENTIALS_RELPATH
        placeholder.parent.mkdir(parents=True)
        placeholder.write_text("placeholder", encoding="utf-8")
        rc, out, err = await cmd.run([binary, "check", "config", str(config_path)], timeout_s=30.0)
    if rc == 0:
        return None
    return PreflightDiagnostic(
        code="PROMETHEUS_PROMTOOL_FAILED",
        severity="error",
        message=f"promtool rejected {node.id!r} prometheus.yml: {_clean_text((err or out).strip(), limit=300)}",
        node_ids=[node.id],
    )

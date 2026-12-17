"""Offline deployed revision publication through the Fleet CLI."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import Mock

import pytest

from homelab_fleet.cli import main
from homelab_fleet.domain.revisions import evaluate_deployed_revision
from homelab_fleet.drivers.revisions import load_deployed_revisions

SHA = "0123456789abcdef0123456789abcdef01234567"
NEXT_SHA = "fedcba9876543210fedcba9876543210fedcba98"
BUILT_AT = "2026-12-16T11:58:00Z"


def record_args(path: Path) -> list[str]:
    return [
        "record-deployed-revision",
        "--output",
        str(path),
        "--host-node-id",
        "brain-1",
        "--compose-service",
        "sillytavern",
        "--deployed-sha",
        SHA,
        "--built-at",
        BUILT_AT,
    ]


def test_record_creates_reader_compatible_metadata(tmp_path: Path) -> None:
    output = tmp_path / "deployed-revisions.json"
    assert main([*record_args(output), "--upstream-sha", NEXT_SHA]) == 0
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o644
    document = load_deployed_revisions(output)
    assert document is not None and document.host_node_id == "brain-1" and document.generated_at is not None
    [record] = document.services.values()
    assert record.compose_service == "sillytavern"
    assert record.deployed_sha == SHA and record.upstream_sha == NEXT_SHA
    assert record.built_at == 1797422280 and record.last_build_ok is True


def test_record_keeps_service_identity_and_discards_prior_lag(tmp_path: Path) -> None:
    output = tmp_path / "deployed-revisions.json"
    output.write_text(
        json.dumps(
            {
                "host_node_id": "brain-1",
                "services": {
                    "sillytavern": {
                        "node_id": "sillytavern-app",
                        "branch": "main",
                        "repo": "example/sillytavern",
                        "deployed_sha": NEXT_SHA,
                        "built_at": 1,
                        "upstream_sha": SHA,
                        "commits_behind": 3,
                        "last_checked_at": 2,
                        "last_build_ok": False,
                    },
                    "other": {"deployed_sha": NEXT_SHA, "built_at": 3, "last_build_ok": False},
                },
            }
        ),
        encoding="utf-8",
    )
    before = load_deployed_revisions(output)
    assert before is not None
    assert main(record_args(output)) == 0
    after = load_deployed_revisions(output)
    assert after is not None and after.services["other"] == before.services["other"]
    record = after.services["sillytavern"]
    assert (record.node_id, record.branch, record.repo) == ("sillytavern-app", "main", "example/sillytavern")
    assert record.deployed_sha == SHA and record.last_build_ok is True
    assert record.upstream_sha is None and record.commits_behind is None and record.last_checked_at is None
    assert evaluate_deployed_revision(record).status == "recorded"


@pytest.mark.parametrize("content", [b"{invalid", b"{}", b'{"host_node_id":"worker-a"}'])
def test_record_refuses_rejected_or_differently_scoped_metadata(
    tmp_path: Path, content: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "deployed-revisions.json"
    output.write_bytes(content)
    assert main(record_args(output)) == 1
    assert "error:" in capsys.readouterr().err
    assert output.read_bytes() == content


@pytest.mark.skipif(os.name == "nt", reason="creating symlinks can require elevated privileges on Windows")
def test_record_does_not_replace_a_dangling_symlink(tmp_path: Path) -> None:
    output = tmp_path / "deployed-revisions.json"
    target = tmp_path / "missing.json"
    output.symlink_to(target)
    assert main(record_args(output)) == 1
    assert output.readlink() == target and not target.exists()


@pytest.mark.parametrize(
    ("option", "value"),
    [("--host-node-id", " "), ("--deployed-sha", "not-a-sha"), ("--built-at", "2026-12-16T11:58:00")],
)
def test_record_invalid_arguments_leave_a_published_revision_intact(tmp_path: Path, option: str, value: str) -> None:
    output = tmp_path / "deployed-revisions.json"
    args = record_args(output)
    assert main(args) == 0
    previous = output.read_bytes()
    args[args.index(option) + 1] = value
    assert main(args) == 1
    assert output.read_bytes() == previous


def test_record_refuses_to_publish_metadata_the_reader_would_reject(tmp_path: Path) -> None:
    output = tmp_path / "deployed-revisions.json"
    # This compact document is within three bytes of the reader's size limit.
    output.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "host_node_id": "brain-1",
                "generated_at": 1797496100.123456,
                "services": {f"service-{i}": {"deployed_sha": SHA, "built_at": 1.0} for i in range(2924)},
            },
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    previous = output.read_bytes()
    assert load_deployed_revisions(output) is not None
    assert main(record_args(output)) == 1
    assert output.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [output]


def test_record_rejects_secret_shaped_host_before_staging_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "deployed-revisions.json"
    fixture_value = "xoxb-12345-67890-abcdefghijklmn"
    args = record_args(output)
    args[args.index("--host-node-id") + 1] = fixture_value
    stage = Mock(side_effect=AssertionError("metadata staging ran before validation"))
    monkeypatch.setattr("homelab_fleet.drivers.revisions.tempfile.mkstemp", stage)
    assert main(args) == 1
    stage.assert_not_called()
    assert not output.exists()
    stderr = capsys.readouterr().err
    assert "inline secret rejected" in stderr and fixture_value not in stderr


def test_record_publishes_only_at_atomic_replace_and_cleans_up_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "deployed-revisions.json"
    args = record_args(output)
    assert main(args) == 0
    previous = output.read_bytes()
    args[args.index("--deployed-sha") + 1] = NEXT_SHA

    def fail_replace(source: Path, target: Path) -> Path:
        assert target == output and source.parent == output.parent and source != output
        assert target.read_bytes() == previous
        candidate = load_deployed_revisions(source)
        assert candidate is not None and candidate.services["sillytavern"].deployed_sha == NEXT_SHA
        raise PermissionError("synthetic replace failure")

    monkeypatch.setattr(Path, "replace", fail_replace)
    assert main(args) == 1
    assert output.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [output]

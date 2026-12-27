"""Enforce parity between forge.project.toml, .pre-commit-config.yaml, and .github/workflows/ci.yml."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
FORGE_REPO = "https://github.com/poipoi300/forge"
FORGE_WORKFLOW = "poipoi300/forge/.github/workflows/gates.yml"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
FORGE_HOOKS = {
    "trailing-whitespace",
    "end-of-file-fixer",
    "check-merge-conflict",
    "check-case-conflict",
    "check-added-large-files",
    "check-yaml",
    "check-toml",
    "check-json",
    "debug-statements",
    "detect-private-key",
    "no-todo",
    "gitleaks",
    "osv-scanner",
    "semgrep",
    "tests-and-diff-coverage",
}
EXPECTED_OS = ["ubuntu-24.04", "macos-15", "windows-2025"]
CADDY_CHECK = ["uv", "run", "--locked", "python", ".github/scripts/test_caddy_snippet.py"]


def _load_precommit() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    return data


def _load_ci() -> dict[str, Any]:
    # BaseLoader keeps YAML `on` and expressions as literal strings.
    data: dict[str, Any] = yaml.load(
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"), Loader=yaml.BaseLoader
    )
    return data


def _forge_rev(config: dict[str, Any]) -> str:
    (repo,) = (entry for entry in config["repos"] if entry["repo"] == FORGE_REPO)
    return str(repo["rev"])


def _check_ci(workflow: dict[str, Any]) -> None:
    assert set(workflow["on"]) == {"push", "pull_request"}
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["concurrency"] == {
        "group": "ci-${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.run_id || github.ref }}",
        "cancel-in-progress": "true",
    }
    gates = workflow["jobs"]["gates"]
    assert gates["uses"].startswith(f"{FORGE_WORKFLOW}@")
    assert set(gates) == {"uses", "with"}
    assert "os" not in gates["with"]
    assert gates["with"].get("scanners") == "true"

    assert "caddy-snippet" in workflow["jobs"]
    caddy = workflow["jobs"]["caddy-snippet"]
    assert caddy["runs-on"] == "ubuntu-24.04"
    assert not {"if", "continue-on-error"} & caddy.keys()
    caddy_steps = [step for step in caddy["steps"] if step.get("run") == " ".join(CADDY_CHECK)]
    assert len(caddy_steps) == 1
    assert not {"if", "continue-on-error"} & caddy_steps[0].keys()

    web_gates = workflow["jobs"]["web-gates"]
    assert web_gates["strategy"]["matrix"]["os"] == EXPECTED_OS
    web_runs = "\n".join(str(step.get("run", "")) for step in web_gates["steps"])
    for expected in (
        "bun install --cwd web --frozen-lockfile",
        "openapi-typescript openapi.json",
        "bun run --cwd web lint",
        "bun run --cwd web typecheck",
        "bun run --cwd web build",
        "bun test --coverage",
    ):
        assert expected in web_runs, f"missing command {expected!r} in web-gates"

    assert "web-coverage" in workflow["jobs"], "web-coverage job missing from CI"
    web_cov = workflow["jobs"]["web-coverage"]
    assert web_cov.get("needs") == "web-gates"
    cov_runs = "\n".join(str(step.get("run", "")) for step in web_cov["steps"])
    assert "diff-cover" in cov_runs
    assert "--fail-under=90" in cov_runs
    for os_name in EXPECTED_OS:
        assert f"lane-{os_name}/lcov.info" in cov_runs

    for job_name, job in workflow["jobs"].items():
        if job_name == "gates":
            continue
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses is not None:
                assert "@" in uses
                _action, ref = uses.rsplit("@", 1)
                assert SHA40_RE.fullmatch(ref), f"unpinned GitHub Action in {job_name}: {uses}"
                if _action == "actions/checkout":
                    assert step.get("with", {}).get("persist-credentials") == "false"


def test_precommit_hooks_match_forge_project_manifest() -> None:
    manifest = tomllib.loads((ROOT / "forge.project.toml").read_text(encoding="utf-8"))
    checks = manifest["checks"]
    config = _load_precommit()
    default_stages = config["default_stages"]
    hooks = {hook["id"]: hook.get("stages", default_stages) for repo in config["repos"] for hook in repo["hooks"]}
    precommit_checks = [check for check in checks if check["stage"] in {"commit", "push"}]
    assert set(hooks) == {check["id"] for check in precommit_checks}
    for check in precommit_checks:
        expected_stage = f"pre-{check['stage']}"
        assert hooks[check["id"]] == [expected_stage]
        assert check["argv"] == [
            "uv",
            "run",
            "--locked",
            "pre-commit",
            "run",
            check["id"],
            "--hook-stage",
            expected_stage,
            "--all-files",
        ]
    ci_checks = {check["id"]: check for check in checks if check["stage"] == "ci"}
    assert set(ci_checks) == {"biome", "tsc", "bun-test", "web-build", "caddy-snippet"}
    assert ci_checks["caddy-snippet"]["argv"] == CADDY_CHECK


def test_every_forge_published_hook_is_referenced() -> None:
    (forge,) = (entry for entry in _load_precommit()["repos"] if entry["repo"] == FORGE_REPO)
    assert {hook["id"] for hook in forge["hooks"]} == FORGE_HOOKS


def test_hooks_ci_and_agents_pin_same_forge_commit() -> None:
    rev = _forge_rev(_load_precommit())
    assert SHA40_RE.fullmatch(rev)
    ci = _load_ci()
    assert ci["jobs"]["gates"]["uses"] == f"{FORGE_WORKFLOW}@{rev}"
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert f"poipoi300/forge/blob/{rev}/AGENTS.md#a-note-from-the-maintainer" in agents
    manifest = tomllib.loads((ROOT / "forge.project.toml").read_text(encoding="utf-8"))
    for metric in manifest["metrics"]:
        assert f"git+{FORGE_REPO}@{rev}" in metric["source"]["argv"], metric["id"]
    assert (ROOT / "CLAUDE.md").read_text(encoding="utf-8").strip() == "@AGENTS.md"


def test_ci_enforces_forge_web_and_caddy_gates() -> None:
    _check_ci(_load_ci())


def _lower_web_threshold(wf: dict[str, Any]) -> None:
    for step in wf["jobs"]["web-coverage"]["steps"]:
        if "run" in step and "--fail-under=90" in step["run"]:
            step["run"] = step["run"].replace("--fail-under=90", "--fail-under=70")


@pytest.mark.parametrize(
    "mutator",
    [
        lambda wf: wf["on"].remove("pull_request"),
        lambda wf: wf["jobs"]["gates"].__setitem__("secrets", {"token": "${{ secrets.T }}"}),
        lambda wf: wf["jobs"]["gates"]["with"].__setitem__("os", '["ubuntu-24.04"]'),
        lambda wf: wf["jobs"]["gates"]["with"].pop("scanners"),
        lambda wf: wf["jobs"]["caddy-snippet"].__setitem__("runs-on", "macos-15"),
        lambda wf: wf["jobs"]["caddy-snippet"].__setitem__("if", "false"),
        lambda wf: wf["jobs"]["web-gates"]["steps"][1].__setitem__("uses", "actions/checkout@v4"),
        lambda wf: wf["jobs"]["web-gates"]["strategy"]["matrix"].__setitem__("os", ["ubuntu-24.04"]),
        lambda wf: wf["jobs"].pop("web-coverage"),
        _lower_web_threshold,
    ],
    ids=[
        "drop-pr",
        "pass-secret",
        "linux-only-gates",
        "drop-scanners",
        "caddy-runs-outside-linux",
        "conditional-caddy-job",
        "unpinned-action",
        "linux-only-web",
        "drop-web-coverage",
        "lower-web-coverage-threshold",
    ],
)
def test_ci_policy_rejects_weakened_workflows(mutator: Any) -> None:
    wf = _load_ci()
    mutator(wf)
    with pytest.raises(AssertionError):
        _check_ci(wf)

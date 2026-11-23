"""Enforce inward-pointing module dependency boundaries and domain purity via Python AST analysis."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG_ROOT = ROOT / "src" / "homelab_fleet"

ALLOWED_INTERNAL: dict[str, set[str]] = {
    "domain": {"domain"},
    "core": {"domain", "core"},
    "drivers": {"domain", "core", "drivers"},
    "services": {"domain", "core", "drivers", "services"},
    "api": {"domain", "core", "drivers", "services", "api"},
    "mcp_server": {"domain", "core", "services", "mcp_server"},
}

FORBIDDEN_EXTERNAL: dict[str, set[str]] = {
    "domain": {
        "fastapi",
        "starlette",
        "uvicorn",
        "aiosqlite",
        "httpx",
        "psutil",
        "websockets",
        "subprocess",
        "socket",
        "sqlite3",
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "requests",
        "shutil",
        "tempfile",
        "os",
        "pathlib",
        "io",
    },
    "core": {"fastapi", "starlette", "uvicorn"},
    "drivers": {"fastapi", "starlette", "uvicorn"},
    "services": {"fastapi", "starlette", "uvicorn"},
    "mcp_server": {"uvicorn"},
}


def _module_parts_of(path: Path) -> list[str]:
    rel = path.relative_to(PKG_ROOT)
    parts = ["homelab_fleet", *rel.parts]
    if parts[-1] == "__init__.py":
        return parts[:-1]
    parts[-1] = parts[-1].removesuffix(".py")
    return parts


def _resolve_relative(current_parts: list[str], level: int, module: str | None, is_package: bool) -> str:
    pkg_parts = current_parts if is_package else current_parts[:-1]
    up = level - 1
    base = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
    if module:
        return ".".join([*base, *module.split(".")])
    return ".".join(base)


def _imported_roots_from_tree(tree: ast.AST, *, current_parts: list[str], is_package: bool) -> set[str]:
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                base = _resolve_relative(current_parts, node.level, node.module, is_package)
                if base:
                    imports.add(base)
                for alias in node.names:
                    if alias.name != "*":
                        imports.add(f"{base}.{alias.name}" if base else alias.name)
            elif node.module:
                imports.add(node.module)
    return imports


def _check_source(source: str, *, layer: str, rel_label: str, current_parts: list[str], is_package: bool) -> list[str]:
    tree = ast.parse(source, filename=rel_label)
    violations: list[str] = []
    for module_name in sorted(_imported_roots_from_tree(tree, current_parts=current_parts, is_package=is_package)):
        top = module_name.split(".", 1)[0]
        if top == "homelab_fleet":
            parts = module_name.split(".")
            if len(parts) > 1 and parts[1] not in ALLOWED_INTERNAL[layer]:
                violations.append(f"{rel_label} imports forbidden internal layer {module_name}")
        elif top in FORBIDDEN_EXTERNAL.get(layer, set()):
            violations.append(f"{rel_label} imports forbidden external/IO module {module_name}")
    if layer == "domain":
        violations.extend(
            f"{rel_label}:{node.lineno} calls forbidden builtin open() inside pure domain"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open"
        )
    return violations


def _layer_of(path: Path) -> str | None:
    rel = path.relative_to(PKG_ROOT)
    return rel.parts[0] if len(rel.parts) > 1 else None


def test_python_module_dependency_boundaries() -> None:
    violations: list[str] = []
    for py_file in sorted(PKG_ROOT.rglob("*.py")):
        layer = _layer_of(py_file)
        if layer is None or layer not in ALLOWED_INTERNAL:
            continue
        violations.extend(
            _check_source(
                py_file.read_text(encoding="utf-8"),
                layer=layer,
                rel_label=str(py_file.relative_to(ROOT)),
                current_parts=_module_parts_of(py_file),
                is_package=py_file.name == "__init__.py",
            )
        )
    assert not violations, "\n".join(violations)


def test_dependency_gate_catches_relative_imports_and_domain_io() -> None:
    bad_source = (
        "from ..services import planner\n"
        "from ..api.app import create_app\n"
        "import socket\n"
        "import sqlite3\n"
        "import pathlib\n"
        "import os\n"
        "import io\n"
        "from urllib.request import urlopen\n"
        "data = open('/etc/passwd').read()\n"
    )
    hits = _check_source(
        bad_source,
        layer="domain",
        rel_label="src/homelab_fleet/domain/bad_example.py",
        current_parts=["homelab_fleet", "domain", "bad_example"],
        is_package=False,
    )
    joined = "\n".join(hits)
    assert "homelab_fleet.services.planner" in joined
    assert "homelab_fleet.api.app" in joined
    assert "socket" in joined
    assert "sqlite3" in joined
    assert "pathlib" in joined
    assert "os" in joined
    assert "io" in joined
    assert "urllib.request" in joined
    assert "builtin open()" in joined

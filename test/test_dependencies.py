"""Enforce inward-pointing module dependency boundaries via Python AST analysis."""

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
    "domain": {"fastapi", "starlette", "uvicorn", "aiosqlite", "httpx", "psutil", "websockets", "subprocess"},
    "core": {"fastapi", "starlette", "uvicorn"},
    "drivers": {"fastapi", "starlette", "uvicorn"},
    "services": {"fastapi", "starlette", "uvicorn"},
    "mcp_server": {"uvicorn"},
}


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def _layer_of(path: Path) -> str | None:
    rel = path.relative_to(PKG_ROOT)
    return rel.parts[0] if len(rel.parts) > 1 else None


def test_python_module_dependency_boundaries() -> None:
    violations: list[str] = []
    for py_file in sorted(PKG_ROOT.rglob("*.py")):
        layer = _layer_of(py_file)
        if layer is None or layer not in ALLOWED_INTERNAL:
            continue
        for module_name in sorted(_imported_roots(py_file)):
            top = module_name.split(".", 1)[0]
            if top == "homelab_fleet":
                parts = module_name.split(".")
                if len(parts) > 1 and parts[1] not in ALLOWED_INTERNAL[layer]:
                    violations.append(f"{py_file.relative_to(ROOT)} imports forbidden internal layer {module_name}")
            elif top in FORBIDDEN_EXTERNAL.get(layer, set()):
                violations.append(f"{py_file.relative_to(ROOT)} imports forbidden third-party {module_name}")
    assert not violations, "\n".join(violations)

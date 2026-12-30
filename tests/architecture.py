"""Reglas de dependencias entre módulos. La tabla está en docs/arquitectura.md#módulos."""

import ast
import sys
from collections.abc import Iterator
from pathlib import Path

DOMAIN = {"core", "tools", "audit", "tenancy", "access", "registry"}

# Módulo -> módulos de KronMCP que puede importar, además de sí mismo.
ALLOWED: dict[str, set[str]] = {
    "core": set(),
    "tools": {"core"},
    "engine": {"core", "tools"},
    "upstream": {"core", "tools"},
    "connectors": {"core", "tools"},
    "runner": {"core", "tools"},
    "gateway": {"core", "tools", "engine"},
    "audit": {"core"},
    "vault": {"core"},
    "tenancy": {"core", "audit"},
    "access": {"core", "audit", "tenancy"},
    "registry": {"core", "tools", "audit", "vault", "tenancy", "access"},
    "manifest": set(DOMAIN),
    "installation": {*DOMAIN, "vault"},
    "console": {*DOMAIN, "installation"},
    "api": {*DOMAIN, "installation"},
}
# Compone la aplicación: puede importar todo y ningún módulo puede importarlo.
ALLOWED["config"] = set(ALLOWED)

# Sin base de datos ni consola: se prueban solos y forman el plano de ejecución.
PURE = {"core", "tools", "engine", "upstream", "connectors", "runner", "gateway"}

# Paquetes externos admitidos, además de la biblioteca estándar. Lo demás se rechaza.
# Cada uno se añade al módulo que lo usa cuando entra en pyproject.toml.
EXTERNAL: dict[str, set[str]] = {
    "core": {"anyio", "cryptography", "httpx2", "jwt", "opentelemetry", "prometheus_client"},
    "tools": {"jsonschema_rs"},
    "engine": {"agnara"},
    "upstream": {"httpx2", "mcp", "mcp_types"},
    "connectors": {"httpx2", "kronmcp_connector", "psycopg", "pymysql"},
    "gateway": {"mcp", "mcp_types", "starlette"},
    "audit": {"django"},
    "tenancy": {"django"},
    "access": {"django"},
    "api": {"django", "rest_framework", "drf_spectacular"},
    "console": {"django"},
    "vault": {"django"},
    "installation": {"django"},
    "manifest": {"django"},
    "registry": {"django"},
    "config": {"anyio", "django", "starlette", "uvicorn"},
}
FRAMEWORKS = {"django", "rest_framework", "drf_spectacular", "fastapi"}


def packages(root: Path) -> set[str]:
    """Paquetes del producto situados directamente en ``root``."""
    return {path.parent.name for path in root.glob("[!.]*/__init__.py")}


def _dynamic_import(node: ast.Call) -> str | None:
    """Destino de ``import_module("x")``, ``import_string("x")`` o ``__import__("x")``."""
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    if name not in {"import_module", "import_string", "__import__"} or not node.args:
        return None
    arg = node.args[0]
    return arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None


def _imports(tree: ast.AST, package: list[str]) -> Iterator[tuple[int, str]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parent = package[: len(package) - node.level + 1]
                base = ".".join([*parent, *([node.module] if node.module else [])])
            yield node.lineno, base
        elif isinstance(node, ast.Call) and (target := _dynamic_import(node)):
            yield node.lineno, target


def violations(root: Path) -> list[str]:
    """Infracciones de los módulos situados en ``root``, la raíz del repositorio."""
    found: list[str] = []
    for module in sorted(packages(root)):
        if module not in ALLOWED:
            found.append(f"{module}: módulo sin reglas")
            continue
        for path in sorted((root / module).rglob("*.py")):
            relative = path.relative_to(root)
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for line, target in _imports(tree, [*relative.parts[:-1]]):
                where = f"{relative.as_posix()}:{line}"
                top = target.partition(".")[0]
                if top in ALLOWED:
                    if top != module and top not in ALLOWED[module]:
                        found.append(f"{where}: {module} no puede importar {target!r}")
                elif top not in sys.stdlib_module_names | EXTERNAL.get(module, set()):
                    found.append(f"{where}: paquete no admitido en {module}: {target!r}")
    return found

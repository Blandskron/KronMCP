"""Lo que hay que escribir en cada cliente MCP para que entre. Nunca lleva la clave.

Solo están los que se han probado de verdad, con ``tests/test_connect.py``. Cualquier otro que hable
MCP por HTTP sirve igual: el manual dice qué dirección y qué cabecera necesita.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class App:
    title: str
    file: str
    # Dónde va si el archivo ya existe.
    place: str
    # Servidor, dirección y variable → contenido del archivo.
    write: Callable[[str, str, str], str]
    then: str


def _claude_code(server: str, url: str, variable: str) -> str:
    headers = {"Authorization": f"Bearer ${{{variable}}}"}
    entry = {"type": "http", "url": url, "headers": headers}
    return json.dumps({"mcpServers": {server: entry}}, indent=2)


def _codex(server: str, url: str, variable: str) -> str:
    return (
        f"[mcp_servers.{server}]\n"
        f"url = {json.dumps(url)}\n"
        f"bearer_token_env_var = {json.dumps(variable)}"
    )


APPS = {
    "claude-code": App(
        "Claude Code",
        ".mcp.json",
        "añade su entrada dentro de «mcpServers»",
        _claude_code,
        "Al abrirlo pide aprobar el servidor. «claude mcp list» dice si conecta.",
    ),
    "codex": App(
        "Codex",
        ".codex/config.toml",
        "añade esta tabla al final",
        _codex,
        "Solo lo lee en un proyecto de confianza. Dentro, «/mcp» enseña sus herramientas.",
    ),
}


def variable(project: str, client: str) -> str:
    """De dónde lee el cliente su clave.

    No empieza por ``KRONMCP_``: en el mismo equipo, KronMCP la rechazaría por desconocida.
    """
    return "MCP_KEY_" + re.sub(r"[^A-Z0-9]", "_", f"{project}_{client}".upper())

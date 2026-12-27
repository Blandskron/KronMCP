"""Recorre la integración como un cliente real y dice qué falla y qué hacer.

Cada hallazgo lleva un código estable. Nada de lo que contesten los servidores se enseña: puede
llevar datos de personas. Lo único que escribe es una clave de una comprobación, que revoca.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio
from django.db import Error

from config.diagnosis import AFTER_CALL, Diagnosis
from config.discovery import discover
from core import net
from core.errors import KronError
from core.master_key import MasterKeyError
from core.settings import ConfigurationError, Settings
from installation import services as installation
from manifest.model import InvalidManifest, Manifest, read_server
from manifest.services import ask, plan, temporary_key
from tools.model import NEEDS_APPROVAL
from tools.server import Credential, Server
from upstream.client import Upstream

_SECONDS = 15
# Más de lo que el motor espera a una herramienta.
_CALL_SECONDS = 90
_CODE = re.compile(r"([a-z_]{3,40}): ")
_OURS = {*AFTER_CALL, "forbidden", "internal_failure", "invalid_result", "timeout",
         "unsafe_response", "upstream_rejected", "upstream_uncertain"}  # fmt: skip


@dataclass(frozen=True)
class Call:
    """Una herramienta que alguien pide ejecutar. Sin pedirlo, no se ejecuta ninguna."""

    tool: str
    arguments: dict[str, Any]


def examine(
    settings: Settings,
    manifest: Manifest,
    folder: Path,
    environment: Mapping[str, str],
    call: Call | None = None,
) -> Diagnosis:
    found = Diagnosis()
    try:
        installation.check(settings)
        found.passed.append("La instancia está preparada.")
        applied = _file(found, manifest, folder, environment)
        if _gateway(found, settings) and applied:
            _clients(found, settings, manifest, call)
    except Error:
        # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
        found.fail("database_unavailable", "instancia", "La base de datos no responde.")
    except (ConfigurationError, MasterKeyError) as error:
        found.fail("not_ready", "instancia", error)
    return found


def _file(
    found: Diagnosis, manifest: Manifest, folder: Path, environment: Mapping[str, str]
) -> bool:
    """Si lo que dice el archivo es lo que hay, y sus servidores contestan."""
    servers = {}
    for entry in manifest.servers:
        try:
            servers[entry.slug] = read_server(entry, folder, environment)
        except InvalidManifest as error:
            for problem in error.problems:
                found.fail("source_unreadable", f"servers.{entry.slug}", problem)
    if len(servers) < len(manifest.servers):
        return False
    answers = ask(manifest, servers, discover)
    for slug, answer in answers.items():
        where = f"servers.{slug}"
        if isinstance(answer, KronError):
            found.fail(answer.code, where, answer)
        elif not answer.tools:
            found.fail("nothing_offered", where, "Contesta, pero no ofrece nada que publicar.")
        else:
            found.passed.append(f"{where} contesta y ofrece {len(answer.tools)} herramientas.")
    try:
        report = plan(manifest, servers, answers)
    except InvalidManifest as error:
        for problem in error.problems:
            found.fail("cannot_apply", "kronmcp.toml", problem)
        return False
    for notice in report.notices:
        if notice.code in {"tool_changed", "tool_missing"}:
            found.warn(notice.code, "kronmcp.toml", notice.text)
        elif notice.code == "client_without_key" and not report.changes:
            found.fail(notice.code, "kronmcp.toml", notice.text)
    if report.changes:
        count = len(report.changes)
        found.fail("not_applied", "kronmcp.toml", f"Hay {count} cambios sin aplicar.")
        return False
    found.passed.append("Lo que dice el archivo está aplicado.")
    return True


def _local(settings: Settings) -> str:
    """Desde aquí. «0.0.0.0» es dónde escucha, no a dónde se va."""
    host = ip_address(settings.host)
    if host.is_unspecified:
        host = ip_address("127.0.0.1" if host.version == 4 else "::1")
    return f"http://{host if host.version == 4 else f'[{host}]'}:{settings.port}"


def _guard(url: str) -> net.Guard:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return net.Guard(private=frozenset({f"{parts.hostname}:{port}"}))


def _gateway(found: Diagnosis, settings: Settings) -> bool:
    if not settings.role.has_gateway:
        found.warn("gateway_elsewhere", "gateway", "Este proceso solo tiene la consola.")
        return False
    url = f"{_local(settings)}/readyz"

    status = anyio.run(partial(net.status, _guard(url), url, seconds=_SECONDS))
    if status is None:
        found.fail("gateway_unreachable", url, "KronMCP no contesta en esta dirección.")
        return False
    if status != 200:
        found.fail("gateway_not_ready", url, f"Contesta {status}, no 200.")
        return False
    found.passed.append("El gateway contesta, y su base de datos también.")
    return True


def _clients(found: Diagnosis, settings: Settings, manifest: Manifest, call: Call | None) -> None:
    if not manifest.clients:
        found.fail("no_clients", "clients", "El archivo no dice quién se conecta.")
    risky = {
        tool.public
        for server in manifest.servers
        for tool in server.tools
        if tool.effects & NEEDS_APPROVAL
    }
    url = f"{settings.public_url or _local(settings)}/mcp"
    pending = call
    for client in manifest.clients:
        where = f"clients.{client.name}"
        if not client.tools:
            found.warn("client_without_tools", where, "No puede usar ninguna herramienta.")
            continue
        for name in sorted(client.tools & risky):
            found.warn("needs_approval", where, f"{name} puede hacer algo que se bloquea.")
        with temporary_key(manifest, client.name) as key:
            server = Server("kronmcp", url, Credential.bearer(key))
            if not _lists(found, settings, server, where, client.tools):
                continue
            if pending and pending.tool in client.tools:
                _call(found, server, pending)
                pending = None
    if pending:
        found.fail("tool_not_granted", pending.tool, "Ningún cliente la puede usar.")


def _lists(
    found: Diagnosis, settings: Settings, server: Server, where: str, wanted: frozenset[str]
) -> bool:
    try:
        seen = anyio.run(Upstream(_guard(server.url), timeout=_SECONDS).discover, server)
    except KronError:
        if settings.public_url:
            found.warn("public_url_unreachable", server.url, "Desde aquí no se llega.")
        else:
            found.fail("gateway_rejected", where, "Con una clave válida no se pudo listar.")
        return False
    names = {tool.name for tool in seen.tools} | {item.name for item in seen.rejected}
    if missing := sorted(wanted - names):
        found.fail("tools_not_served", where, f"No recibe {', '.join(missing)}.")
        return False
    found.passed.append(f"{where} entra con una clave y ve sus {len(names)} herramientas.")
    return True


def _call(found: Diagnosis, server: Server, call: Call) -> None:
    client = Upstream(_guard(server.url), timeout=_CALL_SECONDS)
    try:
        result = anyio.run(client.call, server, call.tool, call.arguments)
    except KronError as error:
        found.call_failed(error.code, call.tool)
        return
    if not result.is_error:
        found.passed.append(f"{call.tool} se ejecutó y contestó.")
        return
    text = str(result.content[0].get("text", "")) if result.content else ""
    code = _CODE.match(text)
    # Solo el código: el texto puede ser del servidor.
    found.call_failed(code[1] if code and code[1] in _OURS else "tool_error", call.tool)

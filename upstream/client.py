"""Descubrir y llamar a un servidor MCP por Streamable HTTP, en cualquier versión del protocolo.

Una conexión por operación: ninguna sesión se comparte entre personas. La credencial es la del
servidor; la de quien llama a KronMCP **nunca** se reenvía, como exige la especificación.
"""

import logging
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp_types import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    Implementation,
    InputRequiredResult,
    Tool,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from core import net, telemetry
from core.errors import (
    BlockedAddress,
    KronError,
    UnsafeDefinition,
    UnsafeResponse,
    UpstreamRejected,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from tools.model import Definition, Result
from tools.server import Discovery, Rejected, Server
from upstream.ids import unique_ids

# Ante una respuesta que no entiende, el SDK la cita en el registro: puede llevar datos personales
# o texto hecho para engañar a quien lo lea. Lo que falla se cuenta con ``_translate``.
for _name in ("mcp.client", "client"):
    logging.getLogger(_name).setLevel(logging.CRITICAL + 1)
MAX_TOOLS = 1000
MAX_PAGES = 50
MAX_TEXT = 8 * 1024 * 1024
# Lo que un servidor responde sin haber ejecutado nada. Un error interno (-32603) no lo asegura.
_REFUSALS = {PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS}
_NOT_SENT = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)


def _leaves(error: BaseException) -> Iterator[BaseException]:
    """El SDK agrupa los errores de sus tareas y encadena sus causas."""
    if isinstance(error, BaseExceptionGroup):
        for inner in error.exceptions:
            yield from _leaves(inner)
    else:
        yield error
        if error.__cause__ is not None:
            yield from _leaves(error.__cause__)


def _translate(error: Exception, *, sent: bool) -> KronError:
    """Sin el texto original: lo escribe el servidor y puede llevar datos o instrucciones."""
    leaves = list(_leaves(error))
    for leaf in leaves:
        if isinstance(leaf, BlockedAddress) or (isinstance(leaf, UnsafeResponse) and not sent):
            return leaf
    if not sent or any(isinstance(leaf, _NOT_SENT) for leaf in leaves):
        return UpstreamUnavailable("No se pudo conectar con el servidor de la herramienta.")
    for leaf in leaves:
        if isinstance(leaf, MCPError) and leaf.code in _REFUSALS:
            return UpstreamRejected(f"El servidor rechazó la llamada (código {leaf.code}).")
    return UpstreamUncertain(
        "El servidor no dio una respuesta válida. La operación pudo ejecutarse: compruébalo "
        "antes de repetirla."
    )


def _accept(tool: Tool) -> Definition | Rejected:
    try:
        return Definition.accept(
            tool.name,
            tool.input_schema,
            title=tool.title,
            description=tool.description,
            output_schema=tool.output_schema,
        )
    except UnsafeDefinition as error:
        return Rejected(tool.name, str(error))


class Upstream:
    def __init__(self, guard: net.Guard, *, timeout: float = 30) -> None:
        self._guard = guard
        self._timeout = timeout

    @asynccontextmanager
    async def _connect(self, server: Server) -> AsyncIterator[Client]:
        if server.protocol is None:
            mode = "auto"
        else:
            mode = server.protocol if server.protocol in MODERN_PROTOCOL_VERSIONS else "legacy"
        headers: dict[str, str] = {}
        if server.credential:
            headers[server.credential.header] = server.credential.value.reveal()
        telemetry.inject_trace_headers(headers)
        async with (
            net.client(self._guard, headers=headers, seconds=self._timeout) as http,
            Client(
                unique_ids(streamable_http_client(server.url, http_client=http)),
                mode=mode,
                client_info=Implementation(name="kronmcp", version="0"),
                read_timeout_seconds=self._timeout,
                # Valida con «jsonschema», que un esquema hostil puede bloquear. Lo hace el motor.
                validate_tool_results=False,
                cache=None,
            ) as client,
        ):
            yield client

    async def discover(self, server: Server) -> Discovery:
        """Lee sus herramientas. Las que no se pueden publicar se devuelven con el motivo."""
        found: list[Tool] = []
        try:
            async with self._connect(server) as client:
                cursor = None
                for _ in range(MAX_PAGES):
                    page = await client.list_tools(cursor=cursor)
                    found += page.tools
                    cursor = page.next_cursor
                    if cursor is None or len(found) > MAX_TOOLS:
                        break
                protocol, info = client.protocol_version, client.server_info
        except Exception as error:
            raise _translate(error, sent=False) from error
        if cursor is not None or len(found) > MAX_TOOLS:
            raise UpstreamRejected(f"El servidor ofrece más de {MAX_TOOLS} herramientas o páginas.")
        judged = [_accept(tool) for tool in found]
        accepted = [item for item in judged if isinstance(item, Definition)]
        rejected = [item for item in judged if isinstance(item, Rejected)]
        if sum(len(item.text) for item in accepted) > MAX_TEXT:
            raise UpstreamRejected("Las definiciones del servidor ocupan demasiado.")
        names = [item.name for item in accepted]
        repeated = {name for name in names if names.count(name) > 1}
        return Discovery(
            protocol=protocol,
            name=info.name if info else None,
            version=info.version if info else None,
            tools=tuple(item for item in accepted if item.name not in repeated),
            rejected=(*rejected, *(Rejected(n, "Nombre repetido.") for n in sorted(repeated))),
        )

    async def call(self, server: Server, tool: str, arguments: dict[str, Any]) -> Result:
        """Una llamada, un envío. Nunca se repite: el servidor pudo haberla ejecutado."""
        sent = False
        with telemetry.span(
            "kronmcp.upstream.call",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "mcp.method.name": "tools/call",
                "kronmcp.server": server.slug,
                "kronmcp.upstream.tool": tool,
                "kronmcp.upstream.protocol": server.protocol or "auto",
            },
        ) as current_span:
            try:
                async with self._connect(server) as client:
                    sent = True
                    answer = await client.session.call_tool(
                        tool, arguments, allow_input_required=True
                    )
            except Exception as error:
                translated = _translate(error, sent=sent)
                telemetry.mark_error(current_span, translated.code)
                raise translated from error
            if isinstance(answer, InputRequiredResult):
                refused = UpstreamRejected(
                    "La herramienta pide datos a la persona y aún no se admite."
                )
                telemetry.mark_error(current_span, refused.code)
                raise refused
            if answer.is_error:
                telemetry.mark_error(current_span, "tool_error")
            blocks = [
                block.model_dump(mode="json", by_alias=True, exclude_none=True)
                for block in answer.content
            ]
            for block in blocks:
                block.pop("_meta", None)
            return Result(tuple(blocks), answer.structured_content, answer.is_error)

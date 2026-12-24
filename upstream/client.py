"""Descubrir y llamar a un servidor MCP por Streamable HTTP, en cualquier versión del protocolo.

Una conexión por operación: ninguna sesión se comparte entre personas. La credencial es la del
servidor; la de quien llama a KronMCP **nunca** se reenvía, como exige la especificación.
"""

import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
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

from core import net
from core.errors import (
    BlockedAddress,
    KronError,
    UnsafeDefinition,
    UnsafeResponse,
    UpstreamRejected,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from core.secret import Secret
from tools.model import Definition, Result

MAX_TOOLS = 1000
MAX_PAGES = 50
_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
# Las pone el protocolo o el transporte. Una credencial no puede suplantarlas.
_RESERVED = re.compile(r"(?i)host|content-.*|accept.*|connection|transfer-encoding|mcp-.*")
# Lo que un servidor responde sin haber ejecutado nada. Un error interno (-32603) no lo asegura.
_REFUSALS = {PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS}
_NOT_SENT = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)


@dataclass(frozen=True)
class Credential:
    header: str
    value: Secret[str]

    def __post_init__(self) -> None:
        if not _HEADER.fullmatch(self.header) or _RESERVED.fullmatch(self.header):
            raise ValueError("cabecera no admitida para una credencial")
        value = self.value.reveal()
        if not value.isascii() or not value.isprintable():
            raise ValueError("la credencial tiene caracteres no admitidos")

    @classmethod
    def bearer(cls, token: Secret[str]) -> Credential:
        return cls("Authorization", Secret(f"Bearer {token.reveal()}"))


@dataclass(frozen=True)
class Server:
    slug: str
    url: str
    credential: Credential | None = None
    # La versión que se acordó al descubrirlo. Sin ella se pregunta en cada conexión.
    protocol: str | None = None


@dataclass(frozen=True)
class Rejected:
    name: str
    reason: str


@dataclass(frozen=True)
class Discovery:
    protocol: str
    name: str | None
    version: str | None
    tools: tuple[Definition, ...]
    rejected: tuple[Rejected, ...]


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
        headers = {}
        if server.credential:
            headers[server.credential.header] = server.credential.value.reveal()
        async with (
            net.client(self._guard, headers=headers, seconds=self._timeout) as http,
            Client(
                streamable_http_client(server.url, http_client=http),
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
        try:
            async with self._connect(server) as client:
                sent = True
                answer = await client.session.call_tool(tool, arguments, allow_input_required=True)
        except Exception as error:
            raise _translate(error, sent=sent) from error
        if isinstance(answer, InputRequiredResult):
            raise UpstreamRejected("La herramienta pide datos a la persona y aún no se admite.")
        blocks = [
            block.model_dump(mode="json", by_alias=True, exclude_none=True)
            for block in answer.content
        ]
        for block in blocks:
            block.pop("_meta", None)
        return Result(tuple(blocks), answer.structured_content, answer.is_error)

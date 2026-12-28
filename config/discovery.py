"""Une el registro con la red: pregunta a un servidor con los límites de esta instalación."""

import anyio
from django.conf import settings

from connectors.api import Api
from core.errors import UpstreamUnavailable
from core.net import Guard
from tools.server import Discovery, Server
from upstream.client import Upstream

# Para todo el descubrimiento: el límite del cliente es por respuesta, y puede haber muchas.
MAX_SECONDS: float = 60


def discover(server: Server) -> Discovery:
    return ask(server, settings.KRONMCP.private_servers)


def ask(server: Server, private: frozenset[str]) -> Discovery:
    async def go() -> Discovery:
        guard = Guard(private=private)
        with anyio.fail_after(MAX_SECONDS):
            source = Api(guard) if server.openapi else Upstream(guard)
            return await source.discover(server)

    try:
        return anyio.run(go)
    except TimeoutError:
        raise UpstreamUnavailable("El servidor tarda demasiado en contestar.") from None

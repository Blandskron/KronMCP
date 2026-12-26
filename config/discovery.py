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
    async def ask() -> Discovery:
        guard = Guard(private=settings.KRONMCP.private_servers)
        with anyio.fail_after(MAX_SECONDS):
            source = Api(guard) if server.openapi else Upstream(guard)
            return await source.discover(server)

    try:
        return anyio.run(ask)
    except TimeoutError:
        raise UpstreamUnavailable("El servidor tarda demasiado en contestar.") from None

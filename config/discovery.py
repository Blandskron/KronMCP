"""Une el registro con la red: pregunta a un servidor con los límites de esta instalación."""

from collections.abc import Callable
from typing import TYPE_CHECKING

import anyio
from django.conf import settings

from connectors.api import Api
from core.errors import UpstreamUnavailable
from core.net import Guard
from tools.server import Discovery, Server
from upstream.client import Upstream

if TYPE_CHECKING:
    from tenancy.models import Organization

# Para todo el descubrimiento: el límite del cliente es por respuesta, y puede haber muchas.
MAX_SECONDS: float = 60


def discover(server: Server) -> Discovery:
    return ask(server, settings.KRONMCP.private_servers)


def discover_for(organization: Organization) -> Callable[[Server], Discovery]:
    """Descubre un servidor aplicando la política de red efectiva de la organización."""
    # Diferido: «kronmcp init» importa «ask» sin haber inicializado Django.
    from tenancy.network import effective_private_servers

    allowed = effective_private_servers(organization, settings.KRONMCP.private_servers)
    return lambda server: ask(server, allowed)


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

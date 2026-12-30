"""Une los dos planos en un proceso, según su papel. Requiere ``django.setup()``."""

from typing import Any
from uuid import UUID

import anyio
from django.core.asgi import get_asgi_application
from django.db import Error, connection
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import BaseRoute, Mount, Route

from access.api_keys import identify
from connectors.api import Api
from core.net import Guard
from core.settings import Settings
from engine.engine import Engine, Identity, Invoke
from gateway.app import (
    GATEWAY_PATH,
    Access,
    Authenticate,
    AuthenticateGateway,
    Exhausted,
    Unavailable,
    build,
)
from gateway.limits import Limited, Limits
from registry.gateways import granted_in_gateway
from registry.models import McpServer
from registry.publishing import Granted, granted_to
from registry.services import reach
from tools.model import Publication, Result
from upstream.client import Upstream


def _database_answers() -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Error:
        return False
    finally:
        connection.close()
    return True


async def _live(request: Request) -> Response:
    """El proceso responde. No mira la base: reiniciarlo no la arreglaría."""
    return PlainTextResponse("ok")


def _readiness() -> Any:
    # Cualquiera puede llamarla: nunca ocupa más de una conexión.
    one = anyio.CapacityLimiter(1)

    async def ready(request: Request) -> Response:
        if await anyio.to_thread.run_sync(_database_answers, limiter=one):
            return PlainTextResponse("ok")
        return PlainTextResponse("la base de datos no responde", status_code=503)

    return ready


def _invoke(servers: dict[str, McpServer], upstream: Upstream, api: Api) -> Invoke:
    async def call(publication: Publication, arguments: dict[str, Any]) -> Result:
        # La credencial se abre aquí, y no al listar: solo si se va a usar.
        server = await anyio.to_thread.run_sync(reach, servers[publication.server])
        definition = publication.definition
        if definition.operation:
            return await api.call(server, definition.operation, arguments)
        return await upstream.call(server, definition.name, arguments)

    return call


def _access_for(key_id: UUID, granted: tuple[Granted, ...], upstream: Upstream, api: Api) -> Access:
    publications = [item.publication for item in granted]
    servers = {item.server.slug: item.server for item in granted}
    identity = Identity(str(key_id), frozenset(item.name for item in publications))
    return Access(identity, Engine(publications, _invoke(servers, upstream, api)))


def _authenticate(upstream: Upstream, api: Api, limits: Limits) -> Authenticate:
    def read(key: str) -> Access | None:
        try:
            found = identify(key)
            if found:
                limits.spend(str(found))
            granted = granted_to(found) if found else ()
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        if found is None:
            return None
        return _access_for(found, granted, upstream, api)

    async def authenticate(key: str) -> Access | None:
        return await anyio.to_thread.run_sync(read, key)

    return authenticate


def _authenticate_gateway(upstream: Upstream, api: Api, limits: Limits) -> AuthenticateGateway:
    def read(key: str, gateway: str) -> Access | None:
        try:
            gateway_id = UUID(gateway)
        except ValueError:
            return None
        if str(gateway_id) != gateway:
            return None
        try:
            found = identify(key)
            if found:
                limits.spend(str(found))
            granted = granted_in_gateway(found, gateway_id) if found else None
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        if found is None or granted is None:
            return None
        return _access_for(found, granted, upstream, api)

    async def authenticate(key: str, gateway: str) -> Access | None:
        return await anyio.to_thread.run_sync(read, key, gateway)

    return authenticate


def _gateway(settings: Settings) -> Starlette:
    local = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
    hosts = [settings.public_url.partition("://")[2]] if settings.public_url else local
    guard = Guard(private=settings.private_servers)
    limits = Limits(settings.calls_per_minute, settings.calls_at_once)
    upstream, api = Upstream(guard), Api(guard)
    return build(
        _authenticate(upstream, api, limits),
        hosts=hosts,
        limits=limits,
        gateway_authenticate=_authenticate_gateway(upstream, api, limits),
    )


def create(settings: Settings) -> Starlette:
    routes: list[BaseRoute] = [Route("/livez", _live), Route("/readyz", _readiness())]
    lifespan = None
    if settings.role.has_gateway:
        gateway = _gateway(settings)
        routes.append(Route("/mcp", gateway))
        routes.append(Route(GATEWAY_PATH, gateway))
        # Starlette no arranca por su cuenta las aplicaciones que contiene.
        lifespan = gateway.router.lifespan_context
    if settings.role.has_console:
        console: Any = get_asgi_application()
        routes.append(Mount("", console))
    return Starlette(routes=routes, lifespan=lifespan)

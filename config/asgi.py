"""Une los dos planos en un proceso, según su papel. Requiere ``django.setup()``."""

from typing import Any

import anyio
from django.core.asgi import get_asgi_application
from django.db import Error, connection
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import BaseRoute, Mount, Route

from access.api_keys import identify
from core.errors import UnknownTool
from core.settings import Settings
from engine.engine import Engine, Identity
from gateway.app import Unavailable, build
from tools.model import Publication, Result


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


def _identify(key: str) -> Identity | None:
    try:
        found = identify(key)
    except Error:
        # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
        raise Unavailable from None
    finally:
        connection.close()
    # Todavía no se puede conceder nada (T1-08).
    return Identity(str(found), frozenset()) if found else None


async def _authenticate(key: str) -> Identity | None:
    return await anyio.to_thread.run_sync(_identify, key)


async def _nothing(publication: Publication, arguments: dict[str, Any]) -> Result:
    raise UnknownTool("No hay nada publicado.")


def _gateway(settings: Settings) -> Starlette:
    """Con una clave se entra, pero aún no hay nada publicado (T1-08)."""
    empty = Engine([], _nothing)
    local = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
    hosts = [settings.public_url.partition("://")[2]] if settings.public_url else local
    return build(lambda: empty, _authenticate, hosts=hosts)


def create(settings: Settings) -> Starlette:
    routes: list[BaseRoute] = [Route("/livez", _live), Route("/readyz", _readiness())]
    lifespan = None
    if settings.role.has_gateway:
        gateway = _gateway(settings)
        routes.append(Route("/mcp", gateway))
        # Starlette no arranca por su cuenta las aplicaciones que contiene.
        lifespan = gateway.router.lifespan_context
    if settings.role.has_console:
        console: Any = get_asgi_application()
        routes.append(Mount("", console))
    return Starlette(routes=routes, lifespan=lifespan)

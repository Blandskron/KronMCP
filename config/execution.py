"""Ejecución real de una publicación por el mismo motor que /mcp (T1-11)."""

import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

import anyio

from connectors.api import Api
from core.net import Guard
from engine.engine import Engine, Identity, Record, log
from engine.resilience import Policy, Resilience
from tools.model import Publication, Result
from tools.server import Server
from upstream.client import Upstream

if TYPE_CHECKING:
    from registry.testing import ToolTestOutcome


def run_publication(
    publication: Publication,
    server: Server,
    arguments: Mapping[str, Any],
    *,
    actor_id: str,
    server_id: str,
    private_servers: frozenset[str],
    timeout: float = 30.0,
) -> ToolTestOutcome:
    """Ejecuta ``publication`` mediante ``Engine`` + Agnara + ``Guard`` + ``Resilience``."""
    # Importación diferida para que «config.settings» pueda cargar antes de «django.setup()».
    from registry.testing import ToolTestOutcome

    guard = Guard(private=private_servers)
    upstream, api = Upstream(guard), Api(guard)
    resilience = Resilience(Policy(attempt_timeout=timeout))

    async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
        if publication.definition.operation is not None:
            return await api.call(server, publication.definition.operation, arguments)
        return await upstream.call(server, publication.definition.name, arguments)

    recorded: list[Record] = []

    def observe(entry: Record) -> None:
        recorded.append(entry)
        log(entry)

    engine = Engine(
        [publication],
        invoke,
        timeout=timeout,
        observe=observe,
        resilience=resilience,
        server_key=lambda _pub: server_id,
    )
    identity = Identity(actor_id, frozenset({publication.name}))

    async def _go() -> ToolTestOutcome:
        started = time.monotonic()
        outcome = await engine.call(identity, publication.name, dict(arguments))
        elapsed = (
            recorded[-1].milliseconds if recorded else round((time.monotonic() - started) * 1000)
        )
        return ToolTestOutcome(
            execution=outcome.execution,
            tool_name=publication.name,
            milliseconds=elapsed,
            result=outcome.result,
            code=outcome.code,
            message=outcome.message,
        )

    return anyio.run(_go)

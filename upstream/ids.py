"""Que ninguna petición repita el ``id`` de otra, tampoco el de otra conexión.

El SDK los numera desde 1 en cada conexión, y aquí hay una por operación: todas las llamadas
llevarían el mismo. JSON-RPC lo permite, pero hay servidores que lo usan para no hacer dos veces lo
mismo, y a una llamada nueva le darían el resultado de otra.

El SDK no deja elegirlo al llamar, así que se cambia en el transporte: ``3`` sale como ``«uuid»-3``
y vuelve como ``3``.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from typing import Any, Self
from uuid import uuid4

from mcp.client import Transport
from mcp.shared.message import SessionMessage
from mcp.shared.subscriptions import SUBSCRIPTION_ID_META_KEY
from mcp_types import JSONRPCError, JSONRPCNotification, JSONRPCRequest, JSONRPCResponse


@dataclass
class _Stream:
    # Un extremo del transporte. El SDK no publica el nombre de su tipo.
    inner: Any
    prefix: str

    async def aclose(self) -> None:
        await self.inner.aclose()

    async def __aenter__(self) -> Self:
        await self.inner.__aenter__()
        return self

    async def __aexit__(self, *error: Any) -> bool | None:
        closed: bool | None = await self.inner.__aexit__(*error)
        return closed


class _Outgoing(_Stream):
    async def send(self, item: SessionMessage, /) -> None:
        message = item.message
        if isinstance(message, JSONRPCRequest):
            message = message.model_copy(update={"id": f"{self.prefix}{message.id}"})
        elif isinstance(message, JSONRPCNotification) and message.method.endswith("/cancelled"):
            # Con el mismo que salió: el transporte busca por él qué envío cortar.
            params = dict(message.params or {})
            params["requestId"] = f"{self.prefix}{params.get('requestId')}"
            message = message.model_copy(update={"params": params})
        await self.inner.send(replace(item, message=message))


class _Incoming(_Stream):
    async def receive(self) -> SessionMessage | Exception:
        item: SessionMessage | Exception = await self.inner.receive()
        return self._restore(item)

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> SessionMessage | Exception:
        item: SessionMessage | Exception = await self.inner.__anext__()
        return self._restore(item)

    def _restore(self, item: SessionMessage | Exception) -> SessionMessage | Exception:
        if isinstance(item, Exception):
            return item
        message = item.message
        if isinstance(message, JSONRPCResponse | JSONRPCError) and isinstance(message.id, str):
            updates: dict[str, Any] = {"id": message.id.removeprefix(self.prefix)}
            if isinstance(message, JSONRPCResponse) and isinstance(message.result, dict):
                meta = message.result.get("_meta")
                if isinstance(meta, dict) and isinstance(meta.get(SUBSCRIPTION_ID_META_KEY), str):
                    new_meta = dict(meta)
                    new_meta[SUBSCRIPTION_ID_META_KEY] = new_meta[
                        SUBSCRIPTION_ID_META_KEY
                    ].removeprefix(self.prefix)
                    new_result = dict(message.result)
                    new_result["_meta"] = new_meta
                    updates["result"] = new_result
            message = message.model_copy(update=updates)
        elif isinstance(message, JSONRPCNotification) and isinstance(message.params, dict):
            meta = message.params.get("_meta")
            if isinstance(meta, dict) and isinstance(meta.get(SUBSCRIPTION_ID_META_KEY), str):
                new_meta = dict(meta)
                new_meta[SUBSCRIPTION_ID_META_KEY] = new_meta[
                    SUBSCRIPTION_ID_META_KEY
                ].removeprefix(self.prefix)
                new_params = dict(message.params)
                new_params["_meta"] = new_meta
                message = message.model_copy(update={"params": new_params})
        return replace(item, message=message)


@asynccontextmanager
async def unique_ids(transport: Transport) -> AsyncIterator[tuple[_Incoming, _Outgoing]]:
    prefix = f"{uuid4().hex}-"
    async with transport as (incoming, outgoing):
        yield _Incoming(incoming, prefix), _Outgoing(outgoing, prefix)

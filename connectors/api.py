"""Leer el OpenAPI de una API y llamar a sus operaciones. Un envío por llamada, sin repetir."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2

from connectors.document import read
from core import net, telemetry
from core.errors import (
    BlockedAddress,
    KronError,
    UnsafeResponse,
    UpstreamRejected,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from tools.model import Result
from tools.operation import BODY, Operation, encodable
from tools.server import Discovery, Server

_NOT_SENT = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)


def _origin(url: str) -> tuple[str, str, int | None]:
    parsed = httpx2.URL(url)
    return parsed.scheme, parsed.host, parsed.port


class Api:
    def __init__(self, guard: net.Guard, *, timeout: float = 30) -> None:
        self._guard = guard
        self._timeout = timeout

    @asynccontextmanager
    async def _connect(self, server: Server, to: str) -> AsyncIterator[httpx2.AsyncClient]:
        headers = {"Accept": "application/json"}
        # Solo a la dirección que escribió quien instala, esté donde esté el documento.
        if server.credential and _origin(to) == _origin(server.url):
            headers[server.credential.header] = server.credential.value.reveal()
        async with net.client(self._guard, headers=headers, seconds=self._timeout) as http:
            yield http

    async def discover(self, server: Server) -> Discovery:
        if server.openapi is None:  # pragma: no cover
            raise TypeError("sin documento OpenAPI no se sabe qué ofrece")
        text = server.openapi.text or await self._download(server, server.openapi.url)
        return read(text, server.credential.header if server.credential else None)

    async def _download(self, server: Server, url: str) -> str:
        try:
            async with self._connect(server, url) as http:
                response = await http.get(url)
                if response.status_code != 200:
                    raise UpstreamRejected(
                        f"Al pedir su OpenAPI contesta {response.status_code}, no 200."
                    )
                return response.content.decode("utf-8")
        except BlockedAddress, UnsafeResponse:
            raise
        except httpx2.HTTPError:
            raise UpstreamUnavailable("No se pudo conectar con la API.") from None
        except UnicodeDecodeError:
            raise UpstreamRejected("Su documento OpenAPI no es UTF-8.") from None

    async def call(self, server: Server, operation: Operation, arguments: dict[str, Any]) -> Result:
        url = server.url.rstrip("/") + operation.target(arguments)
        content, headers = None, {}
        if operation.body and BODY in arguments:
            content = encodable(BODY, json.dumps(arguments[BODY], ensure_ascii=False)).encode()
            headers["Content-Type"] = "application/json"
        with telemetry.span(
            "kronmcp.connector.call",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "http.request.method": operation.method,
                # Plantilla de ruta de OpenAPI, nunca la URL con valores de argumentos.
                "url.template": operation.path,
                "kronmcp.server": server.slug,
            },
        ) as current_span:
            telemetry.inject_trace_headers(headers)
            try:
                async with self._connect(server, url) as http:
                    response = await http.request(
                        operation.method, url, content=content, headers=headers
                    )
            except BlockedAddress as error:
                telemetry.mark_error(current_span, error.code)
                raise
            except _NOT_SENT:
                unavailable = UpstreamUnavailable("No se pudo conectar con la API.")
                telemetry.mark_error(current_span, unavailable.code)
                raise unavailable from None
            except httpx2.HTTPError, UnsafeResponse:
                uncertain = _uncertain("La API no dio una respuesta válida.")
                telemetry.mark_error(current_span, uncertain.code)
                raise uncertain from None
            current_span.set_attribute("http.response.status_code", response.status_code)
            try:
                result = _result(response)
            except KronError as error:
                telemetry.mark_error(current_span, error.code)
                raise
            if result.is_error:
                telemetry.mark_error(current_span, "tool_error")
            return result


def _uncertain(what: str) -> KronError:
    return UpstreamUncertain(
        f"{what} La operación pudo ejecutarse: compruébalo antes de repetirla."
    )


def _result(response: httpx2.Response) -> Result:
    status = response.status_code
    failed = 400 <= status < 500
    if not failed and not 200 <= status < 300:
        # Sin su texto: el fallo de un servidor suele llevar datos internos.
        raise _uncertain(f"La API contestó con un fallo ({status}).")
    try:
        text = response.content.decode("utf-8")
    except UnicodeDecodeError:
        text = f"La respuesta no es texto ({len(response.content)} bytes)."
    if failed:
        # Con su texto: suele decir qué dato está mal, y así se puede corregir.
        text = f"La API contestó {status}. {text}".strip()
    return Result(
        ({"type": "text", "text": text or f"Hecho ({status}), sin más datos."},), None, failed
    )

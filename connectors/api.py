"""Leer el OpenAPI de una API y llamar a sus operaciones. Un envío por llamada, sin repetir."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2

from connectors.custom import read_graphql, read_rest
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
            raise TypeError(
                "sin documento OpenAPI ni definición REST/GraphQL no se sabe qué ofrece"
            )
        if server.openapi.format == "rest":
            return read_rest(server.openapi.text)
        if server.openapi.format == "graphql":
            return read_graphql(server.openapi.text)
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
        content: bytes | None = None
        headers: dict[str, str] = {}
        if operation.graphql is not None:
            url = server.url.rstrip("/") + operation.path
            payload = operation.graphql.payload(arguments)
            content = encodable("variables", json.dumps(payload, ensure_ascii=False)).encode()
            headers["Content-Type"] = "application/json"
        else:
            url = server.url.rstrip("/") + operation.target(arguments)
            if operation.body and BODY in arguments:
                content = encodable(BODY, json.dumps(arguments[BODY], ensure_ascii=False)).encode()
                headers["Content-Type"] = "application/json"
        with telemetry.span(
            "kronmcp.connector.call",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "http.request.method": operation.method,
                # Plantilla de ruta, nunca la URL con valores ni variables GraphQL.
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
                result = (
                    _graphql_result(response)
                    if operation.graphql is not None
                    else _result(response)
                )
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


def _graphql_result(response: httpx2.Response) -> Result:
    """Interpreta una respuesta GraphQL sobre HTTP: HTTP 200 con ``errors`` cuenta como error."""
    base = _result(response)
    if base.is_error:
        return base
    text = str(base.content[0].get("text", ""))
    try:
        parsed = json.loads(text)
    except ValueError:
        raise _uncertain("El servidor GraphQL no devolvió JSON válido.") from None
    if not isinstance(parsed, dict):
        raise _uncertain("El servidor GraphQL no devolvió un objeto JSON.")
    errors = parsed.get("errors")
    has_errors = isinstance(errors, list) and len(errors) > 0
    return Result(base.content, None, has_errors)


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

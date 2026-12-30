"""Hospedador de conectores del contrato ``kronmcp-connector`` dentro de KronMCP (T3-06).

Adapta cualquier ``kronmcp_connector.Connector`` a los contratos existentes ``Discovery`` e
``Invoke`` sin tocar el motor (``engine``). Aplica simultáneamente:
- las declaraciones del manifiesto (destinos y secretos declarados);
- la guardia de red ``core.net.Guard`` en toda salida HTTP o TCP;
- aislamiento de secretos mediante ``core.secret.Secret``;
- validación estricta de definiciones con ``Definition.accept`` (las sugerencias de efectos del
  conector nunca sustituyen la clasificación humana).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Protocol
from urllib.parse import urlencode

import httpx2
from kronmcp_connector import (
    Connector,
    ConnectorConfigError,
    ConnectorDestinationDenied,
    ConnectorError,
    ConnectorInputError,
    ConnectorManifest,
    ConnectorSecretDenied,
    ConnectorUnavailable,
    ConnectorUncertain,
    HttpResponse,
    ToolOutput,
)

from core import net, telemetry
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
from tools.model import Definition, Publication, Result
from tools.server import Discovery, Rejected


class ConnectorInvoke(Protocol):
    async def __call__(self, publication: Publication, arguments: dict[str, Any]) -> Result: ...


_NOT_SENT = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})


class HostedContext:
    """Contexto de ejecución para un conector, protegido por su manifiesto y ``core.net.Guard``."""

    def __init__(
        self,
        manifest: ConnectorManifest,
        guard: net.Guard,
        *,
        secrets: Mapping[str, Secret[str]] | None = None,
        caller_identity: str | None = None,
    ) -> None:
        self._manifest = manifest
        self._guard = guard
        self._secrets = dict(secrets or {})
        self._caller_identity = caller_identity

    @property
    def caller_identity(self) -> str | None:
        return self._caller_identity

    def secret(self, name: str) -> str | None:
        if name not in self._manifest.secret_names():
            raise ConnectorSecretDenied(
                f"El conector «{self._manifest.id}» pidió un secreto no declarado: {name}."
            )
        wrapped = self._secrets.get(name)
        return wrapped.reveal() if wrapped is not None else None

    async def check_destination(self, scheme: str, host: str, port: int) -> str:
        if not self._manifest.allows_destination(scheme, host, port):
            raise ConnectorDestinationDenied(
                f"El conector «{self._manifest.id}» intentó salir a un destino no declarado: "
                f"{scheme}://{host}:{port}."
            )
        try:
            return await self._guard.resolve_host(host, port, tls=(scheme != "http"))
        except BlockedAddress as error:
            raise ConnectorDestinationDenied(str(error)) from None

    async def http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        seconds: float = 30.0,
    ) -> HttpResponse:
        verb = method.strip().upper()
        if verb not in _HTTP_METHODS:
            raise ConnectorInputError(f"Método HTTP no admitido: {method!r}.")
        self._manifest.allows_url(url)
        target = f"{url}?{urlencode(params)}" if params else url
        req_headers = dict(headers or {})
        content: bytes | None = None
        if json_body is not None:
            content = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Accept", "application/json")
        telemetry.inject_trace_headers(req_headers)
        try:
            async with net.client(self._guard, headers=req_headers, seconds=seconds) as http:
                response = await http.request(verb, target, content=content)
        except BlockedAddress as error:
            raise ConnectorDestinationDenied(str(error)) from None
        except _NOT_SENT:
            raise ConnectorUnavailable("No se pudo conectar con el destino del conector.") from None
        except httpx2.HTTPError, UnsafeResponse:
            raise ConnectorUncertain(
                "El destino del conector no dio una respuesta válida."
            ) from None
        return HttpResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=response.content,
        )


def _scrub_secrets(text: str, secrets: Mapping[str, Secret[str]]) -> str:
    cleaned = text
    for wrapped in secrets.values():
        raw = wrapped.reveal()
        if raw and raw in cleaned:
            cleaned = cleaned.replace(raw, "[secreto-oculto]")
    return cleaned


def _to_result(output: ToolOutput, secrets: Mapping[str, Secret[str]]) -> Result:
    blocks: list[dict[str, Any]] = []
    for block in output.content:
        copied = dict(block)
        if copied.get("type") == "text" and isinstance(copied.get("text"), str):
            copied["text"] = _scrub_secrets(copied["text"], secrets)
        blocks.append(copied)
    structured = output.structured
    if structured is not None and secrets:
        serialized = json.dumps(structured, ensure_ascii=False)
        scrubbed = _scrub_secrets(serialized, secrets)
        if scrubbed != serialized:
            structured = json.loads(scrubbed)
    return Result(tuple(blocks), structured, output.is_error)


class ConnectorHost:
    """Puente entre un conector ``kronmcp-connector`` y ``Discovery`` / ``Invoke`` de KronMCP."""

    def __init__(
        self,
        connector: Connector,
        guard: net.Guard,
        *,
        secrets: Mapping[str, Secret[str]] | None = None,
    ) -> None:
        self._connector = connector
        self._guard = guard
        self._secrets = dict(secrets or {})
        self._manifest = self._validate_manifest()

    def _validate_manifest(self) -> ConnectorManifest:
        try:
            manifest = self._connector.manifest()
        except ConnectorError as error:
            raise UpstreamRejected(str(error)) from None
        if not isinstance(manifest, ConnectorManifest):
            raise UpstreamRejected("El conector no devolvió un ConnectorManifest válido.")
        return manifest

    @property
    def manifest(self) -> ConnectorManifest:
        return self._manifest

    def _context(self, caller_identity: str | None = None) -> HostedContext:
        return HostedContext(
            self._manifest,
            self._guard,
            secrets=self._secrets,
            caller_identity=caller_identity,
        )

    async def discover(self) -> Discovery:
        """Descubre herramientas del conector y las somete a ``Definition.accept``."""
        ctx = self._context()
        try:
            specs = await self._connector.discover(ctx)
        except ConnectorDestinationDenied as error:
            raise BlockedAddress(str(error)) from None
        except ConnectorUnavailable as error:
            raise UpstreamUnavailable(str(error)) from None
        except ConnectorError as error:
            raise UpstreamRejected(str(error)) from None
        tools: list[Definition] = []
        rejected: list[Rejected] = []
        seen: set[str] = set()
        for spec in specs:
            if spec.name in seen:
                rejected.append(Rejected(spec.name, "Nombre de herramienta repetido."))
                continue
            seen.add(spec.name)
            try:
                definition = Definition.accept(
                    spec.name,
                    dict(spec.input_schema),
                    title=spec.title,
                    description=spec.description,
                    output_schema=None if spec.output_schema is None else dict(spec.output_schema),
                )
                tools.append(definition)
            except UnsafeDefinition as error:
                rejected.append(Rejected(spec.name, str(error)))
        return Discovery(
            protocol=f"connector:{self._manifest.id}",
            name=self._manifest.name,
            version=self._manifest.version,
            tools=tuple(tools),
            rejected=tuple(rejected),
        )

    async def call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        caller_identity: str | None = None,
    ) -> Result:
        missing = [
            name
            for name in sorted(self._manifest.required_secrets())
            if name not in self._secrets or not self._secrets[name].reveal()
        ]
        if missing:
            raise UpstreamUnavailable(
                f"Falta configurar un secreto obligatorio del conector «{self._manifest.id}»."
            )
        ctx = self._context(caller_identity=caller_identity)
        with telemetry.span(
            "kronmcp.connector.call",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "kronmcp.connector": self._manifest.id,
                "kronmcp.tool": tool_name,
            },
        ) as span:
            try:
                output = await self._connector.invoke(tool_name, arguments, ctx)
            except ConnectorDestinationDenied as error:
                err = BlockedAddress(str(error))
                telemetry.mark_error(span, err.code)
                raise err from None
            except ConnectorSecretDenied:
                err_sec = UpstreamRejected("El conector pidió un secreto que no declaró.")
                telemetry.mark_error(span, err_sec.code)
                raise err_sec from None
            except ConnectorInputError as error:
                telemetry.mark_error(span, "tool_error")
                return Result(
                    ({"type": "text", "text": _scrub_secrets(str(error), self._secrets)},),
                    None,
                    True,
                )
            except ConnectorUnavailable as error:
                unavail = UpstreamUnavailable(_scrub_secrets(str(error), self._secrets))
                telemetry.mark_error(span, unavail.code)
                raise unavail from None
            except ConnectorUncertain as error:
                uncertain = UpstreamUncertain(_scrub_secrets(str(error), self._secrets))
                telemetry.mark_error(span, uncertain.code)
                raise uncertain from None
            except (ConnectorConfigError, ConnectorError) as error:
                rejected = UpstreamRejected(_scrub_secrets(str(error), self._secrets))
                telemetry.mark_error(span, rejected.code)
                raise rejected from None
            except KronError as error:
                telemetry.mark_error(span, error.code)
                raise
            except Exception:
                # Nunca exponer trazas ni detalles crudos de código ajeno.
                uncertain = UpstreamUncertain(
                    f"El conector «{self._manifest.id}» falló inesperadamente."
                )
                telemetry.mark_error(span, uncertain.code)
                raise uncertain from None
            if not isinstance(output, ToolOutput):
                uncertain = UpstreamUncertain("El conector no devolvió un ToolOutput válido.")
                telemetry.mark_error(span, uncertain.code)
                raise uncertain
            result = _to_result(output, self._secrets)
            if result.is_error:
                telemetry.mark_error(span, "tool_error")
            return result

    def as_invoke(self, *, caller_identity: str | None = None) -> ConnectorInvoke:
        """Devuelve un ``Invoke`` compatible directamente con ``engine.Engine``."""

        async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
            return await self.call(
                publication.definition.name,
                arguments,
                caller_identity=caller_identity,
            )

        return invoke

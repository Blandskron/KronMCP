"""Conector de ejemplo de un tercero: consulta el estado y los incidentes de una página de estado.

No importa nada de KronMCP (ni Django, ni Agnara, ni core): depende únicamente del contrato
``kronmcp_connector`` y declara de forma explícita su destino, permiso y secreto opcional.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from kronmcp_connector import (
    ConnectorContext,
    ConnectorInputError,
    ConnectorManifest,
    DestinationRule,
    EffectHint,
    PermissionDeclaration,
    SecretRequirement,
    ToolOutput,
    ToolSpec,
)


class StatusPageConnector:
    """Conector de solo lectura para consultar una API de estado de servicios."""

    def __init__(self, base_url: str = "https://status.example.com") -> None:
        parsed = urlsplit(base_url.rstrip("/"))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url debe ser una URL http:// o https:// válida.")
        self._base_url = base_url.rstrip("/")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)

    def manifest(self) -> ConnectorManifest:
        return ConnectorManifest(
            id="status-page",
            name="Status Page (ejemplo de tercero)",
            version="0.1.0",
            description="Consulta el estado de componentes e incidentes en una API de estado.",
            destinations=(
                DestinationRule(
                    scheme=self._scheme,
                    host=self._host,
                    port=self._port,
                    reason="API de estado del servicio consultado.",
                ),
            ),
            permissions=(
                PermissionDeclaration(
                    name="status:read",
                    description="Leer el estado actual de los componentes e incidentes activos.",
                    required=True,
                ),
            ),
            secrets=(
                SecretRequirement(
                    name="STATUS_API_TOKEN",
                    description="Token Bearer para la API de estado.",
                    required=True,
                ),
            ),
            read_only=True,
        )

    async def discover(self, ctx: ConnectorContext) -> tuple[ToolSpec, ...]:
        return (
            ToolSpec(
                name="summary",
                title="Resumen de estado",
                description="Devuelve el estado global y de cada componente del servicio.",
                input_schema={
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
                suggested_effects=(EffectHint.READ,),
                repeatable=True,
            ),
            ToolSpec(
                name="list_incidents",
                title="Incidentes recientes",
                description="Lista incidentes filtrados por estado (open o resolved).",
                input_schema={
                    "type": "object",
                    "properties": {
                        "state": {
                            "type": "string",
                            "enum": ["open", "resolved"],
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 50,
                        },
                    },
                    "required": [],
                    "additionalProperties": False,
                },
                suggested_effects=(EffectHint.READ,),
                repeatable=True,
            ),
        )

    async def invoke(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        ctx: ConnectorContext,
    ) -> ToolOutput:
        if tool_name not in {"summary", "list_incidents"}:
            raise ConnectorInputError(f"Herramienta desconocida en status-page: {tool_name}.")
        token = ctx.secret("STATUS_API_TOKEN")
        if not token:
            return ToolOutput.error("Falta configurar el secreto STATUS_API_TOKEN.")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if tool_name == "summary":
            response = await ctx.http_request(
                "GET", f"{self._base_url}/api/v1/summary", headers=headers
            )
        else:
            params: dict[str, str] = {}
            if "state" in arguments:
                params["state"] = str(arguments["state"])
            if "limit" in arguments:
                params["limit"] = str(arguments["limit"])
            response = await ctx.http_request(
                "GET",
                f"{self._base_url}/api/v1/incidents",
                headers=headers,
                params=params or None,
            )
        if response.status_code >= 400:
            return ToolOutput.error(f"La API de estado contestó {response.status_code}.")
        return ToolOutput.json(response.json())

"""Cliente HTTP protegido para importar metadatos del registro oficial MCP (T2-12, ADR-15).

Toda conexión sale a través de ``core.net.Guard`` sin redirecciones, con tope de tamaño y
plazo fijo. Lo importado jamás activa servidores: solo alimenta entradas apagadas del catálogo.
"""

from typing import Any
from urllib.parse import urlencode

import anyio
import httpx2

from core import net
from core.errors import KronError

MAX_REGISTRY_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 15.0


class RegistryFetchError(KronError):
    code = "registry_unavailable"


async def fetch_official_registry(
    registry_url: str,
    guard: net.Guard,
    *,
    query: str = "",
    limit: int = 50,
    seconds: float = DEFAULT_TIMEOUT,
) -> Any:
    """Lee una página de servidores del registro oficial MCP configurado."""
    base = net.address(registry_url).rstrip("/")
    params: dict[str, str] = {"limit": str(max(1, min(limit, 100)))}
    if query.strip():
        params["search"] = query.strip()[:100]
    target = f"{base}?{urlencode(params)}" if "?" not in base else f"{base}&{urlencode(params)}"
    try:
        async with net.client(
            guard, headers={"Accept": "application/json"}, seconds=seconds
        ) as http:
            response = await http.get(target)
    except KronError:
        raise
    except httpx2.HTTPError:
        raise RegistryFetchError("No se pudo consultar el registro MCP configurado.") from None
    if response.status_code != 200:
        raise RegistryFetchError(
            f"El registro MCP respondió con estado HTTP {response.status_code}."
        )
    if len(response.content) > MAX_REGISTRY_BYTES:
        raise RegistryFetchError("La respuesta del registro MCP supera el tamaño máximo.")
    try:
        return response.json()
    except ValueError:
        raise RegistryFetchError("El registro MCP no devolvió JSON válido.") from None


def fetch_official_registry_sync(
    registry_url: str,
    guard: net.Guard,
    *,
    query: str = "",
    limit: int = 50,
    seconds: float = DEFAULT_TIMEOUT,
) -> Any:
    """Envoltorio síncrono para servicios de dominio de Django."""
    return anyio.run(
        lambda: fetch_official_registry(
            registry_url, guard, query=query, limit=limit, seconds=seconds
        )
    )

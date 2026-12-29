"""Plantilla mínima de servidor MCP por Streamable HTTP con el SDK oficial (mcp 2.4).

Pensada para correr en la red interna de Compose junto a KronMCP.
No pide clave: no la abras a otra red sin comprobar una credencial en ``Authorization``.
"""

import os

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

mcp = MCPServer("mi-proyecto")


@mcp.tool()
def buscar_pedido(numero: int) -> dict[str, str]:
    """Devuelve el estado de un pedido por su número."""
    return {"numero": str(numero), "estado": "enviado"}  # Aquí, tu código.


_hosts = [
    item.strip()
    for item in os.environ.get("ALLOWED_HOSTS", "mi-mcp:9000,localhost:9000,127.0.0.1:9000").split(
        ","
    )
    if item.strip()
]

app = mcp.streamable_http_app(
    stateless_http=True,
    transport_security=TransportSecuritySettings(allowed_hosts=_hosts, allowed_origins=[]),
)

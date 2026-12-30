"""Única salida de red. Resuelve, comprueba y fija la IP antes de conectar.

Un gateway MCP se conecta a direcciones que alguien escribe: sin esto, quien registra un
servidor leería la red interna o los metadatos de la nube. Se comprueba **en cada conexión**, no
al registrar: el DNS puede cambiar después. Detalle en SECURITY.md, A-04.
"""

import ipaddress
import logging
import socket
import ssl
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from functools import cache

import anyio
import httpx2

from core.errors import BlockedAddress, KronError, UnsafeResponse

type IP = ipaddress.IPv4Address | ipaddress.IPv6Address

# Metadatos de nubes que no son de enlace local. No se pueden autorizar.
_METADATA = frozenset(map(ipaddress.ip_address, ("100.100.100.200", "fd00:ec2::254")))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Lo único que IPv6 reparte en Internet. Lo demás no es público, aunque no conste como privado.
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")

MAX_RESPONSE = 8 * 1024 * 1024
# httpx2 escribe en INFO la URL saliente completa, que en conectores OpenAPI contiene argumentos.
for _logger in ("httpx2", "httpcore2"):
    logging.getLogger(_logger).setLevel(logging.CRITICAL + 1)


def _plain(address: str) -> IP:
    """Una IPv4 envuelta en IPv6 (mapeada, 6to4 o NAT64) se juzga como lo que es."""
    ip = ipaddress.ip_address(address.partition("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64:
            return ipaddress.IPv4Address(ip.packed[-4:])
        return ip.ipv4_mapped or ip.sixtofour or ip
    return ip


def _public(ip: IP) -> bool:
    return ip.is_global and (ip.version == 4 or ip in _GLOBAL_V6)


def _well_formed(url: httpx2.URL) -> None:
    if url.scheme not in ("http", "https") or not url.host:
        raise BlockedAddress("La dirección debe empezar por http:// o https://.")
    if url.userinfo:
        raise BlockedAddress("La dirección no puede llevar usuario ni contraseña.")


def address(text: str) -> str:
    """La dirección en su forma normal, para guardarla. A dónde lleva se mira al conectar."""
    try:
        url = httpx2.URL(text.strip())
    except httpx2.InvalidURL, ValueError:
        raise BlockedAddress("La dirección no es válida.") from None
    _well_formed(url)
    # Los nombres quedan en «punycode»: una letra que imita a otra se ve.
    return str(url)


@dataclass(frozen=True)
class Guard:
    """``private``: destinos ``servidor:puerto`` de la red propia que autoriza la instalación."""

    private: frozenset[str] = frozenset()
    max_response: int = MAX_RESPONSE

    def check(self, host: str, port: int, scheme: str, addresses: list[str]) -> str:
        """La IP a la que se conectará. Basta una prohibida para rechazarlas todas."""
        if not addresses:
            raise BlockedAddress(f"No se encuentra el servidor {host}.")
        allowed = f"{host}:{port}" in self.private
        found = [_plain(address) for address in addresses]
        for ip in found:
            if ip in _METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                raise BlockedAddress(f"{host} apunta a una dirección que nunca se permite.")
            if not allowed and not _public(ip):
                raise BlockedAddress(
                    f"{host}:{port} está en una red privada y la instalación no lo autoriza."
                )
        if scheme != "https" and not allowed:
            raise BlockedAddress(f"{host}: fuera de la red propia solo se admite https://.")
        # Primero IPv4: muchos contenedores resuelven IPv6 sin tener salida por ella.
        return str(min(found, key=lambda ip: ip.version))

    async def resolve_host(self, host: str, port: int, *, tls: bool = True) -> str:
        """Resuelve y comprueba ``host:port`` para conectores no HTTP (p. ej. bases de datos)."""
        clean = host.strip("[]").lower().rstrip(".")
        if not clean or not 1 <= port <= 65535:
            raise BlockedAddress("Destino de red no válido.")
        try:
            found = await anyio.getaddrinfo(clean, port, type=socket.SOCK_STREAM)
        except OSError, UnicodeError:
            found = []
        scheme = "https" if tls else "http"
        return self.check(clean, port, scheme, [str(entry[4][0]) for entry in found])

    async def resolve(self, url: httpx2.URL) -> str:
        _well_formed(url)
        host = url.host.lower().rstrip(".")
        port = url.port or (443 if url.scheme == "https" else 80)
        try:
            found = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError, UnicodeError:
            found = []
        return self.check(host, port, url.scheme, [str(entry[4][0]) for entry in found])


class _Limited(httpx2.AsyncByteStream):
    """Corta una respuesta sin fin, también si llega como eventos."""

    def __init__(self, inner: httpx2.AsyncByteStream, limit: int) -> None:
        self._inner = inner
        self._limit = limit

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        async for part in self._inner:
            received += len(part)
            if received > self._limit:
                raise UnsafeResponse(f"La respuesta supera {self._limit} bytes.")
            yield part

    async def aclose(self) -> None:
        await self._inner.aclose()


@cache
def _tls() -> ssl.SSLContext:
    # Leer los certificados raíz cuesta cientos de milisegundos: una vez, no en cada llamada.
    return httpx2.create_ssl_context(trust_env=False)


@dataclass
class GuardedTransport(httpx2.AsyncBaseTransport):
    guard: Guard
    _inner: httpx2.AsyncHTTPTransport = field(init=False)

    def __post_init__(self) -> None:
        self._inner = httpx2.AsyncHTTPTransport(verify=_tls(), trust_env=False, retries=0)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        original = request.url
        address = await self.guard.resolve(original)
        request.headers["Host"] = original.netloc.decode("ascii")
        # El certificado se comprueba contra el nombre, no contra la IP.
        request.extensions = {**request.extensions, "sni_hostname": original.host}
        request.url = original.copy_with(host=address)
        try:
            response = await self._inner.handle_async_request(request)
        finally:
            request.url = original
        problem = None
        if response.has_redirect_location:
            # Seguirla llevaría la credencial a donde diga el servidor.
            problem = f"{original.host} redirige: registra su dirección definitiva."
        elif response.headers.get("content-encoding", "identity").lower() != "identity":
            # Comprimida, unos kilobytes pueden ser gigabytes, y no se pidió así.
            problem = f"{original.host} responde comprimido sin que se le pida."
        if problem:
            await response.aclose()
            raise UnsafeResponse(problem)
        stream = response.stream
        if not isinstance(stream, httpx2.AsyncByteStream):  # pragma: no cover
            raise TypeError("se esperaba una respuesta asíncrona")
        response.stream = _Limited(stream, self.guard.max_response)
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


@asynccontextmanager
async def client(
    guard: Guard, *, headers: Mapping[str, str], seconds: float
) -> AsyncIterator[httpx2.AsyncClient]:
    async with httpx2.AsyncClient(
        transport=GuardedTransport(guard),
        timeout=httpx2.Timeout(seconds, connect=min(seconds, 10)),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "KronMCP", "Accept-Encoding": "identity", **headers},
    ) as http:
        yield http


async def status(guard: Guard, url: str, *, seconds: float) -> int | None:
    """Qué código contesta, o ``None`` si no contesta."""
    async with client(guard, headers={}, seconds=seconds) as http:
        try:
            return (await http.get(url)).status_code
        except httpx2.HTTPError, KronError:
            return None

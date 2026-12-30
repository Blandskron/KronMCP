"""Intercambio, renovación y revocación de tokens OAuth hacia servidores remotos (T2-07).

Reglas invariables:
- Toda dirección de tokens o revocación pasa por ``core.net.Guard`` (A-04): sin SSRF, sin
  redirecciones y con HTTPS obligatorio fuera de la red privada autorizada para esa organización.
- Ningún secreto (``client_secret``, ``access_token``, ``refresh_token``) aparece en errores ni
  registros (A-11).
"""

import base64
from dataclasses import dataclass

import anyio
import httpx2

from core.errors import KronError, UpstreamUnavailable
from core.net import Guard, address, client
from core.secret import Secret


class OAuthTokenError(KronError):
    code = "upstream_oauth_error"


@dataclass(frozen=True)
class TokenResponse:
    """Respuesta validada del extremo de tokens de un servidor remoto."""

    access_token: Secret[str]
    refresh_token: Secret[str] | None = None
    expires_in: int | None = None
    token_type: str = "Bearer"  # noqa: S105


def _basic_auth(client_id: str, client_secret: Secret[str]) -> str:
    raw = f"{client_id}:{client_secret.reveal()}".encode()
    return f"Basic {base64.b64encode(raw).decode('ascii')}"


async def request_token(
    token_endpoint: str,
    guard: Guard,
    *,
    grant_type: str,
    client_id: str,
    client_secret: Secret[str] | None = None,
    refresh_token: Secret[str] | None = None,
    scope: str = "",
    resource: str = "",
    seconds: float = 15.0,
) -> TokenResponse:
    """Pide o renueva un token OAuth pasando siempre por la salida protegida ``core.net``."""
    target = address(token_endpoint)
    form: dict[str, str] = {"grant_type": grant_type}
    headers: dict[str, str] = {"Accept": "application/json"}
    if client_secret is not None:
        headers["Authorization"] = _basic_auth(client_id, client_secret)
    else:
        form["client_id"] = client_id
    if grant_type == "refresh_token":
        if refresh_token is None:
            raise OAuthTokenError("Falta el token de renovación para obtener un acceso nuevo.")
        form["refresh_token"] = refresh_token.reveal()
    elif grant_type != "client_credentials":
        raise OAuthTokenError("Tipo de concesión OAuth no admitido.")
    if scope.strip():
        form["scope"] = scope.strip()
    if resource.strip():
        form["resource"] = resource.strip()

    try:
        async with client(guard, headers=headers, seconds=seconds) as http:
            response = await http.post(target, data=form)
    except httpx2.HTTPError:
        raise UpstreamUnavailable(
            "No se pudo conectar con el servidor de tokens del destino."
        ) from None

    if response.status_code >= 500:
        raise UpstreamUnavailable("El servidor de tokens respondió con un error temporal.")
    if response.status_code != 200:
        raise OAuthTokenError("El servidor de tokens rechazó la credencial o la renovación.")
    try:
        body = response.json()
    except ValueError:
        raise OAuthTokenError("El servidor de tokens devolvió una respuesta no válida.") from None
    if not isinstance(body, dict):
        raise OAuthTokenError("El servidor de tokens devolvió un formato inesperado.")

    raw_access = body.get("access_token")
    if not isinstance(raw_access, str) or not raw_access or not raw_access.isascii():
        raise OAuthTokenError("El servidor de tokens no devolvió un token de acceso válido.")
    if not raw_access.isprintable():
        raise OAuthTokenError("El token de acceso recibido contiene caracteres no admitidos.")

    raw_refresh = body.get("refresh_token")
    next_refresh = (
        Secret(raw_refresh)
        if isinstance(raw_refresh, str) and raw_refresh and raw_refresh.isascii()
        else None
    )
    raw_expires = body.get("expires_in")
    expires_in: int | None = None
    if isinstance(raw_expires, int) and not isinstance(raw_expires, bool) and raw_expires > 0:
        expires_in = min(raw_expires, 365 * 24 * 3600)
    raw_type = body.get("token_type")
    token_type = raw_type if isinstance(raw_type, str) and raw_type else "Bearer"
    return TokenResponse(
        access_token=Secret(raw_access),
        refresh_token=next_refresh,
        expires_in=expires_in,
        token_type=token_type,
    )


async def revoke_token(
    revocation_endpoint: str,
    guard: Guard,
    *,
    token: Secret[str],
    client_id: str,
    client_secret: Secret[str] | None = None,
    token_type_hint: str = "refresh_token",  # noqa: S107
    seconds: float = 10.0,
) -> bool:
    """Revocación remota RFC 7009 (mejor esfuerzo) pasando por ``core.net.Guard``."""
    target = address(revocation_endpoint)
    form: dict[str, str] = {"token": token.reveal(), "token_type_hint": token_type_hint}
    headers: dict[str, str] = {"Accept": "application/json"}
    if client_secret is not None:
        headers["Authorization"] = _basic_auth(client_id, client_secret)
    else:
        form["client_id"] = client_id
    try:
        async with client(guard, headers=headers, seconds=seconds) as http:
            response = await http.post(target, data=form)
        return 200 <= response.status_code < 300
    except httpx2.HTTPError, KronError:
        return False


def request_token_sync(
    token_endpoint: str,
    guard: Guard,
    *,
    grant_type: str,
    client_id: str,
    client_secret: Secret[str] | None = None,
    refresh_token: Secret[str] | None = None,
    scope: str = "",
    resource: str = "",
    seconds: float = 15.0,
) -> TokenResponse:
    """Versión síncrona de ``request_token`` para servicios de dominio (en hilo desde ASGI)."""
    return anyio.run(
        lambda: request_token(
            token_endpoint,
            guard,
            grant_type=grant_type,
            client_id=client_id,
            client_secret=client_secret,
            refresh_token=refresh_token,
            scope=scope,
            resource=resource,
            seconds=seconds,
        )
    )


def revoke_token_sync(
    revocation_endpoint: str,
    guard: Guard,
    *,
    token: Secret[str],
    client_id: str,
    client_secret: Secret[str] | None = None,
    token_type_hint: str = "refresh_token",  # noqa: S107
    seconds: float = 10.0,
) -> bool:
    """Versión síncrona de ``revoke_token`` (RFC 7009)."""
    return anyio.run(
        lambda: revoke_token(
            revocation_endpoint,
            guard,
            token=token,
            client_id=client_id,
            client_secret=client_secret,
            token_type_hint=token_type_hint,
            seconds=seconds,
        )
    )

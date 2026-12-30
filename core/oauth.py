"""Verificación OAuth 2.1 / OIDC (JWKS y RFC 7662) y metadatos RFC 9728 (T2-06).

Reglas invariables:
- Emisor (``iss``) y audiencia (``aud``) son obligatorios y se comparan de forma exacta (A-17).
- Toda llamada saliente hacia el proveedor (descubrimiento, JWKS e introspección) pasa por
  ``core.net.Guard`` (A-04).
- Solo se admiten algoritmos de firma asimétricos en JWT (nunca ``none`` ni ``HS*``).
- En introspección (p. ej. KronIAM 1.1.0), los tokens opacos válidos se cachean como máximo 60 s
  y nunca más allá de ``exp``, indexados por su SHA-256; nunca se cachea ``active: false``.
"""

import base64
import hashlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx2
import jwt

from core.errors import KronError
from core.net import Guard, client
from core.settings import OAuthSettings

_ALLOWED_JWT_ALGS = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
)
_DISCOVERY_TTL = 300.0
_JWKS_TTL = 300.0
_JWKS_REFRESH_COOLDOWN = 10.0
_INTROSPECTION_MAX_TTL = 60.0
_INTROSPECTION_MAX_ENTRIES = 4096


class OAuthUnavailable(Exception):
    """El proveedor OAuth/OIDC no responde o falló al consultarlo (equivale a 503)."""


@dataclass(frozen=True)
class OAuthClaims:
    """Identidad verificada de un token Bearer OAuth/OIDC tras validar firma/introspección."""

    issuer: str
    subject: str
    audience: tuple[str, ...]
    subject_type: str = "person"
    organization: str | None = None
    roles: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()
    expires_at: int = 0


@dataclass(frozen=True)
class _Metadata:
    issuer: str
    jwks_uri: str | None
    introspection_endpoint: str | None


def protected_resource_metadata(
    resource: str,
    issuer: str,
    scopes: tuple[str, ...] = ("openid", "roles"),
) -> dict[str, Any]:
    """Documento JSON de metadatos de recurso protegido según RFC 9728."""
    document: dict[str, Any] = {
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
    }
    if scopes:
        document["scopes_supported"] = list(scopes)
    return document


def _normalize_audience(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str) and raw:
        return (raw,)
    if isinstance(raw, list):
        items = [item for item in raw if isinstance(item, str) and item]
        if len(items) == len(raw):
            return tuple(items)
    return ()


def _normalize_scopes(raw: Any) -> frozenset[str]:
    if isinstance(raw, str):
        return frozenset(part for part in raw.split() if part)
    if isinstance(raw, list):
        return frozenset(item for item in raw if isinstance(item, str) and item)
    return frozenset()


def _normalize_roles(raw: Any) -> frozenset[str]:
    if isinstance(raw, list):
        return frozenset(item for item in raw if isinstance(item, str) and item)
    return frozenset()


def _claims_from_payload(
    payload: dict[str, Any], expected_issuer: str, expected_aud: str
) -> OAuthClaims | None:
    issuer = payload.get("iss")
    if not isinstance(issuer, str) or issuer != expected_issuer:
        return None
    audiences = _normalize_audience(payload.get("aud"))
    if expected_aud not in audiences:
        return None
    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        return None
    raw_exp = payload.get("exp")
    if not isinstance(raw_exp, (int, float)) or isinstance(raw_exp, bool):
        return None
    raw_subject_type = payload.get("subject_type")
    subject_type = (
        raw_subject_type
        if isinstance(raw_subject_type, str) and raw_subject_type in {"person", "service", "agent"}
        else "person"
    )
    raw_org = payload.get("organization")
    organization = raw_org.strip() if isinstance(raw_org, str) and raw_org.strip() else None
    return OAuthClaims(
        issuer=issuer,
        subject=subject.strip(),
        audience=audiences,
        subject_type=subject_type,
        organization=organization,
        roles=_normalize_roles(payload.get("roles")),
        scopes=_normalize_scopes(payload.get("scope")),
        expires_at=int(raw_exp),
    )


class OAuthVerifier:
    """Valida tokens Bearer contra un proveedor OIDC (JWKS) o RFC 7662 (p. ej. KronIAM)."""

    def __init__(
        self,
        config: OAuthSettings,
        guard: Guard,
        *,
        timeout: float = 10.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._guard = guard
        self._timeout = timeout
        self._clock = clock
        self._lock = threading.Lock()
        self._metadata_cache: tuple[float, _Metadata] | None = None
        self._jwks_cache: tuple[float, list[dict[str, Any]]] | None = None
        self._last_jwks_refresh: float = 0.0
        self._introspection_cache: dict[str, tuple[float, OAuthClaims]] = {}

    async def _fetch_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any] | None]:
        req_headers = {"Accept": "application/json", **(headers or {})}
        try:
            async with client(self._guard, headers=req_headers, seconds=self._timeout) as http:
                if method == "GET":
                    response = await http.get(url)
                else:
                    response = await http.post(url, data=data)
        except httpx2.HTTPError, KronError:
            raise OAuthUnavailable("No se pudo conectar con el proveedor OAuth.") from None
        if response.status_code >= 500:
            raise OAuthUnavailable("El proveedor OAuth respondió con un error interno.")
        if response.status_code != 200:
            return response.status_code, None
        try:
            body = response.json()
        except ValueError:
            raise OAuthUnavailable("El proveedor OAuth devolvió una respuesta no válida.") from None
        if not isinstance(body, dict):
            raise OAuthUnavailable("El proveedor OAuth devolvió un JSON inesperado.")
        return 200, body

    async def _metadata(self) -> _Metadata:
        now = self._clock()
        with self._lock:
            cached = self._metadata_cache
            if cached is not None and cached[0] > now:
                return cached[1]
        base = self._config.issuer
        urls = (
            f"{base}/.well-known/openid-configuration",
            f"{base}/.well-known/oauth-authorization-server",
        )
        doc: dict[str, Any] | None = None
        for url in urls:
            status_code, found = await self._fetch_json("GET", url)
            if status_code == 200 and found is not None:
                doc = found
                break
        if doc is None:
            raise OAuthUnavailable("No se pudo leer el documento de descubrimiento OIDC/OAuth.")
        if doc.get("issuer") != base:
            raise OAuthUnavailable("El emisor anunciado no coincide con KRONMCP_OAUTH_ISSUER.")
        jwks_uri = doc.get("jwks_uri")
        introspection = doc.get("introspection_endpoint")
        meta = _Metadata(
            issuer=base,
            jwks_uri=jwks_uri if isinstance(jwks_uri, str) and jwks_uri else None,
            introspection_endpoint=(
                introspection if isinstance(introspection, str) and introspection else None
            ),
        )
        with self._lock:
            self._metadata_cache = (now + _DISCOVERY_TTL, meta)
        return meta

    async def _jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        now = self._clock()
        with self._lock:
            cached = self._jwks_cache
            if not force_refresh and cached is not None and cached[0] > now:
                return cached[1]
            if (
                force_refresh
                and cached is not None
                and (now - self._last_jwks_refresh) < _JWKS_REFRESH_COOLDOWN
            ):
                return cached[1]
        status_code, doc = await self._fetch_json("GET", jwks_uri)
        if status_code != 200 or doc is None or not isinstance(doc.get("keys"), list):
            raise OAuthUnavailable("No se pudo leer el conjunto de claves JWKS.")
        keys = [k for k in doc["keys"] if isinstance(k, dict)]
        with self._lock:
            self._jwks_cache = (now + _JWKS_TTL, keys)
            if force_refresh:
                self._last_jwks_refresh = now
        return keys

    def _select_jwk(self, keys: list[dict[str, Any]], kid: str | None) -> dict[str, Any] | None:
        signing = [k for k in keys if k.get("use") in (None, "sig")]
        if kid is not None:
            for item in signing:
                if item.get("kid") == kid:
                    return item
            return None
        return signing[0] if len(signing) == 1 else None

    async def _verify_jwt(self, token: str, meta: _Metadata) -> OAuthClaims | None:
        if not meta.jwks_uri:
            return None
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return None
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _ALLOWED_JWT_ALGS:
            return None
        kid_raw = header.get("kid")
        kid = kid_raw if isinstance(kid_raw, str) and kid_raw else None

        keys = await self._jwks(meta.jwks_uri, force_refresh=False)
        jwk_dict = self._select_jwk(keys, kid)
        if jwk_dict is None and kid is not None:
            keys = await self._jwks(meta.jwks_uri, force_refresh=True)
            jwk_dict = self._select_jwk(keys, kid)
        if jwk_dict is None:
            return None
        try:
            key_obj = jwt.PyJWK.from_dict(jwk_dict).key
            payload = jwt.decode(
                token,
                key=key_obj,
                algorithms=[alg],
                issuer=self._config.issuer,
                audience=self._config.audience,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError:
            return None
        if not isinstance(payload, dict):
            return None
        claims = _claims_from_payload(payload, self._config.issuer, self._config.audience)
        if claims is None or claims.expires_at <= self._clock():
            return None
        return claims

    async def _verify_introspection(self, token: str, meta: _Metadata) -> OAuthClaims | None:
        if (
            not meta.introspection_endpoint
            or self._config.client_id is None
            or self._config.client_secret is None
        ):
            return None
        now = self._clock()
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._lock:
            cached = self._introspection_cache.get(digest)
            if cached is not None:
                if cached[0] > now and cached[1].expires_at > now:
                    return cached[1]
                self._introspection_cache.pop(digest, None)

        raw_auth = f"{self._config.client_id}:{self._config.client_secret.reveal()}".encode()
        basic = base64.b64encode(raw_auth).decode("ascii")
        status_code, payload = await self._fetch_json(
            "POST",
            meta.introspection_endpoint,
            headers={"Authorization": f"Basic {basic}"},
            data={"token": token},
        )
        if status_code != 200 or payload is None:
            return None
        if payload.get("active") is not True:
            return None
        claims = _claims_from_payload(payload, self._config.issuer, self._config.audience)
        if claims is None or claims.expires_at <= now:
            return None

        ttl = min(_INTROSPECTION_MAX_TTL, float(claims.expires_at) - now)
        if ttl > 0:
            with self._lock:
                if len(self._introspection_cache) >= _INTROSPECTION_MAX_ENTRIES:
                    self._introspection_cache.clear()
                self._introspection_cache[digest] = (now + ttl, claims)
        return claims

    async def verify(self, token: str) -> OAuthClaims | None:
        """Verifica un token Bearer (JWT con JWKS o token opaco vía RFC 7662)."""
        if not token or any(ch.isspace() or ord(ch) < 32 for ch in token):
            return None
        meta = await self._metadata()
        if token.count(".") == 2 and meta.jwks_uri:
            result = await self._verify_jwt(token, meta)
            if result is not None:
                return result
        if meta.introspection_endpoint and self._config.client_id and self._config.client_secret:
            return await self._verify_introspection(token, meta)
        return None

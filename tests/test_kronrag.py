"""Pruebas de T4-07: integración opcional de KronRAG con permisos de la persona.

La primera suite corre en CI sobre HTTP real (uvicorn) contra una réplica fiel del contrato de
KronRAG 0.3.0 (``POST /api/v1/search`` y ``POST /api/v1/context``, ``extra="forbid"``,
``Authorization: Bearer <KRONRAG_API_KEY>`` y ``X-KronRAG-User-Token`` o ``principals``).
**No es un KronRAG real.**

La prueba ``test_real_kronrag_live_integration`` corre contra una instancia real de KronRAG
cuando se definen ``KRONMCP_TEST_KRONRAG_URL``, ``KRONMCP_TEST_KRONRAG_API_KEY`` y
``KRONMCP_TEST_KRONRAG_KB_ID``.
"""

import json
import os
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import LazySettings as DjangoSettings
from django.utils import timezone
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from access.api_keys import create_key
from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from connectors.kronrag import USER_TOKEN_HEADER
from core.secret import Secret
from core.settings import (
    ConfigurationError,
    KronRagSettings,
    OAuthSettings,
    load,
)
from registry.models import CredentialScope, OAuthGrantKind, ServerTool
from registry.oauth import grant_tool_oauth
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from registry.upstream_auth import revoke_upstream_oauth, save_upstream_oauth
from tenancy.services import create_organization, create_project
from tools.model import Effect
from tools.server import Credential

KRONRAG_API_KEY = "krag_test_service_key_not_real"
KB_ALLOWED = str(uuid4())
KB_FORBIDDEN = str(uuid4())
TOKEN_ANA_UPSTREAM = "kroniam-person-token-ana-only"
TOKEN_BRUNO_UPSTREAM = "kroniam-person-token-bruno-only"
OIDC_AUDIENCE = "https://kronmcp.test/mcp"

REAL_KRONRAG_URL = os.environ.get("KRONMCP_TEST_KRONRAG_URL", "").strip()
REAL_KRONRAG_KEY = os.environ.get("KRONMCP_TEST_KRONRAG_API_KEY", "").strip()
REAL_KRONRAG_KB = os.environ.get("KRONMCP_TEST_KRONRAG_KB_ID", "").strip()
REAL_USER_TOKEN_A = os.environ.get("KRONMCP_TEST_KRONRAG_USER_TOKEN_A", "").strip()


def _oidc_server() -> tuple[Starlette, Any, str]:
    """Proveedor OIDC RS256/JWKS real para autenticar a Ana y Bruno en KronMCP."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = "k-kronrag-1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"

    async def discovery(request: Request) -> JSONResponse:
        base = str(request.base_url).rstrip("/")
        return JSONResponse({"issuer": base, "jwks_uri": f"{base}/jwks.json"})

    async def jwks(request: Request) -> JSONResponse:
        return JSONResponse({"keys": [jwk]})

    app = Starlette(
        routes=[
            Route("/.well-known/openid-configuration", endpoint=discovery),
            Route("/jwks.json", endpoint=jwks),
        ]
    )
    return app, private_key, "k-kronrag-1"


def _issue_jwt(private_key: Any, kid: str, issuer: str, *, sub: str, roles: list[str]) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": issuer,
            "sub": sub,
            "aud": OIDC_AUDIENCE,
            "exp": now + 300,
            "iat": now,
            "organization": "ext-org-1",
            "roles": roles,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": kid},
    )


def _kronrag_replica(*, require_user_token: bool) -> tuple[Starlette, dict[str, Any]]:
    """Réplica HTTP de /api/v1/search y /api/v1/context de KronRAG 0.3.0 (no es KronRAG real)."""
    docs: list[dict[str, Any]] = [
        {
            "id": str(uuid4()),
            "title": "Plan salarial RRHH",
            "text": "Política confidencial de RRHH visible solo para Ana.",
            "allowed_principals": {"user:ana", "role:rrhh"},
        },
        {
            "id": str(uuid4()),
            "title": "Manual de despliegue",
            "text": "Política de ingeniería visible solo para Bruno.",
            "allowed_principals": {"user:bruno", "role:ingenieria"},
        },
    ]
    token_map = {
        TOKEN_ANA_UPSTREAM: {"user:ana", "role:rrhh"},
        TOKEN_BRUNO_UPSTREAM: {"user:bruno", "role:ingenieria"},
    }
    state: dict[str, Any] = {"requests": 0, "auths": set(), "user_tokens": set()}
    allowed_fields = {
        "query",
        "knowledge_base_ids",
        "filters",
        "principals",
        "document_ids",
        "max_tokens",
    }

    async def handle(request: Request) -> JSONResponse:
        state["requests"] += 1
        auth = request.headers.get("authorization", "")
        state["auths"].add(auth)
        if auth != f"Bearer {KRONRAG_API_KEY}":
            return JSONResponse(
                {"code": "unauthorized", "detail": "Clave inválida"}, status_code=401
            )
        body = await request.json()
        if not isinstance(body, dict) or not set(body.keys()) <= allowed_fields:
            return JSONResponse(
                {"code": "invalid_input", "detail": "Campos desconocidos"}, status_code=422
            )

        user_tok = request.headers.get(USER_TOKEN_HEADER.lower())
        if user_tok is not None:
            state["user_tokens"].add(user_tok)
        raw_principals = body.get("principals") or []
        if require_user_token:
            if not user_tok:
                return JSONResponse({"code": "user_token_required"}, status_code=401)
            if raw_principals:
                return JSONResponse({"code": "principals_not_allowed"}, status_code=422)
            principals = token_map.get(user_tok)
            if principals is None:
                return JSONResponse({"code": "invalid_user_token"}, status_code=401)
        else:
            if user_tok is not None:
                return JSONResponse({"code": "unexpected_user_token"}, status_code=422)
            principals = set(raw_principals)

        query = str(body.get("query", "")).lower()
        matches = [
            doc
            for doc in docs
            if (doc["allowed_principals"] & principals) and query in doc["text"].lower()
        ]
        if request.url.path.endswith("/context"):
            joined = "\n\n".join(
                f"[{i}] {d['title']}\n{d['text']}" for i, d in enumerate(matches, 1)
            )
            return JSONResponse(
                {
                    "context": joined,
                    "sources": [
                        {
                            "number": i,
                            "document_id": d["id"],
                            "title": d["title"],
                            "text": d["text"],
                            "trust": "untrusted",
                        }
                        for i, d in enumerate(matches, 1)
                    ],
                    "estimated_tokens": len(joined.split()),
                    "truncated": False,
                    "configurations": [],
                    "warnings": [],
                    "milliseconds": 4,
                }
            )
        return JSONResponse(
            {
                "results": [
                    {
                        "document_id": d["id"],
                        "title": d["title"],
                        "text": d["text"],
                        "score": 0.95,
                        "trust": "untrusted",
                    }
                    for d in matches
                ],
                "mode": "hybrid",
                "configurations": [],
                "warnings": [],
                "milliseconds": 3,
            }
        )

    app = Starlette(
        routes=[
            Route("/api/v1/search", endpoint=handle, methods=["POST"]),
            Route("/api/v1/context", endpoint=handle, methods=["POST"]),
        ]
    )
    return app, state


def test_kronrag_settings_off_by_default_and_fail_closed(tmp_path: Path) -> None:
    base = {"KRONMCP_DATA_DIR": str(tmp_path)}
    assert load(base).kronrag is None

    with pytest.raises(ConfigurationError, match="KRONMCP_KRONRAG_API_KEY"):
        load({**base, "KRONMCP_KRONRAG_URL": "https://kronrag.ejemplo.test"})

    with pytest.raises(ConfigurationError, match="KRONMCP_KRONRAG_URL"):
        load({**base, "KRONMCP_KRONRAG_API_KEY": KRONRAG_API_KEY})

    with pytest.raises(ConfigurationError, match="UUID"):
        load(
            {
                **base,
                "KRONMCP_KRONRAG_URL": "https://kronrag.ejemplo.test",
                "KRONMCP_KRONRAG_API_KEY": KRONRAG_API_KEY,
                "KRONMCP_KRONRAG_KNOWLEDGE_BASES": "no-es-uuid",
            }
        )

    cfg = load(
        {
            **base,
            "KRONMCP_KRONRAG_URL": "https://kronrag.ejemplo.test/",
            "KRONMCP_KRONRAG_API_KEY": KRONRAG_API_KEY,
            "KRONMCP_KRONRAG_KNOWLEDGE_BASES": KB_ALLOWED,
        }
    )
    assert cfg.kronrag is not None
    assert cfg.kronrag.url == "https://kronrag.ejemplo.test"
    assert cfg.kronrag.knowledge_base_ids == (KB_ALLOWED,)


@pytest.mark.django_db(transaction=True)
def test_kronrag_user_token_mode_isolates_people_and_blocks_spoofing(
    settings: DjangoSettings,
) -> None:
    oidc_app, priv_key, kid = _oidc_server()
    rag_app, rag_state = _kronrag_replica(require_user_token=True)

    with serve(oidc_app) as oidc_addr, serve(rag_app) as rag_addr:
        issuer = f"http://{oidc_addr}"
        rag_url = f"http://{rag_addr}"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, rag_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
            kronrag=KronRagSettings(
                url=rag_url,
                api_key=Secret(KRONRAG_API_KEY),
                knowledge_base_ids=(KB_ALLOWED,),
            ),
        )

        org = create_organization("Org KronRAG", SERVER)
        project = create_project(org, "Asistente", SERVER)
        server = create_server(org, "kronrag", rag_url, None, SERVER)

        found = check_server(server, SERVER, discover_for(org))
        assert {t.name for t in found.tools} == {"search", "context"}

        search_tool = ServerTool.objects.in_organization(org).get(name="search")
        context_tool = ServerTool.objects.in_organization(org).get(name="context")
        accept_tool(search_tool, search_tool.fingerprint, [Effect.READ], SERVER)
        accept_tool(context_tool, context_tool.fingerprint, [Effect.READ], SERVER)
        pub_search = publish_tool(search_tool, SERVER)
        pub_context = publish_tool(context_tool, SERVER)

        # Conceder a Ana y Bruno por OAuth, y a una clave de API anónima para probar el bloqueo.
        for tool in (search_tool, context_tool):
            grant_tool_oauth(tool, issuer, "sub", "ana", SERVER)
            grant_tool_oauth(tool, issuer, "sub", "bruno", SERVER)
        anon_key, anon_secret = create_key(project, "Clave sin persona", 10, SERVER)
        grant_tool(search_tool, anon_key, SERVER)

        # Credenciales personales para KronRAG (X-KronRAG-User-Token, jamás el JWT cliente).
        cred_ana = save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kronrag-client",
            by=SERVER,
            principal_subject="ana",
            access_token=Secret(TOKEN_ANA_UPSTREAM),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kronrag-client",
            by=SERVER,
            principal_subject="bruno",
            access_token=Secret(TOKEN_BRUNO_UPSTREAM),
            expires_at=timezone.now() + timedelta(hours=1),
        )

        jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="ana", roles=["rrhh"])
        jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="bruno", roles=["ingenieria"])

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_checks() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {anon_secret.reveal()}"}
                    ) as hanon,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)) as cb,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=hanon)
                    ) as canon,
                ):
                    # 1. Ana y Bruno hacen la misma búsqueda -> cada uno recibe solo sus pasajes.
                    r_ana = await ca.call_tool(pub_search, {"query": "política"})
                    r_bruno = await cb.call_tool(pub_search, {"query": "política"})
                    assert not r_ana.is_error
                    assert not r_bruno.is_error
                    text_ana = r_ana.content[0].text  # type: ignore[union-attr]
                    text_bruno = r_bruno.content[0].text  # type: ignore[union-attr]
                    assert "RRHH" in text_ana
                    assert "ingeniería" not in text_ana
                    assert "ingeniería" in text_bruno
                    assert "RRHH" not in text_bruno

                    # 2. Contexto con presupuesto de tokens y marca trust="untrusted".
                    ctx_ana = await ca.call_tool(
                        pub_context, {"query": "política", "max_tokens": 500}
                    )
                    assert not ctx_ana.is_error
                    assert ctx_ana.structured_content is not None
                    assert ctx_ana.structured_content["sources"][0]["trust"] == "untrusted"
                    assert "RRHH" in ctx_ana.structured_content["context"]

                    before = rag_state["requests"]
                    # 3. Modelo intenta inyectar principals -> rechazado por esquema sin red.
                    spoof = await cb.call_tool(
                        pub_search, {"query": "política", "principals": ["user:ana"]}
                    )
                    assert spoof.is_error
                    assert "invalid_input" in spoof.content[0].text  # type: ignore[union-attr]

                    # 4. Base de conocimiento fuera de la lista permitida -> rechazado sin red.
                    bad_kb = await ca.call_tool(
                        pub_search, {"query": "política", "knowledge_base_ids": [KB_FORBIDDEN]}
                    )
                    assert bad_kb.is_error
                    assert "upstream_rejected" in bad_kb.content[0].text  # type: ignore[union-attr]

                    # 5. Clave anónima sin identidad de persona -> denegada en cerrado sin red.
                    anon_res = await canon.call_tool(pub_search, {"query": "política"})
                    assert anon_res.is_error
                    assert "upstream_rejected" in anon_res.content[0].text  # type: ignore[union-attr]
                    assert rag_state["requests"] == before

                # 6. Revocar la credencial personal de Ana -> falla cerrado sin caer a principals.
                from django.db import connection

                def revoke() -> None:
                    try:
                        revoke_upstream_oauth(cred_ana, SERVER)
                    finally:
                        connection.close()

                await anyio.to_thread.run_sync(revoke)
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha2)) as ca2,
                ):
                    revoked_res = await ca2.call_tool(pub_search, {"query": "política"})
                    assert revoked_res.is_error
                    assert "upstream_credential_unavailable" in revoked_res.content[0].text  # type: ignore[union-attr]

            anyio.run(run_checks)

        # A-03: jamás se reenvía el JWT cliente; solo clave de servicio y token personal.
        assert rag_state["auths"] == {f"Bearer {KRONRAG_API_KEY}"}
        assert rag_state["user_tokens"] == {TOKEN_ANA_UPSTREAM, TOKEN_BRUNO_UPSTREAM}
        assert jwt_ana not in rag_state["user_tokens"]
        assert jwt_bruno not in rag_state["user_tokens"]


@pytest.mark.django_db(transaction=True)
def test_kronrag_verified_oauth_principals_mode_isolates_people(
    settings: DjangoSettings,
) -> None:
    oidc_app, priv_key, kid = _oidc_server()
    rag_app, _ = _kronrag_replica(require_user_token=False)

    with serve(oidc_app) as oidc_addr, serve(rag_app) as rag_addr:
        issuer = f"http://{oidc_addr}"
        rag_url = f"http://{rag_addr}"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, rag_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
            kronrag=KronRagSettings(
                url=rag_url,
                api_key=Secret(KRONRAG_API_KEY),
                knowledge_base_ids=(KB_ALLOWED,),
            ),
        )
        org = create_organization("Org Principals", SERVER)
        server = create_server(
            org, "kronrag", rag_url, Credential.bearer(Secret(KRONRAG_API_KEY)), SERVER
        )
        check_server(server, SERVER, discover_for(org))
        tool = ServerTool.objects.in_organization(org).get(name="search")
        accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
        pub_search = publish_tool(tool, SERVER)
        grant_tool_oauth(tool, issuer, "role", "rrhh", SERVER, external_org="ext-org-1")
        grant_tool_oauth(tool, issuer, "role", "ingenieria", SERVER, external_org="ext-org-1")

        jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="ana", roles=["rrhh"])
        jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="bruno", roles=["ingenieria"])

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_checks() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)) as cb,
                ):
                    r_ana = await ca.call_tool(pub_search, {"query": "política"})
                    r_bruno = await cb.call_tool(pub_search, {"query": "política"})
                    assert not r_ana.is_error
                    assert not r_bruno.is_error
                    assert "RRHH" in r_ana.content[0].text  # type: ignore[union-attr]
                    assert "ingeniería" not in r_ana.content[0].text  # type: ignore[union-attr]
                    assert "ingeniería" in r_bruno.content[0].text  # type: ignore[union-attr]
                    assert "RRHH" not in r_bruno.content[0].text  # type: ignore[union-attr]

            anyio.run(run_checks)


@pytest.mark.skipif(
    not (REAL_KRONRAG_URL and REAL_KRONRAG_KEY and REAL_KRONRAG_KB),
    reason=(
        "Define KRONMCP_TEST_KRONRAG_URL, KRONMCP_TEST_KRONRAG_API_KEY y KRONMCP_TEST_KRONRAG_KB_ID"
    ),
)
@pytest.mark.django_db(transaction=True)
def test_real_kronrag_live_integration(settings: DjangoSettings) -> None:
    """Prueba opcional contra una instancia real de KronRAG en marcha."""
    from urllib.parse import urlparse

    parsed = urlparse(REAL_KRONRAG_URL)
    host_port = f"{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
    from connectors.kronrag import KronRagConnector
    from core.net import Guard

    connector = KronRagConnector(
        Guard(private=frozenset({host_port})),
        url=REAL_KRONRAG_URL,
        api_key=Secret(REAL_KRONRAG_KEY),
        allowed_knowledge_bases=frozenset({REAL_KRONRAG_KB}),
    )

    async def query_real() -> None:
        if REAL_USER_TOKEN_A:
            res = await connector.call(
                "search",
                {"query": "prueba"},
                person_token=Secret(REAL_USER_TOKEN_A),
            )
        else:
            res = await connector.call(
                "search",
                {"query": "prueba"},
                principals=("user:pilot",),
            )
        assert not res.is_error
        assert isinstance(res.structured, dict)
        assert "results" in res.structured

    anyio.run(query_real)

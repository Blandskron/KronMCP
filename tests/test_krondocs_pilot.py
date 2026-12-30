"""Piloto de KronMCP contra el servidor MCP de KronDocs Knowledge Studio (T2-17).

Tres niveles de verificación (regla 3 de AGENTS.md):
1. Suite de CI (``test_krondocs_pilot_per_person_isolation_and_revocation``): usa una réplica fiel
   del protocolo HTTP/JSON-RPC 2.0 de ``/api/v1/mcp`` de Knowledge Studio (``2024-11-05``, mismas
   4 herramientas y respuestas exactas) para ejecutarse en CI sin depender de otro repositorio.
   **No es un KronDocs real.**
2. Prueba opt-in contra el código real de ``KnowledgeStudio`` (``handle_mcp_jsonrpc`` y
   ``ReadOnlyMcpDispatcher``) + ``KronIAM 1.1.0`` real (``KRONMCP_TEST_KRONDOCS_DIR`` y
   ``KRONMCP_TEST_KRONIAM_DIR``): prueba la interoperabilidad real del protocolo MCP de KronDocs
   y la autenticación real por persona en KronIAM, con datos en memoria (sin PostgreSQL de
   WorkspaceControl).
3. Prueba opt-in contra una instancia desplegada completa de Knowledge Studio
   (``KRONMCP_TEST_KRONDOCS_URL``, ``KRONMCP_TEST_KRONDOCS_TOKEN_A`` y
   ``KRONMCP_TEST_KRONDOCS_TOKEN_B``).
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
import types
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import LazySettings as DjangoSettings
from django.db import connection
from django.utils import timezone
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from core.secret import Secret
from core.settings import OAuthSettings
from registry.models import CredentialScope, OAuthGrantKind, ServerTool
from registry.oauth import grant_tool_oauth
from registry.publishing import publish_tool
from registry.services import accept_tool, check_server, create_server, replace_credential
from registry.upstream_auth import revoke_upstream_oauth, save_upstream_oauth
from tenancy.services import create_organization
from tools.model import Effect
from tools.server import Credential

OIDC_AUDIENCE = "https://kronmcp.test/mcp"
DISCOVERY_TOKEN = "krondocs-discovery-temp-token"
ANA_UPSTREAM_TOKEN = "krondocs-user-token-ana-111"
BRUNO_UPSTREAM_TOKEN = "krondocs-user-token-bruno-222"

REAL_KRONDOCS_DIR = os.environ.get("KRONMCP_TEST_KRONDOCS_DIR", "").strip()
REAL_KRONDOCS_URL = os.environ.get("KRONMCP_TEST_KRONDOCS_URL", "").strip()
REAL_KRONDOCS_TOKEN_A = os.environ.get("KRONMCP_TEST_KRONDOCS_TOKEN_A", "").strip()
REAL_KRONDOCS_TOKEN_B = os.environ.get("KRONMCP_TEST_KRONDOCS_TOKEN_B", "").strip()
REAL_KRONDOCS_QUERY = os.environ.get("KRONMCP_TEST_KRONDOCS_QUERY", "manual").strip()

# Definiciones exactas de KnowledgeStudio/app/interfaces/mcp_server.py (protocolo 2024-11-05).
KRONDOCS_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "search_documents",
        "description": (
            "Busca documentos autorizados para el usuario autenticado dentro de su empresa activa."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Texto o palabra clave a buscar."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "get_document_chunks",
        "description": (
            "Obtiene fragmentos autorizados de un documento específico del usuario autenticado."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string", "description": "Identificador del documento."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
            },
            "required": ["document_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "list_studio_artifacts",
        "description": "Lista los artefactos de Knowledge Studio propiedad del usuario.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "get_studio_artifact",
        "description": (
            "Recupera un artefacto de Knowledge Studio por su identificador si pertenece al "
            "usuario."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact_id": {"type": "string", "description": "Identificador del artefacto."},
            },
            "required": ["artifact_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
]


def _oidc_server() -> tuple[Starlette, Any, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = "krondocs-k1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"

    async def discovery(request: Request) -> JSONResponse:
        base = str(request.base_url).rstrip("/")
        return JSONResponse({"issuer": base, "jwks_uri": f"{base}/jwks.json"})

    async def jwks(request: Request) -> JSONResponse:
        return JSONResponse({"keys": [jwk]})

    return (
        Starlette(
            routes=[
                Route("/.well-known/openid-configuration", endpoint=discovery),
                Route("/jwks.json", endpoint=jwks),
            ]
        ),
        private_key,
        "krondocs-k1",
    )


def _issue_jwt(private_key: Any, kid: str, issuer: str, *, sub: str, org: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": issuer,
            "sub": sub,
            "aud": OIDC_AUDIENCE,
            "exp": now + 300,
            "iat": now,
            "organization": org,
            "roles": ["colaborador"],
        },
        private_key,
        algorithm="RS256",
        headers={"kid": kid},
    )


def _sample_corpus() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    docs = {
        "doc-ana-1": {
            "document_id": "doc-ana-1",
            "title": "Contrato confidencial de Ana",
            "owner": "user-ana",
            "tenant_id": "empresa-1",
            "chunks": ["Cláusula salarial exclusiva de Ana."],
        },
        "doc-bruno-1": {
            "document_id": "doc-bruno-1",
            "title": "Contrato de arquitectura de Bruno",
            "owner": "user-bruno",
            "tenant_id": "empresa-1",
            "chunks": ["Diseño interno exclusivo de Bruno."],
        },
    }
    artifacts = {
        "art-ana-1": {"artifact_id": "art-ana-1", "title": "Resumen de Ana", "owner": "user-ana"},
        "art-bruno-1": {
            "artifact_id": "art-bruno-1",
            "title": "Resumen de Bruno",
            "owner": "user-bruno",
        },
    }
    return docs, artifacts


def _krondocs_replica() -> tuple[Starlette, dict[str, Any]]:
    """Réplica fiel de KnowledgeStudio /api/v1/mcp (2024-11-05, no es un KronDocs real)."""
    docs, artifacts = _sample_corpus()
    tokens: dict[str, dict[str, Any]] = {
        DISCOVERY_TOKEN: {"user_id": "discovery-bot", "active_tenant_id": "empresa-1"},
        ANA_UPSTREAM_TOKEN: {"user_id": "user-ana", "active_tenant_id": "empresa-1"},
        BRUNO_UPSTREAM_TOKEN: {"user_id": "user-bruno", "active_tenant_id": "empresa-1"},
    }
    state: dict[str, Any] = {"auths": set(), "calls": []}

    async def mcp_endpoint(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "")
        if auth:
            state["auths"].add(auth)
        bearer = auth[7:] if auth.lower().startswith("bearer ") else ""
        user = tokens.get(bearer)
        if user is None:
            return JSONResponse({"detail": "Invalid authentication token."}, status_code=401)
        payload = await request.json()
        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "blandskron-documental-mcp", "version": "1.0.0"},
                    },
                }
            )
        if method == "ping":
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})
        if method == "tools/list":
            return JSONResponse(
                {"jsonrpc": "2.0", "id": req_id, "result": {"tools": KRONDOCS_TOOL_DEFINITIONS}}
            )
        if method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments") or {}
            state["calls"].append((user["user_id"], tool_name))
            uid = user["user_id"]
            if tool_name == "search_documents":
                q = str(args.get("query", "")).lower()
                rows = [
                    {"document_id": d["document_id"], "title": d["title"]}
                    for d in docs.values()
                    if d["owner"] == uid and q in d["title"].lower()
                ]
                data: Any = {"items": rows, "count": len(rows)}
            elif tool_name == "get_document_chunks":
                doc = docs.get(str(args.get("document_id", "")))
                chunks = doc["chunks"] if doc and doc["owner"] == uid else []
                data = {"chunks": chunks, "count": len(chunks)}
            elif tool_name == "list_studio_artifacts":
                items = [a for a in artifacts.values() if a["owner"] == uid]
                data = {"items": items, "count": len(items)}
            elif tool_name == "get_studio_artifact":
                art = artifacts.get(str(args.get("artifact_id", "")))
                data = {"artifact": art if art and art["owner"] == uid else None}
            else:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": "Tool not allowed"},
                    }
                )
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                        "isError": False,
                    },
                }
            )
        # Comportamiento real de KnowledgeStudio ante notifications/initialized y otros métodos.
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method '{method}' not found."},
            }
        )

    return Starlette(routes=[Route("/api/v1/mcp", endpoint=mcp_endpoint, methods=["POST"])]), state


@pytest.mark.django_db(transaction=True)
def test_krondocs_pilot_per_person_isolation_and_revocation(settings: DjangoSettings) -> None:
    """Dos personas hacen la misma búsqueda en KronDocs y cada una recibe solo sus documentos."""
    oidc_app, priv_key, kid = _oidc_server()
    kd_app, kd_state = _krondocs_replica()

    with serve(oidc_app) as oidc_addr, serve(kd_app) as kd_addr:
        issuer = f"http://{oidc_addr}"
        kd_url = f"http://{kd_addr}/api/v1/mcp"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, kd_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
        )
        org = create_organization("Org KronDocs", SERVER)
        server = create_server(
            org, "krondocs", kd_url, Credential.bearer(Secret(DISCOVERY_TOKEN)), SERVER
        )

        # 1. Descubrimiento real sobre /api/v1/mcp (protocolo 2024-11-05) y limpieza del token fijo.
        found = check_server(server, SERVER, discover_for(org))
        assert found.protocol == "2024-11-05"
        assert {t.name for t in found.tools} == {
            "search_documents",
            "get_document_chunks",
            "list_studio_artifacts",
            "get_studio_artifact",
        }
        # Quitar el token fijo tras descubrir impide cualquier caída a credenciales compartidas.
        replace_credential(server, None, SERVER)

        published: dict[str, str] = {}
        for tool in ServerTool.objects.in_organization(org).filter(server=server):
            accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
            published[tool.name] = publish_tool(tool, SERVER)
            grant_tool_oauth(tool, issuer, "role", "colaborador", SERVER, external_org="empresa-1")

        cred_ana = save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="krondocs-mcp",
            by=SERVER,
            principal_subject="ana",
            access_token=Secret(ANA_UPSTREAM_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="krondocs-mcp",
            by=SERVER,
            principal_subject="bruno",
            access_token=Secret(BRUNO_UPSTREAM_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )

        jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="ana", org="empresa-1")
        jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="bruno", org="empresa-1")
        # Clara tiene rol colaborador pero ninguna credencial personal hacia KronDocs.
        jwt_clara = _issue_jwt(priv_key, kid, issuer, sub="clara", org="empresa-1")

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_pilot() -> None:
                for mode in ("2026-07-28", "legacy"):
                    async with (
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha),
                            mode=mode,
                        ) as ca,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb),
                            mode=mode,
                        ) as cb,
                    ):
                        # Misma búsqueda exacta: cada persona ve solo sus documentos.
                        res_ana = await ca.call_tool(
                            published["search_documents"], {"query": "Contrato"}
                        )
                        res_bruno = await cb.call_tool(
                            published["search_documents"], {"query": "Contrato"}
                        )
                        assert not res_ana.is_error
                        assert not res_bruno.is_error
                        data_ana = json.loads(res_ana.content[0].text)  # type: ignore[union-attr]
                        data_bruno = json.loads(res_bruno.content[0].text)  # type: ignore[union-attr]
                        assert [d["document_id"] for d in data_ana["items"]] == ["doc-ana-1"]
                        assert [d["document_id"] for d in data_bruno["items"]] == ["doc-bruno-1"]

                        # Ana no puede leer fragmentos de un documento de Bruno.
                        cross = await ca.call_tool(
                            published["get_document_chunks"], {"document_id": "doc-bruno-1"}
                        )
                        assert not cross.is_error
                        assert json.loads(cross.content[0].text)["chunks"] == []  # type: ignore[union-attr]

                        # Artefactos aislados por propietario.
                        art_ana = await ca.call_tool(published["list_studio_artifacts"], {})
                        art_bruno = await cb.call_tool(published["list_studio_artifacts"], {})
                        assert [
                            a["artifact_id"]
                            for a in json.loads(art_ana.content[0].text)["items"]  # type: ignore[union-attr]
                        ] == ["art-ana-1"]
                        assert [
                            a["artifact_id"]
                            for a in json.loads(art_bruno.content[0].text)["items"]  # type: ignore[union-attr]
                        ] == ["art-bruno-1"]

                # Clara sin credencial personal -> KronDocs rechaza (401), cero fugas.
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_clara}"}) as hc,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hc)) as cc,
                ):
                    res_clara = await cc.call_tool(
                        published["search_documents"], {"query": "Contrato"}
                    )
                    assert res_clara.is_error

                # Revocar la credencial de Ana corta su acceso sin afectar a Bruno.
                def revoke_ana() -> None:
                    try:
                        revoke_upstream_oauth(cred_ana, SERVER)
                    finally:
                        connection.close()

                await anyio.to_thread.run_sync(revoke_ana)
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha2,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha2)) as ca2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb2)) as cb2,
                ):
                    revoked = await ca2.call_tool(
                        published["search_documents"], {"query": "Contrato"}
                    )
                    assert revoked.is_error
                    assert "upstream_credential_unavailable" in revoked.content[0].text  # type: ignore[union-attr]
                    still_ok = await cb2.call_tool(
                        published["search_documents"], {"query": "Contrato"}
                    )
                    assert not still_ok.is_error

            anyio.run(run_pilot)

        # A-03: jamás llega el JWT del cliente MCP al servidor de KronDocs.
        assert f"Bearer {jwt_ana}" not in kd_state["auths"]
        assert f"Bearer {jwt_bruno}" not in kd_state["auths"]
        assert f"Bearer {jwt_clara}" not in kd_state["auths"]
        assert f"Bearer {ANA_UPSTREAM_TOKEN}" in kd_state["auths"]
        assert f"Bearer {BRUNO_UPSTREAM_TOKEN}" in kd_state["auths"]


@pytest.mark.skipif(
    not REAL_KRONDOCS_DIR,
    reason="Define KRONMCP_TEST_KRONDOCS_DIR para probar contra el manejador real de KronDocs",
)
@pytest.mark.django_db(transaction=True)
def test_real_krondocs_mcp_handler_end_to_end(settings: DjangoSettings) -> None:
    """Prueba opt-in contra el código real de KnowledgeStudio (handle_mcp_jsonrpc + dispatcher)."""
    kd_root = Path(REAL_KRONDOCS_DIR).resolve() / "backend" / "KnowledgeStudio"
    assert (kd_root / "app" / "interfaces" / "mcp_server.py").is_file()

    # Importar el manejador MCP real de KronDocs en solo lectura (sin modificar KronDocs).
    spec_ro = importlib.util.spec_from_file_location(
        "app.interfaces.mcp_readonly", kd_root / "app" / "interfaces" / "mcp_readonly.py"
    )
    spec_srv = importlib.util.spec_from_file_location(
        "app.interfaces.mcp_server", kd_root / "app" / "interfaces" / "mcp_server.py"
    )
    assert spec_ro is not None
    assert spec_ro.loader is not None
    assert spec_srv is not None
    assert spec_srv.loader is not None

    sys.modules.setdefault("app", types.ModuleType("app"))
    sys.modules.setdefault("app.interfaces", types.ModuleType("app.interfaces"))
    mod_ro = importlib.util.module_from_spec(spec_ro)
    sys.modules["app.interfaces.mcp_readonly"] = mod_ro
    spec_ro.loader.exec_module(mod_ro)
    mod_srv = importlib.util.module_from_spec(spec_srv)
    sys.modules["app.interfaces.mcp_server"] = mod_srv
    spec_srv.loader.exec_module(mod_srv)

    docs, artifacts = _sample_corpus()
    dispatcher = mod_ro.ReadOnlyMcpDispatcher(
        {
            "search_documents": lambda args, u: {
                "items": [
                    {"document_id": d["document_id"], "title": d["title"]}
                    for d in docs.values()
                    if d["owner"] == u["user_id"]
                    and str(args.get("query", "")).lower() in d["title"].lower()
                ]
            },
            "get_document_chunks": lambda args, u: {
                "chunks": docs[args["document_id"]]["chunks"]
                if args.get("document_id") in docs
                and docs[args["document_id"]]["owner"] == u["user_id"]
                else []
            },
            "list_studio_artifacts": lambda args, u: {
                "items": [a for a in artifacts.values() if a["owner"] == u["user_id"]]
            },
            "get_studio_artifact": lambda args, u: {
                "artifact": artifacts.get(args.get("artifact_id", ""))
                if args.get("artifact_id") in artifacts
                and artifacts[args["artifact_id"]]["owner"] == u["user_id"]
                else None
            },
        }
    )

    tokens_to_user = {
        DISCOVERY_TOKEN: {"user_id": "discovery-bot", "active_tenant_id": "empresa-1"},
        ANA_UPSTREAM_TOKEN: {"user_id": "user-ana", "active_tenant_id": "empresa-1"},
        BRUNO_UPSTREAM_TOKEN: {"user_id": "user-bruno", "active_tenant_id": "empresa-1"},
    }

    async def real_kd_endpoint(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "")
        tok = auth[7:] if auth.lower().startswith("bearer ") else ""
        user = tokens_to_user.get(tok)
        if user is None:
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        body = await request.json()
        return JSONResponse(
            mod_srv.handle_mcp_jsonrpc(body, dispatcher=dispatcher, current_user=user)
        )

    real_kd_app = Starlette(
        routes=[Route("/api/v1/mcp", endpoint=real_kd_endpoint, methods=["POST"])]
    )

    oidc_app, priv_key, kid = _oidc_server()
    with serve(oidc_app) as oidc_addr, serve(real_kd_app) as kd_addr:
        issuer = f"http://{oidc_addr}"
        kd_url = f"http://{kd_addr}/api/v1/mcp"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, kd_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
        )
        org = create_organization("Org KronDocs Real", SERVER)
        server = create_server(
            org, "krondocs", kd_url, Credential.bearer(Secret(DISCOVERY_TOKEN)), SERVER
        )
        found = check_server(server, SERVER, discover_for(org))
        assert found.protocol == "2024-11-05"
        assert {t.name for t in found.tools} == {
            "search_documents",
            "get_document_chunks",
            "list_studio_artifacts",
            "get_studio_artifact",
        }
        replace_credential(server, None, SERVER)
        tool = ServerTool.objects.in_organization(org).get(name="search_documents")
        accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
        pub = publish_tool(tool, SERVER)
        grant_tool_oauth(tool, issuer, "role", "colaborador", SERVER, external_org="empresa-1")
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kd",
            by=SERVER,
            principal_subject="ana",
            access_token=Secret(ANA_UPSTREAM_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kd",
            by=SERVER,
            principal_subject="bruno",
            access_token=Secret(BRUNO_UPSTREAM_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="ana", org="empresa-1")
        jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="bruno", org="empresa-1")

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_real_kd() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)) as cb,
                ):
                    ra = await ca.call_tool(pub, {"query": "Contrato"})
                    rb = await cb.call_tool(pub, {"query": "Contrato"})
                    assert not ra.is_error
                    assert not rb.is_error
                    assert [
                        d["document_id"]
                        for d in json.loads(ra.content[0].text)["items"]  # type: ignore[union-attr]
                    ] == ["doc-ana-1"]
                    assert [
                        d["document_id"]
                        for d in json.loads(rb.content[0].text)["items"]  # type: ignore[union-attr]
                    ] == ["doc-bruno-1"]

            anyio.run(run_real_kd)
        assert len(dispatcher.audit_events) == 2
        assert {e["actor_user_id"] for e in dispatcher.audit_events} == {
            "user-ana",
            "user-bruno",
        }


@pytest.mark.skipif(
    not (REAL_KRONDOCS_URL and REAL_KRONDOCS_TOKEN_A and REAL_KRONDOCS_TOKEN_B),
    reason=(
        "Define KRONMCP_TEST_KRONDOCS_URL, KRONMCP_TEST_KRONDOCS_TOKEN_A "
        "y KRONMCP_TEST_KRONDOCS_TOKEN_B"
    ),
)
@pytest.mark.django_db(transaction=True)
def test_real_krondocs_deployed_url(settings: DjangoSettings) -> None:
    """Prueba opt-in contra un servidor Knowledge Studio /api/v1/mcp desplegado real."""
    parsed = urlparse(REAL_KRONDOCS_URL)
    host_port = f"{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
    oidc_app, priv_key, kid = _oidc_server()
    with serve(oidc_app) as oidc_addr:
        issuer = f"http://{oidc_addr}"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, host_port}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
        )
        org = create_organization("Org KronDocs Live", SERVER)
        server = create_server(
            org,
            "krondocs",
            REAL_KRONDOCS_URL,
            Credential.bearer(Secret(REAL_KRONDOCS_TOKEN_A)),
            SERVER,
        )
        found = check_server(server, SERVER, discover_for(org))
        assert "search_documents" in {t.name for t in found.tools}
        replace_credential(server, None, SERVER)
        tool = ServerTool.objects.in_organization(org).get(name="search_documents")
        accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
        pub = publish_tool(tool, SERVER)
        grant_tool_oauth(tool, issuer, "role", "colaborador", SERVER, external_org="empresa-1")
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kd-live",
            by=SERVER,
            principal_subject="ana",
            access_token=Secret(REAL_KRONDOCS_TOKEN_A),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kd-live",
            by=SERVER,
            principal_subject="bruno",
            access_token=Secret(REAL_KRONDOCS_TOKEN_B),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        jwt_a = _issue_jwt(priv_key, kid, issuer, sub="ana", org="empresa-1")
        jwt_b = _issue_jwt(priv_key, kid, issuer, sub="bruno", org="empresa-1")
        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def call_live() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_a}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_b}"}) as hb,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)) as cb,
                ):
                    ra = await ca.call_tool(pub, {"query": REAL_KRONDOCS_QUERY})
                    rb = await cb.call_tool(pub, {"query": REAL_KRONDOCS_QUERY})
                    assert not ra.is_error
                    assert not rb.is_error

            anyio.run(call_live)

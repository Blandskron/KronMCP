"""T2-06: OAuth 2.1 / OIDC (JWKS y RFC 7662), RFC 9728, KronIAM opcional y defensa A-17."""

import base64
import json
import os
import socket
import subprocess
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import Client as DjangoClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from test_end_to_end import Fake

from access.api_keys import create_key
from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from core.net import Guard
from core.oauth import OAuthUnavailable, OAuthVerifier
from core.secret import Secret
from core.settings import ConfigurationError, OAuthSettings, load
from registry.gateways import create_gateway, publish_to_gateway
from registry.models import OAuthGrant, OAuthMatchType, ServerTool
from registry.oauth import InvalidOAuthGrant, grant_tool_oauth
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization, create_project
from tools.model import Effect
from tools.server import Credential

pytestmark = pytest.mark.django_db

JSON = "application/json"
PASS_ADMIN = "ClaveAdminOAuthPruebas2026!"
PASS_USER = "ClaveUsuarioOAuthPruebas2026!"
UPSTREAM_CRED = "credencial-exclusiva-del-servidor-mcp"
INTROSPECT_ID = "kronmcp-introspect"
INTROSPECT_PASS = "secreto-introspeccion-local"


def _rsa_jwk(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


def _make_jwt(
    key: rsa.RSAPrivateKey,
    kid: str,
    *,
    issuer: str,
    audience: str | list[str] | None,
    subject: str = "user-oidc-1",
    exp_offset: int = 300,
    extra: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {"iss": issuer, "sub": subject, "iat": now, "exp": now + exp_offset}
    if audience is not None:
        payload["aud"] = audience
    if extra:
        payload.update(extra)
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": kid})


# --- Configuración y comportamiento sin OAuth / sin KronIAM


def test_oauth_settings_validation_and_default_off(tmp_path: Path) -> None:
    base = {"KRONMCP_DATA_DIR": str(tmp_path)}
    off = load(base)
    assert off.oauth is None

    # Emisor sin audiencia -> falla al arrancar (A-17).
    with pytest.raises(ConfigurationError, match="KRONMCP_OAUTH_AUDIENCE"):
        load({**base, "KRONMCP_OAUTH_ISSUER": "https://id.ejemplo.test"})

    # Audiencia sin emisor -> falla al arrancar.
    with pytest.raises(ConfigurationError, match="KRONMCP_OAUTH_ISSUER"):
        load({**base, "KRONMCP_OAUTH_AUDIENCE": "https://mcp.ejemplo.test/mcp"})

    # client_id sin client_secret -> falla al arrancar.
    with pytest.raises(ConfigurationError, match="KRONMCP_OAUTH_CLIENT_SECRET"):
        load(
            {
                **base,
                "KRONMCP_OAUTH_ISSUER": "https://id.ejemplo.test",
                "KRONMCP_OAUTH_AUDIENCE": "https://mcp.ejemplo.test/mcp",
                "KRONMCP_OAUTH_CLIENT_ID": "cliente-1",
            }
        )

    configured = load(
        {
            **base,
            "KRONMCP_OAUTH_ISSUER": "https://id.ejemplo.test/",
            "KRONMCP_OAUTH_AUDIENCE": "https://mcp.ejemplo.test/mcp",
            "KRONMCP_OAUTH_CLIENT_ID": INTROSPECT_ID,
            "KRONMCP_OAUTH_CLIENT_SECRET": INTROSPECT_PASS,
            "KRONMCP_OAUTH_SCOPES": "openid,roles,tools:read",
        }
    )
    assert configured.oauth is not None
    assert configured.oauth.issuer == "https://id.ejemplo.test"
    assert configured.oauth.audience == "https://mcp.ejemplo.test/mcp"
    assert configured.oauth.scopes == ("openid", "roles", "tools:read")
    assert INTROSPECT_PASS not in repr(configured)


def test_without_oauth_everything_stays_unchanged(settings: DjangoSettings) -> None:
    app = asgi.create(replace(settings.KRONMCP, oauth=None))
    with serve(app) as addr:
        for path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource/g/00000000-0000-0000-0000-000000000001/mcp",
        ):
            r = httpx2.get(f"http://{addr}{path}")
            assert r.status_code == 404
        unauth = httpx2.post(f"http://{addr}/mcp", json={})
        assert unauth.status_code == 401
        assert "resource_metadata=" not in unauth.headers.get("www-authenticate", "")


# --- Proveedor OIDC estándar (RS256 + JWKS + rotación + RFC 9728 + A-17)


@pytest.mark.django_db(transaction=True)
def test_oidc_jwt_provider_rfc9728_rotation_and_a17_defenses(settings: DjangoSettings) -> None:
    key1, jwk1 = _rsa_jwk("kid-1")
    key2, jwk2 = _rsa_jwk("kid-2")
    attacker_key, _ = _rsa_jwk("kid-1")
    active_jwks: list[dict[str, Any]] = [jwk1]
    issuer_box: dict[str, str] = {"issuer": ""}

    async def discovery(request: Request) -> JSONResponse:
        iss = issuer_box["issuer"]
        return JSONResponse({"issuer": iss, "jwks_uri": f"{iss}/.well-known/jwks.json"})

    async def jwks(request: Request) -> JSONResponse:
        return JSONResponse({"keys": active_jwks})

    oidc_app = Starlette(
        routes=[
            Route("/.well-known/openid-configuration", discovery),
            Route("/.well-known/jwks.json", jwks),
        ]
    )
    fake = Fake()

    with serve(oidc_app) as oidc_addr, serve(fake.app()) as mcp_addr:
        issuer = f"http://{oidc_addr}"
        issuer_box["issuer"] = issuer
        audience = "https://mcp.ejemplo.test/mcp"

        org = create_organization("Org OIDC", SERVER)
        project = create_project(org, "App", SERVER)
        server = create_server(
            org,
            "demo",
            f"http://{mcp_addr}/mcp",
            Credential.bearer(Secret(UPSTREAM_CRED)),
            SERVER,
        )
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, mcp_addr}),
            public_url="https://mcp.ejemplo.test",
            oauth=OAuthSettings(issuer=issuer, audience=audience, scopes=("openid", "mcp:tools")),
        )
        check_server(server, SERVER, discover_for(org))
        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
        publish_tool(echo, SERVER)
        grant_tool_oauth(echo, issuer, OAuthMatchType.SUB, "alice-sub", SERVER)

        # Clave de API sigue conviviendo en el mismo gateway.
        api_key_obj, api_key_secret = create_key(project, "Clave Local", 10, SERVER)
        grant_tool(echo, api_key_obj, SERVER)

        # Gateway dedicado con concesión por scope.
        gw = create_gateway(org, "app-oidc", SERVER)
        publish_to_gateway(gw, echo, SERVER, alias="eco_gw")
        grant_tool_oauth(echo, issuer, OAuthMatchType.SCOPE, "mcp:tools", SERVER, gateway=gw)

        gw_settings = replace(settings.KRONMCP, public_url=None)
        app = asgi.create(gw_settings)
        with serve(app) as gw_addr:
            # 1. RFC 9728 Protected Resource Metadata en las 3 rutas.
            for path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
                f"/.well-known/oauth-protected-resource/g/{gw.id}/mcp",
            ):
                meta = httpx2.get(f"http://{gw_addr}{path}")
                assert meta.status_code == 200
                doc = meta.json()
                assert doc["resource"] == audience
                assert doc["authorization_servers"] == [issuer]
                assert doc["bearer_methods_supported"] == ["header"]
                assert doc["scopes_supported"] == ["openid", "mcp:tools"]

            # 2. 401 incluye WWW-Authenticate con resource_metadata (RFC 9728).
            challenge = httpx2.post(f"http://{gw_addr}/mcp", json={})
            assert challenge.status_code == 401
            www = challenge.headers["www-authenticate"]
            assert (
                f'resource_metadata="http://127.0.0.1:{gw_settings.port}/.well-known/oauth-protected-resource/mcp"'
                in www
            )
            assert 'scope="openid mcp:tools"' in www

            gw_challenge = httpx2.post(f"http://{gw_addr}/g/{gw.id}/mcp", json={})
            assert gw_challenge.status_code == 401
            assert (
                f"/.well-known/oauth-protected-resource/g/{gw.id}/mcp"
                in gw_challenge.headers["www-authenticate"]
            )

            # 3. A-17: tokens rechazados con 401 (emisor, aud, caducado, alg=none, HS256, firma).
            bad_tokens = [
                _make_jwt(
                    key1,
                    "kid-1",
                    issuer="http://otro-emisor.test",
                    audience=audience,
                    subject="alice-sub",
                ),
                _make_jwt(
                    key1,
                    "kid-1",
                    issuer=issuer,
                    audience="https://otra-api.test",
                    subject="alice-sub",
                ),
                _make_jwt(key1, "kid-1", issuer=issuer, audience=None, subject="alice-sub"),
                _make_jwt(
                    key1,
                    "kid-1",
                    issuer=issuer,
                    audience=audience,
                    subject="alice-sub",
                    exp_offset=-30,
                ),
                _make_jwt(
                    attacker_key, "kid-1", issuer=issuer, audience=audience, subject="alice-sub"
                ),
                jwt.encode(
                    {
                        "iss": issuer,
                        "aud": audience,
                        "sub": "alice-sub",
                        "exp": int(time.time()) + 300,
                    },
                    "",
                    algorithm="none",
                ),
                jwt.encode(
                    {
                        "iss": issuer,
                        "aud": audience,
                        "sub": "alice-sub",
                        "exp": int(time.time()) + 300,
                    },
                    "clave-simetrica-de-atacante-de-cuarenta-bytes",
                    algorithm="HS256",
                ),
            ]
            for bad in bad_tokens:
                res = httpx2.post(
                    f"http://{gw_addr}/mcp",
                    headers={"Authorization": f"Bearer {bad}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert res.status_code == 401

            # 4. Cliente MCP oficial con JWT válido de alice-sub lista y ejecuta demo__echo.
            alice_jwt = _make_jwt(
                key1, "kid-1", issuer=issuer, audience=audience, subject="alice-sub"
            )
            nobody_jwt = _make_jwt(
                key1, "kid-1", issuer=issuer, audience=audience, subject="sin-permiso"
            )
            scoped_jwt = _make_jwt(
                key1,
                "kid-1",
                issuer=issuer,
                audience=audience,
                subject="scope-user",
                extra={"scope": "openid mcp:tools"},
            )

            async def run_mcp_calls() -> None:
                # Alice con JWT en /mcp.
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {alice_jwt}"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed = await mcp_client.list_tools()
                    assert [t.name for t in listed.tools] == ["demo__echo"]
                    out = await mcp_client.call_tool("demo__echo", {"text": "hola oidc"})
                    assert out.content[0].text == "eco: hola oidc"  # type: ignore[union-attr]

                # Principal válido sin concesiones -> lista vacía (deniega por defecto).
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {nobody_jwt}"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed_empty = await mcp_client.list_tools()
                    assert listed_empty.tools == []

                # Gateway dedicado con concesión por scope.
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {scoped_jwt}"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/g/{gw.id}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed_gw = await mcp_client.list_tools()
                    assert [t.name for t in listed_gw.tools] == ["demo__eco_gw"]

                # Rotación de clave JWKS a kid-2 -> refresca JWKS y acepta el nuevo token.
                active_jwks.append(jwk2)
                rotated_jwt = _make_jwt(
                    key2, "kid-2", issuer=issuer, audience=audience, subject="alice-sub"
                )
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {rotated_jwt}"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed_rot = await mcp_client.list_tools()
                    assert [t.name for t in listed_rot.tools] == ["demo__echo"]

                # Clave de API tradicional sigue funcionando en paralelo.
                async with (
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {api_key_secret.reveal()}"}
                    ) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed_key = await mcp_client.list_tools()
                    assert [t.name for t in listed_key.tools] == ["demo__echo"]

            anyio.run(run_mcp_calls)
            # A-03: el JWT del cliente JAMÁS llega al servidor remoto; solo su propia credencial.
            assert fake.authorization == {f"Bearer {UPSTREAM_CRED}"}


# --- Introspección RFC 7662 (protocolo KronIAM 1.1.0), aislamiento de roles por org y caché


@pytest.mark.django_db(transaction=True)
def test_rfc7662_introspection_kroniam_protocol_and_role_isolation(
    settings: DjangoSettings,
) -> None:
    introspect_hits = 0
    tokens: dict[str, dict[str, Any]] = {}
    issuer_box: dict[str, str] = {"issuer": ""}
    expected_basic = base64.b64encode(f"{INTROSPECT_ID}:{INTROSPECT_PASS}".encode()).decode("ascii")

    async def discovery(request: Request) -> JSONResponse:
        iss = issuer_box["issuer"]
        return JSONResponse({"issuer": iss, "introspection_endpoint": f"{iss}/oauth/introspect"})

    async def introspect(request: Request) -> JSONResponse:
        nonlocal introspect_hits
        introspect_hits += 1
        if request.headers.get("authorization") != f"Basic {expected_basic}":
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        form = parse_qs((await request.body()).decode("utf-8"))
        token = (form.get("token") or [""])[0]
        return JSONResponse(tokens.get(token, {"active": False}))

    idp_app = Starlette(
        routes=[
            Route("/.well-known/openid-configuration", discovery),
            Route("/oauth/introspect", introspect, methods=["POST"]),
        ]
    )
    fake = Fake()

    with serve(idp_app) as idp_addr, serve(fake.app()) as mcp_addr:
        issuer = f"http://{idp_addr}"
        issuer_box["issuer"] = issuer
        audience = "https://mcp.ejemplo.test/mcp"
        now = int(time.time())

        tokens["tok-agent-org-a"] = {
            "active": True,
            "iss": issuer,
            "aud": [audience],
            "sub": "agent-uuid-1",
            "subject_type": "agent",
            "organization": "kroniam-org-a",
            "roles": ["lector"],
            "exp": now + 600,
        }
        # Mismo rol «lector», pero en otra organización de KronIAM -> NO debe conceder acceso.
        tokens["tok-agent-org-b"] = {
            "active": True,
            "iss": issuer,
            "aud": [audience],
            "sub": "agent-uuid-2",
            "subject_type": "agent",
            "organization": "kroniam-org-b",
            "roles": ["lector"],
            "exp": now + 600,
        }
        # Persona (no agent) con mismo rol y org -> no coincide si la concesión exige agent.
        tokens["tok-person-org-a"] = {
            "active": True,
            "iss": issuer,
            "aud": [audience],
            "sub": "person-uuid-1",
            "subject_type": "person",
            "organization": "kroniam-org-a",
            "roles": ["lector"],
            "exp": now + 600,
        }
        # Audiencia de otra aplicación (A-17).
        tokens["tok-other-aud"] = {
            "active": True,
            "iss": issuer,
            "aud": ["https://otra-app.ejemplo.test"],
            "sub": "agent-uuid-1",
            "subject_type": "agent",
            "organization": "kroniam-org-a",
            "roles": ["lector"],
            "exp": now + 600,
        }

        org = create_organization("Empresa A", SERVER)
        server = create_server(org, "demo", f"http://{mcp_addr}/mcp", None, SERVER)
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({idp_addr, mcp_addr}),
            oauth=OAuthSettings(
                issuer=issuer,
                audience=audience,
                client_id=INTROSPECT_ID,
                client_secret=Secret(INTROSPECT_PASS),
            ),
        )
        check_server(server, SERVER, discover_for(org))
        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
        publish_tool(echo, SERVER)
        grant_tool_oauth(
            echo,
            issuer,
            OAuthMatchType.ROLE,
            "lector",
            SERVER,
            external_org="kroniam-org-a",
            subject_type="agent",
        )

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_cases() -> None:
                # 1. Agente de Org A con rol «lector» accede y se cachea la introspección.
                async with (
                    httpx2.AsyncClient(headers={"Authorization": "Bearer tok-agent-org-a"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    listed = await mcp_client.list_tools()
                    assert [t.name for t in listed.tools] == ["demo__echo"]
                    res = await mcp_client.call_tool("demo__echo", {"text": "desde kroniam"})
                    assert res.content[0].text == "eco: desde kroniam"  # type: ignore[union-attr]

                # Dos peticiones MCP (list + call) -> solo 1 llamada HTTP a /oauth/introspect.
                assert introspect_hits == 1

                # 2. Mismo rol «lector» en Org B -> lista vacía (contrato de KronIAM).
                async with (
                    httpx2.AsyncClient(headers={"Authorization": "Bearer tok-agent-org-b"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    assert (await mcp_client.list_tools()).tools == []

                # 3. subject_type=person cuando la concesión exige agent -> lista vacía.
                async with (
                    httpx2.AsyncClient(
                        headers={"Authorization": "Bearer tok-person-org-a"}
                    ) as http,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)
                    ) as mcp_client,
                ):
                    assert (await mcp_client.list_tools()).tools == []

            anyio.run(run_cases)

            # 4. Token de otra audiencia o inactivo -> 401.
            for bad in ("tok-other-aud", "tok-revocado"):
                resp = httpx2.post(
                    f"http://{gw_addr}/mcp",
                    headers={"Authorization": f"Bearer {bad}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert resp.status_code == 401


def test_oauth_provider_unreachable_raises_unavailable_503(settings: DjangoSettings) -> None:
    # Puerto cerrado en localhost permitido por private_servers -> OAuthUnavailable -> 503.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    closed_addr = f"127.0.0.1:{closed_port}"

    oauth_cfg = OAuthSettings(
        issuer=f"http://{closed_addr}",
        audience="https://mcp.ejemplo.test/mcp",
        client_id=INTROSPECT_ID,
        client_secret=Secret(INTROSPECT_PASS),
    )
    verifier = OAuthVerifier(oauth_cfg, Guard(private=frozenset({closed_addr})), timeout=1.0)
    with pytest.raises(OAuthUnavailable):
        anyio.run(verifier.verify, "algun-token-opaco")

    app = asgi.create(
        replace(
            settings.KRONMCP,
            private_servers=frozenset({closed_addr}),
            oauth=oauth_cfg,
        )
    )
    with serve(app) as gw_addr:
        resp = httpx2.post(
            f"http://{gw_addr}/mcp",
            headers={"Authorization": "Bearer algun-token-opaco"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert resp.status_code == 503


# --- Reglas de concesiones OAuth, consola, API v1 y cruce 404 entre organizaciones (A-02)


def test_oauth_grants_validation_console_api_and_cross_org_404(settings: DjangoSettings) -> None:
    fake = Fake()
    with serve(fake.app()) as mcp_addr:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({mcp_addr}))
        admin = create_admin(NewUser("admin-oauth@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
        org_a = create_organization("OAuth Org A", SERVER)
        org_b = create_organization("OAuth Org B", SERVER)
        srv_a = create_server(org_a, "demo", f"http://{mcp_addr}/mcp", None, SERVER)
        check_server(srv_a, SERVER, discover_for(org_a))
        tool_a = ServerTool.objects.in_organization(org_a).get(name="echo")
        accept_tool(tool_a, tool_a.fingerprint, [Effect.READ], SERVER)
        publish_tool(tool_a, SERVER)

        # Una concesión por rol sin external_org se rechaza (contrato KronIAM).
        with pytest.raises(InvalidOAuthGrant):
            grant_tool_oauth(
                tool_a, "https://id.ejemplo.test", OAuthMatchType.ROLE, "lector", SERVER
            )

        client = DjangoClient()
        assert (
            client.post(
                "/login/", {"email": "admin-oauth@ejemplo.test", "password": PASS_ADMIN}
            ).status_code
            == 302
        )

        # Crear, listar y retirar concesión OAuth desde API v1.
        api_base = f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/oauth-grants/"
        created = client.post(
            api_base,
            data=json.dumps(
                {
                    "issuer": "https://id.ejemplo.test",
                    "match_type": "role",
                    "match_value": "lector",
                    "external_org": "org-ext-1",
                    "subject_type": "person",
                }
            ),
            content_type=JSON,
        )
        assert created.status_code == 201
        grant_id = json.loads(created.content)["id"]

        listed = client.get(api_base)
        assert listed.status_code == 200
        assert len(json.loads(listed.content)) == 1

        assert client.delete(f"{api_base}{grant_id}/").status_code == 204
        assert not OAuthGrant.objects.in_organization(org_a).exists()

        # Crear y retirar desde la consola web.
        review_url = f"/org/{org_a.id}/tools/{tool_a.id}/"
        r_add = client.post(
            review_url,
            {
                "action": "grant_oauth",
                "issuer": "https://id.ejemplo.test",
                "match_type": "sub",
                "match_value": "sub-consola-1",
            },
        )
        assert r_add.status_code == 200
        assert "sub-consola-1" in r_add.content.decode()
        grant_row = OAuthGrant.objects.in_organization(org_a).get(match_value="sub-consola-1")
        r_del = client.post(review_url, {"action": "withdraw_oauth", "grant_id": str(grant_row.id)})
        assert r_del.status_code == 200
        assert not OAuthGrant.objects.in_organization(org_a).exists()

        # Cruce entre organizaciones -> 404 en ambas rutas API v1 (A-02).
        kept = grant_tool_oauth(
            tool_a, "https://id.ejemplo.test", OAuthMatchType.SUB, "sub-a", SERVER
        )
        create_account(
            NewUser("owner-oauth-b@ejemplo.test", Secret(PASS_USER), "Owner B"),
            org_b,
            admin,
            role=Role.OWNER,
        )
        client_b = DjangoClient()
        assert (
            client_b.post(
                "/login/", {"email": "owner-oauth-b@ejemplo.test", "password": PASS_USER}
            ).status_code
            == 302
        )
        for url in (
            f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/oauth-grants/",
            f"/api/v1/organizations/{org_b.id}/tools/{tool_a.id}/oauth-grants/",
        ):
            assert client_b.get(url).status_code == 404
            assert (
                client_b.post(
                    url,
                    data=json.dumps(
                        {
                            "issuer": "https://id.ejemplo.test",
                            "match_type": "sub",
                            "match_value": "x",
                        }
                    ),
                    content_type=JSON,
                ).status_code
                == 404
            )
        assert (
            client_b.delete(
                f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/oauth-grants/{kept.id}/"
            ).status_code
            == 404
        )
        assert (
            client_b.delete(
                f"/api/v1/organizations/{org_b.id}/tools/{tool_a.id}/oauth-grants/{kept.id}/"
            ).status_code
            == 404
        )


# --- Prueba opt-in contra un KronIAM 1.1.0 REAL (no corre en CI sin KRONMCP_TEST_KRONIAM_DIR)


@pytest.mark.django_db(transaction=True)
@pytest.mark.skipif(
    not os.environ.get("KRONMCP_TEST_KRONIAM_DIR"),
    reason="requiere KRONMCP_TEST_KRONIAM_DIR apuntando a una instalación real de KronIAM 1.1+",
)
def test_real_kroniam_1_1_end_to_end(settings: DjangoSettings) -> None:
    """Levanta un KronIAM 1.1.0 real usando solo su CLI y contrato HTTP oficiales."""
    kroniam_dir = Path(os.environ["KRONMCP_TEST_KRONIAM_DIR"]).resolve()
    kroniam_bin = (
        kroniam_dir / ".venv" / "Scripts" / "kroniam.exe"
        if os.name == "nt"
        else kroniam_dir / ".venv" / "bin" / "kroniam"
    )
    assert kroniam_bin.is_file(), f"no existe {kroniam_bin}"

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    kroniam_port = sock.getsockname()[1]
    sock.close()
    kroniam_addr = f"127.0.0.1:{kroniam_port}"
    kroniam_url = f"http://{kroniam_addr}"
    audience = "https://mcp.kroniam-test.local/mcp"
    other_audience = "https://otra-app.kroniam-test.local/api"

    with tempfile.TemporaryDirectory(prefix="kroniam-real-") as tmpdir:
        tmp = Path(tmpdir)
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"DJANGO_SETTINGS_MODULE", "PYTHONPATH", "VIRTUAL_ENV"}
            and not k.startswith("KRONMCP_")
        }
        env = {
            **clean_env,
            "KRONIAM_PROFILE": "local",
            "KRONIAM_DATA_DIR": str(tmp),
            "KRONIAM_PUBLIC_URL": kroniam_url,
            "KRONIAM_PORT": str(kroniam_port),
        }

        def run_kroniam(*args: str) -> str:
            res = subprocess.run(
                [str(kroniam_bin), *args],
                cwd=str(kroniam_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            assert res.returncode == 0, f"{args}: {res.stderr or res.stdout}"
            return res.stdout

        # 1. Migra, crea propietario y registra dos aplicaciones reales mediante manifiestos TOML.
        run_kroniam("migrate")
        pw_file = tmp / "owner.pw"
        pw_file.write_text("ClavePropietarioKronIAMReal2026!", encoding="utf-8")
        run_kroniam(
            "create_owner", "--email", "owner@kroniam-test.local", "--password-file", str(pw_file)
        )

        intro_sec_file = tmp / "intro.secret"
        svc_sec_file = tmp / "svc.secret"
        other_sec_file = tmp / "other.secret"

        mcp_manifest = tmp / "kronmcp.toml"
        mcp_manifest.write_text(
            f'code = "kronmcp"\n'
            f'name = "KronMCP"\n'
            f'resource = "{audience}"\n'
            f"requires_resource = true\n\n"
            f"[[roles]]\n"
            f'code = "lector"\n'
            f'name = "Lector"\n\n'
            f"[[clients]]\n"
            f'name = "introspect"\n'
            f'kind = "api"\n'
            f'secret_file = "{intro_sec_file.as_posix()}"\n\n'
            f"[[clients]]\n"
            f'name = "agente-mcp"\n'
            f'kind = "service"\n'
            f'roles = ["lector"]\n'
            f'secret_file = "{svc_sec_file.as_posix()}"\n',
            encoding="utf-8",
        )
        other_manifest = tmp / "otra.toml"
        other_manifest.write_text(
            f'code = "otra"\n'
            f'name = "Otra App"\n'
            f'resource = "{other_audience}"\n'
            f"requires_resource = true\n\n"
            f"[[clients]]\n"
            f'name = "agente-otra"\n'
            f'kind = "service"\n'
            f'secret_file = "{other_sec_file.as_posix()}"\n',
            encoding="utf-8",
        )

        def parse_client_ids(output: str) -> dict[str, str]:
            found: dict[str, str] = {}
            for line in output.splitlines():
                if line.startswith("Cliente ") and ": client_id " in line:
                    head, _, cid = line.partition(": client_id ")
                    found[head.removeprefix("Cliente ").strip()] = cid.strip()
            return found

        mcp_ids = parse_client_ids(run_kroniam("register_application", str(mcp_manifest)))
        other_ids = parse_client_ids(run_kroniam("register_application", str(other_manifest)))
        intro_id = mcp_ids["introspect"]
        svc_id = mcp_ids["agente-mcp"]
        other_id = other_ids["agente-otra"]
        intro_secret = intro_sec_file.read_text(encoding="utf-8").strip()
        svc_secret = svc_sec_file.read_text(encoding="utf-8").strip()
        other_secret = other_sec_file.read_text(encoding="utf-8").strip()

        # 2. Arranca KronIAM real en el puerto reservado (funciona en Windows, Linux y macOS).
        with subprocess.Popen(
            [str(kroniam_bin), "local", "--port", str(kroniam_port)],
            cwd=str(kroniam_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                deadline = time.monotonic() + 25.0
                oidc_doc: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    try:
                        resp = httpx2.get(
                            f"{kroniam_url}/.well-known/openid-configuration", timeout=1.0
                        )
                        if resp.status_code == 200:
                            oidc_doc = resp.json()
                            break
                    except httpx2.HTTPError:
                        time.sleep(0.25)
                assert oidc_doc.get("issuer") == kroniam_url, f"KronIAM no arrancó: {oidc_doc}"
                token_endpoint = oidc_doc["token_endpoint"]
                introspect_endpoint = oidc_doc["introspection_endpoint"]

                def fetch_token(cid: str, csec: str, resource: str) -> str:
                    r = httpx2.post(
                        token_endpoint,
                        auth=(cid, csec),
                        data={"grant_type": "client_credentials", "resource": resource},
                    )
                    assert r.status_code == 200, r.text
                    return str(r.json()["access_token"])

                good_token = fetch_token(svc_id, svc_secret, audience)
                wrong_aud_token = fetch_token(other_id, other_secret, other_audience)

                # Lee la organización emitida por KronIAM mediante su propia introspección oficial.
                probe = httpx2.post(
                    introspect_endpoint,
                    auth=(intro_id, intro_secret),
                    data={"token": good_token},
                )
                assert probe.status_code == 200, probe.text
                probe_json = probe.json()
                assert probe_json["active"] is True
                kroniam_org_id = str(probe_json["organization"])

                fake = Fake()
                with serve(fake.app()) as mcp_addr:
                    org = create_organization("KronMCP con KronIAM", SERVER)
                    srv = create_server(org, "demo", f"http://{mcp_addr}/mcp", None, SERVER)
                    settings.KRONMCP = replace(
                        settings.KRONMCP,
                        private_servers=frozenset({kroniam_addr, mcp_addr}),
                        oauth=OAuthSettings(
                            issuer=kroniam_url,
                            audience=audience,
                            client_id=intro_id,
                            client_secret=Secret(intro_secret),
                        ),
                    )
                    check_server(srv, SERVER, discover_for(org))
                    echo = ServerTool.objects.in_organization(org).get(name="echo")
                    accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
                    publish_tool(echo, SERVER)
                    grant_tool_oauth(
                        echo,
                        kroniam_url,
                        OAuthMatchType.ROLE,
                        "lector",
                        SERVER,
                        external_org=kroniam_org_id,
                        subject_type="service",
                    )

                    app = asgi.create(settings.KRONMCP)
                    with serve(app) as gw_addr:
                        # RFC 9728 anuncia el emisor real de KronIAM.
                        meta = httpx2.get(
                            f"http://{gw_addr}/.well-known/oauth-protected-resource/mcp"
                        )
                        assert meta.status_code == 200
                        assert meta.json()["authorization_servers"] == [kroniam_url]
                        assert meta.json()["resource"] == audience

                        # Token real de otra audiencia emitido por el mismo KronIAM -> 401 (A-17).
                        r_wrong = httpx2.post(
                            f"http://{gw_addr}/mcp",
                            headers={"Authorization": f"Bearer {wrong_aud_token}"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        )
                        assert r_wrong.status_code == 401

                        # Token real de KronMCP -> introspectado contra KronIAM real y ejecuta tool.
                        async def call_real() -> None:
                            async with (
                                httpx2.AsyncClient(
                                    headers={"Authorization": f"Bearer {good_token}"}
                                ) as http,
                                Client(
                                    streamable_http_client(
                                        f"http://{gw_addr}/mcp", http_client=http
                                    )
                                ) as mcp_client,
                            ):
                                listed = await mcp_client.list_tools()
                                assert [t.name for t in listed.tools] == ["demo__echo"]
                                out = await mcp_client.call_tool(
                                    "demo__echo", {"text": "kroniam-real"}
                                )
                                assert out.content[0].text == "eco: kroniam-real"  # type: ignore[union-attr]

                        anyio.run(call_real)
            finally:
                proc.terminate()
                proc.wait(timeout=10)

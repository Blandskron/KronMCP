"""T2-07: credenciales OAuth hacia servidores por servidor, proyecto o persona."""

import base64
import json
import time
from dataclasses import replace
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import Client as DjangoClient
from django.utils import timezone
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route
from test_end_to_end import Fake

from access.api_keys import create_key
from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from core.errors import BlockedAddress, UnsafeResponse
from core.secret import Secret
from core.settings import OAuthSettings
from registry.models import (
    CredentialScope,
    OAuthGrantKind,
    OAuthMatchType,
    ServerTool,
    UpstreamOAuthCredential,
)
from registry.oauth import grant_tool_oauth
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server, remove_server
from registry.upstream_auth import (
    InvalidUpstreamOAuth,
    refresh_upstream_oauth,
    revoke_upstream_oauth,
    save_upstream_oauth,
)
from tenancy.network import set_network_policy
from tenancy.services import create_organization, create_project
from tools.model import Effect
from tools.server import Credential
from vault import services as vault

pytestmark = pytest.mark.django_db

JSON = "application/json"
PASS_ADMIN = "ClaveAdminUpstreamOAuth2026!"
PASS_USER = "ClaveUsuarioUpstreamOAuth2026!"
STATIC_TOKEN = "token-estatico-del-servidor"
SERVER_OAUTH_CLIENT = "cli-server"
SERVER_OAUTH_PASS = "secreto-cliente-servidor-oauth"
PROJECT_OAUTH_CLIENT = "cli-project"
PROJECT_OAUTH_PASS = "secreto-cliente-proyecto-oauth"
ALICE_REFRESH_1 = "refresh-alice-inicial"
ALICE_REFRESH_2 = "refresh-alice-rotado"
ALICE_ACCESS_1 = "access-alice-caducado"
ALICE_ACCESS_2 = "access-alice-renovado"
BOB_ACCESS = "access-bob-vigente"


def _rsa_jwk(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


def _make_jwt(key: rsa.RSAPrivateKey, kid: str, issuer: str, audience: str, sub: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {"iss": issuer, "aud": audience, "sub": sub, "iat": now, "exp": now + 300},
        key,
        algorithm="RS256",
        headers={"kid": kid},
    )


@pytest.mark.django_db(transaction=True)
def test_precedence_person_project_server_refresh_rotation_revoke_and_no_forwarding(
    settings: DjangoSettings,
) -> None:
    """Extremo a extremo: precedencia persona > proyecto > servidor, rotación y revocación."""
    # Proveedor OIDC entrante (para clientes MCP con JWT de Alice y Bob).
    oidc_key, oidc_jwk = _rsa_jwk("kid-in")
    oidc_box: dict[str, str] = {"issuer": ""}

    async def oidc_discovery(request: Request) -> JSONResponse:
        iss = oidc_box["issuer"]
        return JSONResponse({"issuer": iss, "jwks_uri": f"{iss}/.well-known/jwks.json"})

    async def oidc_jwks(request: Request) -> JSONResponse:
        return JSONResponse({"keys": [oidc_jwk]})

    oidc_app = Starlette(
        routes=[
            Route("/.well-known/openid-configuration", oidc_discovery),
            Route("/.well-known/jwks.json", oidc_jwks),
        ]
    )

    # Servidor OAuth remoto (client_credentials, refresh_token y revocación RFC 7009).
    token_requests: list[dict[str, str]] = []
    revoked_tokens: list[str] = []

    async def upstream_token(request: Request) -> JSONResponse:
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8")).items()}
        auth = request.headers.get("authorization", "")
        token_requests.append({"auth": auth, **form})
        grant = form.get("grant_type")
        if grant == "client_credentials":
            if auth == "Basic " + base64.b64encode(
                f"{SERVER_OAUTH_CLIENT}:{SERVER_OAUTH_PASS}".encode()
            ).decode("ascii"):
                return JSONResponse({"access_token": "tok-servidor-emitido", "expires_in": 600})
            if auth == "Basic " + base64.b64encode(
                f"{PROJECT_OAUTH_CLIENT}:{PROJECT_OAUTH_PASS}".encode()
            ).decode("ascii"):
                return JSONResponse({"access_token": "tok-proyecto-emitido", "expires_in": 600})
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        if grant == "refresh_token":
            if form.get("refresh_token") == ALICE_REFRESH_1:
                return JSONResponse(
                    {
                        "access_token": ALICE_ACCESS_2,
                        "refresh_token": ALICE_REFRESH_2,
                        "expires_in": 600,
                    }
                )
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def upstream_revoke(request: Request) -> JSONResponse:
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8")).items()}
        revoked_tokens.append(form.get("token", ""))
        return JSONResponse({})

    upstream_auth_app = Starlette(
        routes=[
            Route("/oauth/token", upstream_token, methods=["POST"]),
            Route("/oauth/revoke", upstream_revoke, methods=["POST"]),
        ]
    )

    # Servidor MCP ajeno que apunta la cabecera Authorization recibida en cada llamada.
    seen_auth: list[str | None] = []
    fake = Fake()
    orig_app = fake.app()

    async def spy_mcp(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", ())
            }
            if scope.get("method") == "POST":
                seen_auth.append(headers.get("authorization"))
        await orig_app(scope, receive, send)

    with (
        serve(oidc_app) as oidc_addr,
        serve(upstream_auth_app) as auth_addr,
        serve(spy_mcp) as mcp_addr,
    ):
        issuer = f"http://{oidc_addr}"
        oidc_box["issuer"] = issuer
        audience = "https://mcp.ejemplo.test/mcp"

        org = create_organization("Org Upstream OAuth", SERVER)
        proj_a = create_project(org, "Proyecto A", SERVER)
        proj_b = create_project(org, "Proyecto B", SERVER)
        server = create_server(
            org,
            "remoto",
            f"http://{mcp_addr}/mcp",
            Credential.bearer(Secret(STATIC_TOKEN)),
            SERVER,
        )
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, auth_addr, mcp_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=audience),
        )
        check_server(server, SERVER, discover_for(org))
        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
        publish_tool(echo, SERVER)

        key_a, key_a_sec = create_key(proj_a, "Cliente A", 10, SERVER)
        key_b, key_b_sec = create_key(proj_b, "Cliente B", 10, SERVER)
        grant_tool(echo, key_a, SERVER)
        grant_tool(echo, key_b, SERVER)
        grant_tool_oauth(echo, issuer, OAuthMatchType.SUB, "sub-alice", SERVER)
        grant_tool_oauth(echo, issuer, OAuthMatchType.SUB, "sub-bob", SERVER)

        # 1. Credenciales OAuth de servidor, de Proyecto A y por persona (Alice y Bob).
        save_upstream_oauth(
            server,
            scope=CredentialScope.SERVER,
            grant_type=OAuthGrantKind.CLIENT_CREDENTIALS,
            token_endpoint=f"http://{auth_addr}/oauth/token",
            client_id=SERVER_OAUTH_CLIENT,
            client_secret=Secret(SERVER_OAUTH_PASS),
            resource="https://remoto.ejemplo.test",
            by=SERVER,
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PROJECT,
            project=proj_a,
            grant_type=OAuthGrantKind.CLIENT_CREDENTIALS,
            token_endpoint=f"http://{auth_addr}/oauth/token",
            client_id=PROJECT_OAUTH_CLIENT,
            client_secret=Secret(PROJECT_OAUTH_PASS),
            by=SERVER,
        )
        # Alice tiene access_token caducado + refresh_token -> debe renovarse y rotar refresh_token.
        alice_cred = save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            principal_subject="sub-alice",
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{auth_addr}/oauth/token",
            revocation_endpoint=f"http://{auth_addr}/oauth/revoke",
            client_id="cli-alice",
            access_token=Secret(ALICE_ACCESS_1),
            refresh_token=Secret(ALICE_REFRESH_1),
            expires_at=timezone.now() - timedelta(minutes=1),
            by=SERVER,
        )
        # Bob tiene access_token vigente -> lo usa directo sin refrescar.
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            principal_subject="sub-bob",
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{auth_addr}/oauth/token",
            client_id="cli-bob",
            access_token=Secret(BOB_ACCESS),
            expires_at=timezone.now() + timedelta(minutes=10),
            by=SERVER,
        )

        # Todos los secretos se guardaron cifrados y verificables con la bóveda (A-12).
        checked, broken = vault.verify()
        assert checked >= 5
        assert broken == []

        alice_jwt = _make_jwt(oidc_key, "kid-in", issuer, audience, "sub-alice")
        bob_jwt = _make_jwt(oidc_key, "kid-in", issuer, audience, "sub-bob")

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def call_as(bearer: str, text: str) -> tuple[bool, str]:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}) as http,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=http)) as c,
                ):
                    out = await c.call_tool("remoto__echo", {"text": text})
                    return not out.is_error, out.content[0].text  # type: ignore[union-attr]

            # Proyecto B -> hereda credencial OAuth de servidor (tok-servidor-emitido).
            seen_auth.clear()
            ok, msg = anyio.run(call_as, key_b_sec.reveal(), "desde-b")
            assert ok
            assert msg == "eco: desde-b"
            assert "Bearer tok-servidor-emitido" in seen_auth
            assert f"Bearer {key_b_sec.reveal()}" not in seen_auth

            # Proyecto A -> usa su propia credencial OAuth de proyecto (tok-proyecto-emitido).
            seen_auth.clear()
            ok, msg = anyio.run(call_as, key_a_sec.reveal(), "desde-a")
            assert ok
            assert msg == "eco: desde-a"
            assert "Bearer tok-proyecto-emitido" in seen_auth
            assert f"Bearer {key_a_sec.reveal()}" not in seen_auth

            # Alice -> renueva con ALICE_REFRESH_1, rota a ALICE_REFRESH_2 y usa ALICE_ACCESS_2.
            seen_auth.clear()
            ok, msg = anyio.run(call_as, alice_jwt, "desde-alice")
            assert ok
            assert msg == "eco: desde-alice"
            assert f"Bearer {ALICE_ACCESS_2}" in seen_auth
            # A-03: jamás se reenvía el JWT entrante de Alice ni el token de Bob.
            assert f"Bearer {alice_jwt}" not in seen_auth
            assert f"Bearer {BOB_ACCESS}" not in seen_auth

            # Comprueba que el refresh_token rotado quedó persistido cifrado.
            alice_cred.refresh_from_db()
            assert vault.open_(alice_cred, "refresh_token").reveal() == ALICE_REFRESH_2

            # Bob -> usa su propio token vigente sin mezclarse con Alice.
            seen_auth.clear()
            ok, msg = anyio.run(call_as, bob_jwt, "desde-bob")
            assert ok
            assert msg == "eco: desde-bob"
            assert f"Bearer {BOB_ACCESS}" in seen_auth
            assert f"Bearer {ALICE_ACCESS_2}" not in seen_auth
            assert f"Bearer {bob_jwt}" not in seen_auth

            # Revocar la credencial de Alice -> borra secretos, avisa RFC 7009 y bloquea llamadas
            # futuras (sin escalar en silencio al token compartido del servidor).
            remote_ok = revoke_upstream_oauth(
                alice_cred, SERVER, installation_private=frozenset({auth_addr})
            )
            assert remote_ok is True
            assert ALICE_REFRESH_2 in revoked_tokens
            alice_cred.refresh_from_db()
            assert alice_cred.revoked_at is not None
            assert alice_cred.access_token == ""
            assert alice_cred.refresh_token == ""

            seen_auth.clear()
            ok, msg = anyio.run(call_as, alice_jwt, "tras-revocar")
            assert ok is False
            assert "upstream_credential_unavailable" in msg
            assert seen_auth == []

            # Auditoría sin ningún secreto (A-11).
            audit_dump = str(list(Event.objects.values()))
            for secret in (
                STATIC_TOKEN,
                SERVER_OAUTH_PASS,
                PROJECT_OAUTH_PASS,
                ALICE_REFRESH_1,
                ALICE_REFRESH_2,
                ALICE_ACCESS_1,
                ALICE_ACCESS_2,
                BOB_ACCESS,
                key_a_sec.reveal(),
                key_b_sec.reveal(),
                alice_jwt,
                bob_jwt,
            ):
                assert secret not in audit_dump


def test_token_endpoint_enforces_guarded_egress_ssrf_and_no_redirects(
    settings: DjangoSettings,
) -> None:
    """La dirección de tokens pasa siempre por core.net.Guard (A-04)."""
    redirect_app = Starlette(
        routes=[
            Route(
                "/oauth/token",
                lambda _req: RedirectResponse(
                    "https://atacante.ejemplo.test/robar", status_code=302
                ),
                methods=["POST"],
            )
        ]
    )
    with serve(redirect_app) as redir_addr:
        org = create_organization("Org SSRF Tokens", SERVER)
        server = create_server(org, "srv", "https://mcp.ejemplo.test/mcp", None, SERVER)

        # 1. URL de tokens con query o fragmento rechazada al guardar.
        with pytest.raises(InvalidUpstreamOAuth):
            save_upstream_oauth(
                server,
                scope=CredentialScope.SERVER,
                grant_type=OAuthGrantKind.CLIENT_CREDENTIALS,
                token_endpoint="https://auth.ejemplo.test/token?key=1",
                client_id="c1",
                client_secret=Secret("s1"),
                by=SERVER,
            )

        # 2. Metadatos de nube (169.254.169.254) bloqueados por core.net.Guard.
        cloud_cred = save_upstream_oauth(
            server,
            scope=CredentialScope.SERVER,
            grant_type=OAuthGrantKind.CLIENT_CREDENTIALS,
            token_endpoint="http://169.254.169.254/latest/meta-data/token",
            client_id="c1",
            client_secret=Secret("s1"),
            by=SERVER,
        )
        with pytest.raises(BlockedAddress):
            refresh_upstream_oauth(cloud_cred, SERVER, installation_private=frozenset())

        # 3. Política de red de la organización acotada a [] bloquea token_endpoint privado
        # aunque la instalación lo permita.
        priv_cred = save_upstream_oauth(
            server,
            scope=CredentialScope.SERVER,
            grant_type=OAuthGrantKind.CLIENT_CREDENTIALS,
            token_endpoint=f"http://{redir_addr}/oauth/token",
            client_id="c1",
            client_secret=Secret("s1"),
            by=SERVER,
        )
        set_network_policy(
            org,
            SERVER,
            private_servers=[],
            allowed_origins=[],
            installation_private=frozenset({redir_addr}),
            installation_origins=frozenset(),
        )
        with pytest.raises(BlockedAddress):
            refresh_upstream_oauth(priv_cred, SERVER, installation_private=frozenset({redir_addr}))

        # 4. Incluso en destino privado permitido, una redirección HTTP falla (UnsafeResponse).
        set_network_policy(
            org,
            SERVER,
            private_servers=[redir_addr],
            allowed_origins=[],
            installation_private=frozenset({redir_addr}),
            installation_origins=frozenset(),
        )
        with pytest.raises(UnsafeResponse):
            refresh_upstream_oauth(priv_cred, SERVER, installation_private=frozenset({redir_addr}))


def test_upstream_oauth_api_console_cleanup_and_cross_org_404(settings: DjangoSettings) -> None:
    token_app = Starlette(
        routes=[
            Route(
                "/token",
                lambda _req: JSONResponse({"access_token": "tok-renovado-api", "expires_in": 300}),
                methods=["POST"],
            )
        ]
    )
    with serve(token_app) as tok_addr:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({tok_addr}))
        admin = create_admin(NewUser("admin-up@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
        org_a = create_organization("Up Org A", SERVER)
        org_b = create_organization("Up Org B", SERVER)
        create_project(org_a, "Proj A", SERVER)
        srv_a = create_server(org_a, "srv-a", "https://a.ejemplo.test/mcp", None, SERVER)
        srv_b = create_server(org_b, "srv-b", "https://b.ejemplo.test/mcp", None, SERVER)

        client = DjangoClient()
        assert (
            client.post(
                "/login/", {"email": "admin-up@ejemplo.test", "password": PASS_ADMIN}
            ).status_code
            == 302
        )

        # Crear, listar (sin secretos), renovar y revocar desde API v1.
        api_base = f"/api/v1/organizations/{org_a.id}/servers/{srv_a.id}/oauth-credentials/"
        created = client.post(
            api_base,
            data=json.dumps(
                {
                    "scope": "server",
                    "grant_type": "client_credentials",
                    "token_endpoint": f"http://{tok_addr}/token",
                    "client_id": "cli-api",
                    "client_secret": SERVER_OAUTH_PASS,
                }
            ),
            content_type=JSON,
        )
        assert created.status_code == 201
        assert SERVER_OAUTH_PASS not in created.content.decode()
        cred_id = json.loads(created.content)["id"]

        listed = client.get(api_base)
        assert listed.status_code == 200
        assert len(json.loads(listed.content)) == 1
        assert SERVER_OAUTH_PASS not in listed.content.decode()

        refreshed = client.post(f"{api_base}{cred_id}/refresh/")
        assert refreshed.status_code == 200
        assert json.loads(refreshed.content)["has_access_token"] is True
        assert "tok-renovado-api" not in refreshed.content.decode()

        # Cruce entre organizaciones -> 404 en las 3 rutas (A-02).
        create_account(
            NewUser("owner-up-b@ejemplo.test", Secret(PASS_USER), "Owner B"),
            org_b,
            admin,
            role=Role.OWNER,
        )
        client_b = DjangoClient()
        assert (
            client_b.post(
                "/login/", {"email": "owner-up-b@ejemplo.test", "password": PASS_USER}
            ).status_code
            == 302
        )
        for url in (
            api_base,
            f"/api/v1/organizations/{org_b.id}/servers/{srv_a.id}/oauth-credentials/",
        ):
            assert client_b.get(url).status_code == 404
            assert client_b.post(url, data="{}", content_type=JSON).status_code == 404
        for url in (
            f"{api_base}{cred_id}/refresh/",
            f"/api/v1/organizations/{org_b.id}/servers/{srv_b.id}/oauth-credentials/{cred_id}/refresh/",
        ):
            assert client_b.post(url).status_code == 404
        for url in (
            f"{api_base}{cred_id}/",
            f"/api/v1/organizations/{org_b.id}/servers/{srv_b.id}/oauth-credentials/{cred_id}/",
        ):
            assert client_b.delete(url).status_code == 404

        # Revocar desde API v1 y probar consola (alta, renovación, revocación y borrado).
        assert client.delete(f"{api_base}{cred_id}/").status_code == 204
        detail_url = f"/org/{org_a.id}/servers/{srv_a.id}/"
        r_save = client.post(
            detail_url,
            {
                "action": "save_oauth",
                "scope": "person",
                "principal_subject": "sub-consola",
                "grant_type": "client_credentials",
                "token_endpoint": f"http://{tok_addr}/token",
                "client_id": "cli-consola",
                "client_secret": SERVER_OAUTH_PASS,
            },
        )
        assert r_save.status_code == 200
        assert SERVER_OAUTH_PASS not in r_save.content.decode()
        row = UpstreamOAuthCredential.objects.in_organization(org_a).get(
            principal_subject="sub-consola"
        )
        assert (
            client.post(detail_url, {"action": "refresh_oauth", "cred_id": str(row.id)}).status_code
            == 200
        )
        assert (
            client.post(detail_url, {"action": "revoke_oauth", "cred_id": str(row.id)}).status_code
            == 200
        )
        # Eliminar el servidor limpia todas sus credenciales OAuth sin ProtectedError.
        remove_server(srv_a, SERVER)
        assert not UpstreamOAuthCredential.objects.in_organization(org_a).exists()

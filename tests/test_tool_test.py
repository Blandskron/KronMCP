"""T1-11: probar una herramienta con ejecución real avisada y las mismas reglas que un cliente."""

import json
from dataclasses import replace

import pytest
from django.test import Client
from pytest_django import Settings as DjangoSettings
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from test_end_to_end import Fake

from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config.discovery import discover_for
from core.secret import Secret
from registry.models import ServerTool
from registry.services import accept_tool, check_server, create_server
from tenancy.network import set_network_policy
from tenancy.services import create_organization
from tools.model import Definition, Effect
from tools.operation import Operation
from tools.server import Credential, Discovery

pytestmark = pytest.mark.django_db

JSON = "application/json"
PASS_ADMIN = "ClaveAdminPruebaHerramienta2026!"
PASS_USER = "ClaveUsuarioPruebaHerramienta2026!"
SERVER_TOKEN = "credencial-remota-de-prueba"


def _admin_client(email: str = "admin-test@ejemplo.test") -> Client:
    create_admin(NewUser(email, Secret(PASS_ADMIN), "Admin"))
    client = Client()
    assert client.post("/login/", {"email": email, "password": PASS_ADMIN}).status_code == 302
    return client


def test_real_execution_via_console_and_api(settings: DjangoSettings) -> None:
    fake = Fake()
    with serve(fake.app()) as address:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({address}))
        client = _admin_client()
        org = create_organization("Prueba Real", SERVER)
        server = create_server(
            org,
            "demo",
            f"http://{address}/mcp",
            Credential.bearer(Secret(SERVER_TOKEN)),
            SERVER,
        )
        check_server(server, SERVER, discover_for(org))
        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)

        review_url = f"/org/{org.id}/tools/{echo.id}/"
        api_url = f"/api/v1/organizations/{org.id}/tools/{echo.id}/test/"

        # La pantalla avisa claramente que es una ejecución real.
        page = client.get(review_url).content.decode()
        assert "Ejecución real:" in page
        assert "Ejecutar prueba real" in page

        # Sin confirmar ejecución real -> 400 y cero llamadas al servidor.
        no_confirm = client.post(
            review_url, {"action": "test", "arguments_json": '{"text": "hola"}'}
        )
        assert no_confirm.status_code == 400
        assert "confirmar" in no_confirm.content.decode().lower()
        assert fake.calls == []

        # Argumentos inválidos -> el motor rechaza antes de salir a la red.
        bad_args = client.post(
            review_url,
            {"action": "test", "arguments_json": "{}", "confirm_real": "on"},
        )
        assert bad_args.status_code == 200
        assert "invalid_input" in bad_args.content.decode()
        assert fake.calls == []

        # Ejecución real desde consola con texto XSS -> escapado y sin fugar credenciales ni args.
        payload_text = "<script>alert(1)</script> argumento-secreto-prueba"
        real_console = client.post(
            review_url,
            {
                "action": "test",
                "arguments_json": json.dumps({"text": payload_text}),
                "confirm_real": "on",
            },
        )
        assert real_console.status_code == 200
        html = real_console.content.decode()
        assert fake.calls == [("echo", {"text": payload_text})]
        assert fake.authorization == {f"Bearer {SERVER_TOKEN}"}
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert SERVER_TOKEN not in html

        # API v1 sin confirmación -> 400 y sin llamada.
        api_no_confirm = client.post(
            api_url,
            data=json.dumps({"arguments": {"text": "sin confirmar"}}),
            content_type=JSON,
        )
        assert api_no_confirm.status_code == 400
        assert json.loads(api_no_confirm.content)["code"] == "real_execution_not_confirmed"
        assert len(fake.calls) == 1

        # API v1 con confirmación -> ejecución real completa.
        api_ok = client.post(
            api_url,
            data=json.dumps({"arguments": {"text": "hola api"}, "confirm_real": True}),
            content_type=JSON,
        )
        assert api_ok.status_code == 200
        body = json.loads(api_ok.content)
        assert body["ok"] is True
        assert body["code"] is None
        assert body["tool_name"] == "demo__echo"
        assert body["content"][0]["text"] == "eco: hola api"
        assert len(fake.calls) == 2

        # Auditoría registra cada prueba con su ejecución y resultado, sin argumentos ni secretos.
        tested_events = list(
            Event.objects.filter(organization_id=org.id, action="tool.tested").order_by("id")
        )
        assert len(tested_events) == 3  # invalid_input + consola ok + api ok
        assert [e.details["outcome"] for e in tested_events] == ["invalid_input", "ok", "ok"]
        audit_dump = str(list(Event.objects.values()))
        for secret_text in (SERVER_TOKEN, "argumento-secreto-prueba", "hola api"):
            assert secret_text not in audit_dump


def test_same_rules_as_client_approval_network_and_revisions(settings: DjangoSettings) -> None:
    fake = Fake()
    with serve(fake.app()) as address:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({address}))
        client = _admin_client("admin-reglas@ejemplo.test")
        org = create_organization("Reglas Cliente", SERVER)
        server = create_server(org, "demo", f"http://{address}/mcp", None, SERVER)
        check_server(server, SERVER, discover_for(org))

        # 1. Herramienta sin aceptar -> 400 cannot_test y cero llamadas.
        crash = ServerTool.objects.in_organization(org).get(name="crash")
        r_unaccepted = client.post(
            f"/api/v1/organizations/{org.id}/tools/{crash.id}/test/",
            data=json.dumps({"arguments": {}, "confirm_real": True}),
            content_type=JSON,
        )
        assert r_unaccepted.status_code == 400
        assert json.loads(r_unaccepted.content)["code"] == "cannot_test"
        assert fake.calls == []

        # 2. Herramienta con efecto que exige aprobación (delete) -> bloqueada igual que un cliente.
        drop = ServerTool.objects.in_organization(org).get(name="drop")
        accept_tool(drop, drop.fingerprint, [Effect.DELETE], SERVER)
        r_approval = client.post(
            f"/api/v1/organizations/{org.id}/tools/{drop.id}/test/",
            data=json.dumps({"arguments": {}, "confirm_real": True}),
            content_type=JSON,
        )
        assert r_approval.status_code == 200
        approval_body = json.loads(r_approval.content)
        assert approval_body["ok"] is False
        assert approval_body["code"] == "approval_required"
        assert fake.calls == []

        # 3. Si el servidor cambia la definición sin aceptarse de nuevo, se ejecuta la aceptada.
        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
        new_echo = Definition.accept(
            "echo",
            {
                "type": "object",
                "properties": {"text": {"type": "string"}, "extra": {"type": "string"}},
                "required": ["text", "extra"],
            },
        )
        check_server(
            server,
            SERVER,
            lambda _srv: Discovery("2025-11-25", "demo", "2.0", (new_echo,), ()),
        )
        r_old_rev = client.post(
            f"/api/v1/organizations/{org.id}/tools/{echo.id}/test/",
            data=json.dumps({"arguments": {"text": "aceptada"}, "confirm_real": True}),
            content_type=JSON,
        )
        assert r_old_rev.status_code == 200
        assert json.loads(r_old_rev.content)["ok"] is True
        assert fake.calls == [("echo", {"text": "aceptada"})]

        # 4. Política de red de la organización acotada a [] -> bloquea la salida privada.
        set_network_policy(
            org,
            SERVER,
            private_servers=[],
            allowed_origins=[],
            installation_private=frozenset({address}),
            installation_origins=frozenset(),
        )
        r_blocked_net = client.post(
            f"/api/v1/organizations/{org.id}/tools/{echo.id}/test/",
            data=json.dumps({"arguments": {"text": "bloqueada"}, "confirm_real": True}),
            content_type=JSON,
        )
        assert r_blocked_net.status_code == 200
        net_body = json.loads(r_blocked_net.content)
        assert net_body["ok"] is False
        assert net_body["code"] is not None
        assert len(fake.calls) == 1


def test_real_openapi_tool_execution(settings: DjangoSettings) -> None:
    seen: list[str] = []

    async def get_item(request: Request) -> JSONResponse:
        item_id = request.path_params["item_id"]
        seen.append(item_id)
        return JSONResponse({"id": item_id, "status": "activo"})

    api_app = Starlette(routes=[Route("/items/{item_id}", get_item)])
    with serve(api_app) as address:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({address}))
        client = _admin_client("admin-openapi@ejemplo.test")
        org = create_organization("OpenAPI Real", SERVER)
        server = create_server(org, "catalogo", f"http://{address}", None, SERVER)
        item_def = Definition.accept(
            "get_item",
            {
                "type": "object",
                "properties": {"item_id": {"type": "string"}},
                "required": ["item_id"],
            },
            operation=Operation("GET", "/items/{item_id}"),
        )
        check_server(
            server,
            SERVER,
            lambda _srv: Discovery("openapi-3.1", "catalogo", "1.0", (item_def,), ()),
        )
        tool = ServerTool.objects.in_organization(org).get(name="get_item")
        accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)

        resp = client.post(
            f"/api/v1/organizations/{org.id}/tools/{tool.id}/test/",
            data=json.dumps({"arguments": {"item_id": "abc-42"}, "confirm_real": True}),
            content_type=JSON,
        )
        assert resp.status_code == 200
        body = json.loads(resp.content)
        assert body["ok"] is True
        assert seen == ["abc-42"]
        assert '"abc-42"' in body["content"][0]["text"]


def test_permissions_and_cross_org_404(settings: DjangoSettings) -> None:
    fake = Fake()
    with serve(fake.app()) as address:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({address}))
        admin = create_admin(NewUser("admin-perm@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
        org_a = create_organization("Org A", SERVER)
        org_b = create_organization("Org B", SERVER)
        srv_a = create_server(org_a, "demo", f"http://{address}/mcp", None, SERVER)
        check_server(srv_a, SERVER, discover_for(org_a))
        tool_a = ServerTool.objects.in_organization(org_a).get(name="echo")
        accept_tool(tool_a, tool_a.fingerprint, [Effect.READ], SERVER)

        # VIEWER y REVIEWER de Org A reciben 403 en consola y API.
        for role, mail in ((Role.VIEWER, "v@ejemplo.test"), (Role.REVIEWER, "r@ejemplo.test")):
            create_account(NewUser(mail, Secret(PASS_USER), role.value), org_a, admin, role=role)
            c = Client()
            assert c.post("/login/", {"email": mail, "password": PASS_USER}).status_code == 302
            assert (
                c.post(
                    f"/org/{org_a.id}/tools/{tool_a.id}/",
                    {
                        "action": "test",
                        "arguments_json": '{"text": "no"}',
                        "confirm_real": "on",
                    },
                ).status_code
                == 403
            )
            assert (
                c.post(
                    f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/test/",
                    data=json.dumps({"arguments": {"text": "no"}, "confirm_real": True}),
                    content_type=JSON,
                ).status_code
                == 403
            )

        # OWNER de Org B recibe 404 al intentar probar herramientas de Org A (A-02).
        create_account(
            NewUser("owner-b@ejemplo.test", Secret(PASS_USER), "Owner B"),
            org_b,
            admin,
            role=Role.OWNER,
        )
        client_b = Client()
        assert (
            client_b.post(
                "/login/", {"email": "owner-b@ejemplo.test", "password": PASS_USER}
            ).status_code
            == 302
        )
        assert (
            client_b.post(
                f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/test/",
                data=json.dumps({"arguments": {"text": "no"}, "confirm_real": True}),
                content_type=JSON,
            ).status_code
            == 404
        )
        assert (
            client_b.post(
                f"/api/v1/organizations/{org_b.id}/tools/{tool_a.id}/test/",
                data=json.dumps({"arguments": {"text": "no"}, "confirm_real": True}),
                content_type=JSON,
            ).status_code
            == 404
        )
        assert fake.calls == []

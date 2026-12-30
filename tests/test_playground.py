"""T2-08: Playground con formularios desde JSON Schema, simulación frente a real e historial."""

import json
import re
from dataclasses import replace

import pytest
from django.test import Client
from pytest_django import Settings as DjangoSettings
from samples import serve
from test_end_to_end import Fake

from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config.discovery import discover_for
from core.secret import Secret
from registry.models import PlaygroundRun, ServerTool
from registry.services import accept_tool, check_server, create_server, remove_server
from tenancy.network import set_network_policy
from tenancy.services import create_organization
from tools.form import InvalidFormValue, extract_fields, parse_form_arguments
from tools.model import Definition, Effect
from tools.operation import Operation
from tools.server import Credential, Discovery

pytestmark = pytest.mark.django_db

JSON = "application/json"
PASS_ADMIN = "ClaveAdminPlayground2026!"
PASS_USER = "ClaveUsuarioPlayground2026!"
REMOTE_CRED = "credencial-remota-playground"
ARG_SECRET = "valor-sensible-que-jamas-se-guarda"


def _admin_client(email: str = "admin-pg@ejemplo.test") -> Client:
    create_admin(NewUser(email, Secret(PASS_ADMIN), "Admin"))
    client = Client()
    assert client.post("/login/", {"email": email, "password": PASS_ADMIN}).status_code == 302
    return client


def test_schema_form_extraction_and_parsing() -> None:
    schema = {
        "type": "object",
        "properties": {
            "query": {"type": "string", "title": "Consulta", "description": "Texto a buscar"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
            "score": {"type": "number"},
            "strict": {"type": "boolean", "default": True},
            "mode": {"type": "string", "enum": ["fast", "deep"]},
            "tags": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["query"],
    }
    fields = extract_fields(schema)
    assert [(f.name, f.field_type, f.required) for f in fields] == [
        ("query", "string", True),
        ("limit", "integer", False),
        ("score", "number", False),
        ("strict", "boolean", False),
        ("mode", "enum", False),
        ("tags", "json", False),
    ]
    parsed = parse_form_arguments(
        fields,
        {
            "field__query": "kron",
            "field__limit": "25",
            "field__score": "0.75",
            "field__strict": "false",
            "field__mode": '"deep"',
            "field__tags": '["a", "b"]',
        },
    )
    assert parsed == {
        "query": "kron",
        "limit": 25,
        "score": 0.75,
        "strict": False,
        "mode": "deep",
        "tags": ["a", "b"],
    }

    with pytest.raises(InvalidFormValue):
        parse_form_arguments(fields, {"field__limit": "no-entero"})
    with pytest.raises(InvalidFormValue):
        parse_form_arguments(fields, {"field__tags": "{roto"})


def test_playground_schema_form_simulation_vs_real_and_secret_free_history(
    settings: DjangoSettings,
) -> None:
    fake = Fake()
    with serve(fake.app()) as address:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({address}))
        client = _admin_client()
        org = create_organization("Org Playground", SERVER)
        server = create_server(
            org,
            "demo",
            f"http://{address}/mcp",
            Credential.bearer(Secret(REMOTE_CRED)),
            SERVER,
        )
        check_server(server, SERVER, discover_for(org))

        echo = ServerTool.objects.in_organization(org).get(name="echo")
        accept_tool(echo, echo.fingerprint, [Effect.READ], SERVER)
        drop = ServerTool.objects.in_organization(org).get(name="drop")
        accept_tool(drop, drop.fingerprint, [Effect.DELETE], SERVER)

        # Activo estático playground.js servido sin CDN.
        asset = client.get("/static/console/playground.js")
        assert asset.status_code == 200
        assert "javascript" in asset["Content-Type"]

        pg_url = f"/org/{org.id}/playground/"
        page = client.get(f"{pg_url}?tool={echo.id}")
        assert page.status_code == 200
        html = page.content.decode()
        assert "Formulario generado desde el esquema JSON" in html
        assert 'name="field__text"' in html
        assert "data-playground-form" in html
        assert "unsafe-inline" not in page["Content-Security-Policy"]
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE)
        assert not re.search(r"<[^>]*\sstyle\s*=", html, re.IGNORECASE)

        # 1. Simulación desde el formulario generado: cero llamadas reales al servidor.
        sim_resp = client.post(
            pg_url,
            {
                "tool_id": str(echo.id),
                "mode": "simulate",
                "input_source": "form",
                "field__text": ARG_SECRET,
            },
        )
        assert sim_resp.status_code == 200
        sim_html = sim_resp.content.decode()
        assert "se ejecutaría" in sim_html
        assert "simulación (sin red)" in sim_html
        assert fake.calls == []

        # 2. Simulación de entrada inválida: detecta el fallo sin tocar la red.
        sim_bad = client.post(
            pg_url,
            {
                "tool_id": str(echo.id),
                "mode": "simulate",
                "input_source": "form",
                "field__text": "",
            },
        )
        assert sim_bad.status_code == 200
        assert "invalid_input" in sim_bad.content.decode()
        assert fake.calls == []

        # 3. Simulación de herramienta peligrosa (DELETE): avisa approval_required sin red.
        sim_del = client.post(
            pg_url,
            {
                "tool_id": str(drop.id),
                "mode": "simulate",
                "input_source": "json",
                "arguments_json": "{}",
            },
        )
        assert sim_del.status_code == 200
        assert "approval_required" in sim_del.content.decode()
        assert fake.calls == []

        # 4. Ejecución real desde el formulario generado con confirmación explícita.
        real_resp = client.post(
            pg_url,
            {
                "tool_id": str(echo.id),
                "mode": "real",
                "input_source": "form",
                "confirm_real": "on",
                "field__text": ARG_SECRET,
            },
        )
        assert real_resp.status_code == 200
        real_html = real_resp.content.decode()
        assert fake.calls == [("echo", {"text": ARG_SECRET})]
        assert "ejecución real" in real_html
        assert REMOTE_CRED not in real_html

        # 5. Historial persistido con tiempos y SIN secretos, argumentos ni resultados (A-11).
        runs = list(PlaygroundRun.objects.in_organization(org).order_by("id"))
        assert len(runs) == 4
        assert [(r.mode, r.outcome, r.argument_count) for r in runs] == [
            ("simulate", "would_execute", 1),
            ("simulate", "invalid_input", 0),
            ("simulate", "approval_required", 0),
            ("real", "ok", 1),
        ]
        assert all(r.milliseconds >= 0 for r in runs)

        # Ni el historial ni la auditoría ni un GET posterior contienen argumentos o credenciales.
        runs_dump = str(list(PlaygroundRun.objects.in_organization(org).values()))
        audit_dump = str(list(Event.objects.values()))
        reload_html = client.get(pg_url).content.decode()
        for forbidden in (ARG_SECRET, REMOTE_CRED, f"eco: {ARG_SECRET}"):
            assert forbidden not in runs_dump
            assert forbidden not in audit_dump
            assert forbidden not in reload_html

        # 6. Borrar el servidor limpia también su historial del Playground sin ProtectedError.
        remove_server(server, SERVER)
        assert not PlaygroundRun.objects.in_organization(org).exists()


def test_playground_api_simulate_openapi_network_and_history(settings: DjangoSettings) -> None:
    settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({"127.0.0.1:9001"}))
    client = _admin_client("admin-pg-api@ejemplo.test")
    org = create_organization("API Playground", SERVER)
    server = create_server(org, "catalogo", "http://127.0.0.1:9001", None, SERVER)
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

    sim_url = f"/api/v1/organizations/{org.id}/tools/{tool.id}/simulate/"
    # Plantilla OpenAPI devuelta sin interpolar el valor sensible del argumento.
    r1 = client.post(
        sim_url,
        data=json.dumps({"arguments": {"item_id": ARG_SECRET}}),
        content_type=JSON,
    )
    assert r1.status_code == 200
    b1 = json.loads(r1.content)
    assert b1["would_execute"] is True
    assert b1["valid_input"] is True
    assert b1["needs_approval"] is False
    assert b1["operation_preview"] == "GET /items/{item_id}"
    assert ARG_SECRET not in json.dumps(b1)

    # Restricción de política de red de la organización detectada en simulación.
    set_network_policy(
        org,
        SERVER,
        private_servers=[],
        allowed_origins=[],
        installation_private=frozenset({"127.0.0.1:9001"}),
        installation_origins=frozenset(),
    )
    r2 = client.post(
        sim_url,
        data=json.dumps({"arguments": {"item_id": "ok-1"}}),
        content_type=JSON,
    )
    assert r2.status_code == 200
    b2 = json.loads(r2.content)
    assert b2["would_execute"] is False
    assert b2["code"] == "unsafe_destination"

    # Historial en API v1 filtrado por tool_id y sin secretos.
    hist = client.get(f"/api/v1/organizations/{org.id}/playground/history/?tool_id={tool.id}")
    assert hist.status_code == 200
    items = json.loads(hist.content)
    assert len(items) == 2
    assert {item["outcome"] for item in items} == {"would_execute", "unsafe_destination"}
    assert ARG_SECRET not in hist.content.decode()


def test_playground_xss_escaping_roles_and_cross_org_404() -> None:
    admin = create_admin(NewUser("admin-pg-sec@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
    org_a = create_organization("Org PG A", SERVER)
    org_b = create_organization("Org PG B", SERVER)
    srv_a = create_server(org_a, "hostil", "https://hostil.ejemplo.test/mcp", None, SERVER)
    xss = "<script>alert(1)</script>"
    evil_def = Definition.accept(
        "buscar",
        {
            "type": "object",
            "properties": {
                "q": {
                    "type": "string",
                    "title": f"Campo {xss}",
                    "description": f"Ayuda {xss}",
                    "enum": [f"opcion-{xss}"],
                }
            },
            "required": ["q"],
        },
    )
    check_server(
        srv_a,
        SERVER,
        lambda _srv: Discovery("2025-11-25", "hostil", "1.0", (evil_def,), ()),
    )
    tool_a = ServerTool.objects.in_organization(org_a).get(name="buscar")
    accept_tool(tool_a, tool_a.fingerprint, [Effect.READ], SERVER)

    # VIEWER de Org A puede simular, pero NO puede ejecutar en real (403).
    create_account(
        NewUser("viewer-pg@ejemplo.test", Secret(PASS_USER), "Viewer"),
        org_a,
        admin,
        role=Role.VIEWER,
    )
    viewer = Client()
    assert (
        viewer.post(
            "/login/", {"email": "viewer-pg@ejemplo.test", "password": PASS_USER}
        ).status_code
        == 302
    )
    pg_page = viewer.get(f"/org/{org_a.id}/playground/?tool={tool_a.id}")
    assert pg_page.status_code == 200
    pg_html = pg_page.content.decode()
    assert xss not in pg_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in pg_html
    assert (
        viewer.post(
            f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/simulate/",
            data=json.dumps({"arguments": {"q": f"opcion-{xss}"}}),
            content_type=JSON,
        ).status_code
        == 200
    )
    assert (
        viewer.post(
            f"/org/{org_a.id}/playground/",
            {
                "tool_id": str(tool_a.id),
                "mode": "real",
                "confirm_real": "on",
                "input_source": "json",
                "arguments_json": "{}",
            },
        ).status_code
        == 403
    )

    # OWNER de Org B recibe 404 en TODAS las rutas del Playground de Org A y con tool_id ajeno.
    create_account(
        NewUser("owner-pg-b@ejemplo.test", Secret(PASS_USER), "Owner B"),
        org_b,
        admin,
        role=Role.OWNER,
    )
    client_b = Client()
    assert (
        client_b.post(
            "/login/", {"email": "owner-pg-b@ejemplo.test", "password": PASS_USER}
        ).status_code
        == 302
    )
    assert client_b.get(f"/org/{org_a.id}/playground/").status_code == 404
    assert client_b.post(f"/org/{org_a.id}/playground/", {}).status_code == 404
    assert client_b.get(f"/org/{org_b.id}/playground/?tool={tool_a.id}").status_code == 404
    assert (
        client_b.post(
            f"/org/{org_b.id}/playground/",
            {"tool_id": str(tool_a.id), "mode": "simulate"},
        ).status_code
        == 404
    )
    assert (
        client_b.post(
            f"/api/v1/organizations/{org_a.id}/tools/{tool_a.id}/simulate/",
            data=json.dumps({"arguments": {}}),
            content_type=JSON,
        ).status_code
        == 404
    )
    assert (
        client_b.post(
            f"/api/v1/organizations/{org_b.id}/tools/{tool_a.id}/simulate/",
            data=json.dumps({"arguments": {}}),
            content_type=JSON,
        ).status_code
        == 404
    )
    assert client_b.get(f"/api/v1/organizations/{org_a.id}/playground/history/").status_code == 404
    assert (
        client_b.get(
            f"/api/v1/organizations/{org_b.id}/playground/history/?tool_id={tool_a.id}"
        ).status_code
        == 404
    )

"""T1-10: consola web sobre KronDesignSystem, aislamiento (A-02), revisión (A-05) y CSP (A-19)."""

import re
from collections.abc import Callable
from dataclasses import replace
from uuid import uuid4

import pytest
from django.test import Client
from pytest_django import Settings as DjangoSettings

from access.api_keys import create_key
from access.models import ApiKey, ScopedPermission
from access.permissions import set_permission
from access.policy import Permission, Role, RuleEffect
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from core.secret import Secret
from registry.gateways import create_gateway, publish_to_gateway
from registry.models import Gateway, McpServer, ServerTool
from registry.services import accept_tool, check_server, create_server
from tenancy.models import Project
from tenancy.network import effective_network
from tenancy.services import create_organization, create_project
from tools.model import Definition, Effect
from tools.server import Discovery, Server

pytestmark = pytest.mark.django_db

PASS_ADMIN = "ClaveDeAdminConsola2026!"
PASS_OWNER = "ClaveDeOwnerConsola2026!"
PASS_VIEWER = "ClaveDeViewerConsola2026!"
PASS_NUEVO = "ClaveDeCuentaNueva2026!"
CRED_INICIAL = "credencial-inicial-de-prueba"
CRED_NUEVA = "credencial-renovada-de-prueba"


def _discover(defs: list[Definition]) -> Callable[[Server], Discovery]:
    def _run(server: Server) -> Discovery:
        return Discovery("2025-11-25", server.slug, "1.0", tuple(defs), ())

    return _run


def _install_admin() -> tuple[Client, str]:
    email = "admin@ejemplo.test"
    create_admin(NewUser(email, Secret(PASS_ADMIN), "Admin"))
    client = Client()
    response = client.post("/login/", {"email": email, "password": PASS_ADMIN})
    assert response.status_code == 302
    return client, email


def test_static_assets_served_without_cdn() -> None:
    client = Client()
    for name, expected_type in (
        ("kron.css", "text/css"),
        ("console.css", "text/css"),
        ("interactions.js", "javascript"),
        ("console.js", "javascript"),
    ):
        response = client.get(f"/static/console/{name}")
        assert response.status_code == 200
        assert expected_type in response["Content-Type"]
        assert len(response.content) > 100

    assert client.get("/static/console/no-existe.css").status_code == 404
    assert client.get("/static/console/..%2Fviews.py").status_code == 404


def test_full_console_workflow(settings: DjangoSettings) -> None:
    settings.KRONMCP = replace(
        settings.KRONMCP,
        private_servers=frozenset({"127.0.0.1:8001", "kronflow:8000"}),
        allowed_origins=frozenset({"https://app.ejemplo.test", "https://panel.ejemplo.test"}),
    )
    client, email = _install_admin()

    # Inicio y creación de organización.
    home = client.get("/")
    assert home.status_code == 200
    assert email in home.content.decode()
    created_org = client.post("/", {"name": "Organización Consola"})
    assert created_org.status_code == 302
    org_url = created_org["Location"]
    assert org_url.startswith("/org/")

    # Resumen y creación de proyecto.
    overview = client.get(org_url)
    assert overview.status_code == 200
    assert "Organización Consola" in overview.content.decode()
    proj_resp = client.post(org_url, {"name": "Proyecto Base"})
    assert proj_resp.status_code == 200
    assert "Proyecto Base" in proj_resp.content.decode()

    # Registro de servidor y cambio de credencial sin mostrarla nunca.
    servers_url = f"{org_url}servers/"
    reg_resp = client.post(
        servers_url,
        {
            "action": "create",
            "slug": "kronflow",
            "url": "https://mcp.ejemplo.test/mcp",
            "credential_header": "Authorization",
            "credential_value": CRED_INICIAL,
            "credential_bearer": "on",
        },
    )
    assert reg_resp.status_code == 200
    assert "kronflow" in reg_resp.content.decode()
    assert CRED_INICIAL not in reg_resp.content.decode()

    server = McpServer.objects.across_organizations().get(slug="kronflow")
    detail_url = f"{org_url}servers/{server.id}/"
    detail = client.get(detail_url)
    assert detail.status_code == 200
    assert CRED_INICIAL not in detail.content.decode()

    cred_resp = client.post(
        detail_url,
        {
            "action": "credential",
            "credential_header": "X-Api-Key",
            "credential_value": CRED_NUEVA,
        },
    )
    assert cred_resp.status_code == 200
    assert "Credencial actualizada." in cred_resp.content.decode()
    assert CRED_INICIAL not in cred_resp.content.decode()
    assert CRED_NUEVA not in cred_resp.content.decode()

    # Descubrimiento inicial, aceptación, cambio posterior con diferencias y re-aceptación.
    def_v1 = Definition.accept(
        "buscar",
        {"type": "object", "properties": {"q": {"type": "string"}}},
        title="Buscar v1",
        description="Busca elementos.",
    )
    check_server(server, SERVER, _discover([def_v1]))
    tool = ServerTool.objects.in_organization(server.organization).get(name="buscar")

    review_url = f"{org_url}tools/{tool.id}/"
    review = client.get(review_url)
    assert review.status_code == 200
    assert "Buscar v1" in review.content.decode()

    acc = client.post(
        review_url,
        {
            "action": "accept",
            "fingerprint": tool.fingerprint,
            "effects": ["read"],
            "repeatable": "on",
        },
    )
    assert acc.status_code == 200
    tool.refresh_from_db()
    assert tool.accepted is not None
    assert tool.accepted.repeatable is True

    # El servidor cambia la definición -> la consola muestra las diferencias pendientes.
    def_v2 = Definition.accept(
        "buscar",
        {"type": "object", "properties": {"q": {"type": "string"}, "limit": {"type": "integer"}}},
        title="Buscar v2",
        description="Busca elementos con límite.",
    )
    check_server(server, SERVER, _discover([def_v2]))
    tool.refresh_from_db()
    diff_page = client.get(review_url).content.decode()
    assert "Cambios pendientes" in diff_page
    assert "k-diff-before" in diff_page
    assert "k-diff-after" in diff_page
    assert "Buscar v1" in diff_page
    assert "Buscar v2" in diff_page

    # Re-acepta v2 y publica en /mcp con alias.
    reacc = client.post(
        review_url,
        {
            "action": "accept",
            "fingerprint": tool.fingerprint,
            "effects": ["read"],
            "repeatable": "on",
        },
    )
    assert reacc.status_code == 200
    pub = client.post(review_url, {"action": "publish", "alias": "buscar_doc"})
    assert pub.status_code == 200
    assert "kronflow__buscar_doc" in pub.content.decode()

    # Clave de API: el secreto aparece SOLO al crearla, nunca después.
    project = Project.objects.in_organization(server.organization).get(name="Proyecto Base")
    keys_url = f"{org_url}keys/"
    key_resp = client.post(
        keys_url,
        {"action": "create", "project_id": str(project.id), "name": "Cliente Web", "days": 30},
    )
    assert key_resp.status_code == 200
    key_html = key_resp.content.decode()
    match = re.search(r'<code class="k-secret-value">([^<]+)</code>', key_html)
    assert match is not None
    plain_key = match.group(1)
    assert plain_key.startswith("kronmcp_")
    # En la recarga siguiente el secreto ya no existe.
    assert plain_key not in client.get(keys_url).content.decode()

    # Concesión y retirada en /mcp.
    key_obj = ApiKey.objects.in_organization(server.organization).get(name="Cliente Web")
    assert (
        client.post(review_url, {"action": "grant", "key_id": str(key_obj.id)}).status_code == 200
    )
    assert "Cliente Web" in client.get(review_url).content.decode()
    assert (
        client.post(review_url, {"action": "withdraw", "key_id": str(key_obj.id)}).status_code
        == 200
    )

    # Gateways dedicados: crear, publicar, conceder, retirar y eliminar.
    gateways_url = f"{org_url}gateways/"
    gw_create = client.post(
        gateways_url,
        {
            "action": "create",
            "slug": "ventas",
            "name": "Portal Ventas",
            "project_id": str(project.id),
        },
    )
    assert gw_create.status_code == 200
    gw = Gateway.objects.in_organization(server.organization).get(slug="ventas")
    gw_url = f"{org_url}gateways/{gw.id}/"
    assert (
        client.post(
            gw_url, {"action": "publish", "tool_id": str(tool.id), "alias": "buscar_ventas"}
        ).status_code
        == 200
    )
    assert "kronflow__buscar_ventas" in client.get(gw_url).content.decode()
    assert (
        client.post(
            gw_url, {"action": "grant", "tool_id": str(tool.id), "key_id": str(key_obj.id)}
        ).status_code
        == 200
    )
    assert (
        client.post(
            gw_url, {"action": "withdraw", "tool_id": str(tool.id), "key_id": str(key_obj.id)}
        ).status_code
        == 200
    )
    assert client.post(gw_url, {"action": "unpublish", "tool_id": str(tool.id)}).status_code == 200
    assert (
        client.post(gateways_url, {"action": "delete", "gateway_id": str(gw.id)}).status_code == 200
    )

    # Revocar clave.
    assert client.post(keys_url, {"action": "revoke", "key_id": str(key_obj.id)}).status_code == 200
    assert "revocada" in client.get(keys_url).content.decode()

    # Personas, roles y permisos finos.
    members_url = f"{org_url}members/"
    mem_resp = client.post(
        members_url,
        {
            "action": "create_member",
            "email": "persona@ejemplo.test",
            "name": "Persona",
            "password": PASS_NUEVO,
            "role": Role.VIEWER.value,
        },
    )
    assert mem_resp.status_code == 200
    assert "persona@ejemplo.test" in mem_resp.content.decode()
    member = server.organization.users.get(email="persona@ejemplo.test")
    assert (
        client.post(
            members_url,
            {"action": "set_role", "user_id": str(member.id), "role": Role.OPERATOR.value},
        ).status_code
        == 200
    )
    assert (
        client.post(
            members_url,
            {
                "action": "set_permission",
                "user_id": str(member.id),
                "permission": Permission.TOOL_PUBLISH.value,
                "effect": RuleEffect.DENY.value,
                "server_id": str(server.id),
            },
        ).status_code
        == 200
    )
    rule = ScopedPermission.objects.in_organization(server.organization).get(user=member)
    assert (
        client.post(
            members_url, {"action": "remove_permission", "rule_id": str(rule.id)}
        ).status_code
        == 200
    )

    # Política de red por organización.
    network_url = f"{org_url}network/"
    net_resp = client.post(
        network_url,
        {
            "private_servers": ["127.0.0.1:8001"],
            "allowed_origins": ["https://app.ejemplo.test"],
        },
    )
    assert net_resp.status_code == 200
    eff = effective_network(
        server.organization,
        installation_private=settings.KRONMCP.private_servers,
        installation_origins=settings.KRONMCP.allowed_origins,
    )
    assert eff.private_servers == frozenset({"127.0.0.1:8001"})
    assert eff.allowed_origins == frozenset({"https://app.ejemplo.test"})

    # Auditoría filtrada y sin secretos.
    audit_url = f"{org_url}audit/"
    audit_page = client.get(f"{audit_url}?action=tool.accepted")
    assert audit_page.status_code == 200
    audit_html = audit_page.content.decode()
    assert "tool.accepted" in audit_html
    for forbidden in (PASS_ADMIN, PASS_NUEVO, CRED_INICIAL, CRED_NUEVA, plain_key):
        assert forbidden not in audit_html

    # Retirada de /mcp y eliminación del servidor.
    assert client.post(review_url, {"action": "unpublish"}).status_code == 200
    del_resp = client.post(detail_url, {"action": "delete"})
    assert del_resp.status_code == 302
    assert del_resp["Location"] == servers_url


def test_hostile_tool_text_escaped_and_strict_csp() -> None:
    client, _ = _install_admin()
    org = create_organization("Defensa XSS", SERVER)
    server = create_server(org, "hostil", "https://hostil.ejemplo.test/mcp", None, SERVER)

    xss_script = "<script>alert(1)</script>"
    xss_img = "<img src=x onerror=alert(1)>"
    def_v1 = Definition.accept(
        "leer",
        {
            "type": "object",
            "properties": {"q": {"type": "string", "description": f"Campo {xss_script}"}},
        },
        title=f"Título {xss_script}",
        description=f"Descripción {xss_img}",
    )
    check_server(server, SERVER, _discover([def_v1]))
    tool = ServerTool.objects.in_organization(org).get(name="leer")
    accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)

    def_v2 = Definition.accept(
        "leer",
        {
            "type": "object",
            "properties": {"q": {"type": "string", "description": f"Nuevo {xss_img}"}},
        },
        title=f"Título 2 {xss_img}",
        description=f"Descripción 2 {xss_script}",
    )
    check_server(server, SERVER, _discover([def_v2]))
    gw = create_gateway(org, "gw-xss", SERVER)

    pages = [
        "/",
        f"/org/{org.id}/",
        f"/org/{org.id}/servers/",
        f"/org/{org.id}/servers/{server.id}/",
        f"/org/{org.id}/tools/{tool.id}/",
        f"/org/{org.id}/gateways/",
        f"/org/{org.id}/gateways/{gw.id}/",
        f"/org/{org.id}/keys/",
        f"/org/{org.id}/members/",
        f"/org/{org.id}/network/",
        f"/org/{org.id}/audit/",
    ]
    inline_script = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)
    inline_handler = re.compile(r"<[^>]*\son[a-z]+\s*=", re.IGNORECASE)
    inline_style = re.compile(r"<[^>]*\sstyle\s*=", re.IGNORECASE)
    external_asset = re.compile(r'<(?:script|link)[^>]+(?:src|href)="https?://', re.IGNORECASE)

    for url in pages:
        response = client.get(url)
        assert response.status_code == 200, url
        csp = response["Content-Security-Policy"]
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "object-src 'none'" in csp
        assert "unsafe-inline" not in csp
        assert "unsafe-eval" not in csp
        assert response["X-Content-Type-Options"] == "nosniff"
        assert response["X-Frame-Options"] == "DENY"
        assert response["Referrer-Policy"] == "no-referrer"
        assert "no-store" in response["Cache-Control"]

        html = response.content.decode()
        assert not inline_script.search(html), f"script en línea en {url}"
        assert not inline_handler.search(html), f"manejador en línea en {url}"
        assert not inline_style.search(html), f"estilo en línea en {url}"
        assert not external_asset.search(html), f"activo externo en {url}"

    review_html = client.get(f"/org/{org.id}/tools/{tool.id}/").content.decode()
    assert xss_script not in review_html
    assert xss_img not in review_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in review_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in review_html


def test_kds_accessibility_and_theme_structure() -> None:
    client, _ = _install_admin()
    org = create_organization("Accesibilidad", SERVER)
    server = create_server(org, "srv-a11y", "https://a11y.ejemplo.test/mcp", None, SERVER)
    response = client.get(f"/org/{org.id}/servers/")
    assert response.status_code == 200
    html = response.content.decode()

    assert '<html lang="es" class="kron" data-theme="system" data-brand="blandskron">' in html
    assert '<a class="k-skip" href="#main-content">' in html
    assert '<main id="main-content"' in html
    assert "data-theme-toggle" in html
    assert 'role="status"' in html
    assert 'aria-current="page"' in html
    assert '<div class="k-scroll" tabindex="0" role="region"' in html
    assert '<table class="k-table">' in html
    assert "<caption>" in html
    assert '<th scope="col">' in html
    assert f'aria-label="Eliminar servidor {server.slug}"' in html

    js = client.get("/static/console/console.js").content.decode()
    assert '"light"' in js
    assert '"dark"' in js
    assert '"system"' in js
    assert "aria-invalid" in js


def test_cross_organization_isolation_returns_404() -> None:
    org_a = create_organization("Organización A", SERVER)
    org_b = create_organization("Organización B", SERVER)
    proj_a = create_project(org_a, "Proyecto A", SERVER)
    proj_b = create_project(org_b, "Proyecto B", SERVER)

    srv_a = create_server(org_a, "srv-a", "https://a.ejemplo.test/mcp", None, SERVER)
    srv_b = create_server(org_b, "srv-b", "https://b.ejemplo.test/mcp", None, SERVER)
    tool_def = Definition.accept("ping", {"type": "object"})
    check_server(srv_a, SERVER, _discover([tool_def]))
    check_server(srv_b, SERVER, _discover([tool_def]))
    tool_a = ServerTool.objects.in_organization(org_a).get(name="ping")
    tool_b = ServerTool.objects.in_organization(org_b).get(name="ping")
    accept_tool(tool_a, tool_a.fingerprint, [Effect.READ], SERVER)
    accept_tool(tool_b, tool_b.fingerprint, [Effect.READ], SERVER)

    gw_a = create_gateway(org_a, "gw-a", SERVER)
    gw_b = create_gateway(org_b, "gw-b", SERVER)
    publish_to_gateway(gw_a, tool_a, SERVER)
    publish_to_gateway(gw_b, tool_b, SERVER)

    key_a, _ = create_key(proj_a, "Clave A", 30, SERVER)
    key_b, _ = create_key(proj_b, "Clave B", 30, SERVER)

    admin = create_admin(NewUser("admin-cruce@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
    user_a = create_account(
        NewUser("owner-a@ejemplo.test", Secret(PASS_OWNER), "Owner A"),
        org_a,
        admin,
        role=Role.OWNER,
    )
    user_b = create_account(
        NewUser("owner-b@ejemplo.test", Secret(PASS_OWNER), "Owner B"),
        org_b,
        admin,
        role=Role.OWNER,
    )
    rule_a = set_permission(
        user_a, org_a, Permission.TOOL_PUBLISH, effect=RuleEffect.DENY, by=SERVER
    )

    client = Client()
    assert (
        client.post(
            "/login/", {"email": "owner-b@ejemplo.test", "password": PASS_OWNER}
        ).status_code
        == 302
    )

    # Inicio solo muestra Organización B, nunca A.
    home_html = client.get("/").content.decode()
    assert "Organización B" in home_html
    assert "Organización A" not in home_html
    assert str(org_a.id) not in home_html

    # Cada ruta de Organización A responde 404 (GET y POST).
    foreign_routes = [
        f"/org/{org_a.id}/",
        f"/org/{org_a.id}/servers/",
        f"/org/{org_a.id}/servers/{srv_a.id}/",
        f"/org/{org_a.id}/tools/{tool_a.id}/",
        f"/org/{org_a.id}/gateways/",
        f"/org/{org_a.id}/gateways/{gw_a.id}/",
        f"/org/{org_a.id}/keys/",
        f"/org/{org_a.id}/members/",
        f"/org/{org_a.id}/network/",
        f"/org/{org_a.id}/audit/",
        f"/org/{uuid4()}/",
    ]
    for url in foreign_routes:
        assert client.get(url).status_code == 404, f"GET {url}"
        if not url.endswith("/audit/"):
            assert client.post(url, {}).status_code == 404, f"POST {url}"

    # IDs de Organización A pasados dentro de las rutas de Organización B -> todos 404.
    assert client.get(f"/org/{org_b.id}/servers/{srv_a.id}/").status_code == 404
    assert client.get(f"/org/{org_b.id}/tools/{tool_a.id}/").status_code == 404
    assert client.get(f"/org/{org_b.id}/gateways/{gw_a.id}/").status_code == 404
    assert (
        client.post(
            f"/org/{org_b.id}/servers/", {"action": "delete", "server_id": str(srv_a.id)}
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/tools/{tool_b.id}/",
            {"action": "grant", "key_id": str(key_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/gateways/",
            {"action": "delete", "gateway_id": str(gw_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/gateways/",
            {"action": "create", "slug": "cruce", "project_id": str(proj_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/gateways/{gw_b.id}/",
            {"action": "publish", "tool_id": str(tool_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/gateways/{gw_b.id}/",
            {"action": "grant", "tool_id": str(tool_b.id), "key_id": str(key_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/keys/",
            {"action": "revoke", "key_id": str(key_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/keys/",
            {"action": "create", "project_id": str(proj_a.id), "name": "X", "days": 10},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/members/",
            {"action": "set_role", "user_id": str(user_a.id), "role": Role.VIEWER.value},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/members/",
            {"action": "remove_permission", "rule_id": str(rule_a.id)},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/org/{org_b.id}/members/",
            {
                "action": "set_permission",
                "user_id": str(user_b.id),
                "permission": Permission.SERVER_VIEW.value,
                "effect": RuleEffect.ALLOW.value,
                "server_id": str(srv_a.id),
            },
        ).status_code
        == 404
    )
    # La auditoría de B jamás contiene eventos de A.
    audit_b = client.get(f"/org/{org_b.id}/audit/").content.decode()
    assert str(srv_a.id) not in audit_b
    assert Event.objects.filter(organization_id=org_a.id).exists()
    assert key_b.organization_id == org_b.id


def test_viewer_cannot_mutate_or_read_restricted_sections() -> None:
    org = create_organization("Solo Lectura", SERVER)
    create_project(org, "Base", SERVER)
    server = create_server(org, "srv", "https://srv.ejemplo.test/mcp", None, SERVER)
    check_server(server, SERVER, _discover([Definition.accept("ver", {"type": "object"})]))
    tool = ServerTool.objects.in_organization(org).get(name="ver")

    admin = create_admin(NewUser("admin-visor@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
    create_account(
        NewUser("visor@ejemplo.test", Secret(PASS_VIEWER), "Visor"),
        org,
        admin,
        role=Role.VIEWER,
    )

    client = Client()
    assert (
        client.post("/login/", {"email": "visor@ejemplo.test", "password": PASS_VIEWER}).status_code
        == 302
    )

    assert client.get(f"/org/{org.id}/").status_code == 200
    assert client.get(f"/org/{org.id}/servers/").status_code == 200
    assert client.get(f"/org/{org.id}/tools/{tool.id}/").status_code == 200
    assert client.get(f"/org/{org.id}/audit/").status_code == 200
    assert client.get(f"/org/{org.id}/keys/").status_code == 200

    assert client.post("/", {"name": "Otra"}).status_code == 403
    assert client.post(f"/org/{org.id}/", {"name": "Nuevo"}).status_code == 403
    assert (
        client.post(
            f"/org/{org.id}/servers/",
            {"action": "create", "slug": "otro", "url": "https://otro.ejemplo.test/mcp"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/org/{org.id}/tools/{tool.id}/",
            {"action": "accept", "fingerprint": tool.fingerprint, "effects": ["read"]},
        ).status_code
        == 403
    )
    assert (
        client.post(f"/org/{org.id}/gateways/", {"action": "create", "slug": "g1"}).status_code
        == 403
    )
    assert client.post(f"/org/{org.id}/network/", {}).status_code == 403

    # Una cuenta sin rol recibe 403 en las secciones de lectura de su propia organización.
    create_account(
        NewUser("sinrol@ejemplo.test", Secret(PASS_NUEVO), "Sin Rol"),
        org,
        admin,
        role=None,
    )
    no_role = Client()
    assert (
        no_role.post(
            "/login/", {"email": "sinrol@ejemplo.test", "password": PASS_NUEVO}
        ).status_code
        == 302
    )
    for path in ("", "servers/", "gateways/", "keys/", "members/", "network/", "audit/"):
        assert no_role.get(f"/org/{org.id}/{path}").status_code == 403

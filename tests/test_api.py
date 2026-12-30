"""T2-11: API de administración v1 sobre servicios de dominio, roles y cruce 404 por cada ruta."""

import json
from typing import Any
from uuid import uuid4

import pytest
from django.test import Client
from samples import definition
from test_registry import PASSWORD, TOKEN, URL, Remote, tools

from access.api_keys import create_key
from access.models import User
from access.permissions import assign_role, set_permission
from access.policy import Permission, Role, RuleEffect
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from registry.gateways import create_gateway, grant_in_gateway, publish_to_gateway
from registry.models import McpServer
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization, create_project
from tools.model import Effect

pytestmark = pytest.mark.django_db
JSON = "application/json"


def _login(user: User) -> Client:
    client = Client()
    client.force_login(user)
    return client


def _json(response: Any) -> Any:
    return json.loads(response.content)


# --- Autenticación y rechazo de claves MCP


def test_unauthenticated_and_mcp_api_key_are_rejected_with_json_403() -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org = create_organization("Una", SERVER)
    proj = create_project(org, "Web", SERVER)
    _, mcp_key = create_key(proj, "agente", 1, admin)

    anon = Client()
    r1 = anon.get("/api/v1/organizations/")
    assert r1.status_code == 403  # JSON 403, nunca redirección 302 a /login/
    assert r1["Content-Type"] == JSON

    r2 = anon.get(
        f"/api/v1/organizations/{org.id}/servers/",
        HTTP_AUTHORIZATION=f"Bearer {mcp_key.reveal()}",
    )
    assert r2.status_code == 403


# --- Recorrido completo sobre los mismos servicios de dominio


def test_full_admin_api_lifecycle_uses_domain_services_and_hides_secrets() -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    client = _login(admin)

    # 1. Contrato OpenAPI 3.1 servido por la propia API
    schema_resp = client.get("/api/v1/schema/")
    assert schema_resp.status_code == 200
    assert _json(schema_resp)["openapi"] == "3.1.0"

    # 2. Organizaciones y proyectos
    org_resp = client.post(
        "/api/v1/organizations/", json.dumps({"name": "Acme"}), content_type=JSON
    )
    assert org_resp.status_code == 201
    org_id = _json(org_resp)["id"]
    assert client.get(f"/api/v1/organizations/{org_id}/").status_code == 200

    proj_resp = client.post(
        f"/api/v1/organizations/{org_id}/projects/",
        json.dumps({"name": "Ventas"}),
        content_type=JSON,
    )
    assert proj_resp.status_code == 201
    proj_id = _json(proj_resp)["id"]
    # Proyecto duplicado -> 409 Conflict
    dup_proj = client.post(
        f"/api/v1/organizations/{org_id}/projects/",
        json.dumps({"name": "Ventas"}),
        content_type=JSON,
    )
    assert dup_proj.status_code == 409
    assert _json(dup_proj)["code"] == "name_taken"

    # 3. Servidores y credencial cifrada (el secreto nunca vuelve a salir)
    srv_token = TOKEN
    srv_resp = client.post(
        f"/api/v1/organizations/{org_id}/servers/",
        json.dumps(
            {
                "slug": "crm",
                "url": URL,
                "credential": {"value": srv_token, "bearer": True},
            }
        ),
        content_type=JSON,
    )
    assert srv_resp.status_code == 201
    srv_data = _json(srv_resp)
    srv_id = srv_data["id"]
    assert srv_data["has_credential"] is True
    assert srv_token not in srv_resp.content.decode()

    srv_detail = client.get(f"/api/v1/organizations/{org_id}/servers/{srv_id}/")
    assert srv_detail.status_code == 200
    assert srv_token not in srv_detail.content.decode()

    next_token = "otra-semilla-que-no-sale"
    cred_resp = client.put(
        f"/api/v1/organizations/{org_id}/servers/{srv_id}/credential/",
        json.dumps({"credential": {"header": "X-Key", "value": next_token}}),
        content_type=JSON,
    )
    assert cred_resp.status_code == 204
    assert next_token not in client.get(f"/api/v1/organizations/{org_id}/servers/").content.decode()

    # Descubrimiento de herramientas en dominio y revisión/publicación vía API
    server_obj = McpServer.objects.across_organizations().get(pk=srv_id)
    check_server(server_obj, admin, Remote(definition("echo")))
    tools_resp = client.get(f"/api/v1/organizations/{org_id}/servers/{srv_id}/tools/")
    assert tools_resp.status_code == 200
    [tool_item] = _json(tools_resp)
    tool_id = tool_item["id"]
    assert tool_item["state"] == "new"

    accept_resp = client.post(
        f"/api/v1/organizations/{org_id}/tools/{tool_id}/accept/",
        json.dumps(
            {
                "fingerprint": tool_item["fingerprint"],
                "effects": ["read"],
                "repeatable": True,
            }
        ),
        content_type=JSON,
    )
    assert accept_resp.status_code == 200
    assert _json(accept_resp)["repeatable"] is True

    detail_tool = client.get(f"/api/v1/organizations/{org_id}/tools/{tool_id}/")
    assert detail_tool.status_code == 200
    assert _json(detail_tool)["pending_differences"] == []

    pub_resp = client.post(
        f"/api/v1/organizations/{org_id}/tools/{tool_id}/publish/",
        json.dumps({"alias": "eco"}),
        content_type=JSON,
    )
    assert pub_resp.status_code == 200
    assert _json(pub_resp)["public_name"] == "crm__eco"

    # 4. Claves de API (secreto una sola vez en 201, nunca en GET)
    key_resp = client.post(
        f"/api/v1/organizations/{org_id}/api-keys/",
        json.dumps({"project_id": proj_id, "name": "agente", "days": 7}),
        content_type=JSON,
    )
    assert key_resp.status_code == 201
    key_data = _json(key_resp)
    key_id, key_secret = key_data["id"], key_data["secret"]
    assert key_secret.startswith("kronmcp_")

    keys_list = client.get(f"/api/v1/organizations/{org_id}/api-keys/")
    assert keys_list.status_code == 200
    assert key_secret not in keys_list.content.decode()
    assert _json(keys_list)[0]["hint"] == key_data["hint"]

    # Conceder, listar y retirar en /mcp
    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/tools/{tool_id}/grants/",
            json.dumps({"key_id": key_id}),
            content_type=JSON,
        ).status_code
        == 204
    )
    grants_list = client.get(f"/api/v1/organizations/{org_id}/tools/{tool_id}/grants/")
    assert _json(grants_list) == {"key_ids": [key_id]}
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/tools/{tool_id}/grants/{key_id}/"
        ).status_code
        == 204
    )

    # 5. Gateways dedicados, alias por gateway y concesiones
    gw_resp = client.post(
        f"/api/v1/organizations/{org_id}/gateways/",
        json.dumps({"slug": "app-web", "name": "Web", "project_id": proj_id}),
        content_type=JSON,
    )
    assert gw_resp.status_code == 201
    gw_data = _json(gw_resp)
    gw_id = gw_data["id"]
    assert gw_data["path"] == f"/g/{gw_id}/mcp"

    gw_pub = client.post(
        f"/api/v1/organizations/{org_id}/gateways/{gw_id}/tools/",
        json.dumps({"tool_id": tool_id, "alias": "web_eco"}),
        content_type=JSON,
    )
    assert gw_pub.status_code == 200
    assert _json(gw_pub)["public_name"] == "crm__web_eco"

    gw_detail = client.get(f"/api/v1/organizations/{org_id}/gateways/{gw_id}/")
    assert gw_detail.status_code == 200
    assert _json(gw_detail)["tools"] == [{"tool_id": tool_id, "public_name": "crm__web_eco"}]

    assert (
        client.post(
            f"/api/v1/organizations/{org_id}/gateways/{gw_id}/tools/{tool_id}/grants/",
            json.dumps({"key_id": key_id}),
            content_type=JSON,
        ).status_code
        == 204
    )
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/gateways/{gw_id}/tools/{tool_id}/grants/{key_id}/"
        ).status_code
        == 204
    )
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/gateways/{gw_id}/tools/{tool_id}/"
        ).status_code
        == 204
    )
    assert client.delete(f"/api/v1/organizations/{org_id}/gateways/{gw_id}/").status_code == 204

    # 6. Miembros, roles y permisos finos
    member_resp = client.post(
        f"/api/v1/organizations/{org_id}/members/",
        json.dumps(
            {
                "email": "luis@example.com",
                "password": PASSWORD.reveal(),
                "name": "Luis",
                "role": "viewer",
            }
        ),
        content_type=JSON,
    )
    assert member_resp.status_code == 201
    member_id = _json(member_resp)["id"]
    assert PASSWORD.reveal() not in member_resp.content.decode()

    assert (
        client.put(
            f"/api/v1/organizations/{org_id}/members/{member_id}/role/",
            json.dumps({"role": "operator"}),
            content_type=JSON,
        ).status_code
        == 204
    )
    perm_resp = client.post(
        f"/api/v1/organizations/{org_id}/members/{member_id}/permissions/",
        json.dumps(
            {
                "permission": "tool.publish",
                "effect": "deny",
                "server_id": srv_id,
                "tool_id": tool_id,
            }
        ),
        content_type=JSON,
    )
    assert perm_resp.status_code == 200
    assert (
        len(_json(client.get(f"/api/v1/organizations/{org_id}/members/{member_id}/permissions/")))
        == 1
    )
    assert (
        client.delete(
            f"/api/v1/organizations/{org_id}/members/{member_id}/permissions/",
            json.dumps({"permission": "tool.publish", "server_id": srv_id, "tool_id": tool_id}),
            content_type=JSON,
        ).status_code
        == 204
    )
    assert (
        client.delete(f"/api/v1/organizations/{org_id}/members/{member_id}/role/").status_code
        == 204
    )

    # 7. Auditoría completa y sin secretos
    audit_resp = client.get(f"/api/v1/organizations/{org_id}/audit/?limit=100")
    assert audit_resp.status_code == 200
    actions = {item["action"] for item in _json(audit_resp)}
    assert {
        "organization.created",
        "project.created",
        "server.created",
        "server.credential_replaced",
        "tool.accepted",
        "tool.published",
        "api_key.created",
        "gateway.created",
        "gateway.removed",
        "role.assigned",
        "permission.set",
    } <= actions
    for hidden_val in (srv_token, next_token, key_secret, PASSWORD.reveal()):
        assert hidden_val not in audit_resp.content.decode()
    assert client.get(f"/api/v1/organizations/{org_id}/audit/?limit=999").status_code == 400

    # 8. Despublicar, revocar clave y borrar servidor
    assert (
        client.delete(f"/api/v1/organizations/{org_id}/tools/{tool_id}/publish/").status_code == 204
    )
    assert client.delete(f"/api/v1/organizations/{org_id}/api-keys/{key_id}/").status_code == 204
    assert client.delete(f"/api/v1/organizations/{org_id}/servers/{srv_id}/").status_code == 204
    assert Event.objects.filter(organization_id=org_id, action="server.removed").exists()


# --- Roles y permisos finos (T2-02) en la API


def test_roles_and_explicit_deny_are_enforced_by_api() -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org = create_organization("Una", SERVER)
    srv = create_server(org, "demo", URL, None, admin)
    check_server(srv, admin, Remote(definition("echo")))
    tool = tools(srv)["echo"]

    viewer = create_account(NewUser("viewer@example.com", PASSWORD), org, admin, role=Role.VIEWER)
    operator = create_account(
        NewUser("operator@example.com", PASSWORD), org, admin, role=Role.OPERATOR
    )
    reviewer = create_account(
        NewUser("reviewer@example.com", PASSWORD), org, admin, role=Role.REVIEWER
    )

    # Viewer: lee servidores, pero no puede crear nada ni crear organizaciones.
    vc = _login(viewer)
    assert vc.get(f"/api/v1/organizations/{org.id}/servers/").status_code == 200
    assert (
        vc.post(
            "/api/v1/organizations/", json.dumps({"name": "Otra"}), content_type=JSON
        ).status_code
        == 403
    )
    assert (
        vc.post(
            f"/api/v1/organizations/{org.id}/servers/",
            json.dumps({"slug": "x", "url": URL}),
            content_type=JSON,
        ).status_code
        == 403
    )

    # Reviewer: acepta herramientas, pero no publica ni crea gateways.
    rc = _login(reviewer)
    assert (
        rc.post(
            f"/api/v1/organizations/{org.id}/tools/{tool.id}/accept/",
            json.dumps({"fingerprint": tool.fingerprint, "effects": ["read"]}),
            content_type=JSON,
        ).status_code
        == 200
    )
    assert (
        rc.post(
            f"/api/v1/organizations/{org.id}/tools/{tool.id}/publish/",
            json.dumps({}),
            content_type=JSON,
        ).status_code
        == 403
    )

    # Operator con denegación explícita en esa herramienta queda bloqueado (403).
    set_permission(
        operator,
        org,
        Permission.TOOL_PUBLISH,
        effect=RuleEffect.DENY,
        server_id=srv.id,
        tool_id=tool.id,
        by=admin,
    )
    oc = _login(operator)
    assert (
        oc.post(
            f"/api/v1/organizations/{org.id}/tools/{tool.id}/publish/",
            json.dumps({}),
            content_type=JSON,
        ).status_code
        == 403
    )


# --- Prueba exhaustiva de cruce entre organizaciones: 404 en CADA ruta (SECURITY.md, A-02)


def test_every_organization_route_returns_404_for_another_organization() -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org_a = create_organization("Org A", SERVER)
    org_b = create_organization("Org B", SERVER)

    proj_a = create_project(org_a, "Proy A", SERVER)
    srv_a = create_server(org_a, "demo", URL, None, admin)
    check_server(srv_a, admin, Remote(definition("echo")))
    tool_a = tools(srv_a)["echo"]
    accept_tool(tool_a, tool_a.fingerprint, [Effect.READ], admin)
    publish_tool(tool_a, admin)
    key_a, _ = create_key(proj_a, "clave-a", 1, admin)
    grant_tool(tool_a, key_a, admin)
    gw_a = create_gateway(org_a, "gw-a", admin, project=proj_a)
    publish_to_gateway(gw_a, tool_a, admin)
    grant_in_gateway(gw_a, tool_a, key_a, admin)
    member_a = create_account(NewUser("m_a@example.com", PASSWORD), org_a, admin, role=Role.VIEWER)

    owner_b = create_account(NewUser("owner_b@example.com", PASSWORD), org_b, admin)
    assign_role(owner_b, org_b, Role.OWNER, admin)
    client_b = _login(owner_b)

    # 1. /api/v1/organizations/ solo devuelve Org B, jamás Org A.
    listed_orgs = _json(client_b.get("/api/v1/organizations/"))
    assert [o["id"] for o in listed_orgs] == [str(org_b.id)]

    # 2. TODAS las rutas de Org A consultadas desde Org B responden 404 (como un UUID inexistente).
    a = f"/api/v1/organizations/{org_a.id}"
    missing = f"/api/v1/organizations/{uuid4()}"
    cross_org_calls: list[tuple[str, str, dict[str, Any] | None]] = [
        ("get", f"{a}/", None),
        ("get", f"{a}/projects/", None),
        ("post", f"{a}/projects/", {"name": "Robo"}),
        ("get", f"{a}/servers/", None),
        ("post", f"{a}/servers/", {"slug": "x", "url": URL}),
        ("get", f"{a}/servers/{srv_a.id}/", None),
        ("delete", f"{a}/servers/{srv_a.id}/", None),
        ("put", f"{a}/servers/{srv_a.id}/credential/", {"credential": None}),
        ("get", f"{a}/servers/{srv_a.id}/tools/", None),
        ("get", f"{a}/tools/{tool_a.id}/", None),
        (
            "post",
            f"{a}/tools/{tool_a.id}/accept/",
            {"fingerprint": tool_a.fingerprint, "effects": ["read"]},
        ),
        ("post", f"{a}/tools/{tool_a.id}/publish/", {}),
        ("delete", f"{a}/tools/{tool_a.id}/publish/", None),
        ("get", f"{a}/tools/{tool_a.id}/grants/", None),
        ("post", f"{a}/tools/{tool_a.id}/grants/", {"key_id": str(key_a.id)}),
        ("delete", f"{a}/tools/{tool_a.id}/grants/{key_a.id}/", None),
        ("get", f"{a}/gateways/", None),
        ("post", f"{a}/gateways/", {"slug": "robo"}),
        ("get", f"{a}/gateways/{gw_a.id}/", None),
        ("delete", f"{a}/gateways/{gw_a.id}/", None),
        ("post", f"{a}/gateways/{gw_a.id}/tools/", {"tool_id": str(tool_a.id)}),
        ("delete", f"{a}/gateways/{gw_a.id}/tools/{tool_a.id}/", None),
        ("post", f"{a}/gateways/{gw_a.id}/tools/{tool_a.id}/grants/", {"key_id": str(key_a.id)}),
        ("delete", f"{a}/gateways/{gw_a.id}/tools/{tool_a.id}/grants/{key_a.id}/", None),
        ("get", f"{a}/api-keys/", None),
        ("post", f"{a}/api-keys/", {"project_id": str(proj_a.id), "name": "k", "days": 1}),
        ("delete", f"{a}/api-keys/{key_a.id}/", None),
        ("get", f"{a}/members/", None),
        ("post", f"{a}/members/", {"email": "x@example.com", "password": PASSWORD.reveal()}),
        ("put", f"{a}/members/{member_a.id}/role/", {"role": "owner"}),
        ("delete", f"{a}/members/{member_a.id}/role/", None),
        ("get", f"{a}/members/{member_a.id}/permissions/", None),
        ("post", f"{a}/members/{member_a.id}/permissions/", {"permission": "server.view"}),
        ("delete", f"{a}/members/{member_a.id}/permissions/", {"permission": "server.view"}),
        ("get", f"{a}/audit/", None),
    ]
    baseline_404 = client_b.get(f"{missing}/").content
    for method, url, payload in cross_org_calls:
        fn = getattr(client_b, method)
        response = (
            fn(url, json.dumps(payload), content_type=JSON) if payload is not None else fn(url)
        )
        assert response.status_code == 404, (
            f"{method.upper()} {url} devolvió {response.status_code}"
        )
    assert client_b.get(f"{a}/").content == baseline_404

    # 3. Desde la propia Org B, citar cualquier ID de Org A devuelve 404.
    b = f"/api/v1/organizations/{org_b.id}"
    mixed_id_calls: list[tuple[str, str, dict[str, Any] | None]] = [
        ("get", f"{b}/servers/{srv_a.id}/", None),
        ("delete", f"{b}/servers/{srv_a.id}/", None),
        ("get", f"{b}/servers/{srv_a.id}/tools/", None),
        ("get", f"{b}/tools/{tool_a.id}/", None),
        ("post", f"{b}/tools/{tool_a.id}/publish/", {}),
        ("get", f"{b}/gateways/{gw_a.id}/", None),
        ("post", f"{b}/gateways/", {"slug": "b-gw", "project_id": str(proj_a.id)}),
        ("post", f"{b}/api-keys/", {"project_id": str(proj_a.id), "name": "k", "days": 1}),
        ("delete", f"{b}/api-keys/{key_a.id}/", None),
        ("put", f"{b}/members/{member_a.id}/role/", {"role": "viewer"}),
        ("get", f"{b}/members/{member_a.id}/permissions/", None),
    ]
    for method, url, payload in mixed_id_calls:
        fn = getattr(client_b, method)
        response = (
            fn(url, json.dumps(payload), content_type=JSON) if payload is not None else fn(url)
        )
        assert response.status_code == 404, (
            f"{method.upper()} {url} devolvió {response.status_code}"
        )

    # 4. La auditoría de Org B no contiene ningún evento de Org A.
    audit_b = _json(client_b.get(f"{b}/audit/?limit=200"))
    target_ids_b = {event["target_id"] for event in audit_b}
    assert str(srv_a.id) not in target_ids_b
    assert str(gw_a.id) not in target_ids_b

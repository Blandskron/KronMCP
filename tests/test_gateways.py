"""T2-01: varios gateways por organización, proyecto o aplicación, cada uno aislado del resto."""

import dataclasses
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import anyio
import httpx2
import pytest
from django.db import OperationalError
from django.utils import timezone
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp_types import LATEST_PROTOCOL_VERSION
from pytest_django import Settings as DjangoSettings
from samples import definition, serve
from simultaneous import simultaneous
from test_end_to_end import Fake
from test_publishing import accept, key_of
from test_registry import PASSWORD, TOKEN, URL, Remote, tools

from access.api_keys import create_key, revoke_key
from access.models import ApiKey, User
from access.permissions import assign_role, set_permission
from access.policy import Permission, Role, RuleEffect
from access.services import NewUser, NotAllowed, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config import asgi
from config.discovery import discover
from core.secret import Secret
from registry.gateways import (
    GatewaySlugTaken,
    InvalidGateway,
    UnknownGateway,
    create_gateway,
    gateway_path,
    grant_in_gateway,
    granted_in_gateway,
    publish_to_gateway,
    remove_gateway,
    unpublish_from_gateway,
    withdraw_from_gateway,
)
from registry.models import Gateway, GatewayGrant, GatewayTool, McpServer, Revision, ServerTool
from registry.publishing import CannotGrant, CannotPublish, NameInUse, grant_tool, publish_tool
from registry.services import check_server, create_server, remove_server
from tenancy.models import Organization
from tenancy.services import InvalidName, create_organization, create_project
from tools.model import Effect
from tools.server import Credential


@pytest.fixture
def admin(db: None) -> User:
    return create_admin(NewUser("ana@example.com", PASSWORD))


@pytest.fixture
def organization(admin: User) -> Organization:
    return create_organization("Una", SERVER)


@pytest.fixture
def server(organization: Organization, admin: User) -> McpServer:
    server = create_server(organization, "demo", URL, None, admin)
    offered = [definition("echo"), definition("a.b"), definition("a_b"), definition("x" * 64)]
    check_server(server, admin, Remote(*offered))
    return server


@pytest.fixture
def echo(server: McpServer, admin: User) -> ServerTool:
    return accept(server, "echo", admin)


def names_in(key: ApiKey, gateway: Gateway) -> list[str] | None:
    granted = granted_in_gateway(key.pk, gateway.pk)
    if granted is None:
        return None
    return sorted(item.publication.name for item in granted)


# --- Alta, borrado y alcances


def test_gateways_for_organization_project_and_apps(
    organization: Organization, admin: User
) -> None:
    ventas = create_project(organization, "Ventas", SERVER)
    soporte = create_project(organization, "Soporte", SERVER)

    org_gw = create_gateway(organization, "general", admin, name="Gateway de organización")
    proj_gw = create_gateway(organization, "ventas", admin, project=ventas, name="Ventas")
    app_web = create_gateway(organization, "ventas-web", admin, project=ventas, name="App Web")
    app_movil = create_gateway(
        organization, "ventas-movil", admin, project=ventas, name="App Móvil"
    )
    soporte_gw = create_gateway(organization, "soporte", admin, project=soporte)

    paths = {gateway_path(gw) for gw in (org_gw, proj_gw, app_web, app_movil, soporte_gw)}
    assert len(paths) == 5
    assert all(path.startswith("/g/") and path.endswith("/mcp") for path in paths)

    # Otra organización puede reutilizar el mismo slug sin saber que ya existe.
    other_org = create_organization("Otra", SERVER)
    other_gw = create_gateway(other_org, "general", admin)
    assert gateway_path(other_gw) != gateway_path(org_gw)

    # En la misma organización el slug no se repite.
    with pytest.raises(GatewaySlugTaken):
        create_gateway(organization, "general", admin)

    # Los nombres libres y slugs no entran en los detalles de auditoría.
    created_events = list(Event.objects.filter(action="gateway.created").order_by("id"))
    assert len(created_events) == 6
    assert created_events[0].details == {}
    assert created_events[1].details == {"project": str(ventas.id)}
    assert "Gateway de organización" not in str([e.details for e in created_events])


@pytest.mark.parametrize("slug", ["", "Mayus", "con_guion_bajo", "a" * 31, "-malo", "malo-"])
def test_invalid_slug_is_rejected(organization: Organization, admin: User, slug: str) -> None:
    with pytest.raises(InvalidGateway):
        create_gateway(organization, slug, admin)


def test_invalid_name_or_foreign_project_is_rejected(
    organization: Organization, admin: User
) -> None:
    with pytest.raises(InvalidName):
        create_gateway(organization, "ok", admin, name="a\u200bb")

    other_org = create_organization("Otra", SERVER)
    other_project = create_project(other_org, "Ajeno", SERVER)
    with pytest.raises(InvalidGateway, match="no existe"):
        create_gateway(organization, "ajeno", admin, project=other_project)


def test_removing_gateway_cleans_tools_and_grants(
    organization: Organization, echo: ServerTool, admin: User
) -> None:
    gw = create_gateway(organization, "app", admin)
    key, _ = key_of(organization, admin)
    publish_to_gateway(gw, echo, admin, alias="eco")
    grant_in_gateway(gw, echo, key, admin)
    assert names_in(key, gw) == ["demo__eco"]

    remove_gateway(gw, admin)

    assert names_in(key, gw) is None
    assert not GatewayTool.objects.in_organization(organization).exists()
    assert not GatewayGrant.objects.in_organization(organization).exists()
    with pytest.raises(UnknownGateway):
        remove_gateway(gw, admin)
    removed = Event.objects.get(action="gateway.removed", target_id=str(gw.id))
    assert removed.details == {"tools": 1, "grants": 1}


# --- Herramientas, alias independientes y concesiones


def test_each_gateway_has_its_own_tools_and_aliases(
    organization: Organization, server: McpServer, echo: ServerTool, admin: User
) -> None:
    g1 = create_gateway(organization, "app-uno", admin)
    g2 = create_gateway(organization, "app-dos", admin)
    key, _ = key_of(organization, admin)

    # No hace falta publicar la herramienta en /mcp para publicarla en un gateway dedicado.
    assert echo.public_name is None
    assert publish_to_gateway(g1, echo, admin, alias="buscar") == "demo__buscar"
    assert publish_to_gateway(g2, echo, admin, alias="consultar") == "demo__consultar"
    # Publicar con el mismo alias es idempotente y no duplica auditoría.
    assert publish_to_gateway(g1, echo, admin, alias="buscar") == "demo__buscar"

    grant_in_gateway(g1, echo, key, admin)
    grant_in_gateway(g1, echo, key, admin)  # idempotente
    grant_in_gateway(g2, echo, key, admin)
    assert names_in(key, g1) == ["demo__buscar"]
    assert names_in(key, g2) == ["demo__consultar"]

    # Renombrar en g1 conserva concesiones allí y no toca g2.
    assert publish_to_gateway(g1, echo, admin, alias="nuevo") == "demo__nuevo"
    assert names_in(key, g1) == ["demo__nuevo"]
    assert names_in(key, g2) == ["demo__consultar"]

    # Dos herramientas que chocan en g1 no impiden usar ese nombre en g2.
    ab_dot = accept(server, "a.b", admin)
    ab_under = accept(server, "a_b", admin)
    assert publish_to_gateway(g1, ab_dot, admin) == "demo__a_b"
    with pytest.raises(NameInUse):
        publish_to_gateway(g1, ab_under, admin)
    assert publish_to_gateway(g2, ab_under, admin) == "demo__a_b"

    # Retirar de g1 solo afecta a g1; volver a publicarla no devuelve permisos.
    unpublish_from_gateway(g1, echo, admin)
    unpublish_from_gateway(g1, echo, admin)
    assert names_in(key, g1) == []
    assert names_in(key, g2) == ["demo__consultar"]
    publish_to_gateway(g1, echo, admin, alias="nuevo")
    assert names_in(key, g1) == []

    withdraw_from_gateway(g2, echo, key, admin)
    withdraw_from_gateway(g2, echo, key, admin)
    assert names_in(key, g2) == []

    actions = [
        (e.action, e.details)
        for e in Event.objects.filter(target_id=str(echo.pk)).order_by("id")
        if e.action != "tool.accepted"
    ]
    assert actions == [
        ("gateway.tool_published", {"gateway": str(g1.id)}),
        ("gateway.tool_published", {"gateway": str(g2.id)}),
        ("gateway.tool_granted", {"gateway": str(g1.id), "key": str(key.id)}),
        ("gateway.tool_granted", {"gateway": str(g2.id), "key": str(key.id)}),
        ("gateway.tool_published", {"gateway": str(g1.id)}),
        ("gateway.tool_unpublished", {"gateway": str(g1.id), "grants": 1}),
        ("gateway.tool_published", {"gateway": str(g1.id)}),
        ("gateway.tool_withdrawn", {"gateway": str(g2.id), "key": str(key.id)}),
    ]


def test_unaccepted_missing_or_invalid_alias_cannot_be_published(
    organization: Organization, server: McpServer, admin: User
) -> None:
    gw = create_gateway(organization, "app", admin)
    with pytest.raises(CannotPublish, match="aceptarla"):
        publish_to_gateway(gw, tools(server)["echo"], admin)

    long_tool = accept(server, "x" * 64, admin)
    for alias in ("", "con espacios", "a" * 60, "é"):
        with pytest.raises(CannotPublish, match="alias"):
            publish_to_gateway(gw, long_tool, admin, alias=alias)
    assert publish_to_gateway(gw, long_tool, admin, alias="breve") == "demo__breve"

    check_server(server, admin, Remote())
    with pytest.raises(CannotPublish, match="ya no ofrece"):
        publish_to_gateway(gw, long_tool, admin, alias="otro")


def test_project_and_organization_gateway_key_scoping(
    organization: Organization, echo: ServerTool, admin: User
) -> None:
    proj_a = create_project(organization, "Proyecto A", SERVER)
    proj_b = create_project(organization, "Proyecto B", SERVER)
    key_a, _ = create_key(proj_a, "cliente-a", 1, admin)
    key_b, _ = create_key(proj_b, "cliente-b", 1, admin)

    gw_org = create_gateway(organization, "org", admin)
    gw_a = create_gateway(organization, "proj-a", admin, project=proj_a)
    publish_to_gateway(gw_org, echo, admin, alias="org-eco")
    publish_to_gateway(gw_a, echo, admin, alias="a-eco")

    # Gateway de organización: admite claves de cualquier proyecto de la organización.
    grant_in_gateway(gw_org, echo, key_a, admin)
    assert names_in(key_a, gw_org) == ["demo__org-eco"]
    assert names_in(key_b, gw_org) == []  # válida en el gateway, pero sin concesiones

    # Gateway de proyecto A: admite solo claves de proyecto A.
    grant_in_gateway(gw_a, echo, key_a, admin)
    assert names_in(key_a, gw_a) == ["demo__a-eco"]
    assert names_in(key_b, gw_a) is None
    with pytest.raises(CannotGrant):
        grant_in_gateway(gw_a, echo, key_b, admin)

    # Claves revocadas o caducadas tampoco valen.
    revoked, _ = create_key(proj_a, "rev", 1, admin)
    revoke_key(revoked, admin)
    expired, _ = create_key(proj_a, "exp", 1, admin)
    ApiKey.objects.in_organization(organization).filter(pk=expired.pk).update(
        expires_at=timezone.now()
    )
    for bad in (revoked, expired):
        with pytest.raises(CannotGrant):
            grant_in_gateway(gw_a, echo, bad, admin)


def test_tampered_rows_and_revisions_are_protected(
    organization: Organization, server: McpServer, echo: ServerTool, admin: User
) -> None:
    proj_a = create_project(organization, "A", SERVER)
    proj_b = create_project(organization, "B", SERVER)
    key_a, _ = create_key(proj_a, "a", 1, admin)
    key_b, _ = create_key(proj_b, "b", 1, admin)
    gw_a = create_gateway(organization, "ga", admin, project=proj_a)
    other_tool = accept(server, "a_b", admin)
    for tool in (echo, other_tool):
        publish_to_gateway(gw_a, tool, admin)
        grant_in_gateway(gw_a, tool, key_a, admin)

    # Incluso alterando la base directamente, una clave de otro proyecto u organización no entra.
    gw_tool = GatewayTool.objects.in_organization(organization).get(gateway=gw_a, tool=other_tool)
    GatewayGrant.objects.create(organization=organization, gateway_tool=gw_tool, key=key_b)
    assert names_in(key_b, gw_a) is None

    other_org = create_organization("Otra", SERVER)
    foreign_key, _ = key_of(other_org, admin)
    GatewayGrant.objects.create(organization=organization, gateway_tool=gw_tool, key=foreign_key)
    assert names_in(foreign_key, gw_a) is None

    # Una revisión alterada con caracteres invisibles deja de servirse sin tirar las demás.
    Revision.objects.in_organization(organization).filter(tool=echo).update(
        definition=definition("echo").text.replace("text", "te\u200bxt")
    )
    assert names_in(key_a, gw_a) == ["demo__a_b"]

    # Si el servidor deja de ofrecerla, desaparece en todos los gateways; si vuelve, vuelve.
    check_server(server, admin, Remote())
    assert names_in(key_a, gw_a) == []
    check_server(server, admin, Remote(definition("a_b")))
    assert names_in(key_a, gw_a) == ["demo__a_b"]


def test_removing_server_cleans_gateway_publications_and_grants(
    organization: Organization, server: McpServer, echo: ServerTool, admin: User
) -> None:
    gw = create_gateway(organization, "app", admin)
    key, _ = key_of(organization, admin)
    publish_to_gateway(gw, echo, admin)
    grant_in_gateway(gw, echo, key, admin)

    remove_server(server, admin)

    assert names_in(key, gw) == []
    assert not GatewayTool.objects.in_organization(organization).exists()
    assert not GatewayGrant.objects.in_organization(organization).exists()


@pytest.mark.django_db(transaction=True)
def test_granting_while_unpublishing_in_gateway_leaves_nothing_behind(
    organization: Organization, echo: ServerTool, admin: User
) -> None:
    gw = create_gateway(organization, "conc", admin)
    key, _ = key_of(organization, admin)
    publish_to_gateway(gw, echo, admin)

    def act(number: int) -> None:
        if number % 2:
            grant_in_gateway(gw, echo, key, admin)
        else:
            unpublish_from_gateway(gw, echo, admin)

    results = simultaneous(6, act)
    assert all(r is None or isinstance(r, CannotGrant) for r in results), results
    assert not GatewayGrant.objects.in_organization(organization).exists()


# --- Roles, permisos finos y frontera de organización


def test_roles_and_fine_grained_permissions_govern_gateways(
    organization: Organization, server: McpServer, echo: ServerTool, admin: User
) -> None:
    operator = create_account(NewUser("op@example.com", PASSWORD), organization, admin)
    reviewer = create_account(NewUser("rev@example.com", PASSWORD), organization, admin)
    viewer = create_account(NewUser("view@example.com", PASSWORD), organization, admin)
    assign_role(operator, organization, Role.OPERATOR, admin)
    assign_role(reviewer, organization, Role.REVIEWER, admin)
    assign_role(viewer, organization, Role.VIEWER, admin)

    key, _ = key_of(organization, admin)

    for person in (reviewer, viewer):
        with pytest.raises(NotAllowed):
            create_gateway(organization, "prohibido", person)

    gw = create_gateway(organization, "operado", operator)
    publish_to_gateway(gw, echo, operator, alias="eco")
    grant_in_gateway(gw, echo, key, operator)

    for person in (reviewer, viewer):
        with pytest.raises(NotAllowed):
            publish_to_gateway(gw, echo, person, alias="otro")
        with pytest.raises(NotAllowed):
            unpublish_from_gateway(gw, echo, person)
        with pytest.raises(NotAllowed):
            grant_in_gateway(gw, echo, key, person)
        with pytest.raises(NotAllowed):
            withdraw_from_gateway(gw, echo, key, person)
        with pytest.raises(NotAllowed):
            remove_gateway(gw, person)

    # Una denegación explícita por herramienta bloquea al operator incluso con rol.
    set_permission(
        operator,
        organization,
        Permission.TOOL_GRANT,
        effect=RuleEffect.DENY,
        server_id=server.id,
        tool_id=echo.id,
        by=admin,
    )
    with pytest.raises(NotAllowed):
        withdraw_from_gateway(gw, echo, key, operator)

    # Otra organización no puede publicar ni conceder aunque quien llama administre ambas.
    other_org = create_organization("Otra", SERVER)
    other_gw = create_gateway(other_org, "suyo", admin)
    foreign_key, _ = key_of(other_org, admin)
    with pytest.raises(CannotPublish):
        publish_to_gateway(other_gw, echo, admin)
    with pytest.raises(CannotGrant):
        grant_in_gateway(gw, echo, foreign_key, admin)


# --- Aislamiento real por HTTP en ambas eras de MCP


@dataclass
class GatewayWorld:
    base_url: str
    fake: Fake
    admin: User
    organization: Organization
    server: McpServer

    def use(self, path: str, key: str, action: Callable[[Client], Any], *, era: Any) -> Any:
        async def go() -> Any:
            headers = {"Authorization": f"Bearer {key}"}
            async with (
                httpx2.AsyncClient(headers=headers, timeout=30) as http,
                Client(
                    streamable_http_client(f"{self.base_url}{path}", http_client=http), mode=era
                ) as client,
            ):
                return await action(client)

        return anyio.run(go)

    def listed(self, path: str, key: str, *, era: str = "2026-07-28") -> list[str]:
        return [tool.name for tool in self.use(path, key, lambda c: c.list_tools(), era=era).tools]

    def call(
        self, path: str, key: str, name: str, arguments: dict[str, Any], *, era: str = "2026-07-28"
    ) -> Any:
        return self.use(path, key, lambda c: c.call_tool(name, arguments), era=era)


@pytest.fixture
def world(transactional_db: None, settings: DjangoSettings) -> Iterator[GatewayWorld]:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    fake = Fake()
    with serve(fake.app()) as host:
        settings.KRONMCP = dataclasses.replace(settings.KRONMCP, private_servers=frozenset({host}))
        token = Credential.bearer(Secret(TOKEN))
        organization = create_organization("Una", SERVER)
        server = create_server(organization, "demo", f"http://{host}/mcp", token, admin)
        check_server(server, admin, discover)
        with serve(asgi.create(settings.KRONMCP)) as gateway:
            yield GatewayWorld(f"http://{gateway}", fake, admin, organization, server)


@pytest.mark.parametrize("era", ["2026-07-28", "legacy"])
def test_gateways_are_completely_isolated_over_http(world: GatewayWorld, era: str) -> None:
    echo = accept(world.server, "echo", world.admin)
    drop = accept(world.server, "drop", world.admin, [Effect.DELETE])
    crash = accept(world.server, "crash", world.admin)

    proj = create_project(world.organization, "Ventas", SERVER)
    key, value = create_key(proj, "agente", 1, world.admin)
    secret_key = value.reveal()

    g1 = create_gateway(world.organization, "app-uno", world.admin, project=proj)
    g2 = create_gateway(world.organization, "app-dos", world.admin, project=proj)
    p1, p2 = gateway_path(g1), gateway_path(g2)

    # Misma clave con herramientas y alias distintos en g1, g2 y /mcp.
    publish_to_gateway(g1, echo, world.admin, alias="uno")
    grant_in_gateway(g1, echo, key, world.admin)

    publish_to_gateway(g2, echo, world.admin, alias="dos")
    publish_to_gateway(g2, drop, world.admin, alias="borrar")
    grant_in_gateway(g2, echo, key, world.admin)
    grant_in_gateway(g2, drop, key, world.admin)

    publish_tool(crash, world.admin, alias="general")
    grant_tool(crash, key, world.admin)

    # Cada dirección ve SOLO lo suyo y con sus propios alias.
    assert world.listed(p1, secret_key, era=era) == ["demo__uno"]
    assert world.listed(p2, secret_key, era=era) == ["demo__borrar", "demo__dos"]
    assert world.listed("/mcp", secret_key, era=era) == ["demo__general"]

    # Ejecutar en g1 y g2 usa la credencial del servidor, nunca la del cliente.
    r1 = world.call(p1, secret_key, "demo__uno", {"text": "hola"}, era=era)
    r2 = world.call(p2, secret_key, "demo__dos", {"text": "mundo"}, era=era)
    assert (r1.is_error, r1.content[0].text) == (False, "eco: hola")
    assert (r2.is_error, r2.content[0].text) == (False, "eco: mundo")
    assert world.fake.authorization == {f"Bearer {TOKEN}"}

    # Las reglas de aprobación siguen aplicándose en los gateways dedicados.
    blocked = world.call(p2, secret_key, "demo__borrar", {}, era=era)
    assert blocked.content[0].text.startswith("approval_required")

    # Ningún gateway puede invocar herramientas ni alias de otro ni de /mcp.
    unknown = pytest.RaisesExc(MCPError, match="Unknown tool")
    for path, forbidden in (
        (p1, "demo__dos"),
        (p1, "demo__general"),
        (p1, "demo__echo"),
        (p2, "demo__uno"),
        (p2, "demo__general"),
        ("/mcp", "demo__uno"),
        ("/mcp", "demo__dos"),
    ):
        with pytest.RaisesGroup(unknown, flatten_subgroups=True):
            world.call(path, secret_key, forbidden, {"text": "x"}, era=era)

    assert world.fake.calls == [("echo", {"text": "hola"}), ("echo", {"text": "mundo"})]


def test_cross_organization_cross_project_and_unknown_gateways_return_same_401(
    world: GatewayWorld,
) -> None:
    proj_a = create_project(world.organization, "Proyecto A", SERVER)
    proj_b = create_project(world.organization, "Proyecto B", SERVER)
    _, key_a = create_key(proj_a, "a", 1, world.admin)
    _, key_b = create_key(proj_b, "b", 1, world.admin)

    other_org = create_organization("Otra", SERVER)
    _, foreign_key = key_of(other_org, world.admin)

    gw_a = create_gateway(world.organization, "solo-a", world.admin, project=proj_a)
    gw_org = create_gateway(world.organization, "toda-org", world.admin)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    def ask(path: str, token: str) -> tuple[int, str]:
        response = httpx2.post(
            f"{world.base_url}{path}",
            json=body,
            headers={
                "Authorization": f"Bearer {token}",
                "MCP-Protocol-Version": LATEST_PROTOCOL_VERSION,
            },
        )
        return response.status_code, response.text

    # Misma respuesta 401 para gateway ajeno de otra org, otro proyecto, inexistente o mal formado.
    answers = [
        ask(gateway_path(gw_a), foreign_key),
        ask(gateway_path(gw_org), foreign_key),
        ask(gateway_path(gw_a), key_b.reveal()),
        ask(f"/g/{uuid4()}/mcp", key_a.reveal()),
        ask("/g/no-es-un-uuid/mcp", key_a.reveal()),
        ask(f"/g/{gw_a.id.hex}/mcp", key_a.reveal()),
    ]
    assert all(status == 401 for status, _ in answers)
    assert len(set(answers)) == 1

    # Retirar un gateway surte efecto en la petición siguiente.
    assert world.listed(gateway_path(gw_a), key_a.reveal()) == []
    remove_gateway(gw_a, world.admin)
    assert ask(gateway_path(gw_a), key_a.reveal()) == answers[0]


def test_gateway_route_enforces_origin_and_database_outage_returns_503(
    world: GatewayWorld, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    proj = create_project(world.organization, "P", SERVER)
    _, key = create_key(proj, "k", 1, world.admin)
    gw = create_gateway(world.organization, "g", world.admin, project=proj)
    url = f"{world.base_url}{gateway_path(gw)}"

    # Origin no admitido se rechaza igual que en /mcp (A-15).
    bad_origin = httpx2.post(
        url,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={
            "Authorization": f"Bearer {key.reveal()}",
            "Origin": "https://malo.example",
            "MCP-Protocol-Version": LATEST_PROTOCOL_VERSION,
        },
    )
    assert bad_origin.status_code == 403

    # Si cae la base, 503 sin filtrar datos internos.
    def down(key_id: object, gateway_id: object) -> None:
        raise OperationalError("usuario=ana servidor=10.0.0.5")

    monkeypatch.setattr(asgi, "granted_in_gateway", down)
    outage = httpx2.post(url, json={}, headers={"Authorization": f"Bearer {key.reveal()}"})
    assert outage.status_code == 503
    assert "10.0.0.5" not in outage.text + caplog.text

"""T1-04: ninguna consulta ni ruta olvida de qué organización es un dato (A-02)."""

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any
from uuid import uuid4

import pytest
from architecture import packages
from django.apps import apps
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.contrib.sessions.models import Session
from django.db import IntegrityError, connection, models, transaction
from django.db.models import ProtectedError
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404
from django.test.utils import CaptureQueriesContext
from django.urls import URLPattern, URLResolver, get_resolver, include, path
from pytest_django import Settings as DjangoSettings
from starlette.routing import Mount, Route
from vault_sample.models import Sample

from access.models import AttemptCounter, User
from audit.models import Event
from audit.services import SERVER, Actor
from config import asgi
from installation.models import Installation
from tenancy.models import Organization, OrganizationOwned, Project
from tenancy.scope import UnscopedQuery
from tenancy.services import InvalidName, NameTaken, create_organization, create_project

ROOT = Path(__file__).parent.parent
pytestmark = pytest.mark.django_db

# Tablas que no son de un solo cliente. Añadir una exige decir aquí por qué.
PLATFORM: dict[type[models.Model], str] = {
    Organization: "es el cliente",
    Installation: "de la instancia",
    Session: "de una persona",
    User: "quien administra la instancia no es de ninguna; los demás, de la que dice su cuenta",
    AttemptCounter: "cuenta antes de saber quién es",
    **dict.fromkeys((Group, Permission, ContentType), "vienen con Django y no se usan"),
    Event: "de la instancia o de una organización; quien la enseñe la acota (api y consola)",
    Sample: "solo existe en las pruebas de vault",
}
# Código que se salta el gestor. Cada archivo, con su motivo.
ACROSS = {
    "tenancy/scope.py": "define la regla",
    "access/api_keys.py": "la clave dice de qué organización es; antes no se sabe",
    "manifest/services.py": "quien instala dice qué proyecto es; antes no hay organización",
    "registry/capabilities.py": (
        "lee recursos, plantillas y prompts concedidos a una clave ya comprobada"
    ),
    "registry/gateways.py": "lo mismo: lee lo concedido a una clave ya comprobada en su gateway",
    "registry/oauth.py": (
        "el token OAuth verificado busca sus concesiones; antes no se sabe de qué organización es"
    ),
    "registry/publishing.py": "lo mismo: lee lo concedido a una clave ya comprobada",
    "vault/services.py": "rotar la clave maestra o comprobar una copia revisa lo de todas",
    "config/asgi.py": "pregunta si la base responde",
    "connectors/database.py": "abre un cursor en la base externa del conector, no en la de KronMCP",
    "registry/webhooks.py": (
        "busca el webhook entrante por su UUID antes de conocer su organización"
    ),
}
# Rutas que no enseñan datos de una organización, y por qué. Una con datos se pide desde otra
# organización y debe dar 404: esa prueba entra en el mismo cambio que la ruta.
ROUTES = {
    "/static/console/<str:asset>": (
        "activos estáticos fijados de KronDesignSystem y la consola; sin datos de clientes"
    ),
    "/": "solo las organizaciones de quien ha entrado; probado en test_console.py",
    "/login/": "antes de saber quién es",
    "/logout/": "cierra la sesión propia",
    "/setup/": "antes de que haya organizaciones",
    "/org/<uuid:org_id>/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/servers/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/servers/<uuid:server_id>/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/tools/<uuid:tool_id>/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/playground/": "cruce con 404 probado en test_playground.py",
    "/org/<uuid:org_id>/gateways/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/gateways/<uuid:gateway_id>/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/keys/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/members/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/network/": "cruce con 404 probado en test_console.py",
    "/org/<uuid:org_id>/audit/": "cruce con 404 probado en test_console.py",
    "/livez": "solo dice que el proceso responde",
    "/readyz": "solo dice si la base responde",
    "/metrics": (
        "métricas agregadas de Prometheus sin secretos ni organizaciones; apagado por defecto"
    ),
    "/.well-known/oauth-protected-resource": (
        "metadatos RFC 9728 de recurso protegido sin datos de clientes; 404 si OAuth está apagado"
    ),
    "/.well-known/oauth-protected-resource/mcp": (
        "metadatos RFC 9728 para /mcp sin datos de clientes; 404 si OAuth está apagado"
    ),
    "/.well-known/oauth-protected-resource/g/{gateway}/mcp": (
        "metadatos RFC 9728 para gateways sin consultar la base ni delatar existencia; "
        "404 si OAuth está apagado"
    ),
    "/mcp": "entra una clave y ve solo lo concedido a ella; el cruce, en test_publishing.py",
    "/g/{gateway}/mcp": (
        "entra una clave y ve solo lo concedido a ella en ese gateway; el cruce, en "
        "test_gateways.py"
    ),
    "/api/v1/schema/": "contrato OpenAPI 3.1 de la API de administración; sin datos de clientes",
    "/api/v1/presets/": "plantillas de servidores MCP oficiales; sin datos de organizaciones",
    "/api/v1/organizations/": "lista solo las organizaciones del usuario; el cruce, en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/projects/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/servers/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/credential/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/oauth-credentials/": (
        "cruce con 404 probado en test_upstream_oauth.py"
    ),
    (
        "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/"
        "oauth-credentials/<uuid:cred_id>/"
    ): "cruce con 404 probado en test_upstream_oauth.py",
    (
        "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/"
        "oauth-credentials/<uuid:cred_id>/refresh/"
    ): "cruce con 404 probado en test_upstream_oauth.py",
    "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/tools/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/servers/<uuid:server_id>/capabilities/": (
        "cruce con 404 probado en test_capabilities.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/capabilities/<uuid:cap_id>/accept/": (
        "cruce con 404 probado en test_capabilities.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/capabilities/<uuid:cap_id>/publish/": (
        "cruce con 404 probado en test_capabilities.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/capabilities/<uuid:cap_id>/grants/": (
        "cruce con 404 probado en test_capabilities.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/capabilities/<uuid:cap_id>/grants/<uuid:key_id>/": (
        "cruce con 404 probado en test_capabilities.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/accept/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/publish/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/test/": (
        "cruce con 404 probado en test_tool_test.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/simulate/": (
        "cruce con 404 probado en test_playground.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/playground/history/": (
        "cruce con 404 probado en test_playground.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/grants/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/grants/<uuid:key_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/oauth-grants/": (
        "cruce con 404 probado en test_oauth.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/tools/<uuid:tool_id>/oauth-grants/<uuid:grant_id>/": (
        "cruce con 404 probado en test_oauth.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/gateways/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/gateways/<uuid:gateway_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/gateways/<uuid:gateway_id>/tools/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/gateways/<uuid:gateway_id>/tools/<uuid:tool_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/gateways/<uuid:gateway_id>/tools/<uuid:tool_id>/grants/": (
        "cruce con 404 probado en test_api.py"
    ),
    (
        "/api/v1/organizations/<uuid:org_id>/gateways/<uuid:gateway_id>"
        "/tools/<uuid:tool_id>/grants/<uuid:key_id>/"
    ): "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/api-keys/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/api-keys/<uuid:key_id>/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/members/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/members/<uuid:user_id>/role/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/members/<uuid:user_id>/permissions/": (
        "cruce con 404 probado en test_api.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/audit/": "cruce con 404 probado en test_api.py",
    "/api/v1/organizations/<uuid:org_id>/network/": (
        "cruce con 404 probado en test_network_policy.py"
    ),
    "/org/<uuid:org_id>/catalog/": "cruce con 404 probado en test_catalog.py",
    "/api/v1/organizations/<uuid:org_id>/catalog/": "cruce con 404 probado en test_catalog.py",
    "/api/v1/organizations/<uuid:org_id>/catalog/import/": (
        "cruce con 404 probado en test_catalog.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/catalog/<uuid:entry_id>/": (
        "cruce con 404 probado en test_catalog.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/catalog/<uuid:entry_id>/versions/": (
        "cruce con 404 probado en test_catalog.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/catalog/<uuid:entry_id>/status/": (
        "cruce con 404 probado en test_catalog.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/catalog/<uuid:entry_id>/adopt/": (
        "cruce con 404 probado en test_catalog.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/webhooks/": "cruce con 404 probado en test_webhooks.py",
    "/api/v1/organizations/<uuid:org_id>/webhooks/<uuid:webhook_id>/": (
        "cruce con 404 probado en test_webhooks.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/webhooks/<uuid:webhook_id>/rotate-secret/": (
        "cruce con 404 probado en test_webhooks.py"
    ),
    "/api/v1/organizations/<uuid:org_id>/webhooks/<uuid:webhook_id>/deliver/": (
        "cruce con 404 probado en test_webhooks.py"
    ),
    "/api/v1/webhooks/incoming/<uuid:webhook_id>/": (
        "receptor público autenticado por firma HMAC-SHA256, fecha y antirepetición; "
        "404 si no existe o está apagado; probado en test_webhooks.py"
    ),
}


@pytest.fixture
def mine() -> Organization:
    return create_organization("Mía", SERVER)


@pytest.fixture
def other() -> Organization:
    return create_organization("Otra", SERVER)


# --- Consultas


def test_every_table_belongs_to_an_organization() -> None:
    owned = [model for model in apps.get_models() if model not in PLATFORM]

    assert Project in owned
    for model in owned:
        assert issubclass(model, OrganizationOwned), f"{model.__name__}: ¿de qué organización es?"
        field = model._meta.get_field("organization")
        assert (field.null, field.related_model) == (False, Organization)
        with pytest.raises(UnscopedQuery):
            model._default_manager.all()


UNSCOPED: dict[str, Callable[[], object]] = {
    "all": lambda: Project.objects.all(),
    "filter": lambda: Project.objects.filter(name="x"),
    "get": lambda: Project.objects.get(name="x"),
    "exists": lambda: Project.objects.exists(),
    "update": lambda: Project.objects.update(name="x"),
    "get_or_create": lambda: Project.objects.get_or_create(name="x"),
    "bulk_create": lambda: Project.objects.bulk_create([]),
    "raw": lambda: Project.objects.raw("SELECT 1"),
    "values": lambda: Project.objects.values("id"),
    "ninguna": lambda: Project.objects.in_organization(None),  # type: ignore[arg-type]
    "otra cosa": lambda: Project.objects.in_organization(Project()),
    "sin guardar": lambda: Project.objects.in_organization(Organization()),
    "inversa": lambda: getattr(create_organization("x", SERVER), "projects").all(),  # noqa: B009
}


@pytest.mark.parametrize("query", UNSCOPED.values(), ids=UNSCOPED)
def test_a_query_without_scope_fails(query: Callable[[], object]) -> None:
    with pytest.raises(UnscopedQuery):
        query()


def test_what_belongs_to_another_looks_like_what_does_not_exist(
    mine: Organization, other: Organization
) -> None:
    theirs = create_project(other, "Suyo", SERVER)
    projects = Project.objects.in_organization

    assert list(projects(other)) == [theirs]
    assert not projects(mine).exists()
    assert projects(mine).filter(pk=theirs.pk).update(name="x") == 0
    assert projects(mine).filter(pk=theirs.pk).delete()[0] == 0
    # El mismo 404, sin una palabra distinta.
    answers = []
    for identifier in (theirs.pk, uuid4()):
        with pytest.raises(Http404) as error:
            get_object_or_404(projects(mine), pk=identifier)
        answers.append(str(error.value))
    assert answers[0] == answers[1]


def test_the_scope_reaches_the_database(mine: Organization) -> None:
    with CaptureQueriesContext(connection) as queries:
        list(Project.objects.in_organization(mine))

    assert "organization_id" in queries[0]["sql"].partition("WHERE")[2]


def test_skipping_the_scope_is_listed() -> None:
    skips = re.compile(r"across_organizations|_base_manager|\.cursor\(|\.raw\(")
    found = {
        file.relative_to(ROOT).as_posix()
        for module in packages(ROOT)
        for file in (ROOT / module).rglob("*.py")
        if skips.search(file.read_text("utf-8"))
    }

    # ``audit`` nombra su gestor base para protegerlo, no para saltárselo.
    assert found - {"audit/models.py", *(f for f in found if "/migrations/" in f)} == set(ACROSS)


# --- Rutas


def django_routes(patterns: list[Any], prefix: str = "/") -> Iterator[str]:
    for pattern in patterns:
        here = prefix + str(pattern.pattern)
        if isinstance(pattern, URLResolver):
            yield from django_routes(pattern.url_patterns, here)
        else:
            assert isinstance(pattern, URLPattern)
            yield here


def routes(settings: DjangoSettings) -> set[str]:
    """Todas las direcciones que atiende KronMCP, en los dos planos."""
    found: set[str] = set()
    for route in asgi.create(settings.KRONMCP).routes:
        if isinstance(route, Mount):
            assert route.path == ""
            found.update(django_routes(get_resolver().url_patterns))
        else:
            assert isinstance(route, Route)
            found.add(route.path)
    return found


def test_no_route_enters_without_deciding_whose_data_it_shows(settings: DjangoSettings) -> None:
    assert routes(settings) == set(ROUTES)


def test_a_new_route_is_detected(settings: DjangoSettings) -> None:
    def view(request: Any) -> HttpResponse:
        return HttpResponse()

    sample: Any = ModuleType("sample")
    inside = [path("<uuid:project>/", view)]
    sample.urlpatterns = [path("projects/", include(inside)), path("nueva/", view)]
    settings.ROOT_URLCONF = sample

    assert routes(settings) - set(ROUTES) == {"/projects/<uuid:project>/", "/nueva/"}


# --- Altas


def test_creating_records_who_and_where() -> None:
    person = uuid4()
    organization = create_organization("  Una  ", Actor.user(person))
    project = create_project(organization, "Ñandú y compañía", Actor.user(person))

    assert (organization.name, project.name) == ("Una", "Ñandú y compañía")
    events = Event.objects.order_by("id")
    assert [(e.action, e.target_id) for e in events] == [
        ("organization.created", str(organization.id)),
        ("project.created", str(project.id)),
    ]
    assert {(e.actor_id, e.organization_id) for e in events} == {(person, organization.id)}
    # Los nombres los escribe cualquiera: no van al registro.
    assert not any(e.details for e in events)


@pytest.mark.parametrize("name", ["", "   ", "a\nb", "a\u200bb", "\u202eabc", "a\0b", "a" * 101])
def test_a_misleading_name_is_rejected(mine: Organization, name: str) -> None:
    before = Event.objects.count()
    with pytest.raises(InvalidName):
        create_organization(name, SERVER)
    with pytest.raises(InvalidName):
        create_project(mine, name, SERVER)

    assert Organization.objects.count() == 1
    assert Event.objects.count() == before


def test_a_repeated_name_only_matters_inside(mine: Organization, other: Organization) -> None:
    create_project(mine, "Web", SERVER)
    before = Event.objects.count()

    with pytest.raises(NameTaken):
        create_project(mine, " Web", SERVER)
    assert Event.objects.count() == before
    # Ni otra organización con el mismo proyecto, ni otra con el mismo nombre: nada lo delata.
    create_project(other, "Web", SERVER)
    create_organization("Mía", SERVER)


def test_the_database_itself_enforces_the_rules(mine: Organization) -> None:
    with pytest.raises(IntegrityError), transaction.atomic():
        Project.objects.create(name="Sin dueño")
    create_project(mine, "Web", SERVER)
    with pytest.raises(IntegrityError), transaction.atomic():
        Project.objects.create(organization=mine, name="Web")
    with pytest.raises(ProtectedError):
        mine.delete()

"""Pruebas de T2-12: registro privado (versiones, procedencia, historial, retirada con aviso)
e importación opcional del registro oficial MCP siempre apagada (ADR-15).
"""

import json
from dataclasses import replace
from typing import Any

import pytest
from django.conf import LazySettings as DjangoSettings
from django.test import Client as DjangoClient
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from core.errors import BlockedAddress
from core.net import Guard
from core.secret import Secret
from registry.catalog import (
    CatalogError,
    CatalogImportDisabled,
    activate_catalog_entry,
    add_catalog_version,
    adopt_catalog_version,
    create_catalog_entry,
    deprecate_catalog_entry,
    import_official_catalog,
    retire_catalog_entry,
)
from registry.models import CatalogEntry, CatalogHistory, CatalogVersion, McpServer
from tenancy.services import create_organization
from tools.catalog import CatalogProvenance, CatalogStatus

PASS_ADMIN = "AdminCat#91827364!"
PASS_OTHER = "OtherCat#51627384!"


def _official_registry_app() -> Starlette:
    """Servidor HTTP real que imita la respuesta del registro oficial MCP v0.1."""

    async def servers(request: Request) -> JSONResponse:
        query = request.query_params.get("search", "").lower()
        items: list[dict[str, Any]] = [
            {
                "server": {
                    "name": "io.github.ejemplo/docs-mcp",
                    "title": "Docs MCP Oficial",
                    "description": "Consulta documentación interna por HTTP",
                    "version": "1.2.0",
                    "repository": {"url": "https://github.com/ejemplo/docs-mcp"},
                    "remotes": [
                        {
                            "type": "streamable-http",
                            "url": "https://mcp.ejemplo.test/docs/mcp",
                        }
                    ],
                }
            },
            {
                "server": {
                    "name": "io.github.ejemplo/solo-stdio",
                    "description": "Solo paquete STDIO local sin remoto HTTP",
                    "version": "0.1.0",
                    "packages": [{"registryType": "npm", "identifier": "@ejemplo/stdio"}],
                }
            },
            {
                "server": {
                    "name": "io.github.ejemplo/envenenado",
                    "description": "Texto con \u202eoculto malicioso",
                    "version": "1.0.0",
                    "remotes": [
                        {"type": "streamable-http", "url": "https://evil.ejemplo.test/mcp"}
                    ],
                }
            },
        ]
        if query:
            items = [it for it in items if query in it["server"]["name"].lower()]
        return JSONResponse({"servers": items})

    return Starlette(routes=[Route("/v0.1/servers", endpoint=servers)])


@pytest.mark.django_db
def test_private_catalog_versions_provenance_history_deprecation_and_retirement() -> None:
    org = create_organization("Org Catálogo", SERVER)
    entry = create_catalog_entry(
        org,
        "docs-interno",
        "Documentación interna",
        SERVER,
        provenance=CatalogProvenance.INTERNAL,
        source_url="https://git.ejemplo.test/equipo/docs-mcp",
        description="Servidor MCP mantenido por el equipo de plataforma",
    )
    assert entry.status == CatalogStatus.DISABLED.value
    assert entry.provenance == CatalogProvenance.INTERNAL.value

    # No se puede adoptar estando apagado o sin versión activa.
    with pytest.raises(CatalogError, match="apagada"):
        adopt_catalog_version(entry, "docs-srv", SERVER)

    v1 = add_catalog_version(
        entry,
        "1.0.0",
        "https://docs.ejemplo.test/v1/mcp",
        SERVER,
        provenance_note="commit abc1234",
        changelog="Versión inicial",
    )
    v2 = add_catalog_version(
        entry,
        "1.1.0",
        "https://docs.ejemplo.test/v2/mcp",
        SERVER,
        provenance_note="commit def5678",
        changelog="Nuevas consultas de solo lectura",
    )
    assert v1.digest != v2.digest
    assert v1.status == CatalogStatus.DISABLED.value

    # Versión duplicada o con caracteres invisibles -> rechazada.
    with pytest.raises(CatalogError, match="ya existe"):
        add_catalog_version(entry, "1.0.0", "https://docs.ejemplo.test/v1/mcp", SERVER)
    with pytest.raises(CatalogError, match="invisibles"):
        add_catalog_version(
            entry, "1.2.0", "https://docs.ejemplo.test/v3/mcp", SERVER, changelog="hola\u202emundo"
        )

    # Activar explícitamente 1.1.0 y adoptar -> crea servidor normal sin herramientas concedidas.
    active = activate_catalog_entry(entry, "1.1.0", SERVER)
    assert active.status == CatalogStatus.ACTIVE.value
    assert active.current_version_id == v2.id

    adopted = adopt_catalog_version(active, "docs-prod", SERVER)
    assert adopted.warning == ""
    assert adopted.server.url == "https://docs.ejemplo.test/v2/mcp"
    assert adopted.version.version == "1.1.0"

    # Obsolescencia sin aviso -> rechazada; con aviso -> visible al adoptar.
    with pytest.raises(CatalogError, match="aviso"):
        deprecate_catalog_entry(active, "   ", SERVER)
    deprecated = deprecate_catalog_entry(
        active,
        "Migra a docs-v2 antes de junio",
        SERVER,
        replacement_slug="docs-v2",
    )
    assert deprecated.status == CatalogStatus.DEPRECATED.value
    assert deprecated.deprecation_notice == "Migra a docs-v2 antes de junio"
    assert deprecated.replacement_slug == "docs-v2"

    adopted_warn = adopt_catalog_version(deprecated, "docs-legacy", SERVER)
    assert adopted_warn.warning == "Migra a docs-v2 antes de junio"

    # Retirada exige aviso; impide reactivar, añadir versiones y adoptar.
    with pytest.raises(CatalogError, match="motivo o aviso"):
        retire_catalog_entry(deprecated, "", SERVER)
    retired = retire_catalog_entry(deprecated, "Servicio cerrado definitivamente", SERVER)
    assert retired.status == CatalogStatus.RETIRED.value
    with pytest.raises(CatalogError, match="retirada"):
        adopt_catalog_version(retired, "docs-nuevo", SERVER)
    with pytest.raises(CatalogError, match="retirada"):
        add_catalog_version(retired, "2.0.0", "https://docs.ejemplo.test/v2/mcp", SERVER)
    with pytest.raises(CatalogError, match="reactivarse"):
        activate_catalog_entry(retired, "1.1.0", SERVER)

    # Historial completo ordenado con todas las transiciones.
    actions = list(
        CatalogHistory.objects.in_organization(org)
        .filter(entry=entry)
        .values_list("action", flat=True)
    )
    for expected in (
        "created",
        "version_added",
        "activated",
        "adopted",
        "deprecated",
        "retired",
    ):
        assert expected in actions

    audit_actions = set(
        Event.objects.filter(organization_id=org.id).values_list("action", flat=True)
    )
    assert {
        "catalog.entry_created",
        "catalog.version_added",
        "catalog.entry_activated",
        "catalog.entry_deprecated",
        "catalog.entry_retired",
        "catalog.server_adopted",
    } <= audit_actions


@pytest.mark.django_db(transaction=True)
def test_official_registry_import_is_disabled_by_default_and_enters_disabled_via_guard() -> None:
    org = create_organization("Org Oficial", SERVER)
    # 1. Apagado por defecto si no se configura KRONMCP_REGISTRY_URL.
    with pytest.raises(CatalogImportDisabled):
        import_official_catalog(org, None, SERVER, guard=Guard())

    with serve(_official_registry_app()) as reg_addr:
        reg_url = f"http://{reg_addr}/v0.1/servers"
        # 2. Toda salida pasa por core.net.Guard: sin autorizar el destino privado, SSRF lo bloquea.
        with pytest.raises(BlockedAddress):
            import_official_catalog(org, reg_url, SERVER, guard=Guard())

        # 3. Con destino autorizado: importa válidos SIEMPRE apagados, omite STDIO y envenenados.
        res = import_official_catalog(
            org,
            reg_url,
            SERVER,
            guard=Guard(private=frozenset({reg_addr})),
        )
        assert res.imported == 1
        assert len(res.skipped) == 2
        assert any("sin extremo HTTP" in s for s in res.skipped)
        assert any("invisibles" in s for s in res.skipped)

        entry = CatalogEntry.objects.in_organization(org).get(
            upstream_name="io.github.ejemplo/docs-mcp"
        )
        assert entry.status == CatalogStatus.DISABLED.value
        assert entry.provenance == CatalogProvenance.OFFICIAL_REGISTRY.value
        ver = CatalogVersion.objects.in_organization(org).get(entry=entry, version="1.2.0")
        assert ver.status == CatalogStatus.DISABLED.value
        assert ver.imported_from == reg_url
        # ADR-15: importar jamás crea un McpServer activo.
        assert not McpServer.objects.in_organization(org).exists()

        # Reimportar la misma versión es idempotente y mantiene el estado apagado.
        res2 = import_official_catalog(
            org,
            reg_url,
            SERVER,
            guard=Guard(private=frozenset({reg_addr})),
        )
        assert res2.imported == 0


@pytest.mark.django_db(transaction=True)
def test_catalog_api_v1_console_and_cross_org_404(settings: DjangoSettings) -> None:
    admin = create_admin(NewUser("admin-cat@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
    org_a = create_organization("Cat Org A", SERVER)
    org_b = create_organization("Cat Org B", SERVER)
    other_user = create_account(
        NewUser("other-cat@ejemplo.test", Secret(PASS_OTHER), "Otra"),
        org_b,
        admin,
        role=Role.OWNER,
    )

    c_admin = DjangoClient()
    assert c_admin.login(username=admin.email, password=PASS_ADMIN)
    c_other = DjangoClient()
    assert c_other.login(username=other_user.email, password=PASS_OTHER)

    # 1. Crear, versionar, activar, adoptar y retirar por API v1.
    r_create = c_admin.post(
        f"/api/v1/organizations/{org_a.id}/catalog/",
        data=json.dumps(
            {
                "slug": "crm-mcp",
                "name": "CRM <script>alert(1)</script>",
                "provenance": "internal",
                "source_url": "https://git.ejemplo.test/crm",
            }
        ),
        content_type="application/json",
    )
    assert r_create.status_code == 201
    entry_id = r_create.json()["id"]
    assert r_create.json()["status"] == "disabled"

    r_ver = c_admin.post(
        f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/versions/",
        data=json.dumps(
            {
                "version": "1.0.0",
                "url": "https://crm.ejemplo.test/mcp",
                "provenance_note": "release-1.0.0",
            }
        ),
        content_type="application/json",
    )
    assert r_ver.status_code == 201

    r_act = c_admin.post(
        f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/status/",
        data=json.dumps({"action": "activate", "version": "1.0.0"}),
        content_type="application/json",
    )
    assert r_act.status_code == 200
    assert r_act.json()["status"] == "active"

    r_adopt = c_admin.post(
        f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/adopt/",
        data=json.dumps({"server_slug": "crm"}),
        content_type="application/json",
    )
    assert r_adopt.status_code == 201
    assert r_adopt.json()["server_slug"] == "crm"

    r_detail = c_admin.get(f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/")
    assert r_detail.status_code == 200
    assert len(r_detail.json()["versions"]) == 1
    assert len(r_detail.json()["history"]) >= 4

    # Importación apagada por defecto -> 400.
    r_imp_off = c_admin.post(
        f"/api/v1/organizations/{org_a.id}/catalog/import/",
        data=json.dumps({}),
        content_type="application/json",
    )
    assert r_imp_off.status_code == 400

    # Importación activada con KRONMCP_REGISTRY_URL contra servidor real.
    with serve(_official_registry_app()) as reg_addr:
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({reg_addr}),
            registry_url=f"http://{reg_addr}/v0.1/servers",
        )
        r_imp_on = c_admin.post(
            f"/api/v1/organizations/{org_a.id}/catalog/import/",
            data=json.dumps({"query": "docs"}),
            content_type="application/json",
        )
        assert r_imp_on.status_code == 200
        assert r_imp_on.json()["imported"] == 1
        assert r_imp_on.json()["entries"][0]["status"] == "disabled"

    # Consola escapa HTML (A-19) y aplica CSP estricta.
    r_html = c_admin.get(f"/org/{org_a.id}/catalog/")
    assert r_html.status_code == 200
    body = r_html.content.decode("utf-8")
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert "script-src 'self'" in r_html.headers["Content-Security-Policy"]

    # A-02: cruce entre organizaciones devuelve 404 en TODAS las rutas nuevas (consola y API v1).
    assert c_other.get(f"/org/{org_a.id}/catalog/").status_code == 404
    for method, url in (
        ("get", f"/api/v1/organizations/{org_a.id}/catalog/"),
        ("post", f"/api/v1/organizations/{org_a.id}/catalog/import/"),
        ("get", f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/"),
        ("post", f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/versions/"),
        ("post", f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/status/"),
        ("post", f"/api/v1/organizations/{org_a.id}/catalog/{entry_id}/adopt/"),
        ("get", f"/api/v1/organizations/{org_b.id}/catalog/{entry_id}/"),
        ("post", f"/api/v1/organizations/{org_b.id}/catalog/{entry_id}/versions/"),
        ("post", f"/api/v1/organizations/{org_b.id}/catalog/{entry_id}/status/"),
        ("post", f"/api/v1/organizations/{org_b.id}/catalog/{entry_id}/adopt/"),
    ):
        resp = (
            c_other.get(url)
            if method == "get"
            else c_other.post(url, data="{}", content_type="application/json")
        )
        assert resp.status_code == 404, f"{method} {url} devolvió {resp.status_code}"

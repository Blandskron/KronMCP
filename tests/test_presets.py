"""Pruebas de T3-08: plantillas de servicios con servidor MCP oficial (GitHub, GitLab, Slack,
Notion, Atlassian, Linear, Stripe, Sentry).

Verifica:
- Todas las plantillas tienen dirección HTTPS oficial válida, permisos mínimos, clasificación
  sugerida sin caracteres invisibles y generan un ``kronmcp.toml`` válido sin conceder nada.
- La sugerencia de efectos nunca adivina «read» en herramientas desconocidas y marca operaciones
  financieras o destructivas con efectos que requieren aprobación.
- CLI (``kronmcp presets`` / ``presets show``), API v1 (``GET /api/v1/presets/``), consola
  (alta en estado apagado en el catálogo privado) y ensayo de extremo a extremo contra un servidor
  MCP simulado con herramientas estilo Stripe/GitHub sobre HTTP real.
"""

import json
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any

import anyio
import httpx2
import pytest
from django.conf import LazySettings as DjangoSettings
from django.test import Client as DjangoClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server as McpServerApp
from mcp.server import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from samples import serve
from starlette.applications import Starlette
from starlette.routing import Route

from access.api_keys import create_key
from access.services import NewUser, create_admin
from audit.services import SERVER
from config import asgi, cli
from config.discovery import discover_for
from core.net import address
from core.secret import Secret
from manifest.model import parse as load_manifest
from registry.models import CatalogEntry, CatalogVersion, ServerTool
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization, create_project
from tools.catalog import CatalogStatus
from tools.model import NEEDS_APPROVAL, SLUG, Effect, hidden
from tools.presets import get_preset, list_presets, render_manifest_template, suggest_effects
from tools.server import Credential

PASS_ADMIN = "AdminPreset#817263!"
FAKE_SERVICE_TOKEN = "demo-service-bearer-token"


def test_all_official_presets_have_valid_https_urls_scopes_and_manifest_templates() -> None:
    presets = list_presets()
    slugs = {p.slug for p in presets}
    assert {"github", "gitlab", "slack", "notion", "atlassian", "linear", "stripe", "sentry"} <= (
        slugs
    )

    for preset in presets:
        assert SLUG.fullmatch(preset.slug)
        assert not hidden(preset.name)
        assert not hidden(preset.notes)
        normalized = address(preset.url)
        assert normalized.startswith("https://")
        assert address(preset.docs_url).startswith("https://")
        assert preset.env_var.endswith("_TOKEN")
        assert preset.minimal_scopes, f"{preset.slug} debe declarar permisos mínimos"
        assert preset.suggestions, f"{preset.slug} debe incluir clasificación sugerida"

        # El kronmcp.toml generado se analiza sin errores, sin secretos literales y sin conceder.
        toml_text = render_manifest_template(preset, project="proyecto-demo")
        parsed = load_manifest(toml_text)
        assert parsed.project == "proyecto-demo"
        assert len(parsed.servers) == 1
        srv = parsed.servers[0]
        assert srv.slug == preset.slug
        assert srv.url == preset.url
        assert srv.tools == ()
        assert parsed.clients == ()

    # GitLab admite dirección HTTPS propia; HTTP sin cifrar se rechaza.
    gitlab = get_preset("gitlab")
    assert gitlab is not None
    custom_toml = render_manifest_template(
        gitlab, project="interno", url_override="https://gitlab.empresa.test/api/v4/mcp"
    )
    assert "https://gitlab.empresa.test/api/v4/mcp" in custom_toml
    with pytest.raises(ValueError, match="HTTPS"):
        render_manifest_template(gitlab, url_override="http://gitlab.empresa.test/api/v4/mcp")


def test_suggest_effects_never_guesses_unknown_and_flags_dangerous_operations() -> None:
    github = get_preset("github")
    stripe = get_preset("stripe")
    assert github is not None
    assert stripe is not None

    assert suggest_effects(github, "list_issues") == (Effect.READ,)
    assert suggest_effects(github, "create_issue") == (Effect.WRITE,)
    assert suggest_effects(github, "update_pull_request") == (Effect.MODIFY,)
    assert set(suggest_effects(github, "delete_branch")) & NEEDS_APPROVAL
    # Herramienta desconocida -> vacío (jamás supone solo lectura).
    assert suggest_effects(github, "custom_magic_action") == ()

    assert suggest_effects(stripe, "list_customers") == (Effect.READ,)
    refund_effects = set(suggest_effects(stripe, "create_refund"))
    assert Effect.FINANCIAL in refund_effects
    assert refund_effects & NEEDS_APPROVAL


def test_cli_presets_list_json_and_show(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["presets"]) == 0
    out = capsys.readouterr().out
    assert "github" in out
    assert "https://api.githubcopilot.com/mcp/" in out
    assert "atlassian" in out

    assert cli.main(["presets", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert any(
        item["slug"] == "notion" and item["url"] == "https://mcp.notion.com/mcp" for item in parsed
    )

    assert cli.main(["presets", "show", "stripe", "--project", "pagos"]) == 0
    toml_out = capsys.readouterr().out
    assert 'project = "pagos"' in toml_out
    assert 'mcp = "https://mcp.stripe.com"' in toml_out
    assert "STRIPE_MCP_TOKEN" in toml_out

    assert cli.main(["presets", "show", "inexistente"]) == 2
    assert "Plantilla desconocida" in capsys.readouterr().err


@pytest.mark.django_db
def test_presets_api_v1_and_console_adds_preset_disabled() -> None:
    admin = create_admin(NewUser("admin-preset@ejemplo.test", Secret(PASS_ADMIN), "Admin"))
    org = create_organization("Org Plantillas", SERVER)
    client = DjangoClient()
    assert client.login(username=admin.email, password=PASS_ADMIN)

    r_api = client.get("/api/v1/presets/")
    assert r_api.status_code == 200
    items = r_api.json()
    assert len(items) >= 8
    by_slug = {item["slug"]: item for item in items}
    assert by_slug["slack"]["url"] == "https://mcp.slack.com/mcp"
    assert "read_api" in by_slug["gitlab"]["minimal_scopes"]

    # En la consola se ven las plantillas y añadir una la guarda en el catálogo apagada (ADR-15).
    r_page = client.get(f"/org/{org.id}/catalog/")
    assert r_page.status_code == 200
    assert "https://api.githubcopilot.com/mcp/" in r_page.content.decode("utf-8")

    r_add = client.post(
        f"/org/{org.id}/catalog/",
        {"action": "add_preset", "preset_slug": "github"},
    )
    assert r_add.status_code == 200
    entry = CatalogEntry.objects.in_organization(org).get(slug="github")
    assert entry.status == CatalogStatus.DISABLED.value
    ver = CatalogVersion.objects.in_organization(org).get(entry=entry, version="official")
    assert ver.url == "https://api.githubcopilot.com/mcp/"
    assert ver.status == CatalogStatus.DISABLED.value


def _simulated_stripe_mcp() -> tuple[Starlette, dict[str, int]]:
    """Servidor MCP simulado estilo Stripe para probar la clasificación sugerida sobre HTTP real."""
    calls = {"list_customers": 0, "create_refund": 0}

    async def list_tools(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        return ListToolsResult(
            tools=[
                Tool(
                    name="list_customers",
                    description="Lista clientes",
                    input_schema={"type": "object", "properties": {}},
                ),
                Tool(
                    name="create_refund",
                    description="Crea una devolución de pago",
                    input_schema={
                        "type": "object",
                        "properties": {"charge_id": {"type": "string"}},
                        "required": ["charge_id"],
                    },
                ),
            ]
        )

    async def call_tool(
        ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        if params.name == "list_customers":
            calls["list_customers"] += 1
            return CallToolResult(content=[TextContent(type="text", text="cus_1,cus_2")])
        if params.name == "create_refund":
            calls["create_refund"] += 1
            return CallToolResult(content=[TextContent(type="text", text="re_ok")])
        return CallToolResult(content=[TextContent(type="text", text="unknown")], is_error=True)

    server: McpServerApp[Any] = McpServerApp(
        "stripe-sim", on_list_tools=list_tools, on_call_tool=call_tool
    )
    manager = StreamableHTTPSessionManager(server, stateless=True)
    stream = StreamableHTTPASGIApp(manager)

    @asynccontextmanager
    async def lifespan(app: Starlette) -> Any:
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", endpoint=stream)], lifespan=lifespan), calls


@pytest.mark.django_db(transaction=True)
def test_preset_suggested_classification_enforces_approval_on_simulated_http_mcp(
    settings: DjangoSettings,
) -> None:
    """Prueba extremo a extremo con servidor MCP simulado: lectura pasa, devolución se bloquea."""
    stripe = get_preset("stripe")
    assert stripe is not None
    up_app, calls = _simulated_stripe_mcp()
    with serve(up_app) as up_addr:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({up_addr}))
        org = create_organization("Org Stripe Sim", SERVER)
        project = create_project(org, "Pagos", SERVER)
        server = create_server(
            org,
            stripe.slug,
            f"http://{up_addr}/mcp",
            Credential.bearer(Secret(FAKE_SERVICE_TOKEN)),
            SERVER,
        )
        check_server(server, SERVER, discover_for(org))
        key, secret = create_key(project, "Agente Pagos", 10, SERVER)
        names: dict[str, str] = {}
        for tool in ServerTool.objects.in_organization(org).filter(server=server):
            suggested = suggest_effects(stripe, tool.name)
            assert suggested
            accept_tool(tool, tool.fingerprint, suggested, SERVER)
            names[tool.name] = publish_tool(tool, SERVER)
            grant_tool(tool, key, SERVER)

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_client() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {secret.reveal()}"}) as h,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=h)) as c,
                ):
                    r_list = await c.call_tool(names["list_customers"], {})
                    assert not r_list.is_error
                    assert r_list.content[0].text == "cus_1,cus_2"  # type: ignore[union-attr]

                    r_ref = await c.call_tool(names["create_refund"], {"charge_id": "ch_1"})
                    assert r_ref.is_error
                    assert "approval_required" in r_ref.content[0].text  # type: ignore[union-attr]

            anyio.run(run_client)
        assert calls["list_customers"] == 1
        assert calls["create_refund"] == 0

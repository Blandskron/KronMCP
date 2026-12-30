"""T3-03: APIs REST escritas a mano sin OpenAPI y consultas GraphQL fijadas al publicar."""

from __future__ import annotations

import json
import textwrap
from dataclasses import replace
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from django.conf import LazySettings as DjangoSettings
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from access.api_keys import create_key
from audit.services import SERVER
from config import asgi
from config.cli import main as cli_main
from config.discovery import ask as ask_server
from config.discovery import discover_for
from connectors.api import Api
from connectors.custom import PROTOCOL_GRAPHQL, PROTOCOL_REST, read_graphql, read_rest
from core.errors import UnsafeDefinition, UpstreamRejected, UpstreamUncertain
from core.net import Guard
from core.secret import Secret
from manifest.model import InvalidManifest, parse, read_server
from manifest.services import apply as apply_manifest
from registry.models import ServerTool, State
from registry.publishing import publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization, create_project
from tools.model import Definition, Effect
from tools.operation import GraphQLOperation
from tools.server import Credential, Document, Server

REST_SPEC_TOML = """\
name = "API de Pedidos"
version = "1.0"

[operations.get_order]
method = "GET"
path = "/v1/orders/{order_id}"
title = "Consultar pedido"
description = "Devuelve el estado de un pedido por su identificador."

[operations.get_order.path_params.order_id]
type = "string"
pattern = "^[A-Za-z0-9-]+$"

[operations.get_order.query.include_items]
type = "boolean"
required = false

[operations.get_order.query.tags]
type = "array"
[operations.get_order.query.tags.items]
type = "string"

[operations.export_orders]
method = "GET"
path = "/v1/orders/export"
description = "Ruta fija hermana para probar la protección contra solapamientos."

[operations.add_note]
method = "POST"
path = "/v1/orders/{order_id}/notes"
description = "Añade una nota a un pedido."

[operations.add_note.path_params.order_id]
type = "string"

[operations.add_note.body]
type = "object"
required = ["text"]
additionalProperties = false
[operations.add_note.body.properties.text]
type = "string"
maxLength = 200
"""

GRAPHQL_SPEC_TOML = """\
name = "Catálogo GraphQL"
version = "2.0"
path = "/graphql"

[operations.product_by_id]
title = "Consultar producto"
description = "Obtiene nombre y precio de un producto mediante una consulta fija."
operation_name = "ProductById"
query = '''
fragment ProductFields on Product {
  id
  name
  price
}
query ProductById($id: ID!, $currency: String = "EUR") {
  product(id: $id, currency: $currency) {
    ...ProductFields
  }
}
'''

[operations.product_by_id.variables.id]
type = "string"

[operations.product_by_id.variables.currency]
type = "string"
enum = ["EUR", "USD"]

[operations.update_stock]
title = "Actualizar stock"
description = "Modifica el stock de un producto con una mutación fijada."
operation_name = "UpdateStock"
query = '''
mutation UpdateStock($id: ID!, $delta: Int!) {
  updateStock(id: $id, delta: $delta) {
    id
    stock
  }
}
'''

[operations.update_stock.variables.id]
type = "string"
required = true

[operations.update_stock.variables.delta]
type = "integer"
required = true
"""


# --- REST escrito a mano (sin OpenAPI)


def test_read_rest_parses_toml_and_json_with_overlap_protection() -> None:
    found_toml = read_rest(REST_SPEC_TOML)
    assert found_toml.protocol == PROTOCOL_REST
    assert found_toml.name == "API de Pedidos"
    assert found_toml.version == "1.0"
    assert not found_toml.rejected
    by_name = {tool.name: tool for tool in found_toml.tools}
    assert set(by_name) == {"get_order", "export_orders", "add_note"}

    get_order = by_name["get_order"]
    assert get_order.operation is not None
    assert str(get_order.operation) == "GET /v1/orders/{order_id}"
    assert get_order.operation.avoid == ("/v1/orders/export",)
    assert get_order.input.document["additionalProperties"] is False

    # También funciona en JSON.
    json_spec = json.dumps(
        {
            "name": "API JSON",
            "operations": {
                "ping": {
                    "method": "get",
                    "path": "/v1/ping",
                    "description": "Comprueba disponibilidad.",
                }
            },
        }
    )
    found_json = read_rest(json_spec)
    assert found_json.protocol == PROTOCOL_REST
    assert [t.name for t in found_json.tools] == ["ping"]
    assert found_json.tools[0].operation is not None
    assert found_json.tools[0].operation.method == "GET"


def test_read_rest_rejects_headers_get_body_mismatched_holes_and_hidden_chars() -> None:
    spec = json.dumps(
        {
            "operations": {
                "with_headers": {
                    "method": "GET",
                    "path": "/v1/items",
                    "headers": {"X-Secret": {"type": "string"}},
                },
                "get_with_body": {
                    "method": "GET",
                    "path": "/v1/items",
                    "body": {"type": "object"},
                },
                "missing_hole_schema": {
                    "method": "GET",
                    "path": "/v1/items/{item_id}",
                },
                "optional_path_param": {
                    "method": "GET",
                    "path": "/v1/items/{item_id}",
                    "path_params": {"item_id": {"type": "string", "required": False}},
                },
                "hidden_desc": {
                    "method": "GET",
                    "path": "/v1/safe",
                    "description": "normal\u202eoculto",
                },
                "object_query": {
                    "method": "GET",
                    "path": "/v1/search",
                    "query": {"filter": {"type": "object"}},
                },
            }
        }
    )
    found = read_rest(spec)
    assert not found.tools
    reasons = {r.name: r.reason for r in found.rejected}
    assert "credential" in reasons["with_headers"]
    assert "GET" in reasons["get_with_body"]
    assert "path_params" in reasons["missing_hole_schema"]
    assert "obligatorios" in reasons["optional_path_param"]
    assert "invisibles" in reasons["hidden_desc"]
    assert "string" in reasons["object_query"]


def test_read_rest_rejects_invalid_top_level_and_empty_operations() -> None:
    with pytest.raises(UpstreamRejected):
        read_rest("not valid = [")
    with pytest.raises(UpstreamRejected):
        read_rest(json.dumps({"unknown": 1, "operations": {}}))
    with pytest.raises(UpstreamRejected):
        read_rest(json.dumps({"operations": {}}))


# --- GraphQL fijado al publicar


def test_graphql_operation_validation_and_roundtrip() -> None:
    found = read_graphql(GRAPHQL_SPEC_TOML)
    assert found.protocol == PROTOCOL_GRAPHQL
    assert found.name == "Catálogo GraphQL"
    assert not found.rejected
    by_name = {tool.name: tool for tool in found.tools}
    assert set(by_name) == {"product_by_id", "update_stock"}

    prod = by_name["product_by_id"]
    assert prod.operation is not None
    assert prod.operation.graphql is not None
    assert str(prod.operation) == "GRAPHQL /graphql (ProductById)"
    assert prod.operation.graphql.kind == "query"
    # $id: ID! se vuelve obligatoria automáticamente; $currency tiene valor por defecto.
    assert prod.input.document["required"] == ["id"]
    assert prod.input.document["additionalProperties"] is False

    # Round-trip completo en Definition.text -> Definition.load preserva la consulta y huella.
    loaded = Definition.load(prod.text)
    assert loaded == prod
    assert loaded.fingerprint == prod.fingerprint

    # Cambiar un solo campo de la consulta cambia la huella (obliga a re-aprobar).
    altered_spec = GRAPHQL_SPEC_TOML.replace("price", "price\n  secretCost")
    altered = {t.name: t for t in read_graphql(altered_spec).tools}["product_by_id"]
    assert altered.fingerprint != prod.fingerprint


@pytest.mark.parametrize(
    ("query", "op_name", "variables", "reason_part"),
    [
        ("subscription OnOrder { orderAdded { id } }", "OnOrder", (), "suscripciones"),
        ("type Query { hello: String }", None, (), "query, mutation"),
        ("query Broken($id: ID!) { item(id: $id) {", "Broken", ("id",), "cerrar"),
        ('query Unclosed { item(tag: "abc) { id } }', "Unclosed", (), "cadena"),
        ("query A { a } query B { b }", None, (), "operation_name"),
        ("query A { a }", "Other", (), "operation_name"),
        ("query Ref { item(id: $ghost) { id } }", "Ref", (), "declara"),
        ("query Extra($id: ID!) { item(id: $id) { id } }", "Extra", ("id", "other"), "existen"),
        ("query Need($id: ID!) { item(id: $id) { id } }", "Need", (), "obligatorias"),
        ("query Bad { item }\u200b", "Bad", (), "invisibles"),
    ],
)
def test_graphql_operation_rejects_unsafe_documents(
    query: str, op_name: str | None, variables: tuple[str, ...], reason_part: str
) -> None:
    with pytest.raises(UnsafeDefinition) as exc:
        GraphQLOperation(query=query, operation_name=op_name, variables=variables)
    assert reason_part.lower() in str(exc.value).lower()


def test_graphql_rejects_marking_non_null_variable_optional() -> None:
    spec = json.dumps(
        {
            "operations": {
                "bad_opt": {
                    "query": "query Get($id: ID!) { item(id: $id) { id } }",
                    "variables": {"id": {"type": "string", "required": False}},
                }
            }
        }
    )
    found = read_graphql(spec)
    assert not found.tools
    assert len(found.rejected) == 1
    assert "obligatoria" in found.rejected[0].reason


def test_graphql_payload_never_lets_client_inject_or_replace_query() -> None:
    gql = GraphQLOperation(
        query="query Search($query: String!) { search(q: $query) { id } }",
        operation_name="Search",
        variables=("query",),
    )
    # Aunque una variable se llame «query» y contenga sintaxis GraphQL hostil, va en variables.
    evil = 'foo") { id } mutation { deleteAll } #'
    payload = gql.payload({"query": evil, "operationName": "Evil", "extra": 123})
    assert payload["query"] == gql.query
    assert payload["operationName"] == "Search"
    assert payload["variables"] == {"query": evil}
    assert "extra" not in payload["variables"]


def test_tampered_stored_graphql_definition_fails_on_load() -> None:
    found = read_graphql(GRAPHQL_SPEC_TOML)
    prod = next(t for t in found.tools if t.name == "product_by_id")
    raw = json.loads(prod.text)
    # Simula alteración en la base de datos cambiando la consulta a una suscripción.
    raw[-1][-1][0] = "subscription Evil($id: ID!) { secret(id: $id) }"
    with pytest.raises(UnsafeDefinition):
        Definition.load(json.dumps(raw))


# --- Manifiesto kronmcp.toml y CLI init


def test_manifest_accepts_rest_and_graphql_and_rejects_remote_urls(tmp_path: Path) -> None:
    (tmp_path / "orders.toml").write_text(REST_SPEC_TOML, encoding="utf-8")
    (tmp_path / "catalog.toml").write_text(GRAPHQL_SPEC_TOML, encoding="utf-8")

    valid = textwrap.dedent(
        """\
        version = 1
        project = "tienda"

        [servers.pedidos]
        api = "https://api.ejemplo.com"
        rest = "orders.toml"

        [servers.catalogo]
        api = "https://api.ejemplo.com"
        graphql = "catalog.toml"
        """
    )
    manifest = parse(valid)
    servers = {s.slug: read_server(s, tmp_path, {}) for s in manifest.servers}
    assert servers["pedidos"].openapi == Document(text=REST_SPEC_TOML, format="rest")
    assert servers["catalogo"].openapi == Document(text=GRAPHQL_SPEC_TOML, format="graphql")

    # Rechaza URLs remotas para rest/graphql y combinaciones inválidas.
    for bad, snippet in (
        (
            'version = 1\nproject = "a"\n[servers.x]\napi = "https://a"\nrest = "https://a/r.toml"',
            "archivo local",
        ),
        (
            'version = 1\nproject = "a"\n[servers.x]\napi = "https://a"\n'
            'graphql = "https://a/g.toml"',
            "archivo local",
        ),
        (
            'version = 1\nproject = "a"\n[servers.x]\napi = "https://a"\n'
            'rest = "r.toml"\ngraphql = "g.toml"',
            "van juntos",
        ),
        (
            'version = 1\nproject = "a"\n[servers.x]\nmcp = "https://a/mcp"\ngraphql = "g.toml"',
            "van juntos",
        ),
    ):
        with pytest.raises(InvalidManifest) as err:
            parse(bad)
        assert any(snippet in p for p in err.value.problems)


def test_cli_init_generates_manifest_for_rest_and_graphql(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "orders.toml").write_text(REST_SPEC_TOML, encoding="utf-8")
    (tmp_path / "catalog.toml").write_text(GRAPHQL_SPEC_TOML, encoding="utf-8")

    rc_rest = cli_main(
        ["init", "tienda", "--api", "https://api.ejemplo.com", "--rest", "orders.toml"]
    )
    assert rc_rest == 0
    out_rest = capsys.readouterr().out
    assert 'rest = "orders.toml"' in out_rest
    assert "## GET /v1/orders/{order_id}" in out_rest
    assert "#[servers.tienda.tools.get_order]" in out_rest

    rc_gql = cli_main(
        ["init", "tienda", "--api", "https://api.ejemplo.com", "--graphql", "catalog.toml"]
    )
    assert rc_gql == 0
    out_gql = capsys.readouterr().out
    assert 'graphql = "catalog.toml"' in out_gql
    assert "## GRAPHQL /graphql (ProductById)" in out_gql
    assert "#[servers.tienda.tools.product_by_id]" in out_gql

    rc_bad = cli_main(["init", "tienda", "--mcp", "https://a/mcp", "--graphql", "catalog.toml"])
    assert rc_bad == 1
    assert "--graphql va con --api" in capsys.readouterr().err


# --- End-to-end por HTTP real y cliente MCP


def _mock_rest_and_graphql_app() -> tuple[Starlette, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []

    async def get_order(request: Request) -> JSONResponse:
        calls.append(
            {
                "kind": "rest",
                "method": "GET",
                "path": request.url.path,
                "query": str(request.url.query),
                "auth": request.headers.get("authorization", ""),
            }
        )
        return JSONResponse(
            {
                "order_id": request.path_params["order_id"],
                "include_items": request.query_params.get("include_items"),
                "tags": request.query_params.getlist("tags"),
            }
        )

    async def export_orders(request: Request) -> JSONResponse:
        calls.append({"kind": "rest", "method": "GET", "path": request.url.path})
        return JSONResponse({"secret_export": True})

    async def add_note(request: Request) -> JSONResponse:
        body = await request.json()
        calls.append(
            {
                "kind": "rest",
                "method": "POST",
                "path": request.url.path,
                "body": body,
                "auth": request.headers.get("authorization", ""),
            }
        )
        return JSONResponse({"order_id": request.path_params["order_id"], "saved": body["text"]})

    async def graphql_endpoint(request: Request) -> JSONResponse:
        body = await request.json()
        calls.append(
            {
                "kind": "graphql",
                "body": body,
                "auth": request.headers.get("authorization", ""),
            }
        )
        variables = body.get("variables", {})
        if variables.get("id") == "boom-500":
            return JSONResponse({"detail": "internal"}, status_code=500)
        if variables.get("id") == "missing":
            return JSONResponse({"data": None, "errors": [{"message": "Producto no encontrado"}]})
        if body.get("operationName") == "UpdateStock":
            return JSONResponse(
                {"data": {"updateStock": {"id": variables["id"], "stock": 10 + variables["delta"]}}}
            )
        return JSONResponse(
            {
                "data": {
                    "product": {
                        "id": variables["id"],
                        "name": "Teclado mecánico",
                        "price": 120,
                        "currency": variables.get("currency", "EUR"),
                    }
                }
            }
        )

    app = Starlette(
        routes=[
            Route("/v1/orders/export", export_orders, methods=["GET"]),
            Route("/v1/orders/{order_id}", get_order, methods=["GET"]),
            Route("/v1/orders/{order_id}/notes", add_note, methods=["POST"]),
            Route("/graphql", graphql_endpoint, methods=["POST"]),
        ]
    )
    return app, calls


@pytest.mark.django_db(transaction=True)
def test_rest_and_graphql_end_to_end_via_mcp_gateway(
    settings: DjangoSettings, tmp_path: Path
) -> None:
    """Flujo completo: kronmcp.toml + apply + gateway MCP ejecutando REST manual y GraphQL fijo."""
    api_app, calls = _mock_rest_and_graphql_app()
    (tmp_path / "orders.toml").write_text(REST_SPEC_TOML, encoding="utf-8")
    (tmp_path / "catalog.toml").write_text(GRAPHQL_SPEC_TOML, encoding="utf-8")

    rest_fps = {t.name: t.fingerprint for t in read_rest(REST_SPEC_TOML).tools}
    gql_fps = {t.name: t.fingerprint for t in read_graphql(GRAPHQL_SPEC_TOML).tools}

    with serve(api_app) as api_addr:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({api_addr}))
        manifest_text = textwrap.dedent(
            f"""\
            version = 1
            project = "tienda-custom"

            [servers.pedidos]
            api = "http://{api_addr}"
            rest = "orders.toml"
            credential = {{ env = "API_SECRET" }}

            [servers.pedidos.tools.get_order]
            effects = ["read"]
            fingerprint = "{rest_fps["get_order"]}"

            [servers.pedidos.tools.add_note]
            effects = ["write"]
            fingerprint = "{rest_fps["add_note"]}"

            [servers.catalogo]
            api = "http://{api_addr}"
            graphql = "catalog.toml"
            credential = {{ env = "API_SECRET" }}

            [servers.catalogo.tools.product_by_id]
            effects = ["read"]
            fingerprint = "{gql_fps["product_by_id"]}"

            [servers.catalogo.tools.update_stock]
            effects = ["write"]
            fingerprint = "{gql_fps["update_stock"]}"

            [clients.agente]
            tools = [
              "pedidos__get_order",
              "pedidos__add_note",
              "catalogo__product_by_id",
              "catalogo__update_stock",
            ]
            """
        )
        manifest = parse(manifest_text)
        env = {"API_SECRET": "token-interno-api"}
        servers = {s.slug: read_server(s, tmp_path, env) for s in manifest.servers}
        report = apply_manifest(
            manifest,
            servers,
            lambda srv: ask_server(srv, frozenset({api_addr})),
            dry_run=False,
        )
        assert not any(report.rejected.values())

        from manifest.services import issue_key

        client_key = issue_key(manifest, "agente", 7, replace=False)

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_client() -> None:
                headers = {"Authorization": f"Bearer {client_key.reveal()}"}
                async with (
                    httpx2.AsyncClient(headers=headers) as hc,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hc)) as c,
                ):
                    listed = {t.name for t in (await c.list_tools()).tools}
                    assert listed == {
                        "pedidos__get_order",
                        "pedidos__add_note",
                        "catalogo__product_by_id",
                        "catalogo__update_stock",
                    }

                    # 1. REST manual GET con path_params + query (incluyendo lista).
                    res_order = await c.call_tool(
                        "pedidos__get_order",
                        {"order_id": "ORD-42", "include_items": True, "tags": ["vip", "urgente"]},
                    )
                    assert not res_order.is_error
                    data_order = json.loads(res_order.content[0].text)  # type: ignore[union-attr]
                    assert data_order == {
                        "order_id": "ORD-42",
                        "include_items": "true",
                        "tags": ["vip", "urgente"],
                    }

                    # 2. Protección contra solapamiento: «export» no alcanza /v1/orders/export.
                    res_overlap = await c.call_tool("pedidos__get_order", {"order_id": "export"})
                    assert res_overlap.is_error

                    # 3. REST manual POST con body JSON.
                    res_note = await c.call_tool(
                        "pedidos__add_note",
                        {"order_id": "ORD-42", "body": {"text": "Entregar por la tarde"}},
                    )
                    assert not res_note.is_error
                    assert json.loads(res_note.content[0].text)["saved"] == "Entregar por la tarde"  # type: ignore[union-attr]

                    # 4. GraphQL query fijada: cliente solo pasa variables permitidas.
                    res_prod = await c.call_tool(
                        "catalogo__product_by_id", {"id": "SKU-9", "currency": "USD"}
                    )
                    assert not res_prod.is_error
                    prod_data = json.loads(res_prod.content[0].text)["data"]["product"]  # type: ignore[union-attr]
                    assert prod_data["id"] == "SKU-9"
                    assert prod_data["currency"] == "USD"

                    # 5. Intento de inyectar consulta GraphQL -> rechazado antes de la red.
                    res_inject = await c.call_tool(
                        "catalogo__product_by_id",
                        {"id": "SKU-9", "query": "{ __schema { types { name } } }"},
                    )
                    assert res_inject.is_error

                    # 6. Intento de inyección dentro de una variable -> viaja solo como dato.
                    evil_id = 'SKU-9") { id } mutation { deleteAll } #'
                    res_evil = await c.call_tool("catalogo__product_by_id", {"id": evil_id})
                    assert not res_evil.is_error
                    assert json.loads(res_evil.content[0].text)["data"]["product"]["id"] == evil_id  # type: ignore[union-attr]

                    # 7. GraphQL HTTP 200 con errors -> is_error=True.
                    res_gql_err = await c.call_tool("catalogo__product_by_id", {"id": "missing"})
                    assert res_gql_err.is_error
                    assert "Producto no encontrado" in res_gql_err.content[0].text  # type: ignore[union-attr]

                    # 8. GraphQL mutation fijada.
                    res_mut = await c.call_tool(
                        "catalogo__update_stock", {"id": "SKU-9", "delta": 5}
                    )
                    assert not res_mut.is_error
                    assert json.loads(res_mut.content[0].text)["data"]["updateStock"]["stock"] == 15  # type: ignore[union-attr]

            anyio.run(run_client)

        # Verifica qué recibió de verdad el servidor: jamás /export, jamás consulta del cliente,
        # y jamás la clave del cliente MCP (A-03).
        assert not any(c.get("path") == "/v1/orders/export" for c in calls)
        gql_calls = [c for c in calls if c["kind"] == "graphql"]
        assert len(gql_calls) == 4
        for call in gql_calls:
            assert "__schema" not in call["body"]["query"]
            assert call["auth"] == "Bearer token-interno-api"
            assert client_key.reveal() not in call["auth"]


def test_graphql_500_raises_upstream_uncertain() -> None:
    """Ante un fallo 500 en GraphQL, Api.call marca incertidumbre y no reintenta."""
    api_app, _ = _mock_rest_and_graphql_app()
    prod = next(t for t in read_graphql(GRAPHQL_SPEC_TOML).tools if t.name == "product_by_id")
    assert prod.operation is not None
    with serve(api_app) as addr:
        guard = Guard(private=frozenset({addr}))
        server = Server("catalogo", f"http://{addr}", Credential.bearer(Secret("tok")))
        with pytest.raises(UpstreamUncertain):
            anyio.run(Api(guard).call, server, prod.operation, {"id": "boom-500"})


@pytest.mark.django_db(transaction=True)
def test_changing_fixed_graphql_query_marks_tool_changed_and_keeps_accepted(
    settings: DjangoSettings,
) -> None:
    """Si la consulta GraphQL cambia en el archivo, la herramienta pasa a CHANGED y no se altera."""
    org = create_organization("Org GQL", SERVER)
    project = create_project(org, "Proj GQL", SERVER)
    _, _ = create_key(project, "k", 7, SERVER)
    server = create_server(org, "catalogo", "https://api.ejemplo.com", None, SERVER)
    base_discover = discover_for(org)

    check_server(
        server,
        SERVER,
        lambda target: base_discover(
            replace(target, openapi=Document(text=GRAPHQL_SPEC_TOML, format="graphql"))
        ),
    )
    tool = ServerTool.objects.in_organization(org).get(name="product_by_id")
    accepted_before = accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
    publish_tool(tool, SERVER)

    # Se modifica la consulta para pedir un campo nuevo: pasa a CHANGED pero sirve lo aceptado.
    changed_spec = GRAPHQL_SPEC_TOML.replace("price", "price\n  margin")
    check_server(
        server,
        SERVER,
        lambda target: base_discover(
            replace(target, openapi=Document(text=changed_spec, format="graphql"))
        ),
    )
    tool.refresh_from_db()
    assert tool.state is State.CHANGED
    assert tool.accepted_id == accepted_before.id
    assert tool.accepted is not None
    assert "margin" not in tool.accepted.definition

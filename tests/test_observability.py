"""T2-10: trazas OpenTelemetry de punta a punta, métricas Prometheus y cero fuga de secretos."""

import dataclasses
import json
import logging
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from django.db import OperationalError
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server as SdkServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import INTERNAL_ERROR, CallToolResult, ListToolsResult, TextContent, Tool
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pytest_django import Settings as DjangoSettings
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from test_publishing import key_of
from test_registry import PASSWORD, READ, tools

from access.services import NewUser, create_admin
from audit.services import SERVER
from config import asgi
from config.discovery import discover
from core.secret import Secret
from core.settings import ConfigurationError, load
from core.telemetry import Metrics, encode_otlp_json, span
from engine.resilience import Policy, Resilience
from registry.gateways import create_gateway, gateway_path, grant_in_gateway, publish_to_gateway
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization
from tools.server import Credential, Document

# Secretos centinela: ninguno puede aparecer jamás en trazas, OTLP, métricas ni registros.
SENTINEL_MCP_CRED = "SECRETO_MCP_UPSTREAM_9911"
SENTINEL_API_CRED = "SECRETO_API_UPSTREAM_8822"
SENTINEL_ARG_TEXT = "SECRETO_ARGUMENTO_7733"
SENTINEL_ARG_PATH = "SECRETO_RUTA_6644"
SENTINEL_RESULT = "SECRETO_RESULTADO_5555"
SENTINEL_REMOTE_ERR = "SECRETO_ERROR_AJENO_4466"
SENTINEL_DB_ERR = "SECRETO_BASE_DATOS_3377"

TEXT_SCHEMA = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
    "required": ["text"],
}


def _ensure_memory_exporter() -> InMemorySpanExporter:
    """Conecta un exportador en memoria al proveedor OpenTelemetry activo del proceso."""
    provider = trace.get_tracer_provider()
    if not isinstance(provider, TracerProvider):
        provider = TracerProvider()
        trace.set_tracer_provider(provider)
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return exporter


@pytest.fixture
def exporter() -> Any:
    mem = _ensure_memory_exporter()
    mem.clear()
    yield mem
    mem.clear()


# --- Configuración opcional (nace apagada)


def test_observability_settings_default_off_and_validate_strictly(tmp_path: Path) -> None:
    default = load({"KRONMCP_DATA_DIR": str(tmp_path)})
    assert default.metrics_enabled is False
    assert default.otel_endpoint is None

    enabled = load(
        {
            "KRONMCP_DATA_DIR": str(tmp_path),
            "KRONMCP_METRICS": "true",
            "KRONMCP_OTEL_ENDPOINT": "http://127.0.0.1:4318/v1/traces",
        }
    )
    assert enabled.metrics_enabled is True
    assert enabled.otel_endpoint == "http://127.0.0.1:4318/v1/traces"

    for bad_flag in ("si", "2", ""):
        with pytest.raises(ConfigurationError) as error:
            load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_METRICS": bad_flag})
        assert "KRONMCP_METRICS" in str(error.value)

    for bad_url in (
        "ftp://otel:4318/v1/traces",
        "https://user:secreto@otel.example/v1/traces",
        "https://otel.example/v1/traces?api_key=secreto",
        "https://otel.example/v1/traces#secreto",
        "not-a-url",
    ):
        with pytest.raises(ConfigurationError) as error:
            load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_OTEL_ENDPOINT": bad_url})
        assert "KRONMCP_OTEL_ENDPOINT" in str(error.value)
        assert "secreto" not in str(error.value)


def test_secret_type_is_rejected_by_span_attributes() -> None:
    with (
        pytest.raises(TypeError, match="secreto"),
        span("test.secret", attributes={"token": Secret("top-secret")}),
    ):
        pass


# --- Trazas de punta a punta, propagación W3C y cero secretos (MCP + OpenAPI)


def _tracing_mcp_server(received_headers: list[dict[str, str]], *, fail_first: int = 0) -> Any:
    calls = 0
    echo = Tool(name="echo", description="Eco", input_schema=TEXT_SCHEMA)
    boom = Tool(name="boom", description="Falla", input_schema=TEXT_SCHEMA)

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(tools=[echo, boom])

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        nonlocal calls
        calls += 1
        if params.name == "boom" or calls <= fail_first:
            raise MCPError(code=INTERNAL_ERROR, message=SENTINEL_REMOTE_ERR)
        return CallToolResult(
            content=[TextContent(type="text", text=f"{SENTINEL_RESULT}:{params.arguments['text']}")]
        )

    sdk: SdkServer[Any] = SdkServer("trazado", on_list_tools=list_tools, on_call_tool=call_tool)
    inner = sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def capture(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            received_headers.append(
                {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
            )
        await inner(scope, receive, send)

    return capture


def _tracing_api_server(received_headers: list[dict[str, str]]) -> Starlette:
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "CRM", "version": "1"},
        "paths": {
            "/items/{code}": {
                "get": {
                    "operationId": "get_item",
                    "parameters": [
                        {
                            "name": "code",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }

    async def openapi(request: Request) -> Response:
        return JSONResponse(spec)

    async def get_item(request: Request) -> Response:
        received_headers.append({k.lower(): v for k, v in request.headers.items()})
        code = request.path_params["code"]
        return JSONResponse({"value": f"{SENTINEL_RESULT}:{code}"})

    return Starlette(routes=[Route("/openapi.json", openapi), Route("/items/{code}", get_item)])


def test_end_to_end_opentelemetry_trace_prometheus_metrics_and_no_secrets(
    transactional_db: None,
    settings: DjangoSettings,
    exporter: InMemorySpanExporter,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    mcp_headers: list[dict[str, str]] = []
    api_headers: list[dict[str, str]] = []

    with (
        serve(_tracing_mcp_server(mcp_headers, fail_first=1)) as mcp_host,
        serve(_tracing_api_server(api_headers)) as api_host,
    ):
        settings.KRONMCP = dataclasses.replace(
            settings.KRONMCP,
            private_servers=frozenset({mcp_host, api_host}),
            metrics_enabled=True,
        )
        org = create_organization("Una", SERVER)
        s_mcp = create_server(
            org,
            "remoto",
            f"http://{mcp_host}/mcp",
            Credential.bearer(Secret(SENTINEL_MCP_CRED)),
            admin,
        )
        check_server(s_mcp, admin, discover)

        s_api = create_server(
            org,
            "crm",
            f"http://{api_host}",
            Credential("X-Api-Key", Secret(SENTINEL_API_CRED)),
            admin,
        )
        check_server(
            s_api,
            admin,
            lambda srv: discover(
                dataclasses.replace(srv, openapi=Document(url=f"http://{api_host}/openapi.json"))
            ),
        )

        t_echo = tools(s_mcp)["echo"]
        t_boom = tools(s_mcp)["boom"]
        t_item = tools(s_api)["get_item"]

        accept_tool(t_echo, t_echo.fingerprint, READ, admin, repeatable=True)
        accept_tool(t_boom, t_boom.fingerprint, READ, admin, repeatable=False)
        accept_tool(t_item, t_item.fingerprint, READ, admin, repeatable=False)

        for tool in (t_echo, t_boom, t_item):
            publish_tool(tool, admin)
        key, client_api_key = key_of(org, admin)
        for tool in (t_echo, t_boom, t_item):
            grant_tool(tool, key, admin)

        gw_obj = create_gateway(org, "app", admin)
        publish_to_gateway(gw_obj, t_item, admin, alias="item")
        grant_in_gateway(gw_obj, t_item, key, admin)

        # Limpiar headers capturados durante el descubrimiento inicial.
        mcp_headers.clear()
        api_headers.clear()
        exporter.clear()

        metrics = Metrics()
        resilience = Resilience(
            Policy(failure_threshold=2, max_retries=2, backoff_seconds=0.01, attempt_timeout=5.0),
            metrics=metrics,
        )
        app = asgi.create(settings.KRONMCP, resilience=resilience, metrics=metrics)

        with serve(app) as gw_host:
            calls_logger = logging.getLogger("kronmcp.calls")
            calls_logger.addHandler(caplog.handler)
            try:
                mcp_url = f"http://{gw_host}/mcp"
                gw_url = f"http://{gw_host}{gateway_path(gw_obj)}"

                async def run_calls() -> tuple[str, Any, Any, Any]:
                    # 1. Cliente con contexto OpenTelemetry activo (propaga por HTTP y MCP _meta).
                    client_tracer = trace.get_tracer("test-client")
                    with client_tracer.start_as_current_span("client.workflow") as root:
                        root_ctx = root.get_span_context()
                        root_trace_id = f"{root_ctx.trace_id:032x}"
                        root_span_id = f"{root_ctx.span_id:016x}"
                        headers = {
                            "Authorization": f"Bearer {client_api_key}",
                            "traceparent": f"00-{root_trace_id}-{root_span_id}-01",
                        }
                        async with (
                            httpx2.AsyncClient(headers=headers, timeout=30) as http,
                            Client(streamable_http_client(mcp_url, http_client=http)) as c_mcp,
                            Client(streamable_http_client(gw_url, http_client=http)) as c_gw,
                        ):
                            # Llamada MCP repetible (falla el 1.º intento, reintenta y responde ok).
                            res_mcp = await c_mcp.call_tool(
                                "remoto__echo", {"text": SENTINEL_ARG_TEXT}
                            )
                            # Llamada OpenAPI por gateway dedicado con argumento en ruta.
                            res_api = await c_gw.call_tool("crm__item", {"code": SENTINEL_ARG_PATH})
                            # Dos llamadas fallidas para abrir el circuit breaker + 3.ª cortada.
                            await c_mcp.call_tool("remoto__boom", {"text": SENTINEL_ARG_TEXT})
                            await c_mcp.call_tool("remoto__boom", {"text": SENTINEL_ARG_TEXT})
                            res_cut = await c_mcp.call_tool(
                                "remoto__boom", {"text": SENTINEL_ARG_TEXT}
                            )
                    return root_trace_id, res_mcp, res_api, res_cut

                trace_id, res_mcp, res_api, res_cut = anyio.run(run_calls)
                assert not res_mcp.is_error
                assert SENTINEL_RESULT in res_mcp.content[0].text
                assert not res_api.is_error
                assert SENTINEL_RESULT in res_api.content[0].text
                assert res_cut.is_error
                assert res_cut.content[0].text.startswith("circuit_open:")

                # 2. También un cliente HTTP sin _meta hereda traceparent desde la cabecera HTTP.
                http_trace_id = "0af7651916cd43dd8448eb211c80319c"
                http_parent_id = "b7ad6b7169203331"
                raw_call = httpx2.post(
                    mcp_url,
                    json={
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {
                            "name": "crm__get_item",
                            "arguments": {"code": SENTINEL_ARG_PATH},
                        },
                    },
                    headers={
                        "Authorization": f"Bearer {client_api_key}",
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": "2025-11-25",
                        "traceparent": f"00-{http_trace_id}-{http_parent_id}-01",
                    },
                    timeout=10,
                )
                assert raw_call.status_code == 200

                # Consultar /metrics en formato Prometheus.
                scrape = httpx2.get(f"http://{gw_host}/metrics", timeout=10)
                assert scrape.status_code == 200
                assert "text/plain" in scrape.headers["content-type"]
                metrics_text = scrape.text
            finally:
                calls_logger.removeHandler(caplog.handler)

        # --- 1. Verificar continuidad de traza de punta a punta (W3C traceparent)
        spans = exporter.get_finished_spans()
        names = {item.name for item in spans}
        assert {
            "kronmcp.gateway",
            "kronmcp.engine.call",
            "kronmcp.resilience.call",
            "kronmcp.upstream.call",
            "kronmcp.connector.call",
        } <= names

        # Todas las trazas originadas por el cliente conservan el mismo trace_id de punta a punta.
        traced = [
            s
            for s in spans
            if (ctx := s.get_span_context()) is not None and f"{ctx.trace_id:032x}" == trace_id
        ]
        assert {s.name for s in traced} >= {
            "kronmcp.gateway",
            "kronmcp.engine.call",
            "kronmcp.resilience.call",
            "kronmcp.upstream.call",
            "kronmcp.connector.call",
        }
        # La petición HTTP sin _meta también encadena gateway -> engine -> connector.
        http_traced = [
            s
            for s in spans
            if (ctx := s.get_span_context()) is not None and f"{ctx.trace_id:032x}" == http_trace_id
        ]
        assert {s.name for s in http_traced} >= {
            "kronmcp.gateway",
            "kronmcp.engine.call",
            "kronmcp.resilience.call",
            "kronmcp.connector.call",
        }
        assert any(
            s.name == "kronmcp.gateway"
            and s.parent is not None
            and f"{s.parent.span_id:016x}" == http_parent_id
            for s in http_traced
        )
        # Los servidores remotos (MCP y OpenAPI) recibieron el mismo trace_id en traceparent.
        assert any(trace_id in h.get("traceparent", "") for h in mcp_headers)
        assert any(trace_id in h.get("traceparent", "") for h in api_headers)
        assert any(http_trace_id in h.get("traceparent", "") for h in api_headers)

        # El span de conector registra la plantilla de ruta, nunca el argumento real.
        conn_spans = [s for s in traced if s.name == "kronmcp.connector.call"]
        assert conn_spans[0].attributes is not None
        assert conn_spans[0].attributes.get("url.template") == "/items/{code}"

        # El registro estructurado JSON lleva trace_id y span_id coincidentes.
        call_logs = [
            json.loads(rec.getMessage()) for rec in caplog.records if rec.name == "kronmcp.calls"
        ]
        assert len(call_logs) >= 6
        assert any(
            entry.get("trace_id") == trace_id and entry.get("span_id") for entry in call_logs
        )
        assert any(
            entry.get("trace_id") == http_trace_id and entry.get("span_id") for entry in call_logs
        )

        # --- 2. Verificar métricas de Prometheus exactas
        assert (
            'kronmcp_http_requests_total{method="POST",route="/mcp",status_class="2xx"}'
            in metrics_text
        )
        assert (
            'kronmcp_http_requests_total{method="POST",route="/g/{gateway}/mcp",status_class="2xx"}'
            in metrics_text
        )
        assert 'kronmcp_tool_calls_total{outcome="ok"} 3.0' in metrics_text
        assert 'kronmcp_tool_calls_total{outcome="circuit_open"} 1.0' in metrics_text
        assert "kronmcp_resilience_retries_total 1.0" in metrics_text
        assert 'kronmcp_resilience_rejected_total{reason="circuit_open"} 1.0' in metrics_text
        assert 'kronmcp_servers_health{status="healthy"} 1.0' in metrics_text
        assert 'kronmcp_servers_health{status="unhealthy"} 1.0' in metrics_text
        assert 'kronmcp_servers_circuit{state="open"} 1.0' in metrics_text
        assert "kronmcp_servers_in_flight 0.0" in metrics_text

        # --- 3. Búsqueda exhaustiva de secretos en trazas de KronMCP, OTLP JSON, métricas y logs
        otlp_dump = json.dumps(encode_otlp_json(spans), ensure_ascii=False)
        own_spans_dump = "\n".join(
            f"{s.name} {dict(s.attributes or {})} {s.status.description} {s.events}"
            for s in spans
            if s.instrumentation_scope is not None and s.instrumentation_scope.name == "kronmcp"
        )
        all_surfaces = "\n".join([otlp_dump, own_spans_dump, metrics_text, caplog.text])
        secrets = (
            client_api_key,
            SENTINEL_MCP_CRED,
            SENTINEL_API_CRED,
            SENTINEL_ARG_TEXT,
            SENTINEL_ARG_PATH,
            SENTINEL_RESULT,
            SENTINEL_REMOTE_ERR,
        )
        for secret in secrets:
            assert secret not in all_surfaces, f"Fuga detectada en observabilidad: {secret}"


def test_metrics_endpoint_is_off_by_default_and_db_outage_does_not_leak_secrets(
    transactional_db: None,
    settings: DjangoSettings,
    exporter: InMemorySpanExporter,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org = create_organization("Una", SERVER)
    _, secret_key = key_of(org, admin)

    # Por defecto KRONMCP_METRICS está apagado -> /metrics responde 404.
    assert settings.KRONMCP.metrics_enabled is False
    app = asgi.create(settings.KRONMCP)

    def broken(key: object) -> None:
        raise OperationalError(f"password={SENTINEL_DB_ERR}")

    monkeypatch.setattr(asgi, "granted_to", broken)

    with serve(app) as gw_host:
        assert httpx2.get(f"http://{gw_host}/metrics", timeout=10).status_code == 404
        outage = httpx2.post(
            f"http://{gw_host}/mcp",
            json={},
            headers={"Authorization": f"Bearer {secret_key}"},
            timeout=10,
        )
        assert outage.status_code == 503

    otlp_dump = json.dumps(encode_otlp_json(exporter.get_finished_spans()), ensure_ascii=False)
    for secret in (secret_key, SENTINEL_DB_ERR):
        assert secret not in otlp_dump + caplog.text + outage.text


def test_otlp_http_exporter_sends_valid_json_traces_to_real_collector(
    transactional_db: None, settings: DjangoSettings
) -> None:
    received: list[dict[str, Any]] = []

    async def collect(request: Request) -> Response:
        received.append(await request.json())
        return JSONResponse({})

    collector = Starlette(routes=[Route("/v1/traces", collect, methods=["POST"])])
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org = create_organization("Una", SERVER)
    _, secret_key = key_of(org, admin)

    with serve(collector) as collector_host:
        settings.KRONMCP = dataclasses.replace(
            settings.KRONMCP,
            otel_endpoint=f"http://{collector_host}/v1/traces",
        )
        app = asgi.create(settings.KRONMCP)
        trace_id = "11112222333344445555666677778888"
        with serve(app) as gw_host:
            response = httpx2.post(
                f"http://{gw_host}/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={
                    "Authorization": f"Bearer {secret_key}",
                    "traceparent": f"00-{trace_id}-1111222233334444-01",
                },
                timeout=10,
            )
            assert response.status_code in {200, 406}

    # Al cerrar el servidor, lifespan vuelca y apaga el BatchSpanProcessor.
    assert received
    exported_spans = [
        item
        for batch in received
        for res in batch.get("resourceSpans", [])
        for scope in res.get("scopeSpans", [])
        for item in scope.get("spans", [])
    ]
    assert any(
        item.get("name") == "kronmcp.gateway" and item.get("traceId") == trace_id
        for item in exported_spans
    )
    assert secret_key not in json.dumps(received)

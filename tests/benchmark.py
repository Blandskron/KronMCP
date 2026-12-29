"""T1-13 / G9: carga repetible del gateway completo sobre SQLite o PostgreSQL.

Uso:
    uv run python tests/benchmark.py
    KRONMCP_TEST_DATABASE_URL=postgresql://postgres@127.0.0.1/postgres \
        uv run python tests/benchmark.py

Arranca un proceso ASGI completo de KronMCP (Django, claves de API, permisos, caché de
definiciones, límites, Agnara y cliente upstream) frente a un servidor MCP local en Uvicorn,
sin red externa ni servidores simulados dentro del motor.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
import django
import httpx2
import psycopg
from mcp.server import Server as SdkServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    PROTOCOL_VERSION_META_KEY,
    CallToolResult,
    ListToolsResult,
    TextContent,
    Tool,
)
from psycopg import sql
from samples import TEXT, serve

ROOT = Path(__file__).parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEADERS_JSON = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
}


@dataclass(frozen=True)
class Measurement:
    scenario: str
    concurrency: int
    requests: int
    errors: int
    seconds: float
    rps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float


def _upstream_app(count: int) -> Any:
    tools = [
        Tool(name=f"tool_{i:03d}", description=f"Herramienta {i}.", input_schema=dict(TEXT))
        for i in range(count)
    ]

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        text = f"ok:{(params.arguments or {}).get('text', '')}"
        return CallToolResult(content=[TextContent(type="text", text=text)])

    sdk: SdkServer[Any] = SdkServer(
        "bench-upstream", version="1", on_list_tools=list_tools, on_call_tool=call_tool
    )
    return sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((pct / 100) * (len(ordered) - 1))))
    return ordered[index]


def _measure(
    scenario: str,
    url: str,
    keys: list[str],
    payload: dict[str, Any],
    extra_headers: dict[str, str],
    *,
    concurrency: int,
    total_requests: int,
) -> Measurement:
    latencies: list[float] = []
    errors = 0

    def worker(worker_id: int, count: int) -> tuple[list[float], int]:
        local_latencies: list[float] = []
        local_errors = 0
        key = keys[worker_id % len(keys)]
        headers = {**HEADERS_JSON, **extra_headers, "Authorization": f"Bearer {key}"}
        with httpx2.Client(headers=headers, timeout=30) as http:
            for seq in range(count):
                body = {**payload, "id": f"{worker_id}-{seq}"}
                started = time.perf_counter()
                try:
                    response = http.post(url, json=body)
                    if response.status_code != 200 or '"error"' in response.text:
                        local_errors += 1
                except httpx2.HTTPError:
                    local_errors += 1
                local_latencies.append((time.perf_counter() - started) * 1000)
        return local_latencies, local_errors

    per_worker = [total_requests // concurrency] * concurrency
    for idx in range(total_requests % concurrency):
        per_worker[idx] += 1

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker, idx, count) for idx, count in enumerate(per_worker)]
        for future in futures:
            lats, errs = future.result()
            latencies.extend(lats)
            errors += errs
    elapsed = time.perf_counter() - started
    return Measurement(
        scenario=scenario,
        concurrency=concurrency,
        requests=len(latencies),
        errors=errors,
        seconds=round(elapsed, 3),
        rps=round(len(latencies) / elapsed, 1),
        p50_ms=round(statistics.median(latencies), 1),
        p95_ms=round(_percentile(latencies, 95), 1),
        p99_ms=round(_percentile(latencies, 99), 1),
    )


def _create_pg_db(server_url: str) -> tuple[str, str]:
    name = f"kronmcp_bench_{uuid4().hex[:12]}"
    with psycopg.connect(server_url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    return name, f"{server_url.rpartition('/')[0]}/{name}"


def _drop_pg_db(server_url: str, name: str) -> None:
    with psycopg.connect(server_url, autocommit=True) as conn:
        conn.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )


def run_benchmark(*, tools_count: int = 100, requests_per_case: int = 160) -> dict[str, Any]:
    pg_admin = os.environ.get("KRONMCP_TEST_DATABASE_URL")
    pg_name: str | None = None
    with tempfile.TemporaryDirectory(prefix="kronmcp-bench-") as tmp:
        env_backup = dict(os.environ)
        try:
            for key in [k for k in os.environ if k.startswith("KRONMCP_")]:
                del os.environ[key]
            os.environ["KRONMCP_DATA_DIR"] = tmp
            os.environ["KRONMCP_CALLS_PER_MINUTE"] = "100000"
            os.environ["KRONMCP_CALLS_AT_ONCE"] = "1000"
            if pg_admin:
                pg_name, db_url = _create_pg_db(pg_admin)
                os.environ["KRONMCP_DATABASE_URL"] = db_url
            os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
            django.setup()

            from django.conf import settings
            from django.db import connection

            from access.api_keys import create_key
            from audit.services import SERVER
            from config import asgi
            from config.discovery import discover
            from core.net import Guard
            from installation import services as installation
            from registry.models import ServerTool
            from registry.publishing import grant_tool, publish_tool
            from registry.services import accept_tool, check_server, create_server
            from tenancy.services import create_organization, create_project
            from tools.model import Effect
            from tools.server import Server
            from upstream.client import Upstream

            installation.prepare(settings.KRONMCP)

            with serve(_upstream_app(tools_count)) as up_host:
                kronmcp_settings = settings.KRONMCP
                from dataclasses import replace

                kronmcp_settings = replace(kronmcp_settings, private_servers=frozenset({up_host}))
                settings.KRONMCP = kronmcp_settings

                org = create_organization("Benchmark", SERVER)
                project = create_project(org, "Carga", SERVER)
                srv = create_server(org, "bench", f"http://{up_host}/mcp", None, SERVER)
                check_server(srv, SERVER, discover)

                keys = [create_key(project, f"cliente-{i}", 1, SERVER) for i in range(16)]
                key_rows = [row for row, _ in keys]
                key_values = [secret.reveal() for _, secret in keys]

                for row in ServerTool.objects.in_organization(org).order_by("name"):
                    accept_tool(row, row.fingerprint, [Effect.READ], SERVER)
                    row.refresh_from_db()
                    publish_tool(row, SERVER)
                    for key_row in key_rows:
                        grant_tool(row, key_row, SERVER)
                # Confirmar con discover que el upstream responde antes de medir.
                upstream = Upstream(Guard(private=frozenset({up_host})), timeout=10)
                found = anyio.run(upstream.discover, Server("bench", f"http://{up_host}/mcp"))
                assert len(found.tools) == tools_count

                connection.close()
                list_headers = {"Mcp-Method": "tools/list"}
                call_headers = {"Mcp-Method": "tools/call", "Mcp-Name": "bench__tool_000"}
                envelope = {
                    PROTOCOL_VERSION_META_KEY: "2026-07-28",
                    CLIENT_CAPABILITIES_META_KEY: {},
                }
                list_payload = {
                    "jsonrpc": "2.0",
                    "method": "tools/list",
                    "params": {"_meta": envelope},
                }
                call_payload = {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": "bench__tool_000",
                        "arguments": {"text": "hola"},
                        "_meta": envelope,
                    },
                }

                results: list[Measurement] = []
                with serve(asgi.create(kronmcp_settings)) as gw_host:
                    gw_url = f"http://{gw_host}/mcp"
                    # Calentamiento de la caché de definiciones.
                    warm = _measure(
                        "warmup",
                        gw_url,
                        key_values[:1],
                        list_payload,
                        list_headers,
                        concurrency=1,
                        total_requests=5,
                    )
                    if warm.errors:
                        raise RuntimeError("el calentamiento del gateway falló")
                    for concurrency in (1, 8, 16):
                        results.append(
                            _measure(
                                f"tools/list ({tools_count} herramientas)",
                                gw_url,
                                key_values,
                                list_payload,
                                list_headers,
                                concurrency=concurrency,
                                total_requests=requests_per_case,
                            )
                        )
                    for concurrency in (1, 8, 16, 32):
                        results.append(
                            _measure(
                                "tools/call (extremo a extremo)",
                                gw_url,
                                key_values,
                                call_payload,
                                call_headers,
                                concurrency=concurrency,
                                total_requests=requests_per_case,
                            )
                        )

                # Comprueba además el corte del límite por defecto (600/min, 20 a la vez).
                limited_settings = replace(kronmcp_settings, calls_per_minute=600, calls_at_once=20)
                with serve(asgi.create(limited_settings)) as gw_host:
                    gw_url = f"http://{gw_host}/mcp"
                    headers = {
                        **HEADERS_JSON,
                        **list_headers,
                        "Authorization": f"Bearer {key_values[0]}",
                    }

                    def one_burst(idx: int) -> int:
                        body = {**list_payload, "id": f"burst-{idx}"}
                        return httpx2.post(
                            gw_url, json=body, headers=headers, timeout=30
                        ).status_code

                    with ThreadPoolExecutor(max_workers=40) as pool:
                        statuses = list(pool.map(one_burst, range(40)))
                connection.close()
                return {
                    "engine": "postgresql" if pg_admin else "sqlite",
                    "platform": platform.platform(),
                    "python": platform.python_version(),
                    "cpus": os.cpu_count(),
                    "mcp": version("mcp"),
                    "agnara": version("agnara"),
                    "tools": tools_count,
                    "measurements": [vars(item) for item in results],
                    "default_limit_burst_40": {
                        "ok_200": statuses.count(200),
                        "limited_429": statuses.count(429),
                        "other": [s for s in statuses if s not in {200, 429}],
                    },
                }
        finally:
            os.environ.clear()
            os.environ.update(env_backup)
            if pg_admin and pg_name:
                _drop_pg_db(pg_admin, pg_name)


if __name__ == "__main__":
    report = run_benchmark()
    print(json.dumps(report, indent=2, ensure_ascii=False))

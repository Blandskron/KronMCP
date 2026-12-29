"""T1-13: paginación, cancelación, salida estructurada y SDK de TypeScript por HTTP real."""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server as SdkServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import CallToolResult, ListToolsResult, TextContent, Tool
from samples import definition, serve

from core.errors import UpstreamRejected
from core.net import Guard
from engine.engine import Engine, Identity, Record
from gateway.app import Access, build
from gateway.limits import Limits
from tools.model import Effect, Publication, Result, namespaced
from tools.server import Server
from upstream.client import Upstream

ROOT = Path(__file__).parent.parent
TS_CLIENT = ROOT / "tests" / "ts_client"
NODE = shutil.which("node")

NUMBER_IN = {
    "type": "object",
    "properties": {"numero": {"type": "integer"}},
    "required": ["numero"],
}
ORDER_OUT = {
    "type": "object",
    "properties": {"numero": {"type": "string"}, "estado": {"type": "string"}},
    "required": ["numero", "estado"],
}


def _wait_until(condition: Any, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.02)


def _publication(
    name: str,
    *,
    effect: Effect = Effect.READ,
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
) -> Publication:
    tool = definition(
        name,
        input_schema or {"type": "object"},
        description=f"Herramienta {name}.",
        output_schema=output_schema,
    )
    return Publication(
        name=namespaced("demo", name),
        server="demo",
        definition=tool,
        effects=frozenset({effect}),
    )


def _paginated_server(names: list[str], *, page_size: int = 10, loop: bool = False) -> Any:
    """Servidor MCP real que devuelve sus herramientas paginadas por cursor."""
    tools = [Tool(name=name, input_schema={"type": "object"}) for name in names]

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        start = int(params.cursor) if params and params.cursor else 0
        chunk = tools[start : start + page_size]
        next_start = start + page_size
        if loop:
            cursor: str | None = str(next_start % max(1, len(tools)))
        else:
            cursor = str(next_start) if next_start < len(tools) else None
        return ListToolsResult(tools=chunk, next_cursor=cursor)

    sdk: SdkServer[Any] = SdkServer("paginado", on_list_tools=list_tools)
    return sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


# --- Paginación por HTTP (gateway y upstream)


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
def test_gateway_paginates_tools_over_http_in_both_eras(mode: Any) -> None:
    publications = [_publication(f"tool_{i:03d}") for i in range(230)]
    expected = [item.name for item in sorted(publications, key=lambda item: item.name)]

    async def noop(publication: Publication, arguments: dict[str, Any]) -> Result:
        return Result(())

    engine = Engine(publications, noop)
    identity = Identity("ana", frozenset(expected))

    async def authenticate(key: str) -> Access | None:
        return Access(identity, engine) if key == "k" else None

    gateway = build(authenticate, hosts=["127.0.0.1:*"], limits=Limits(10_000, 100))
    with serve(gateway) as host:

        async def fetch_all() -> tuple[list[int], list[str]]:
            pages: list[int] = []
            found: list[str] = []
            async with (
                httpx2.AsyncClient(headers={"Authorization": "Bearer k"}) as http,
                Client(
                    streamable_http_client(f"http://{host}/mcp", http_client=http), mode=mode
                ) as client,
            ):
                cursor = None
                while True:
                    page = await client.list_tools(cursor=cursor)
                    pages.append(len(page.tools))
                    found.extend(tool.name for tool in page.tools)
                    if page.next_cursor is None:
                        break
                    cursor = page.next_cursor
            return pages, found

        pages, found = anyio.run(fetch_all)

    assert pages == [100, 100, 30]
    assert found == expected


def test_gateway_cursor_remains_stable_when_catalog_changes() -> None:
    async def noop(publication: Publication, arguments: dict[str, Any]) -> Result:
        return Result(())

    publications = [_publication(f"t_{i:03d}") for i in range(150)]
    state = {"engine": Engine(publications, noop)}
    identity = Identity("ana", frozenset(item.name for item in publications))

    async def authenticate(key: str) -> Access | None:
        return Access(identity, state["engine"]) if key == "k" else None

    gateway = build(authenticate, hosts=["127.0.0.1:*"], limits=Limits(10_000, 100))
    with serve(gateway) as host:

        async def walk() -> tuple[list[str], list[str]]:
            async with (
                httpx2.AsyncClient(headers={"Authorization": "Bearer k"}) as http,
                Client(streamable_http_client(f"http://{host}/mcp", http_client=http)) as client,
            ):
                first = await client.list_tools()
                assert first.next_cursor == "demo__t_099"
                # Se retira una herramienta ya vista y otra todavía pendiente.
                remaining = [
                    item for item in publications if item.name not in {"demo__t_010", "demo__t_120"}
                ]
                state["engine"] = Engine(remaining, noop)
                second = await client.list_tools(cursor=first.next_cursor)
                assert second.next_cursor is None
                return (
                    [tool.name for tool in first.tools],
                    [tool.name for tool in second.tools],
                )

        first_names, second_names = anyio.run(walk)

    assert len(first_names) == 100
    assert len(second_names) == 49
    assert "demo__t_120" not in second_names
    assert set(first_names).isdisjoint(second_names)


@pytest.mark.parametrize("protocol", ["2026-07-28", "2025-11-25"])
def test_upstream_discovers_paginated_server_over_http(protocol: str) -> None:
    names = [f"op_{i:02d}" for i in range(25)]
    with serve(_paginated_server(names, page_size=10)) as host:
        upstream = Upstream(Guard(private=frozenset({host})), timeout=5)
        found = anyio.run(
            upstream.discover, Server("demo", f"http://{host}/mcp", protocol=protocol)
        )

    assert [tool.name for tool in found.tools] == names


def test_upstream_rejects_excessive_pages_or_tools_over_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("upstream.client.MAX_PAGES", 3)
    with serve(_paginated_server(["a", "b"], page_size=1, loop=True)) as host:
        upstream = Upstream(Guard(private=frozenset({host})), timeout=5)
        with pytest.raises(UpstreamRejected, match="herramientas o páginas"):
            anyio.run(upstream.discover, Server("demo", f"http://{host}/mcp"))

    monkeypatch.setattr("upstream.client.MAX_PAGES", 50)
    monkeypatch.setattr("upstream.client.MAX_TOOLS", 5)
    with serve(_paginated_server([f"t{i}" for i in range(6)], page_size=3)) as host:
        upstream = Upstream(Guard(private=frozenset({host})), timeout=5)
        with pytest.raises(UpstreamRejected, match="herramientas o páginas"):
            anyio.run(upstream.discover, Server("demo", f"http://{host}/mcp"))


# --- Salida estructurada y outputSchema por HTTP


def test_structured_content_and_output_schema_over_http() -> None:
    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(
            tools=[
                Tool(name="good", input_schema=NUMBER_IN, output_schema=ORDER_OUT),
                Tool(name="bad", input_schema=NUMBER_IN, output_schema=ORDER_OUT),
            ]
        )

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        if params.name == "bad":
            return CallToolResult(
                content=[TextContent(type="text", text="{}")],
                structured_content={"invalido": 1},
            )
        pedido = {"numero": str(params.arguments["numero"]), "estado": "enviado"}
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(pedido))],
            structured_content=pedido,
        )

    sdk: SdkServer[Any] = SdkServer(
        "estructurado", on_list_tools=list_tools, on_call_tool=call_tool
    )
    up_app = sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    with serve(up_app) as up_host:
        upstream = Upstream(Guard(private=frozenset({up_host})), timeout=5)
        srv = Server("demo", f"http://{up_host}/mcp")
        found = anyio.run(upstream.discover, srv)
        pubs = [
            Publication(
                name=namespaced("demo", tool.name),
                server="demo",
                definition=tool,
                effects=frozenset({Effect.READ}),
            )
            for tool in found.tools
        ]

        async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
            return await upstream.call(srv, publication.definition.name, arguments)

        engine = Engine(pubs, invoke)
        identity = Identity("ana", frozenset(p.name for p in pubs))

        async def auth(key: str) -> Access | None:
            return Access(identity, engine) if key == "k" else None

        gw = build(auth, hosts=["127.0.0.1:*"], limits=Limits(10_000, 100))
        with serve(gw) as gw_host:

            async def exercise() -> tuple[Any, Any, Any]:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": "Bearer k"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_host}/mcp", http_client=http)
                    ) as client,
                ):
                    listed = await client.list_tools()
                    good = await client.call_tool("demo__good", {"numero": 7})
                    bad = await client.call_tool("demo__bad", {"numero": 7})
                    return listed.tools, good, bad

            listed, good, bad = anyio.run(exercise)

    assert all(tool.output_schema is not None for tool in listed)
    assert good.is_error is False
    assert good.structured_content == {"numero": "7", "estado": "enviado"}
    assert bad.is_error is True
    assert bad.content[0].text.startswith("invalid_result:")


# --- Cancelación por HTTP (cliente → gateway → servidor upstream)


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
def test_http_cancellation_propagates_to_upstream_and_frees_slot(mode: Any) -> None:
    entered = threading.Event()
    cancelled_upstream = threading.Event()
    records: list[Record] = []

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(
            tools=[
                Tool(name="slow", input_schema={"type": "object"}),
                Tool(name="fast", input_schema={"type": "object"}),
            ]
        )

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        if params.name == "fast":
            return CallToolResult(content=[TextContent(type="text", text="ok")])
        entered.set()
        try:
            await anyio.sleep(30)
        except anyio.get_cancelled_exc_class():
            cancelled_upstream.set()
            raise
        return CallToolResult(content=[TextContent(type="text", text="tarde")])

    sdk: SdkServer[Any] = SdkServer("lento", on_list_tools=list_tools, on_call_tool=call_tool)
    up_app = sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    with serve(up_app) as up_host:
        upstream = Upstream(Guard(private=frozenset({up_host})), timeout=10)
        protocol = "2025-11-25" if mode == "legacy" else "2026-07-28"
        srv = Server("demo", f"http://{up_host}/mcp", protocol=protocol)
        pubs = [_publication("slow"), _publication("fast")]

        async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
            return await upstream.call(srv, publication.definition.name, arguments)

        engine = Engine(pubs, invoke, observe=records.append)
        # Límite de 1 petición a la vez: si la cancelada no libera su sitio, la siguiente da 429.
        limits = Limits(10_000, 1)
        identity = Identity("ana", frozenset({"demo__slow", "demo__fast"}))

        async def auth(key: str) -> Access | None:
            return Access(identity, engine) if key == "k" else None

        gw = build(auth, hosts=["127.0.0.1:*"], limits=limits)
        with serve(gw) as gw_host:

            async def cancel_then_call() -> Any:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": "Bearer k"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_host}/mcp", http_client=http),
                        mode=mode,
                    ) as client,
                ):
                    with anyio.CancelScope() as scope:

                        async def abort_once_entered() -> None:
                            await anyio.to_thread.run_sync(entered.wait, 5)
                            scope.cancel()

                        async with anyio.create_task_group() as group:
                            group.start_soon(abort_once_entered)
                            await client.call_tool("demo__slow", {})

                # Esperamos a que el cierre TCP libere el hueco de concurrencia.
                assert cancelled_upstream.wait(5), "la cancelación no llegó al servidor upstream"
                await anyio.to_thread.run_sync(
                    lambda: _wait_until(lambda: not limits._running, 5.0)
                )
                async with (
                    httpx2.AsyncClient(headers={"Authorization": "Bearer k"}) as http,
                    Client(
                        streamable_http_client(f"http://{gw_host}/mcp", http_client=http),
                        mode=mode,
                        # Con tope 1 a la vez, una validación extra con tools/list justo al
                        # terminar el stream SSE puede solaparse con el cierre de call_tool.
                        validate_tool_results=False,
                    ) as client,
                ):
                    return await client.call_tool("demo__fast", {})

            answer = anyio.run(cancel_then_call)

    assert entered.is_set()
    assert cancelled_upstream.is_set()
    assert answer.content[0].text == "ok"
    assert [record.outcome for record in records] == ["cancelled", "ok"]
    assert limits._running == {}


def test_upstream_call_cancellation_closes_upstream_request() -> None:
    entered = threading.Event()
    cancelled = threading.Event()

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        entered.set()
        try:
            await anyio.sleep(30)
        except anyio.get_cancelled_exc_class():
            cancelled.set()
            raise
        return CallToolResult(content=[TextContent(type="text", text="tarde")])

    sdk: SdkServer[Any] = SdkServer("lento", on_call_tool=call_tool)
    up_app = sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    with serve(up_app) as host:
        upstream = Upstream(Guard(private=frozenset({host})), timeout=10)
        srv = Server("demo", f"http://{host}/mcp", protocol="2026-07-28")

        async def go() -> None:
            with anyio.CancelScope() as scope:

                async def stop() -> None:
                    await anyio.to_thread.run_sync(entered.wait, 5)
                    scope.cancel()

                async with anyio.create_task_group() as group:
                    group.start_soon(stop)
                    await upstream.call(srv, "slow", {})

        anyio.run(go)

    assert entered.is_set()
    assert cancelled.wait(5)


# --- SDK oficial de TypeScript (@modelcontextprotocol/client 2.6)


@pytest.mark.skipif(
    not NODE or not (TS_CLIENT / "node_modules").is_dir(),
    reason="requiere Node y «npm --prefix tests/ts_client ci»",
)
@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
def test_typescript_sdk_client_against_gateway(mode: str) -> None:
    assert NODE is not None
    records: list[Record] = []
    cancelled_backend = threading.Event()

    publications = [_publication(f"extra_{i:03d}") for i in range(105)] + [
        _publication("structured", input_schema=NUMBER_IN, output_schema=ORDER_OUT),
        _publication("drop", effect=Effect.DELETE),
        _publication("slow"),
    ]

    async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
        if publication.definition.name == "slow":
            try:
                await anyio.sleep(30)
            except anyio.get_cancelled_exc_class():
                cancelled_backend.set()
                raise
        pedido = {"numero": str(arguments["numero"]), "estado": "enviado"}
        return Result(({"type": "text", "text": json.dumps(pedido)},), structured=pedido)

    engine = Engine(publications, invoke, observe=records.append)
    identity = Identity("ts-user", frozenset(item.name for item in publications))
    seen_auth = 0

    async def authenticate(key: str) -> Access | None:
        nonlocal seen_auth
        if key == "clave-ts":
            seen_auth += 1
            return Access(identity, engine)
        return None

    gateway = build(authenticate, hosts=["127.0.0.1:*"], limits=Limits(10_000, 100))
    with serve(gateway) as host:
        done = subprocess.run(
            [NODE, str(TS_CLIENT / "probe.mjs")],
            env={
                **os.environ,
                "KRONMCP_URL": f"http://{host}/mcp",
                "KRONMCP_KEY": "clave-ts",
                "KRONMCP_MODE": mode,
            },
            capture_output=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )

    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    assert report["badKeyRejected"] is True
    # @modelcontextprotocol/client 2.6 sigue «nextCursor» automáticamente al listar.
    assert report["toolCount"] == 108
    assert seen_auth >= 5
    assert report["structuredIsError"] is False
    assert report["structuredContent"] == {"numero": "42", "estado": "enviado"}
    assert report["deniedIsError"] is True
    assert report["deniedText"].startswith("approval_required:")
    assert report["cancelled"] is True
    assert cancelled_backend.wait(5)
    assert [record.outcome for record in records] == ["ok", "approval_required", "cancelled"]

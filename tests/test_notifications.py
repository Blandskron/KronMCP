"""Pruebas de T2-04: progreso por petición y avisos de cambios (subscriptions/listen).

Todo va sobre HTTP real (uvicorn) con el SDK oficial MCP 2.4.1 (versión 2026-07-28):
- El progreso llega solo al cliente que lo pidió, saneado y con tope por llamada.
- Los avisos de cambios (herramientas, recursos, prompts y actualización de recursos)
  llegan solo al cliente autorizado que los pidió, respetando organización y gateway.
- Nada se guarda en memoria sin tope: suscriptores globales, por identidad, cola,
  URIs por suscripción y tiempo de vida acotados, con baja inmediata al desconectar.
"""

import asyncio
from dataclasses import replace
from typing import Any

import anyio
import httpx2
import pytest
from django.conf import LazySettings as DjangoSettings
from django.db import connection
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server as McpServerApp
from mcp.server import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.shared.subscriptions import (
    SUBSCRIPTION_ID_META_KEY,
    ResourceUpdated,
    ToolsListChanged,
)
from mcp_types import (
    CallToolRequestParams,
    CallToolResult,
    ListResourcesResult,
    ListToolsResult,
    PaginatedRequestParams,
    ReadResourceRequestParams,
    ReadResourceResult,
    Resource,
    ResourceUpdatedNotification,
    ResourceUpdatedNotificationParams,
    SubscriptionFilter,
    SubscriptionsAcknowledgedNotification,
    SubscriptionsAcknowledgedNotificationParams,
    SubscriptionsListenRequestParams,
    SubscriptionsListenResult,
    TextContent,
    TextResourceContents,
    Tool,
)
from samples import serve
from starlette.applications import Starlette
from starlette.routing import Route

from access.api_keys import create_key
from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from core.changes import (
    ChangeEvent,
    ChangeHub,
    ChangeKind,
    SubscriptionLimitExceeded,
    SubscriptionSpec,
)
from core.progress import MAX_PROGRESS_EVENTS, MAX_PROGRESS_MESSAGE, BoundedProgress
from core.secret import Secret
from registry.capabilities import accept_capability, grant_capability, publish_capability
from registry.gateways import create_gateway, grant_in_gateway, publish_to_gateway
from registry.models import ServerCapability, ServerTool
from registry.publishing import grant_tool, publish_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization, create_project
from tools.capabilities import CapabilityKind
from tools.model import Effect
from tools.server import Credential

UPSTREAM_TOKEN = "upstream-notif-secret-value"


def _progress_and_listen_upstream() -> tuple[Starlette, dict[str, Any]]:
    """Servidor MCP 2026-07-28 real con progreso y subscriptions/listen de recursos."""
    state: dict[str, Any] = {
        "listeners": [],
        "loop": None,
        "auths": set(),
    }

    async def list_tools(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        return ListToolsResult(
            tools=[
                Tool(
                    name="work",
                    description="Ejecuta una tarea con pasos de progreso.",
                    input_schema={
                        "type": "object",
                        "properties": {"tag": {"type": "string"}},
                        "required": ["tag"],
                    },
                ),
                Tool(
                    name="flood",
                    description="Emite demasiados avisos de progreso para probar el tope.",
                    input_schema={"type": "object", "properties": {}},
                ),
            ]
        )

    async def call_tool(
        ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        if params.name == "work":
            tag = str((params.arguments or {}).get("tag", ""))
            await ctx.session.report_progress(1, 3, f"{tag}:inicio")
            await asyncio.sleep(0.03)
            # Incluye caracteres invisibles, control y texto largo: KronMCP debe sanearlo.
            dirty = f"{tag}:\u202e\x00medio\n" + ("x" * 350)
            await ctx.session.report_progress(2, 3, dirty)
            await asyncio.sleep(0.03)
            await ctx.session.report_progress(3, 3, f"{tag}:fin")
            return CallToolResult(content=[TextContent(type="text", text=f"hecho:{tag}")])
        if params.name == "flood":
            await ctx.session.report_progress(float("nan"), 10, "invalido")
            for idx in range(MAX_PROGRESS_EVENTS + 40):
                await ctx.session.report_progress(idx + 1, MAX_PROGRESS_EVENTS + 40, f"p{idx}")
            return CallToolResult(content=[TextContent(type="text", text="flood-ok")])
        return CallToolResult(content=[TextContent(type="text", text="desconocida")], is_error=True)

    async def list_resources(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListResourcesResult:
        return ListResourcesResult(
            resources=[
                Resource(
                    name="status",
                    uri="docs://live/status",
                    description="Estado vivo del servicio",
                    mime_type="text/plain",
                ),
                Resource(
                    name="private",
                    uri="docs://live/private",
                    description="Recurso privado sin permiso para otros",
                    mime_type="text/plain",
                ),
            ]
        )

    async def read_resource(
        ctx: ServerRequestContext[Any], params: ReadResourceRequestParams
    ) -> ReadResourceResult:
        uri = str(params.uri)
        return ReadResourceResult(
            contents=[TextResourceContents(uri=uri, mime_type="text/plain", text=f"valor:{uri}")]
        )

    async def subscriptions_listen(
        ctx: ServerRequestContext[Any], params: SubscriptionsListenRequestParams
    ) -> SubscriptionsListenResult:
        uris = list(params.notifications.resource_subscriptions or ())
        meta: dict[str, Any] = {SUBSCRIPTION_ID_META_KEY: ctx.request_id}
        await ctx.session.send_notification(
            SubscriptionsAcknowledgedNotification(
                params=SubscriptionsAcknowledgedNotificationParams.model_validate(
                    {
                        "notifications": SubscriptionFilter(
                            resource_subscriptions=uris or None
                        ).model_dump(by_alias=True, exclude_none=True),
                        "_meta": meta,
                    }
                )
            ),
            related_request_id=ctx.request_id,
        )
        queue: asyncio.Queue[str | None] = asyncio.Queue()
        state["loop"] = asyncio.get_running_loop()
        entry = (frozenset(uris), queue)
        state["listeners"].append(entry)
        try:
            while True:
                uri = await asyncio.wait_for(queue.get(), timeout=15.0)
                if uri is None:
                    break
                await ctx.session.send_notification(
                    ResourceUpdatedNotification(
                        params=ResourceUpdatedNotificationParams.model_validate(
                            {"uri": uri, "_meta": meta}
                        )
                    ),
                    related_request_id=ctx.request_id,
                )
        except TimeoutError:
            pass
        finally:
            if entry in state["listeners"]:
                state["listeners"].remove(entry)
        return SubscriptionsListenResult.model_validate({"_meta": meta})

    def trigger_upstream_resource(uri: str) -> None:
        loop = state["loop"]
        if loop is None:
            return
        for uris, queue in list(state["listeners"]):
            if uri in uris:
                loop.call_soon_threadsafe(queue.put_nowait, uri)

    state["trigger"] = trigger_upstream_resource

    server: McpServerApp[Any] = McpServerApp(
        "upstream-live",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        on_list_resources=list_resources,
        on_read_resource=read_resource,
        on_subscriptions_listen=subscriptions_listen,
    )
    manager = StreamableHTTPSessionManager(server, stateless=True)
    stream = StreamableHTTPASGIApp(manager)

    class _AuthCapture:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            for k, v in scope.get("headers", ()):
                if k.lower() == b"authorization":
                    state["auths"].add(v.decode("latin-1"))
            await stream(scope, receive, send)

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def lifespan(app: Starlette) -> Any:
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", endpoint=_AuthCapture())], lifespan=lifespan), state


@pytest.mark.django_db(transaction=True)
def test_progress_reaches_only_requesting_client_and_is_bounded(
    settings: DjangoSettings,
) -> None:
    upstream_app, state = _progress_and_listen_upstream()
    with serve(upstream_app) as up_addr:
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({up_addr}),
            calls_per_minute=40,
            calls_at_once=8,
        )
        org = create_organization("Org Progreso", SERVER)
        project = create_project(org, "App", SERVER)
        server = create_server(
            org,
            "srv",
            f"http://{up_addr}/mcp",
            Credential.bearer(Secret(UPSTREAM_TOKEN)),
            SERVER,
        )
        check_server(server, SERVER, discover_for(org))
        work = ServerTool.objects.in_organization(org).get(name="work")
        flood = ServerTool.objects.in_organization(org).get(name="flood")
        accept_tool(work, work.fingerprint, [Effect.READ], SERVER)
        accept_tool(flood, flood.fingerprint, [Effect.READ], SERVER)
        pub_work = publish_tool(work, SERVER)
        pub_flood = publish_tool(flood, SERVER)

        key_a, sec_a = create_key(project, "Clave A", 10, SERVER)
        key_b, sec_b = create_key(project, "Clave B", 10, SERVER)
        grant_tool(work, key_a, SERVER)
        grant_tool(flood, key_a, SERVER)
        grant_tool(work, key_b, SERVER)

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_concurrent() -> None:
                seen_a: list[tuple[float, float | None, str | None]] = []
                seen_c: list[tuple[float, float | None, str | None]] = []
                seen_b_unexpected: list[Any] = []

                async def cb_a(progress: float, total: float | None, message: str | None) -> None:
                    seen_a.append((progress, total, message))

                async def cb_c(progress: float, total: float | None, message: str | None) -> None:
                    seen_c.append((progress, total, message))

                async def on_msg_b(message: Any) -> None:
                    if getattr(message, "method", None) == "notifications/progress":
                        seen_b_unexpected.append(message)

                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {sec_a.reveal()}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {sec_b.reveal()}"}) as hb,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {sec_b.reveal()}"}) as hc,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb),
                        message_handler=on_msg_b,
                    ) as cb,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hc)) as cc,
                ):
                    res_a, res_b, res_c = await asyncio.gather(
                        ca.call_tool(pub_work, {"tag": "A"}, progress_callback=cb_a),
                        cb.call_tool(pub_work, {"tag": "B"}),
                        cc.call_tool(pub_work, {"tag": "C"}, progress_callback=cb_c),
                    )
                    assert res_a.content[0].text == "hecho:A"  # type: ignore[union-attr]
                    assert res_b.content[0].text == "hecho:B"  # type: ignore[union-attr]
                    assert res_c.content[0].text == "hecho:C"  # type: ignore[union-attr]

                    # A solo ve su propio progreso, saneado y acotado.
                    assert len(seen_a) == 3
                    assert all(m is not None and m.startswith("A:") for _, _, m in seen_a)
                    mid = seen_a[1][2]
                    assert mid is not None
                    assert "\u202e" not in mid
                    assert "\x00" not in mid
                    assert len(mid) <= MAX_PROGRESS_MESSAGE

                    # C solo ve su propio progreso, nunca el de A.
                    assert len(seen_c) == 3
                    assert all(m is not None and m.startswith("C:") for _, _, m in seen_c)

                    # B no pidió progreso: jamás recibe notificaciones de progreso.
                    assert seen_b_unexpected == []

                    # Tope por llamada contra inundación de un servidor hostil.
                    flood_seen: list[tuple[float, float | None, str | None]] = []

                    async def cb_flood(
                        progress: float, total: float | None, message: str | None
                    ) -> None:
                        flood_seen.append((progress, total, message))

                    res_flood = await ca.call_tool(pub_flood, {}, progress_callback=cb_flood)
                    assert res_flood.content[0].text == "flood-ok"  # type: ignore[union-attr]
                    assert len(flood_seen) == MAX_PROGRESS_EVENTS

            anyio.run(run_concurrent)
        assert state["auths"] == {f"Bearer {UPSTREAM_TOKEN}"}


@pytest.mark.django_db(transaction=True)
def test_subscriptions_listen_isolates_clients_orgs_gateways_and_resources(
    settings: DjangoSettings,
) -> None:
    upstream_app, state = _progress_and_listen_upstream()
    with serve(upstream_app) as up_addr:
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({up_addr}),
            calls_per_minute=40,
            calls_at_once=8,
        )
        org1 = create_organization("Org Uno", SERVER)
        proj1 = create_project(org1, "App Uno", SERVER)
        srv1 = create_server(
            org1,
            "docs",
            f"http://{up_addr}/mcp",
            Credential.bearer(Secret(UPSTREAM_TOKEN)),
            SERVER,
        )
        check_server(srv1, SERVER, discover_for(org1))

        tool1 = ServerTool.objects.in_organization(org1).get(name="work")
        accept_tool(tool1, tool1.fingerprint, [Effect.READ], SERVER)
        publish_tool(tool1, SERVER)

        cap_status = ServerCapability.objects.in_organization(org1).get(
            kind=CapabilityKind.RESOURCE.value, name="status"
        )
        cap_private = ServerCapability.objects.in_organization(org1).get(
            kind=CapabilityKind.RESOURCE.value, name="private"
        )
        accept_capability(cap_status, cap_status.fingerprint, [Effect.READ], SERVER)
        accept_capability(cap_private, cap_private.fingerprint, [Effect.READ], SERVER)
        uri_status = publish_capability(cap_status, SERVER)
        uri_private = publish_capability(cap_private, SERVER)

        key_a1, sec_a1 = create_key(proj1, "Clave A1", 10, SERVER)
        _key_a2, sec_a2 = create_key(proj1, "Clave A2", 10, SERVER)
        grant_capability(cap_status, key_a1, SERVER)
        # key_a2 no tiene ningún recurso concedido; key_a1 tampoco tiene uri_private.

        # Gateway dedicado en Org 1
        gw1 = create_gateway(org1, "dedicado", SERVER, project=proj1, name="Dedicado")

        # Otra organización completamente separada
        org2 = create_organization("Org Dos", SERVER)
        proj2 = create_project(org2, "App Dos", SERVER)
        _key_b1, sec_b1 = create_key(proj2, "Clave B1", 10, SERVER)

        hub = ChangeHub(max_subscribers=16, max_per_identity=4, max_queue=16, max_seconds=15.0)
        app = asgi.create(settings.KRONMCP, changes=hub)
        with serve(app) as gw_addr:

            async def run_listen() -> None:
                got_a1: list[Any] = []
                got_a2: list[Any] = []
                got_b1: list[Any] = []
                got_gw1: list[Any] = []

                async with (
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {sec_a1.reveal()}"}
                    ) as h1,
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {sec_a2.reveal()}"}
                    ) as h2,
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {sec_b1.reveal()}"}
                    ) as h3,
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {sec_a1.reveal()}"}
                    ) as hg,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=h1)) as ca1,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=h2)) as ca2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=h3)) as cb1,
                    Client(
                        streamable_http_client(f"http://{gw_addr}/g/{gw1.id}/mcp", http_client=hg)
                    ) as cgw,
                    ca1.listen(
                        tools_list_changed=True,
                        resource_subscriptions=[uri_status, uri_private],
                    ) as sub_a1,
                    ca2.listen(
                        tools_list_changed=True,
                        resource_subscriptions=[uri_status],
                    ) as sub_a2,
                    cb1.listen(tools_list_changed=True) as sub_b1,
                    cgw.listen(tools_list_changed=True) as sub_gw1,
                ):
                    # A-01: solo se reconocen recursos concedidos a cada identidad.
                    assert sub_a1.honored.resource_subscriptions == [uri_status]
                    assert not sub_a2.honored.resource_subscriptions
                    assert hub.subscriber_count == 4

                    async def drain(sub: Any, bucket: list[Any]) -> None:
                        async for ev in sub:
                            bucket.append(ev)

                    tasks = [
                        asyncio.create_task(drain(sub_a1, got_a1)),
                        asyncio.create_task(drain(sub_a2, got_a2)),
                        asyncio.create_task(drain(sub_b1, got_b1)),
                        asyncio.create_task(drain(sub_gw1, got_gw1)),
                    ]
                    try:
                        # Espera breve a que el observador remoto quede conectado.
                        for _ in range(40):
                            if state["listeners"]:
                                break
                            await asyncio.sleep(0.05)

                        # 1. Concesión dirigida solo a key_a1 en /mcp.
                        hub.publish(
                            ChangeEvent(
                                ChangeKind.TOOLS_LIST_CHANGED,
                                str(org1.id),
                                gateway_id="",
                                identity_id=str(key_a1.id),
                            )
                        )
                        # 2. Aviso del servidor remoto sobre docs://live/status (URI interna).
                        state["trigger"]("docs://live/status")
                        # 3. Cambio exclusivo del gateway dedicado gw1.
                        hub.publish(
                            ChangeEvent(
                                ChangeKind.TOOLS_LIST_CHANGED,
                                str(org1.id),
                                gateway_id=str(gw1.id),
                            )
                        )

                        for _ in range(40):
                            if len(got_a1) >= 2 and len(got_gw1) >= 1:
                                break
                            await asyncio.sleep(0.05)
                        # Pequeña pausa extra para comprobar que no llega nada indebido a otros.
                        await asyncio.sleep(0.15)
                    finally:
                        for task in tasks:
                            task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)

                assert any(isinstance(ev, ToolsListChanged) for ev in got_a1)
                # Recibe la URI pública, jamás la URI interna docs://live/status.
                assert ResourceUpdated(uri=uri_status) in got_a1
                assert not any(
                    isinstance(ev, ResourceUpdated) and ev.uri.startswith("docs://")
                    for ev in got_a1
                )
                assert any(isinstance(ev, ToolsListChanged) for ev in got_gw1)
                # A2 (otra clave en misma org) y B1 (otra org) no reciben nada.
                assert got_a2 == []
                assert got_b1 == []

            anyio.run(run_listen)

        # Al cerrar todas las conexiones no queda ningún suscriptor retenido en memoria.
        for _ in range(20):
            if hub.subscriber_count == 0:
                break
            anyio.run(asyncio.sleep, 0.05)
        assert hub.subscriber_count == 0

        # Comprobar también la integración real con registry (transaction.on_commit -> default_hub).
        from core.changes import default_hub

        def trigger_registry_events() -> None:
            try:
                grant_tool(tool1, key_a1, SERVER)
                publish_to_gateway(gw1, tool1, SERVER)
                grant_in_gateway(gw1, tool1, key_a1, SERVER)
            finally:
                connection.close()

        async def verify_on_commit() -> None:
            spec_main = SubscriptionSpec(
                organization_id=str(org1.id),
                identity_id=str(key_a1.id),
                gateway_id="",
                tools_list_changed=True,
            )
            spec_gw = SubscriptionSpec(
                organization_id=str(org1.id),
                identity_id=str(key_a1.id),
                gateway_id=str(gw1.id),
                tools_list_changed=True,
            )
            spec_other = SubscriptionSpec(
                organization_id=str(org2.id),
                identity_id="other",
                gateway_id="",
                tools_list_changed=True,
            )
            with (
                default_hub().subscribe(spec_main) as h_main,
                default_hub().subscribe(spec_gw) as h_gw,
                default_hub().subscribe(spec_other) as h_other,
            ):
                await anyio.to_thread.run_sync(trigger_registry_events)
                async with asyncio.timeout(2.0):
                    ev_main = await h_main.next_event()
                async with asyncio.timeout(2.0):
                    ev_gw = await h_gw.next_event()
                try:
                    async with asyncio.timeout(0.1):
                        ev_other = await h_other.next_event()
                except TimeoutError:
                    ev_other = None
                assert ev_main is not None
                assert ev_main.kind is ChangeKind.TOOLS_LIST_CHANGED
                assert ev_gw is not None
                assert ev_gw.kind is ChangeKind.TOOLS_LIST_CHANGED
                assert ev_other is None

        anyio.run(verify_on_commit)


@pytest.mark.django_db(transaction=True)
def test_change_hub_bounds_subscribers_identities_uris_queue_and_lifetime(
    settings: DjangoSettings,
) -> None:
    # 1. Topes en memoria de ChangeHub y BoundedProgress.
    async def check_bounds() -> None:
        hub = ChangeHub(max_subscribers=2, max_per_identity=1, max_queue=4, max_uris=2)
        spec_a = SubscriptionSpec(
            organization_id="org-1",
            identity_id="id-a",
            tools_list_changed=True,
            resource_subscriptions=frozenset(f"kronmcp://s/resources/r{i}" for i in range(20)),
        )
        spec_b = SubscriptionSpec(
            organization_id="org-1", identity_id="id-b", tools_list_changed=True
        )
        spec_c = SubscriptionSpec(
            organization_id="org-1", identity_id="id-c", tools_list_changed=True
        )

        with hub.subscribe(spec_a) as h_a:
            # Límite por identidad (max_per_identity=1)
            with pytest.raises(SubscriptionLimitExceeded), hub.subscribe(spec_a):
                pass
            # Cola acotada (max_queue=4): 20 eventos distintos nunca superan 4 en memoria.
            for i in range(20):
                h_a.enqueue(
                    ChangeEvent(
                        ChangeKind.RESOURCE_UPDATED,
                        "org-1",
                        uri=f"kronmcp://s/resources/r{i}",
                    )
                )
            assert h_a.pending == 4
            assert h_a.dropped == 16

            # Duplicados fusionados: no consumen cola adicional.
            h_a.enqueue(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, "org-1"))
            before = h_a.pending
            for _ in range(50):
                h_a.enqueue(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, "org-1"))
            assert h_a.pending == before

            with (
                hub.subscribe(spec_b),
                pytest.raises(SubscriptionLimitExceeded),
                hub.subscribe(spec_c),
            ):
                pass

        assert hub.subscriber_count == 0
        assert hub.identity_count("id-a") == 0

        # Tope de progreso en memoria.
        delivered: list[tuple[float, float | None, str | None]] = []

        async def sink(progress: float, total: float | None, message: str | None) -> None:
            delivered.append((progress, total, message))

        bounded = BoundedProgress(sink, max_events=3, max_message=10)
        await bounded(float("inf"), 1, "bad")
        for idx in range(10):
            await bounded(idx, 10, "0123456789abcdef")
        assert len(delivered) == 3
        assert all(m == "0123456789" for _, _, m in delivered)
        assert bounded.dropped == 8

    anyio.run(check_bounds)

    # 2. Cierre ordenado por tiempo de vida (max_seconds) y rechazo por exceso de URIs sobre HTTP.
    org = create_organization("Org Limites", SERVER)
    project = create_project(org, "App", SERVER)
    _key, secret = create_key(project, "Clave", 10, SERVER)
    short_hub = ChangeHub(max_subscribers=4, max_per_identity=1, max_uris=2, max_seconds=0.35)
    app = asgi.create(settings.KRONMCP, changes=short_hub)

    with serve(app) as gw_addr:

        async def check_http_caps() -> None:
            async with (
                httpx2.AsyncClient(headers={"Authorization": f"Bearer {secret.reveal()}"}) as h,
                Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=h)) as client,
            ):
                # Exceso de URIs -> error de protocolo inmediato.
                with pytest.raises(MCPError, match="Como mucho 2 recursos"):
                    async with client.listen(
                        resource_subscriptions=[
                            "kronmcp://s/resources/1",
                            "kronmcp://s/resources/2",
                            "kronmcp://s/resources/3",
                        ]
                    ):
                        pass

                # Tiempo de vida acotado -> cierra limpiamente sin colgarse ni retener memoria.
                async with client.listen(tools_list_changed=True) as sub:
                    received = [ev async for ev in sub]
                    assert received == []

        anyio.run(check_http_caps)

    assert short_hub.subscriber_count == 0

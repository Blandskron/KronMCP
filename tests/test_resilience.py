"""T2-09: salud por servidor, circuit breaker, aislamiento de latencia y reintento repetible."""

import asyncio
import dataclasses
import threading
import time
from typing import Any

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server as SdkServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import CallToolResult, ListToolsResult, TextContent, Tool
from pytest_django import Settings as DjangoSettings
from samples import definition, serve
from test_publishing import key_of
from test_registry import PASSWORD, READ, URL, Remote, tools

from access.services import NewUser, create_admin
from audit.models import Event
from audit.services import SERVER
from config import asgi
from config.discovery import discover
from core.errors import (
    BlockedAddress,
    UnsafeResponse,
    UpstreamRejected,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from engine.engine import Engine, Identity
from engine.resilience import CircuitState, HealthStatus, Policy, Resilience
from manifest.model import InvalidManifest, parse
from manifest.services import apply as apply_manifest
from registry.gateways import (
    create_gateway,
    grant_in_gateway,
    granted_in_gateway,
    publish_to_gateway,
)
from registry.publishing import grant_tool, granted_to, publish_tool
from registry.services import CannotAccept, accept_tool, check_server, create_server
from tenancy.services import create_organization
from tools.model import Effect, Publication, Result, namespaced
from tools.server import Server

TEXT = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}


def _pub(server: str, name: str, *, repeatable: bool = False) -> Publication:
    return Publication(
        name=namespaced(server, name),
        server=server,
        definition=definition(name, TEXT),
        effects=frozenset({Effect.READ}),
        repeatable=repeatable,
    )


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- Declaración explícita de repetible (modelo, dominio, manifiesto)


def test_publication_repeatable_defaults_false_and_rejects_irreversible() -> None:
    normal = _pub("demo", "echo")
    assert normal.repeatable is False

    repeatable = _pub("demo", "echo", repeatable=True)
    assert repeatable.repeatable is True

    with pytest.raises(ValueError, match="irreversible"):
        Publication(
            name="demo__nuke",
            server="demo",
            definition=definition("nuke"),
            effects=frozenset({Effect.IRREVERSIBLE}),
            repeatable=True,
        )


@pytest.mark.django_db
def test_accept_tool_repeatable_flows_to_publishing_and_gateways() -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org = create_organization("Una", SERVER)
    server = create_server(org, "demo", URL, None, admin)
    check_server(server, admin, Remote(definition("echo"), definition("burn")))

    echo = tools(server)["echo"]
    burn = tools(server)["burn"]

    with pytest.raises(CannotAccept, match="irreversible"):
        accept_tool(burn, burn.fingerprint, [Effect.IRREVERSIBLE], admin, repeatable=True)

    rev1 = accept_tool(echo, echo.fingerprint, READ, admin)
    assert rev1.repeatable is False
    assert Event.objects.get(action="tool.accepted", target_id=str(echo.pk)).details == {
        "revision": str(rev1.pk)
    }

    # Cambiar repeatable crea otra revisión auditable.
    rev2 = accept_tool(echo, echo.fingerprint, READ, admin, repeatable=True)
    assert rev2.pk != rev1.pk
    assert rev2.repeatable is True
    events = list(
        Event.objects.filter(action="tool.accepted", target_id=str(echo.pk)).order_by("id")
    )
    assert events[-1].details == {"revision": str(rev2.pk), "repeatable": True}

    key, _ = key_of(org, admin)
    publish_tool(echo, admin)
    grant_tool(echo, key, admin)
    assert granted_to(key.pk)[0].publication.repeatable is True

    gw = create_gateway(org, "app", admin)
    publish_to_gateway(gw, echo, admin, alias="eco")
    grant_in_gateway(gw, echo, key, admin)
    in_gw = granted_in_gateway(key.pk, gw.pk)
    assert in_gw is not None
    assert in_gw[0].publication.repeatable is True


@pytest.mark.django_db
def test_manifest_supports_optional_repeatable_and_rejects_irreversible() -> None:
    echo = definition("echo")
    text = f"""
version = 1
project = "demo"

[servers.s]
mcp = "{URL}"

[servers.s.tools.echo]
effects = ["read"]
fingerprint = "{echo.fingerprint}"
repeatable = true
"""
    parsed = parse(text)
    assert parsed.servers[0].tools[0].repeatable is True

    server = Server("s", URL)
    apply_manifest(parsed, {"s": server}, Remote(echo))
    from registry.models import ServerTool
    from tenancy.models import Organization

    org = Organization.objects.get(name="demo")
    stored = ServerTool.objects.in_organization(org).select_related("accepted").get(name="echo")
    assert stored.accepted is not None
    assert stored.accepted.repeatable is True

    bad = text.replace('effects = ["read"]', 'effects = ["irreversible"]')
    with pytest.raises(InvalidManifest, match="irreversible"):
        parse(bad)


# --- Reintento SOLO para herramientas declaradas repetibles (ADR-11 / A-16)


@pytest.mark.parametrize(
    "error",
    [
        UpstreamUnavailable("sin conexión"),
        UpstreamUncertain("corte"),
        TimeoutError(),
    ],
)
def test_non_repeatable_tool_is_never_retried(error: Exception) -> None:
    calls = 0

    async def failing(publication: Publication, arguments: dict[str, Any]) -> Result:
        nonlocal calls
        calls += 1
        raise error

    resilience = Resilience(
        Policy(failure_threshold=5, max_retries=3, backoff_seconds=0.0, max_backoff_seconds=0.0)
    )
    pub = _pub("demo", "echo", repeatable=False)
    engine = Engine([pub], failing, resilience=resilience)
    outcome = anyio.run(engine.call, Identity("k", frozenset({pub.name})), pub.name, {"text": "x"})

    assert outcome.code in {"upstream_unavailable", "upstream_uncertain", "timeout"}
    assert calls == 1
    health = resilience.health("demo")
    assert (health.total_calls, health.total_failures, health.total_retries) == (1, 1, 0)
    assert health.status is HealthStatus.DEGRADED


def test_repeatable_tool_retries_transient_failures_with_backoff_and_succeeds() -> None:
    calls = 0
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    async def flaky(publication: Publication, arguments: dict[str, Any]) -> Result:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise UpstreamUnavailable("corte 1")
        if calls == 2:
            raise TimeoutError()
        return Result(({"type": "text", "text": "ok"},))

    resilience = Resilience(
        Policy(
            failure_threshold=2,
            max_retries=2,
            backoff_seconds=0.1,
            max_backoff_seconds=0.5,
        ),
        sleep=fake_sleep,
    )
    pub = _pub("demo", "echo", repeatable=True)
    engine = Engine([pub], flaky, resilience=resilience)
    outcome = anyio.run(engine.call, Identity("k", frozenset({pub.name})), pub.name, {"text": "x"})

    assert outcome.result is not None
    assert outcome.result.content[0]["text"] == "ok"
    assert calls == 3
    assert sleeps == [0.1, 0.2]
    health = resilience.health("demo")
    assert health.status is HealthStatus.HEALTHY
    assert (health.total_calls, health.total_failures, health.total_retries) == (1, 0, 2)


@pytest.mark.parametrize(
    "error",
    [
        BlockedAddress("bloqueada"),
        UpstreamRejected("rechazada"),
        UnsafeResponse("redirige"),
    ],
)
def test_deterministic_and_security_errors_never_retry_or_open_circuit(error: Exception) -> None:
    calls = 0

    async def refuse(publication: Publication, arguments: dict[str, Any]) -> Result:
        nonlocal calls
        calls += 1
        raise error

    resilience = Resilience(
        Policy(failure_threshold=1, max_retries=3, backoff_seconds=0.0, max_backoff_seconds=0.0)
    )
    pub = _pub("demo", "echo", repeatable=True)
    engine = Engine([pub], refuse, resilience=resilience)
    outcome = anyio.run(engine.call, Identity("k", frozenset({pub.name})), pub.name, {"text": "x"})

    assert outcome.code == error.code if hasattr(error, "code") else True
    assert calls == 1
    health = resilience.health("demo")
    assert health.status is HealthStatus.HEALTHY
    assert health.circuit is CircuitState.CLOSED
    assert (health.total_failures, health.total_retries) == (0, 0)


# --- Salud y circuit breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED / OPEN)


def test_circuit_breaker_lifecycle_and_single_half_open_probe() -> None:
    clock = FakeClock()
    resilience = Resilience(
        Policy(
            failure_threshold=2,
            recovery_seconds=30.0,
            max_retries=0,
            attempt_timeout=None,
        ),
        clock=clock,
    )
    pub = _pub("srv", "echo")
    identity = Identity("k", frozenset({pub.name}))
    mode = {"fail": True, "calls": 0}

    async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
        mode["calls"] += 1
        if mode["fail"]:
            raise UpstreamUnavailable("caído")
        return Result(({"type": "text", "text": "vivo"},))

    engine = Engine([pub], invoke, resilience=resilience)

    assert resilience.health("srv").status is HealthStatus.HEALTHY

    # Fallo 1 -> DEGRADED, aún CLOSED.
    o1 = anyio.run(engine.call, identity, pub.name, {"text": "1"})
    assert o1.code == "upstream_unavailable"
    h1 = resilience.health("srv")
    assert (h1.status, h1.circuit, h1.consecutive_failures) == (
        HealthStatus.DEGRADED,
        CircuitState.CLOSED,
        1,
    )

    # Fallo 2 -> alcanza umbral -> OPEN / UNHEALTHY.
    o2 = anyio.run(engine.call, identity, pub.name, {"text": "2"})
    assert o2.code == "upstream_unavailable"
    h2 = resilience.health("srv")
    assert (h2.status, h2.circuit, h2.consecutive_failures) == (
        HealthStatus.UNHEALTHY,
        CircuitState.OPEN,
        2,
    )

    # Con circuito abierto: rechaza al instante sin llamar al servidor.
    clock.advance(10.0)
    o3 = anyio.run(engine.call, identity, pub.name, {"text": "3"})
    assert o3.code == "circuit_open"
    assert "No se envió nada" in o3.message
    assert mode["calls"] == 2
    assert resilience.health("srv").total_rejected == 1

    # Pasa el periodo de recuperación -> HALF_OPEN / DEGRADED; si la prueba falla, reabre.
    clock.advance(25.0)
    assert resilience.health("srv").circuit is CircuitState.HALF_OPEN
    o4 = anyio.run(engine.call, identity, pub.name, {"text": "4"})
    assert o4.code == "upstream_unavailable"
    assert mode["calls"] == 3
    assert resilience.health("srv").circuit is CircuitState.OPEN

    # Otra ventana de recuperación: solo una llamada actúa como prueba; si acierta, cierra.
    clock.advance(31.0)
    mode["fail"] = False
    entered = asyncio.Event()
    release = asyncio.Event()

    async def probe_invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
        mode["calls"] += 1
        entered.set()
        await release.wait()
        return Result(({"type": "text", "text": "recuperado"},))

    probe_engine = Engine([pub], probe_invoke, resilience=resilience)

    async def run_half_open_race() -> tuple[Any, Any]:
        task1 = asyncio.create_task(probe_engine.call(identity, pub.name, {"text": "probe"}))
        await entered.wait()
        second = await probe_engine.call(identity, pub.name, {"text": "concurrent"})
        release.set()
        first = await task1
        return first, second

    first, second = asyncio.run(run_half_open_race())
    assert second.code == "circuit_open"
    assert first.result is not None
    assert first.result.content[0]["text"] == "recuperado"
    final = resilience.health("srv")
    assert (final.status, final.circuit, final.consecutive_failures, final.in_flight) == (
        HealthStatus.HEALTHY,
        CircuitState.CLOSED,
        0,
        0,
    )


def test_cancelling_half_open_probe_releases_slot_cleanly() -> None:
    clock = FakeClock()
    resilience = Resilience(
        Policy(failure_threshold=1, recovery_seconds=5.0, attempt_timeout=None), clock=clock
    )
    pub = _pub("srv", "echo")
    identity = Identity("k", frozenset({pub.name}))

    async def fail_once(publication: Publication, arguments: dict[str, Any]) -> Result:
        raise UpstreamUnavailable("down")

    anyio.run(
        Engine([pub], fail_once, resilience=resilience).call, identity, pub.name, {"text": "x"}
    )
    assert resilience.health("srv").circuit is CircuitState.OPEN
    clock.advance(6.0)

    entered = asyncio.Event()

    async def hanging(publication: Publication, arguments: dict[str, Any]) -> Result:
        entered.set()
        await asyncio.sleep(60)
        return Result(())

    async def cancel_probe() -> None:
        task = asyncio.create_task(
            Engine([pub], hanging, resilience=resilience).call(identity, pub.name, {"text": "x"})
        )
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel_probe())
    h = resilience.health("srv")
    assert (h.circuit, h.in_flight) == (CircuitState.HALF_OPEN, 0)

    # La siguiente prueba sí puede entrar y cerrar el circuito.
    async def ok(publication: Publication, arguments: dict[str, Any]) -> Result:
        return Result(({"type": "text", "text": "ok"},))

    recovered = anyio.run(
        Engine([pub], ok, resilience=resilience).call, identity, pub.name, {"text": "ok"}
    )
    assert recovered.result is not None
    assert resilience.health("srv").status is HealthStatus.HEALTHY


# --- Aislamiento entre servidores: un servidor lento no retrasa a los demás


def test_slow_server_does_not_delay_healthy_server_and_hits_bulkhead() -> None:
    resilience = Resilience(Policy(max_concurrent=2, failure_threshold=5, attempt_timeout=None))
    slow_pub = _pub("lento", "echo")
    fast_pub = _pub("rapido", "echo")
    identity = Identity("k", frozenset({slow_pub.name, fast_pub.name}))

    slow_entered = asyncio.Event()
    slow_release = asyncio.Event()
    slow_active = 0

    async def invoke(publication: Publication, arguments: dict[str, Any]) -> Result:
        nonlocal slow_active
        if publication.server == "lento":
            slow_active += 1
            if slow_active == 2:
                slow_entered.set()
            await slow_release.wait()
            return Result(({"type": "text", "text": "tarde"},))
        return Result(({"type": "text", "text": "rapido"},))

    engine = Engine([slow_pub, fast_pub], invoke, resilience=resilience)

    async def scenario() -> tuple[Any, list[Any], float]:
        t1 = asyncio.create_task(engine.call(identity, slow_pub.name, {"text": "1"}))
        t2 = asyncio.create_task(engine.call(identity, slow_pub.name, {"text": "2"}))
        await slow_entered.wait()

        # Una tercera llamada al servidor lento falla al instante por tope por servidor.
        overflow = await engine.call(identity, slow_pub.name, {"text": "3"})

        # Mientras el lento sigue bloqueado, el rápido responde sin ningún retraso.
        started = time.monotonic()
        fast_results = await asyncio.gather(
            *(engine.call(identity, fast_pub.name, {"text": str(i)}) for i in range(10))
        )
        fast_elapsed = time.monotonic() - started

        slow_release.set()
        await asyncio.gather(t1, t2)
        return overflow, list(fast_results), fast_elapsed

    overflow, fast_results, fast_elapsed = asyncio.run(scenario())
    assert overflow.code == "server_busy"
    assert "No se envió nada" in overflow.message
    assert all(
        r.result is not None and r.result.content[0]["text"] == "rapido" for r in fast_results
    )
    assert fast_elapsed < 1.0
    assert resilience.health("rapido").status is HealthStatus.HEALTHY
    assert resilience.health("lento").total_rejected == 1


# --- Pruebas reales por HTTP extremo a extremo


def _mcp_app(
    name: str,
    *,
    delay: float = 0.0,
    fail_first: int = 0,
    fail_always: bool = False,
    counter: list[int] | None = None,
    block_event: threading.Event | None = None,
) -> Any:
    """Servidor MCP real con retardo, fallos transitorios o fallo permanente."""
    seen = counter if counter is not None else []
    tool = Tool(name="echo", description="Eco", input_schema=TEXT)

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(tools=[tool])

    async def call_tool(ctx: Any, params: Any) -> CallToolResult:
        seen.append(1)
        if block_event is not None:
            await anyio.to_thread.run_sync(block_event.wait, 10.0)
        elif delay > 0:
            await asyncio.sleep(delay)
        if fail_always or len(seen) <= fail_first:
            raise RuntimeError("fallo interno del servidor")
        return CallToolResult(
            content=[TextContent(type="text", text=f"{name}: {params.arguments['text']}")]
        )

    sdk: SdkServer[Any] = SdkServer(name, on_list_tools=list_tools, on_call_tool=call_tool)
    return sdk.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


def _call_mcp(url: str, key: str, tool: str, text: str) -> Any:
    async def go() -> Any:
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            return await client.call_tool(tool, {"text": text})

    return anyio.run(go)


def test_http_repeatable_retries_while_non_repeatable_does_not(
    transactional_db: None, settings: DjangoSettings
) -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    flaky_calls: list[int] = []
    once_calls: list[int] = []

    with (
        serve(_mcp_app("flaky", fail_first=1, counter=flaky_calls)) as flaky_host,
        serve(_mcp_app("once", fail_first=1, counter=once_calls)) as once_host,
    ):
        settings.KRONMCP = dataclasses.replace(
            settings.KRONMCP, private_servers=frozenset({flaky_host, once_host})
        )
        org = create_organization("Una", SERVER)
        s_flaky = create_server(org, "rep", f"http://{flaky_host}/mcp", None, admin)
        s_once = create_server(org, "una", f"http://{once_host}/mcp", None, admin)
        check_server(s_flaky, admin, discover)
        check_server(s_once, admin, discover)

        t_rep = tools(s_flaky)["echo"]
        t_once = tools(s_once)["echo"]
        accept_tool(t_rep, t_rep.fingerprint, READ, admin, repeatable=True)
        accept_tool(t_once, t_once.fingerprint, READ, admin, repeatable=False)
        publish_tool(t_rep, admin)
        publish_tool(t_once, admin)
        key, secret = key_of(org, admin)
        grant_tool(t_rep, key, admin)
        grant_tool(t_once, key, admin)

        resilience = Resilience(
            Policy(failure_threshold=3, max_retries=2, backoff_seconds=0.02, attempt_timeout=5.0)
        )
        with serve(asgi.create(settings.KRONMCP, resilience=resilience)) as gw:
            url = f"http://{gw}/mcp"
            # Repetible: falla el 1.º intento, reintenta y tiene éxito en el 2.º.
            ok = _call_mcp(url, secret, "rep__echo", "hola")
            assert (ok.is_error, ok.content[0].text) == (False, "flaky: hola")
            assert len(flaky_calls) == 2

            # No repetible: falla el 1.º intento y NO se reintenta nunca.
            err = _call_mcp(url, secret, "una__echo", "hola")
            assert err.is_error is True
            assert len(once_calls) == 1


def test_http_slow_or_broken_server_is_isolated_from_fast_and_other_organizations(
    transactional_db: None, settings: DjangoSettings
) -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    release_slow = threading.Event()
    broken_calls: list[int] = []

    with (
        serve(_mcp_app("lento", block_event=release_slow)) as slow_host,
        serve(_mcp_app("roto", fail_always=True, counter=broken_calls)) as broken_host,
        serve(_mcp_app("rapido")) as fast_host,
    ):
        settings.KRONMCP = dataclasses.replace(
            settings.KRONMCP,
            private_servers=frozenset({slow_host, broken_host, fast_host}),
        )
        org_a = create_organization("Org A", SERVER)
        org_b = create_organization("Org B", SERVER)

        # Org A tiene un servidor lento, un servidor roto con slug "demo" y un servidor rápido.
        s_slow = create_server(org_a, "lento", f"http://{slow_host}/mcp", None, admin)
        s_broken = create_server(org_a, "demo", f"http://{broken_host}/mcp", None, admin)
        s_fast = create_server(org_a, "rapido", f"http://{fast_host}/mcp", None, admin)
        # Org B TAMBIÉN tiene un servidor con slug "demo", pero sano.
        s_other_demo = create_server(org_b, "demo", f"http://{fast_host}/mcp", None, admin)

        key_a, secret_a = key_of(org_a, admin, "a")
        key_b, secret_b = key_of(org_b, admin, "b")
        for srv, key in (
            (s_slow, key_a),
            (s_broken, key_a),
            (s_fast, key_a),
            (s_other_demo, key_b),
        ):
            check_server(srv, admin, discover)
            tool = tools(srv)["echo"]
            accept_tool(tool, tool.fingerprint, READ, admin)
            publish_tool(tool, admin)
            grant_tool(tool, key, admin)

        resilience = Resilience(
            Policy(
                failure_threshold=2,
                recovery_seconds=60.0,
                max_concurrent=1,
                attempt_timeout=0.4,
                max_retries=0,
            )
        )
        app = asgi.create(settings.KRONMCP, resilience=resilience)
        assert app.state.resilience is resilience

        with serve(app) as gw:
            url = f"http://{gw}/mcp"

            # 1. Org A dispara una llamada lenta (agota plazo) mientras rapido responde al momento.
            async def slow_vs_fast() -> tuple[Any, Any, float]:
                async with (
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {secret_a}"}, timeout=10
                    ) as http_slow,
                    httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {secret_a}"}, timeout=10
                    ) as http_fast,
                    Client(streamable_http_client(url, http_client=http_slow)) as c_slow,
                    Client(streamable_http_client(url, http_client=http_fast)) as c_fast,
                ):
                    slow_task = asyncio.create_task(c_slow.call_tool("lento__echo", {"text": "s"}))
                    await asyncio.sleep(0.08)
                    t0 = time.monotonic()
                    fast_ans = await c_fast.call_tool("rapido__echo", {"text": "ok"})
                    fast_dt = time.monotonic() - t0
                    slow_ans = await slow_task
                    return slow_ans, fast_ans, fast_dt

            try:
                slow_ans, fast_ans, fast_dt = anyio.run(slow_vs_fast)
            finally:
                release_slow.set()

            assert slow_ans.is_error
            assert slow_ans.content[0].text.startswith("timeout:")
            assert not fast_ans.is_error
            assert fast_ans.content[0].text == "rapido: ok"
            assert fast_dt < 0.35

            # 2. Dos fallos abren el corte de demo en Org A; el 3.º ni llega al servidor roto.
            assert _call_mcp(url, secret_a, "demo__echo", "1").is_error
            assert _call_mcp(url, secret_a, "demo__echo", "2").is_error
            cut = _call_mcp(url, secret_a, "demo__echo", "3")
            assert cut.is_error
            assert cut.content[0].text.startswith("circuit_open:")
            assert len(broken_calls) == 2
            assert resilience.health(str(s_broken.id)).status is HealthStatus.UNHEALTHY

            # 3. El servidor "demo" de Org B sigue sano: las organizaciones no se cortan entre sí.
            other_ok = _call_mcp(url, secret_b, "demo__echo", "b")
            assert not other_ok.is_error
            assert other_ok.content[0].text == "rapido: b"
            assert resilience.health(str(s_other_demo.id)).status is HealthStatus.HEALTHY

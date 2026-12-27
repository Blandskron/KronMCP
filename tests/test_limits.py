"""T1-09: cuánto puede pedir cada clave, y qué se guarda entre peticiones (seguridad, A-10)."""

import dataclasses
import json
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import anyio
import httpx2
import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from mcp import MCPError
from pytest_django import Settings as DjangoSettings
from samples import definition, publication, serve
from test_publishing import World, accept, admin, key_of, world
from test_registry import READ, URL, Remote, tools

from access.api_keys import revoke_key
from access.models import User
from audit.services import SERVER
from config import asgi
from engine.engine import Engine, Identity
from gateway.app import Access, build
from gateway.limits import Limited, Limits
from registry import publishing
from registry.definitions import Definitions
from registry.models import Revision
from registry.publishing import grant_tool, granted_to, publish_tool, withdraw_tool
from registry.services import accept_tool, check_server, create_server
from tenancy.services import create_organization
from tools.model import Definition, Result

__all__ = ["admin", "world"]


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def spent(limits: Limits, key: str, times: int) -> int:
    """Cuántas entran de ``times`` seguidas."""
    entered = 0
    for _ in range(times):
        try:
            limits.spend(key)
        except Limited:
            continue
        entered += 1
    return entered


# --- Las cuentas


def test_each_key_spends_its_own_and_recovers_it_little_by_little(clock: Clock) -> None:
    limits = Limits(60, 1, clock=clock)

    assert spent(limits, "a", 200) == 60
    assert spent(limits, "b", 1) == 1
    with pytest.raises(Limited) as error:
        limits.spend("a")
    assert (error.value.code, error.value.wait) == ("rate_limited", 1)

    # Una por segundo. Las 140 rechazadas no cuentan: insistir no castiga más.
    clock.now += 5
    assert spent(limits, "a", 200) == 5
    clock.now += 3600
    assert spent(limits, "a", 200) == 60


def test_the_wait_is_enough(clock: Clock) -> None:
    limits = Limits(2, 1, clock=clock)
    assert spent(limits, "a", 3) == 2
    with pytest.raises(Limited) as error:
        limits.spend("a")

    assert error.value.wait == 30
    clock.now += error.value.wait - 1
    assert spent(limits, "a", 1) == 0
    clock.now += 1
    assert spent(limits, "a", 1) == 1


def test_a_place_is_returned_even_after_a_failure() -> None:
    limits = Limits(1, 2)

    with limits.one("a"), limits.one("a"), limits.one("b"):
        with pytest.raises(Limited, match="2 peticiones a la vez") as error, limits.one("a"):
            pass
        assert error.value.code == "too_many_at_once"
    for _ in range(5):
        with pytest.raises(ZeroDivisionError), limits.one("a"):
            raise ZeroDivisionError
    assert limits._running == {}


def test_threads_do_not_spend_more_than_there_is() -> None:
    limits = Limits(50, 1, clock=lambda: 0.0)

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(lambda _: spent(limits, "a", 25), range(8))) == 50


def test_neither_memory_nor_the_log_grow_by_insisting(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    limits = Limits(1, 1, clock=clock)
    for number in range(100):
        spent(limits, f"k{number}", 50)

    assert len(caplog.records) == 100
    assert json.loads(caplog.records[0].message) == {
        "event": "limit.reached",
        "identity": "k0",
        "limit": "rate_limited",
    }
    clock.now += 61
    spent(limits, "otra", 1)
    assert (list(limits._owed), limits._told) == (["otra"], {})


# --- Por HTTP

ASK = {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}}


def ask(url: str, key: str, body: object = ASK, **options: Any) -> httpx2.Response:
    headers = {
        "Authorization": f"Bearer {key}",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    return httpx2.post(url, json=body, headers=headers, **{"timeout": 30, **options})


@contextmanager
def limited(world: World, settings: DjangoSettings, **limits: int) -> Iterator[str]:
    """Otro gateway sobre lo mismo, con otros límites."""
    with serve(asgi.create(dataclasses.replace(settings.KRONMCP, **limits))) as host:
        yield f"http://{host}/mcp"


def test_who_asks_too_much_waits_and_the_others_do_not(
    world: World, settings: DjangoSettings, caplog: pytest.LogCaptureFixture
) -> None:
    echo = accept(world.server, "echo", world.admin)
    publish_tool(echo, world.admin)
    key, value = key_of(world.server.organization, world.admin)
    _, other = key_of(world.server.organization, world.admin, "b")
    grant_tool(echo, key, world.admin)
    call = {"name": "demo__echo", "arguments": {"text": "hola"}}

    with limited(world, settings, calls_per_minute=2) as url:
        # Las claves que no valen no gastan nada de nadie.
        assert {ask(url, "kmcp_no-existe").status_code for _ in range(5)} == {401}
        assert [ask(url, value).status_code for _ in range(2)] == [200, 200]
        refused = ask(url, value, {**ASK, "method": "tools/call", "params": call})
        assert ask(url, other).status_code == 200

        # El cliente oficial enseña el motivo, no solo que falló.
        world.url = url
        with pytest.RaisesGroup(
            pytest.RaisesExc(MCPError, match="rate_limited"), flatten_subgroups=True
        ):
            world.call(value, "demo__echo", {"text": "hola"})

        # Una clave revocada no vale, tampoco para que le digan que espere.
        revoke_key(key, world.admin)
        assert ask(url, value).status_code == 401

    assert refused.status_code == 429
    assert 1 <= int(refused.headers["retry-after"]) <= 30
    assert refused.json()["error"]["message"].startswith("rate_limited: ")
    assert world.fake.calls == []
    assert value not in caplog.text


class Slow:
    """Una herramienta que no termina hasta que se le dice."""

    def __init__(self) -> None:
        self.entered = threading.Semaphore(0)
        self.finish = threading.Event()

    async def __call__(self, publication: Any, arguments: dict[str, Any]) -> Result:
        self.entered.release()
        # Se cancela si el cliente se va: el hilo que espera se abandona.
        await anyio.to_thread.run_sync(self.finish.wait, abandon_on_cancel=True)
        return Result(({"type": "text", "text": "hecho"},))


def test_a_key_cannot_take_every_place(caplog: pytest.LogCaptureFixture) -> None:
    slow = Slow()
    engine = Engine([publication()], slow)

    async def authenticate(key: str) -> Access | None:
        return Access(Identity(key, frozenset({"demo__echo"})), engine)

    body = {**ASK, "method": "tools/call"}
    body["params"] = {"name": "demo__echo", "arguments": {"text": "x"}}
    gateway = build(authenticate, hosts=["127.0.0.1:*"], limits=Limits(1000, 2))
    with serve(gateway) as host, ThreadPoolExecutor(4) as pool:
        url = f"http://{host}/mcp"
        try:
            # Uno que se cansa y se va devuelve su sitio.
            with pytest.raises(httpx2.TimeoutException):
                ask(url, "a", body, timeout=1)
            assert slow.entered.acquire(timeout=10)

            running = [pool.submit(ask, url, "a", body) for _ in range(2)]
            assert all(slow.entered.acquire(timeout=10) for _ in range(2))
            refused = ask(url, "a", body)
            other = pool.submit(ask, url, "b", body)
            assert slow.entered.acquire(timeout=10)
        finally:
            slow.finish.set()
        assert [each.result().status_code for each in (*running, other)] == [200, 200, 200]
        assert ask(url, "a", body).status_code == 200

    assert (refused.status_code, refused.headers["retry-after"]) == (429, "1")
    assert refused.json()["error"]["message"].startswith("too_many_at_once: ")


# --- Lo que se guarda


@pytest.fixture
def fresh(monkeypatch: pytest.MonkeyPatch) -> Definitions:
    found = Definitions()
    monkeypatch.setattr(publishing, "_definitions", found)
    return found


def test_definitions_are_checked_once_and_permissions_every_time(
    admin: User, fresh: Definitions, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked: list[str] = []
    load = Definition.load

    def count(text: str) -> Definition:
        checked.append(text)
        return load(text)

    server = create_server(create_organization("Una", SERVER), "demo", URL, None, admin)
    check_server(server, admin, Remote(*(definition(f"t{n}") for n in range(12))))
    key, _ = key_of(server.organization, admin)
    for name in tools(server):
        tool = accept(server, name, admin)
        publish_tool(tool, admin)
        grant_tool(tool, key, admin)
    monkeypatch.setattr(Definition, "load", count)

    first = granted_to(key.pk)
    assert (len(first), len(checked)) == (12, 12)
    # Ni una consulta por herramienta, ni sus textos.
    with CaptureQueriesContext(connection) as queries:
        assert granted_to(key.pk) == first
    assert (len(queries), len(checked)) == (2, 12)
    assert '"registry_revision"."definition"' not in str(queries.captured_queries)

    # Aceptar otra versión, reclasificar y retirar se notan en la siguiente.
    check_server(server, admin, Remote(definition("t0", description="Otra."), definition("t1")))
    accept(server, "t0", admin)
    [t1] = [tool for name, tool in tools(server).items() if name == "t1"]
    accept_tool(t1, t1.fingerprint, ["delete"], admin)  # type: ignore[list-item]
    now = {item.publication.name: item.publication for item in granted_to(key.pk)}
    assert set(now) == {"demo__t0", "demo__t1"}
    assert now["demo__t0"].definition.description == "Otra."
    assert now["demo__t1"].needs_approval
    withdraw_tool(t1, key, admin)
    assert [item.publication.name for item in granted_to(key.pk)] == ["demo__t0"]


def test_the_memory_of_definitions_has_an_end(admin: User) -> None:
    server = create_server(create_organization("Una", SERVER), "demo", URL, None, admin)
    check_server(server, admin, Remote(*(definition(f"t{n}") for n in range(4))))
    ids = [accept(server, f"t{n}", admin).accepted_id for n in range(4)]
    revisions = [found for found in ids if found]
    rows = Revision.objects.in_organization(server.organization)
    size = len(rows.get(pk=revisions[0]).definition)
    few = Definitions(room=2 * size)

    for revision in (*revisions[:2], revisions[0], revisions[2]):
        assert few.get(server.organization, [revision])[revision] is not None
    # Sale la menos usada, no la más antigua.
    assert [revision for _, revision in few._found] == [revisions[0], revisions[2]]
    assert few._used == 2 * size
    # Lo que no cabe se sirve igual.
    assert len(few.get(server.organization, revisions)) == 4
    assert len(Definitions(room=1).get(server.organization, revisions)) == 4
    # A otra organización no se le da ni lo que está en memoria.
    assert few.get(create_organization("Otra", SERVER), revisions) == {}


def test_what_is_no_longer_admissible_is_not_served(
    admin: User, fresh: Definitions, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = create_server(create_organization("Una", SERVER), "demo", URL, None, admin)
    check_server(server, admin, Remote(definition("bien"), definition("mal")))
    key, _ = key_of(server.organization, admin)
    for name in ("bien", "mal"):
        tool = accept(server, name, admin, READ)
        publish_tool(tool, admin)
        grant_tool(tool, key, admin)
    # Como si una versión nueva de KronMCP fuera más estricta.
    rows = Revision.objects.in_organization(server.organization)
    rows.filter(tool__name="mal").update(
        definition='["mal",null,null,"{\\"type\\":\\"string\\"}",null]'
    )

    for _ in range(2):
        assert [item.publication.name for item in granted_to(key.pk)] == ["demo__bien"]

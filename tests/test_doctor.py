"""T1-18: ``kronmcp doctor`` encuentra cada fallo, con su código, y dice qué hacer."""

import dataclasses
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pytest_django import Settings as DjangoSettings
from samples import serve
from test_end_to_end import Fake
from test_init import decided
from test_installation import Instance, instance  # noqa: F401
from test_manifest import SECRET, client, file, tool

from access.models import ApiKey
from config import asgi
from config.cli import main
from config.diagnosis import AFTER_CALL, NEXT, Diagnosis
from config.discovery import discover
from config.doctor import Call, examine
from installation import services as installation
from manifest.model import parse, read_server
from manifest.services import CHECK, apply, issue_key
from tools.model import Definition

TOOLS = ("echo", "drop", "crash")


class Shop:
    """Una instancia que atiende de verdad, con un servidor ajeno simulado detrás."""

    def __init__(self, fake: Fake, host: str, settings: DjangoSettings, folder: Path) -> None:
        self.fake, self.host, self.settings, self.folder = fake, host, settings, folder
        self.offered: dict[str, Definition] = {}
        self.write(client())
        self.offered = {item.name: item for item in discover(self.server()).tools}

    def server(self) -> Any:
        return read_server(parse(self.text).servers[0], self.folder, {})

    def write(self, *parts: str) -> None:
        self.text = file(*parts, url=f"http://{self.host}/mcp")

    def apply(self) -> None:
        apply(parse(self.text), {"demo": self.server()}, discover)

    def key(self, name: str = "editor") -> None:
        issue_key(parse(self.text), name, 1, replace=True)

    def examine(self, call: Call | None = None) -> Diagnosis:
        return examine(self.settings.KRONMCP, parse(self.text), self.folder, {}, call)

    def codes(self, call: Call | None = None) -> list[str]:
        return [item.code for item in self.examine(call).findings]


@pytest.fixture
def shop(transactional_db: None, settings: DjangoSettings, tmp_path: Path) -> Iterator[Shop]:
    installation.prepare(settings.KRONMCP)
    fake = Fake()
    with serve(fake.app()) as host:
        settings.KRONMCP = dataclasses.replace(settings.KRONMCP, private_servers=frozenset({host}))
        with serve(asgi.create(settings.KRONMCP)) as gateway:
            port = int(gateway.rpartition(":")[2])
            settings.KRONMCP = dataclasses.replace(settings.KRONMCP, port=port, host="0.0.0.0")
            yield Shop(fake, host, settings, tmp_path)


@pytest.fixture
def ready(shop: Shop) -> Shop:
    """Integrada y sin fallos: cada prueba rompe una cosa."""
    shop.write(
        tool(shop.offered["echo"]),
        tool(shop.offered["crash"]),
        client("demo__echo", "demo__crash"),
    )
    shop.apply()
    shop.key()
    return shop


def test_a_good_integration_has_no_findings_and_runs_nothing(ready: Shop) -> None:
    found = ready.examine()

    assert (found.ok, found.findings) == (True, [])
    assert "clients.editor entra con una clave y ve sus 2 herramientas." in found.passed
    assert ready.fake.calls == []
    # La clave de la comprobación no sobrevive.
    checks = ApiKey.objects.across_organizations().filter(name=CHECK)
    assert [key.revoked_at is not None for key in checks] == [True]


def test_a_tool_runs_only_if_asked(ready: Shop) -> None:
    found = ready.examine(Call("demo__echo", {"text": SECRET}))

    assert found.ok
    assert ready.fake.calls == [("echo", {"text": SECRET})]
    assert SECRET not in str(found)


def test_a_failed_call_gives_its_code_and_not_its_text(ready: Shop) -> None:
    def last(name: str, **arguments: Any) -> Any:
        return ready.examine(Call(name, arguments)).findings[-1]

    assert last("demo__echo").code == "invalid_input"
    crashed = last("demo__crash")
    assert crashed.code == "upstream_uncertain"
    assert "Pudo ejecutarse" in crashed.next
    assert "s3cr3t" not in str(crashed)
    assert last("demo__otra").code == "tool_not_granted"


def test_before_applying_it_says_what_is_missing(shop: Shop) -> None:
    shop.text = shop.text.partition("[clients")[0]
    assert shop.codes() == ["not_applied"]
    shop.apply()
    assert shop.codes() == ["no_clients"]
    shop.write(client())
    shop.apply()
    assert shop.codes() == ["client_without_key", "client_without_tools"]


def test_what_can_do_harm_is_warned(shop: Shop) -> None:
    shop.write(tool(shop.offered["drop"], "delete"), client("demo__drop"))
    shop.apply()
    shop.key()

    found = shop.examine(Call("demo__drop", {}))
    assert [item.code for item in found.findings] == ["needs_approval", "approval_required"]
    assert shop.examine().ok
    assert shop.fake.calls == []


def test_a_server_that_changes_or_fails(ready: Shop) -> None:
    ready.fake.description = "Otra cosa."
    assert ready.codes() == ["tool_changed"]
    assert ready.examine().ok

    ready.text = ready.text.replace("/mcp", "/no")
    assert ready.codes() == ["upstream_unavailable", "cannot_apply", "cannot_apply"]

    ready.settings.KRONMCP = dataclasses.replace(
        ready.settings.KRONMCP, private_servers=frozenset()
    )
    assert ready.codes()[0] == "blocked_address"


def test_a_secret_that_is_not_there(ready: Shop) -> None:
    secret = 'credential = { env = "NADA" }\n[servers.demo.tools'
    ready.text = ready.text.replace("[servers.demo.tools", secret, 1)
    assert ready.codes() == ["source_unreadable"]


def test_a_gateway_that_does_not_answer(ready: Shop) -> None:
    good = ready.settings.KRONMCP

    ready.settings.KRONMCP = dataclasses.replace(good, port=1)
    assert ready.codes() == ["gateway_unreachable"]
    ready.settings.KRONMCP = dataclasses.replace(good, public_url="https://no.invalid")
    found = ready.examine()
    # Desde dentro de un contenedor puede no llegarse, y no ser un fallo.
    assert ([item.code for item in found.findings], found.ok) == (["public_url_unreachable"], True)


def test_an_instance_that_is_not_prepared(ready: Shop, tmp_path: Path) -> None:
    ready.settings.KRONMCP = dataclasses.replace(
        ready.settings.KRONMCP, master_key_file=tmp_path / "no.key"
    )
    assert ready.codes() == ["not_ready"]


@pytest.mark.parametrize(
    ("text", "variables", "expected"),
    [
        (None, {}, "manifest_unreadable"),
        ("version = 1", {}, "invalid_manifest"),
        ("version = 1", {"KRONMCP_PORT": "x"}, "invalid_configuration"),
    ],
)
def test_what_fails_before_the_database(
    text: str | None,
    variables: dict[str, str],
    expected: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # La de las pruebas en PostgreSQL también es desconocida para el producto.
    for name in [name for name in os.environ if name.startswith("KRONMCP_")]:
        monkeypatch.delenv(name)
    for name, value in {"KRONMCP_DATA_DIR": str(tmp_path), **variables}.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / "kronmcp.toml"
    if text is not None:
        path.write_text(text, "utf-8")

    assert main(["doctor", str(path), "--json"]) == 1
    answer = json.loads(capsys.readouterr().out)
    assert (answer["ok"], [item["code"] for item in answer["findings"]]) == (False, [expected])
    assert answer["findings"][0].keys() == {"code", "level", "where", "cause", "next"}


def test_every_order_it_recommends_exists(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    orders = capsys.readouterr().out
    text = " ".join([*NEXT.values(), *AFTER_CALL.values()])
    named = set(re.findall(r"«kronmcp ([a-z-]+)", text))
    assert named
    assert [name for name in named if not re.search(rf"^ +{name}\b", orders, re.MULTILINE)] == []


def test_from_nothing_to_a_checked_integration(
    instance: Instance,  # noqa: F811
    tmp_path: Path,
) -> None:
    """El camino del manual: init, decidir, apply, client-key y doctor."""
    fake = Fake()
    path = tmp_path / "kronmcp.toml"
    with serve(fake.app()) as host:
        environment = {"KRONMCP_PRIVATE_SERVERS": host}

        def order(*words: str, fails: bool = False) -> str:
            done = instance.run(*words, **environment)
            assert (done.returncode != 0) == fails, done.stdout + done.stderr
            return done.stdout

        draft = order("init", "demo", "--mcp", f"http://{host}/mcp")
        text = decided(draft).replace("tools = []", 'tools = ["demo__echo"]')
        path.write_text(text, "utf-8")
        with instance.serving(**environment) as url:
            environment["KRONMCP_PORT"] = url.rpartition(":")[2]
            order("apply", str(path))
            assert "client_without_key" in order("doctor", str(path), fails=True)
            order("client-key", "editor", str(path))
            words = ("--call", "demo__echo", "--arguments", '{"text": "hola"}')
            answer = json.loads(order("doctor", str(path), "--json", *words))
    assert (answer["ok"], answer["findings"]) == (True, [])
    assert fake.calls == [("echo", {"text": "hola"})]

"""T1-01: la orden real, en otro proceso, contra una base nueva del motor que se prueba.

SQLite, o el PostgreSQL de ``KRONMCP_TEST_DATABASE_URL``.
"""

import os
import re
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import httpx2
import psycopg
import pytest
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from psycopg import sql

from installation.models import Installation

SERVER = os.environ.get("KRONMCP_TEST_DATABASE_URL")
MCP = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


class Instance:
    def __init__(self, folder: Path, database: str | None) -> None:
        self.folder = folder
        self.database = database
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("KRONMCP_")}
        self.environment |= {"KRONMCP_DATA_DIR": str(folder), "PYTHONUTF8": "1"}
        if SERVER and database:
            self.environment["KRONMCP_DATABASE_URL"] = f"{SERVER.rpartition('/')[0]}/{database}"

    def run(self, *order: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "config.cli", *order],
            env={**self.environment, **extra},
            capture_output=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )

    @contextmanager
    def serving(self, **extra: str) -> Iterator[str]:
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        log = (self.folder / "registro.txt").open("wb")
        process = subprocess.Popen(
            [sys.executable, "-m", "config.cli", "serve"],
            env={**self.environment, "KRONMCP_PORT": str(port), **extra},
            stdout=log,
        )
        url = f"http://127.0.0.1:{port}"
        try:
            limit = time.monotonic() + 120
            while True:
                assert process.poll() is None, "no arrancó"
                assert time.monotonic() < limit, "no contesta"
                try:
                    httpx2.get(f"{url}/livez")
                    break
                except httpx2.TransportError:
                    time.sleep(0.1)
            yield url
        finally:
            process.terminate()
            process.wait(30)
            log.close()

    def log(self) -> str:
        """Lo que escribió el último arranque."""
        return (self.folder / "registro.txt").read_text("utf-8")

    def lose_database(self) -> None:
        if self.database:
            drop(self.database)
        else:
            for file in self.folder.glob("kronmcp.sqlite3*"):
                file.unlink()
            (self.folder / "kronmcp.sqlite3").write_text("esto no es una base" * 100, "utf-8")


def admin(statement: str, name: str) -> None:
    assert SERVER is not None
    with psycopg.connect(SERVER, autocommit=True) as server:
        server.execute(sql.SQL(statement).format(sql.Identifier(name)))


def drop(name: str) -> None:
    admin("DROP DATABASE IF EXISTS {} WITH (FORCE)", name)


@pytest.fixture
def instance(tmp_path: Path) -> Iterator[Instance]:
    if SERVER is None:
        yield Instance(tmp_path, None)
        return
    name = f"kronmcp_{uuid4().hex}"
    admin("CREATE DATABASE {}", name)
    try:
        yield Instance(tmp_path, name)
    finally:
        drop(name)


def test_a_new_instance_migrates_once_and_repeats_without_changes(instance: Instance) -> None:
    first = instance.run("migrate")
    key = (instance.folder / "master.key").read_bytes()
    second = instance.run("migrate")

    assert (first.returncode, second.returncode) == (0, 0), first.stderr + second.stderr
    assert (instance.folder / "master.key").read_bytes() == key


def test_a_lost_or_foreign_key_stops_it_and_is_not_replaced(instance: Instance) -> None:
    assert instance.run("migrate").returncode == 0
    key = instance.folder / "master.key"
    mine = key.read_bytes()
    key.unlink()

    for order in ("migrate", "serve"):
        lost = instance.run(order)
        assert lost.returncode == 1
        assert "clave maestra: no existe" in lost.stderr
        assert not key.exists()

    key.write_bytes(mine.replace(mine[20:24], b"AAAA"))
    # En Linux, una clave que cualquiera puede leer se rechaza antes de mirar cuál es.
    key.chmod(0o600)
    for role in ("all", "gateway"):
        foreign = instance.run("serve", KRONMCP_ROLE=role)
        assert foreign.returncode == 1
        assert "no es la de esta base" in foreign.stderr


def test_an_external_key_must_exist(instance: Instance) -> None:
    file = instance.folder / "secreto"

    result = instance.run("migrate", KRONMCP_MASTER_KEY_FILE=str(file))

    assert result.returncode == 1
    assert "clave maestra: no existe" in result.stderr
    assert not file.exists()


def test_a_separate_role_waits_for_the_migration(instance: Instance) -> None:
    result = instance.run("serve", KRONMCP_ROLE="console")

    assert result.returncode == 1
    assert "kronmcp migrate" in result.stderr


def test_a_wrong_variable_stops_every_order(instance: Instance) -> None:
    for order in ("migrate", "serve"):
        result = instance.run(order, KRONMCP_PORT="ochenta")
        assert result.returncode == 1
        assert result.stderr == "kronmcp: KRONMCP_PORT: debe ser un número entre 1 y 65535\n"


def test_an_unreachable_database_is_reported_without_its_address(instance: Instance) -> None:
    url = "postgresql://ana:semilla@127.0.0.1:1/kron"

    result = instance.run("migrate", KRONMCP_DATABASE_URL=url)

    assert result.returncode == 1
    assert result.stderr == "kronmcp: la base de datos no responde o rechaza el acceso\n"


def status(url: str, path: str, **headers: str) -> int:
    return httpx2.get(f"{url}{path}", headers=headers, timeout=30).status_code


def knock(url: str) -> int:
    """Como un cliente MCP sin clave."""
    return httpx2.post(f"{url}/mcp", json=MCP, timeout=30).status_code


def test_from_nothing_it_serves_both_planes(instance: Instance) -> None:
    with instance.serving() as url:
        assert (status(url, "/livez"), status(url, "/readyz")) == (200, 200)
        # Sin claves todavía, el gateway no deja pasar a nadie.
        assert knock(url) == 401
        assert status(url, "/mcp", Authorization="Bearer x") == 401
        # La consola pide entrar, y solo contesta a su nombre.
        assert status(url, "/") == 302
        assert status(url, "/", Host="malo.example") == 400

        instance.lose_database()
        assert (status(url, "/livez"), status(url, "/readyz")) == (200, 503)


def test_from_the_code_in_the_log_to_a_session(instance: Instance, tmp_path: Path) -> None:
    password = "caballo-grapa-bateria"

    def send(browser: httpx2.Client, path: str, **data: str) -> httpx2.Response:
        page = browser.get(path)
        token = re.search(r'name="csrfmiddlewaretoken" value="(\w+)"', page.text)
        assert token is not None, page.text
        return browser.post(path, data={"csrfmiddlewaretoken": token[1], **data})

    def code() -> str:
        found = re.search(r"Código: ([0-9A-Z-]{34}) ", instance.log())
        assert found is not None, instance.log()
        return found[1]

    account = {"email": "ana@example.com", "password": password}
    with instance.serving():
        lost = code()
    with instance.serving() as url, httpx2.Client(base_url=url, timeout=60) as browser:
        # Cada arranque da otro y anula el anterior.
        assert send(browser, "/setup/", code=lost, **account).status_code == 400
        assert send(browser, "/setup/", code=code(), **account).status_code == 302
        assert send(browser, "/login/", **account).headers["Location"] == "/"
        assert "ana@example.com" in browser.get("/").text
        assert password not in instance.log()
    with instance.serving() as url:
        assert "Código" not in instance.log()
        assert status(url, "/setup/") == 404

    # Y desde la terminal, si se pierde la contraseña.
    file = tmp_path / "nueva"
    file.write_text("otra-frase-bien-larga", "utf-8")
    recovered = instance.run("admin", "recover", "--password-file", str(file))
    assert recovered.returncode == 0, recovered.stderr


def test_each_role_serves_only_its_plane(instance: Instance) -> None:
    assert instance.run("migrate").returncode == 0

    with instance.serving(KRONMCP_ROLE="gateway") as url:
        assert knock(url) == 401
        assert httpx2.get(f"{url}/", timeout=30).text == "Not Found"
        # Sin consola, el código no serviría aquí y anularía el de la otra.
        assert "Código" not in instance.log()
    with instance.serving(KRONMCP_ROLE="console") as url:
        assert knock(url) in {403, 404}
        assert status(url, "/readyz") == 200


def test_the_key_rotates_from_the_terminal(instance: Instance) -> None:
    assert instance.run("migrate").returncode == 0
    file = instance.folder / "master.key"
    first = file.read_text("utf-8").splitlines()

    with instance.serving() as url:
        rotated = instance.run("key", "rotate")
        assert rotated.returncode == 0, rotated.stderr
        assert file.read_text("utf-8").splitlines()[1:] == first
        retired = instance.run("key", "retire")
        assert retired.returncode == 0, retired.stderr
        assert len(file.read_text("utf-8").splitlines()) == 1
        assert status(url, "/readyz") == 200
    # Ninguna orden enseña la clave, solo su identificador.
    secret = file.read_text("utf-8").strip().partition(":")[2]
    assert secret not in rotated.stdout + rotated.stderr + retired.stdout + retired.stderr
    assert instance.run("migrate").returncode == 0


# --- Dentro del proceso


@pytest.mark.django_db
def test_no_model_is_missing_its_migration() -> None:
    call_command("makemigrations", check=True, dry_run=True, verbosity=0)


@pytest.mark.django_db
def test_there_is_only_one_installation() -> None:
    Installation.objects.create(key_id="a")

    with pytest.raises(IntegrityError), transaction.atomic():
        Installation.objects.create(id=2, key_id="b")


@pytest.mark.django_db
def test_the_suite_runs_on_the_requested_engine() -> None:
    assert connection.vendor == ("postgresql" if SERVER else "sqlite")

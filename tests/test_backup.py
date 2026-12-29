"""T1-14: copia y recuperación de base de datos y clave maestra por separado (G7, ADR-18)."""

import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from django.db import transaction
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve
from test_end_to_end import Fake
from test_init import decided
from test_installation import Instance
from vault_sample.models import Sample

from audit.models import Event
from core import master_key
from core.secret import Secret
from core.settings import Settings, load
from installation import backup, services
from installation.backup import BackupError
from vault import services as vault

UPSTREAM_SECRET = "secreto-arriba-no-debe-salir-en-claro"
ADMIN_PASSWORD = "caballo-grapa-bateria-copia"


def _raw(
    instance: Instance,
    *order: str,
    stdin: bytes | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "config.cli", *order],
        input=stdin,
        env={**instance.environment, **(env or {})},
        capture_output=True,
        timeout=120,
        check=False,
    )


def _call_mcp(url: str, key: str, tool: str, arguments: dict[str, Any]) -> Any:
    async def go() -> Any:
        headers = {"Authorization": f"Bearer {key}"}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=30) as http,
            Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
        ):
            return await client.call_tool(tool, arguments)

    return anyio.run(go)


def _login(url: str, email: str, password: str) -> int:
    with httpx2.Client(base_url=url, timeout=30) as browser:
        page = browser.get("/login/")
        token = re.search(r'name="csrfmiddlewaretoken" value="(\w+)"', page.text)
        assert token is not None
        answer = browser.post(
            "/login/",
            data={"csrfmiddlewaretoken": token[1], "email": email, "password": password},
        )
        return answer.status_code


def test_sqlite_backup_restores_on_a_new_machine_following_the_manual(tmp_path: Path) -> None:
    """Máquina A en marcha → copia en línea + clave aparte → máquina B limpia."""
    machine_a = Instance(tmp_path / "maquina-a", None)
    machine_b = Instance(tmp_path / "maquina-b", None)
    machine_a.folder.mkdir()
    machine_b.folder.mkdir()
    manifest_path = tmp_path / "kronmcp.toml"
    password_file = tmp_path / "admin.pw"
    password_file.write_text(ADMIN_PASSWORD, encoding="utf-8")

    fake = Fake()
    with serve(fake.app()) as host:
        env = {"KRONMCP_PRIVATE_SERVERS": host, "UPSTREAM_TOKEN": UPSTREAM_SECRET}

        def order(machine: Instance, *words: str, **more: str) -> str:
            done = machine.run(*words, **env, **more)
            assert done.returncode == 0, done.stdout + done.stderr
            return done.stdout

        draft = order(
            machine_a,
            "init",
            "tienda",
            "--server",
            "demo",
            "--mcp",
            f"http://{host}/mcp",
            "--env",
            "UPSTREAM_TOKEN",
        )
        manifest_text = decided(draft).replace("tools = []", 'tools = ["demo__echo"]')
        manifest_path.write_text(manifest_text, encoding="utf-8")

        with machine_a.serving(**env) as url_a:
            port_a = url_a.rpartition(":")[2]
            order(
                machine_a,
                "admin",
                "create",
                "--email",
                "ana@example.com",
                "--password-file",
                str(password_file),
            )
            order(machine_a, "apply", str(manifest_path), KRONMCP_PORT=port_a)
            client_key = order(machine_a, "client-key", "editor", str(manifest_path)).strip()
            assert _call_mcp(url_a, client_key, "demo__echo", {"text": "antes"}).content[
                0
            ].text == ("eco: antes")
            # Copia en línea mientras KronMCP sigue atendiendo.
            saved = _raw(machine_a, "backup", "save", "-", env=env)
            assert saved.returncode == 0, saved.stderr.decode("utf-8", "replace")
            backup_bytes = saved.stdout

        master_key_bytes = (machine_a.folder / "master.key").read_bytes()
        raw_secret_part = master_key_bytes.strip().partition(b":")[2]
        assert backup_bytes.startswith(backup.SQLITE_HEADER)
        assert UPSTREAM_SECRET.encode() not in backup_bytes
        assert raw_secret_part not in backup_bytes

        # Máquina B: carpeta vacía, clave maestra colocada por separado y restauración por stdin.
        key_b = machine_b.folder / "master.key"
        key_b.write_bytes(master_key_bytes)
        key_b.chmod(0o600)
        restored = _raw(machine_b, "backup", "restore", "-", stdin=backup_bytes, env=env)
        assert restored.returncode == 0, restored.stderr.decode("utf-8", "replace")
        assert "Secretos verificados: 1." in restored.stdout.decode("utf-8")

        verified = order(machine_b, "backup", "verify")
        assert "Secretos verificados: 1." in verified

        fake.calls.clear()
        fake.authorization.clear()
        with machine_b.serving(**env) as url_b:
            port_b = url_b.rpartition(":")[2]
            # La clave de cliente emitida en la máquina A sigue funcionando en B,
            # y el secreto cifrado del servidor se descifra con la clave maestra en B.
            answer = _call_mcp(url_b, client_key, "demo__echo", {"text": "despues"})
            assert answer.content[0].text == "eco: despues"
            assert fake.authorization == {f"Bearer {UPSTREAM_SECRET}"}
            # La cuenta de administración de A entra en B con la misma contraseña.
            assert _login(url_b, "ana@example.com", ADMIN_PASSWORD) == 302
            diagnosis = json.loads(
                order(
                    machine_b,
                    "doctor",
                    str(manifest_path),
                    "--json",
                    "--call",
                    "demo__echo",
                    "--arguments",
                    '{"text": "ok"}',
                    KRONMCP_PORT=port_b,
                )
            )
            assert (diagnosis["ok"], diagnosis["findings"]) == (True, [])

        # La auditoría conserva lo de A y añade el evento de restauración.
        conn = sqlite3.connect(machine_b.folder / "kronmcp.sqlite3")
        try:
            actions = [row[0] for row in conn.execute("SELECT action FROM audit_event ORDER BY id")]
        finally:
            conn.close()
        assert "installation.prepared" in actions
        assert "server.created" in actions
        assert "installation.restored" in actions


def test_restore_migrates_a_backup_from_an_older_schema(tmp_path: Path) -> None:
    """G7: restaurar una copia de un esquema anterior aplica las migraciones pendientes."""
    machine_a = Instance(tmp_path / "a", None)
    machine_b = Instance(tmp_path / "b", None)
    machine_a.folder.mkdir()
    machine_b.folder.mkdir()
    assert machine_a.run("migrate").returncode == 0

    snapshot = tmp_path / "anterior.sqlite3"
    assert machine_a.run("backup", "save", str(snapshot)).returncode == 0
    # Simula una copia de una versión anterior quitando la última migración de auditoría.
    conn = sqlite3.connect(snapshot)
    try:
        conn.execute("DROP TABLE audit_event")
        conn.execute("DELETE FROM django_migrations WHERE app = 'audit'")
        conn.commit()
    finally:
        conn.close()

    key_b = machine_b.folder / "master.key"
    key_b.write_bytes((machine_a.folder / "master.key").read_bytes())
    key_b.chmod(0o600)
    done = machine_b.run("backup", "restore", str(snapshot))
    assert done.returncode == 0, done.stderr
    assert machine_b.run("backup", "verify").returncode == 0


def test_restore_refuses_bad_key_or_corrupted_file_without_touching_live_data(
    tmp_path: Path,
) -> None:
    machine_a = Instance(tmp_path / "a", None)
    machine_b = Instance(tmp_path / "b", None)
    machine_a.folder.mkdir()
    machine_b.folder.mkdir()
    assert machine_a.run("migrate").returncode == 0
    assert machine_b.run("migrate").returncode == 0

    snapshot = tmp_path / "copia.sqlite3"
    assert machine_a.run("backup", "save", str(snapshot)).returncode == 0
    before = (machine_b.folder / "kronmcp.sqlite3").read_bytes()

    # Clave de B no corresponde a la copia de A: incluso con --force no toca B.
    wrong_key = machine_b.run("backup", "restore", "--force", str(snapshot))
    assert wrong_key.returncode == 1
    assert "no es la de esta copia" in wrong_key.stderr
    assert (machine_b.folder / "kronmcp.sqlite3").read_bytes() == before

    # Sin clave maestra: falla antes de tocar nada.
    fresh = Instance(tmp_path / "sin-clave", None)
    fresh.folder.mkdir()
    missing_key = fresh.run("backup", "restore", str(snapshot))
    assert missing_key.returncode == 1
    assert "clave maestra: no existe" in missing_key.stderr
    assert not (fresh.folder / "kronmcp.sqlite3").exists()

    # Archivo que no es SQLite, o SQLite sin tablas de KronMCP.
    key_fresh = fresh.folder / "master.key"
    key_fresh.write_bytes((machine_a.folder / "master.key").read_bytes())
    key_fresh.chmod(0o600)

    garbage = tmp_path / "basura.bin"
    garbage.write_bytes(b"esto no es una base")
    bad_file = fresh.run("backup", "restore", str(garbage))
    assert bad_file.returncode == 1
    assert "no es una base de datos SQLite" in bad_file.stderr

    empty_sqlite = tmp_path / "ajena.sqlite3"
    conn = sqlite3.connect(empty_sqlite)
    conn.execute("CREATE TABLE other(id INTEGER)")
    conn.commit()
    conn.close()
    foreign_sqlite = fresh.run("backup", "restore", str(empty_sqlite))
    assert foreign_sqlite.returncode == 1
    assert "KronMCP" in foreign_sqlite.stderr
    assert not (fresh.folder / "kronmcp.sqlite3").exists()


def test_restore_requires_force_and_cleans_stale_wal_files(tmp_path: Path) -> None:
    machine = Instance(tmp_path / "instancia", None)
    machine.folder.mkdir()
    assert machine.run("migrate").returncode == 0
    snapshot = tmp_path / "copia.sqlite3"
    assert machine.run("backup", "save", str(snapshot)).returncode == 0

    # Sin --force no sustituye una base existente.
    refused = machine.run("backup", "restore", str(snapshot))
    assert refused.returncode == 1
    assert "--force" in refused.stderr

    # Deja archivos -wal y -shm antiguos que corromperían la base si no se limpian.
    wal = machine.folder / "kronmcp.sqlite3-wal"
    shm = machine.folder / "kronmcp.sqlite3-shm"
    wal.write_bytes(b"basura-wal" * 20)
    shm.write_bytes(b"basura-shm" * 20)

    forced = machine.run("backup", "restore", "--force", str(snapshot))
    assert forced.returncode == 0, forced.stderr
    assert machine.run("backup", "verify").returncode == 0


def test_backup_save_refuses_existing_file_and_live_database(tmp_path: Path) -> None:
    machine = Instance(tmp_path / "instancia", None)
    machine.folder.mkdir()
    assert machine.run("migrate").returncode == 0
    live = machine.folder / "kronmcp.sqlite3"

    same = machine.run("backup", "save", str(live))
    assert same.returncode == 1
    assert "propia base" in same.stderr

    target = tmp_path / "ya-existe.sqlite3"
    target.write_bytes(b"x")
    exists = machine.run("backup", "save", str(target))
    assert exists.returncode == 1
    assert "ya existe" in exists.stderr
    assert target.read_bytes() == b"x"


# --- Ambos motores (SQLite y PostgreSQL)


@pytest.fixture
def prepared(tmp_path: Path, settings: DjangoSettings, transactional_db: None) -> Settings:
    mine = load({"KRONMCP_DATA_DIR": str(tmp_path)})
    settings.KRONMCP = mine
    services.prepare(mine)
    return mine


def test_verify_checks_every_sealed_secret_on_both_engines(prepared: Settings) -> None:
    row = Sample(organization_id="org-1")
    with transaction.atomic():
        vault.seal(row, "value", Secret(UPSTREAM_SECRET))
        row.save()

    assert backup.verify(prepared) == 1
    # Altera el contexto de la fila: el texto cifrado ya no abre.
    Sample.objects.filter(pk=row.pk).update(organization_id="org-2")
    with pytest.raises(BackupError, match="1 secretos no se pueden abrir") as error:
        backup.verify(prepared)
    assert UPSTREAM_SECRET not in str(error.value)
    assert Event.objects.filter(action="installation.prepared").exists()


def test_postgresql_settings_point_save_and_restore_to_pg_tools(tmp_path: Path) -> None:
    pg = load(
        {
            "KRONMCP_DATA_DIR": str(tmp_path),
            "KRONMCP_DATABASE_URL": "postgresql://postgres:x@127.0.0.1:5432/kronmcp",
        }
    )
    master_key.create(pg)

    with pytest.raises(BackupError, match="pg_dump"):
        backup.snapshot(pg, tmp_path / "out.db")
    with pytest.raises(BackupError, match="pg_restore"):
        backup.stage_restore(pg, tmp_path / "in.db")


@pytest.mark.skipif(not os.environ.get("KRONMCP_TEST_DATABASE_URL"), reason="solo con PostgreSQL")
def test_backup_verify_cli_works_against_postgresql(tmp_path: Path, prepared: Settings) -> None:
    assert backup.verify(prepared) == 0

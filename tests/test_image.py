"""Pruebas de la imagen real. Necesitan Docker y ``KRONMCP_TEST_IMAGE=kronmcp:<versión>``."""

import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from test_init import decided

ROOT = Path(__file__).parent.parent
IMAGE = os.environ.get("KRONMCP_TEST_IMAGE", "")
# Lo más estricto que se puede pedir a un contenedor sin que deje de funcionar.
HARDENED = [
    *("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"),
    *("--tmpfs=/tmp", "--network=none"),
]
# Lo que ya tendría el proyecto: su servidor. Usa la misma imagen porque trae el SDK de MCP, y así
# no se descarga otra. El puerto lo elige Docker: el del manual puede estar ocupado.
OTHERS = f"""
services:
  kronmcp:
    ports: !override ["127.0.0.1::8090"]
  mi-mcp:
    image: {IMAGE}
    entrypoint: [python, -m, uvicorn, "server:app", --host, 0.0.0.0, --port, "9000"]
    working_dir: /app
    volumes: ["./server.py:/app/server.py:ro"]
    healthcheck:
      test: [CMD, python, -c, "import socket; socket.create_connection(('127.0.0.1', 9000), 1)"]
      start_period: 60s
      start_interval: 1s
"""

pytestmark = pytest.mark.skipif(not IMAGE, reason="sin KRONMCP_TEST_IMAGE")


def docker(*order: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(
        ["docker", *order],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=180,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done


def state(container: str, template: str) -> str:
    return docker("inspect", "--format", template, container).stdout.strip()


def run(*arguments: str, entrypoint: str = "kronmcp") -> subprocess.CompletedProcess[str]:
    command = ["docker", "run", "--rm", *HARDENED, "--entrypoint", entrypoint, IMAGE, *arguments]
    return subprocess.run(command, capture_output=True, encoding="utf-8", check=False)


def test_runs_without_privileges_network_nor_writable_root() -> None:
    result = run("--version")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"kronmcp {IMAGE.partition(':')[2]}"
    assert run("-u", entrypoint="id").stdout.strip() == "10001"
    assert "Read-only" in run("/opt/x", entrypoint="touch").stderr


def test_guide_prints_manual_from_hardened_image() -> None:
    result = run("guide")

    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    expected = (ROOT / "docs" / "manual.md").read_text(encoding="utf-8")
    actual = result.stdout.replace("\r\n", "\n").rstrip("\n")
    assert actual == expected.replace("\r\n", "\n").rstrip("\n")


def test_serves_by_default_and_its_probe_follows_the_port() -> None:
    started = docker(
        *("run", "--detach", *HARDENED, "--volume=/data", "--env=KRONMCP_PORT=9191", IMAGE)
    )
    container = started.stdout.strip()
    try:
        limit = time.monotonic() + 60
        while (health := state(container, "{{.State.Health.Status}}")) == "starting":
            assert time.monotonic() < limit, "la sonda no contesta"
            time.sleep(0.25)
        assert health == "healthy", state(container, "{{json .State.Health}}")
    finally:
        docker("rm", "--force", "--volumes", container)


def fence(language: str, needle: str) -> str:
    """El bloque del manual que contiene ese texto: se prueba lo que se copia."""
    manual = (ROOT / "docs/manual.md").read_text(encoding="utf-8")
    blocks = re.findall(rf"^```{language}\n(.*?)^```", manual, re.MULTILINE | re.DOTALL)
    [found] = [block for block in blocks if needle in block]
    return str(found)


class Project:
    """Un proyecto con su Compose y su servidor, tal como salen del manual."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.name = f"kronmcp-test-{uuid4().hex[:8]}"
        service = fence("yaml", "kronmcp-data:/data")
        assert f"image: {IMAGE}\n" in service, "el manual cita otra versión"
        (folder / "compose.yaml").write_text(service, encoding="utf-8")
        (folder / "compose.override.yaml").write_text(OTHERS, encoding="utf-8")
        (folder / "server.py").write_text(fence("python", "MCPServer("), encoding="utf-8")
        (folder / "kronmcp").mkdir()

    def compose(self, *order: str) -> str:
        done = docker("compose", "--project-name", self.name, *order, cwd=self.folder)
        return done.stdout

    def kronmcp(self, *order: str) -> str:
        return self.compose("exec", "-T", "kronmcp", "kronmcp", *order)


@pytest.fixture
def project(tmp_path: Path) -> Iterator[Project]:
    made = Project(tmp_path)
    try:
        yield made
    finally:
        made.compose("down", "--volumes", "--timeout", "5")


def test_from_the_file_to_a_client_in_less_than_a_minute(project: Project) -> None:
    steps = {}
    start = time.monotonic()

    def reached(step: str) -> None:
        steps[step] = round(time.monotonic() - start, 1)

    project.compose("up", "--detach", "--wait")
    reached("arrancar")
    server = ("--server", "pedidos", "--mcp", "http://mi-mcp:9000/mcp")
    text = decided(project.kronmcp("init", "mi-proyecto", *server))
    reached("init")
    text = text.replace("tools = []", 'tools = ["pedidos__buscar_pedido"]')
    (project.folder / "kronmcp/kronmcp.toml").write_text(text, encoding="utf-8")
    project.kronmcp("apply")
    reached("apply")
    key = project.kronmcp("client-key", "editor").strip()
    reached("client-key")
    url = f"http://{project.compose('port', 'kronmcp', '8090').strip()}/mcp"

    async def use() -> tuple[list[str], Any]:
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            names = [tool.name for tool in (await client.list_tools()).tools]
            reached("listar")
            return names, await client.call_tool("pedidos__buscar_pedido", {"numero": 7})

    names, result = anyio.run(use)
    # La CI lo enseña: es la cifra que promete el roadmap.
    print("Segundos desde el principio:", steps)

    assert names == ["pedidos__buscar_pedido"]
    assert steps["listar"] < 60
    assert result.structured_content == {"numero": "7", "estado": "enviado"}
    assert "FALLO" not in project.kronmcp("doctor")

    container = project.compose("ps", "--quiet", "kronmcp").strip()
    assert state(container, "{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}") == "10001:10001 true"
    assert state(container, "{{.State.Health.Status}}") == "healthy"


def test_has_no_package_installer() -> None:
    assert "No module named pip" in run("-m", "pip", entrypoint="python").stderr
    assert run("-c", "command -v uv pip", entrypoint="sh").stdout == ""


def test_metadata_identifies_the_build() -> None:
    result = subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True, encoding="utf-8", check=True
    )
    config = json.loads(result.stdout)[0]["Config"]
    labels = {key.rpartition(".")[2]: value for key, value in config["Labels"].items()}

    assert config["User"] == "10001:10001"
    assert labels["version"] == IMAGE.partition(":")[2]
    assert labels["licenses"] == "Apache-2.0"
    assert labels["revision"] != "unknown"


@pytest.mark.parametrize("language", ["python", "typescript"])
def test_starter_template_starts_with_kronmcp_and_passes_doctor(
    language: str, tmp_path: Path
) -> None:
    """T1-22: cada plantilla arranca junto a KronMCP en Compose y pasa ``doctor``."""
    folder = tmp_path / language
    shutil.copytree(ROOT / "templates" / language, folder)
    (folder / "kronmcp").mkdir()
    override = (
        f'services:\n  kronmcp:\n    image: {IMAGE}\n    ports: !override ["127.0.0.1::8090"]\n'
    )
    (folder / "compose.override.yaml").write_text(override, encoding="utf-8")
    name = f"kronmcp-tpl-{language}-{uuid4().hex[:8]}"

    def compose(*order: str) -> str:
        return docker("compose", "--project-name", name, *order, cwd=folder).stdout

    def kronmcp(*order: str) -> str:
        return compose("exec", "-T", "kronmcp", "kronmcp", *order)

    try:
        compose("up", "--build", "--detach", "--wait")
        draft = kronmcp(
            "init", "mi-proyecto", "--server", "pedidos", "--mcp", "http://mi-mcp:9000/mcp"
        )
        text = decided(draft).replace("tools = []", 'tools = ["pedidos__buscar_pedido"]')
        (folder / "kronmcp/kronmcp.toml").write_text(text, encoding="utf-8")
        kronmcp("apply")
        key = kronmcp("client-key", "editor").strip()
        diagnosis = json.loads(
            kronmcp(
                "doctor",
                "--json",
                "--call",
                "pedidos__buscar_pedido",
                "--arguments",
                '{"numero": 7}',
            )
        )
        assert (diagnosis["ok"], diagnosis["findings"]) == (True, [])

        url = f"http://{compose('port', 'kronmcp', '8090').strip()}/mcp"

        async def call() -> Any:
            async with (
                httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
                Client(streamable_http_client(url, http_client=http)) as client,
            ):
                return await client.call_tool("pedidos__buscar_pedido", {"numero": 7})

        result = anyio.run(call)
        assert result.structured_content == {"numero": "7", "estado": "enviado"}

        container = compose("ps", "--quiet", "mi-mcp").strip()
        assert state(container, "{{.HostConfig.ReadonlyRootfs}}") == "true"
        assert state(container, "{{.State.Health.Status}}") == "healthy"
        assert compose("exec", "-T", "mi-mcp", "id", "-u").strip() != "0"
    finally:
        compose("down", "--volumes", "--rmi", "local", "--timeout", "5")


def test_backup_and_restore_between_two_containers(tmp_path: Path) -> None:
    """T1-14: copia de un contenedor en marcha restaurada en otro volumen siguiendo el manual."""
    for folder in (tmp_path / "origen", tmp_path / "destino"):
        folder.mkdir()
    source = Project(tmp_path / "origen")
    target = Project(tmp_path / "destino")
    try:
        source.compose("up", "--detach", "--wait")
        server = ("--server", "pedidos", "--mcp", "http://mi-mcp:9000/mcp")
        text = decided(source.kronmcp("init", "mi-proyecto", *server))
        text = text.replace("tools = []", 'tools = ["pedidos__buscar_pedido"]')
        for proj in (source, target):
            (proj.folder / "kronmcp/kronmcp.toml").write_text(text, encoding="utf-8")
        source.kronmcp("apply")
        key = source.kronmcp("client-key", "editor").strip()

        # Copia en línea de la base (sin parar el servicio) y clave maestra aparte.
        saved = subprocess.run(
            [
                "docker",
                "compose",
                "--project-name",
                source.name,
                "exec",
                "-T",
                "kronmcp",
                "kronmcp",
                "backup",
                "save",
                "-",
            ],
            cwd=source.folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert saved.returncode == 0, saved.stderr.decode("utf-8", "replace")
        master = subprocess.run(
            [
                "docker",
                "compose",
                "--project-name",
                source.name,
                "exec",
                "-T",
                "kronmcp",
                "cat",
                "/data/master.key",
            ],
            cwd=source.folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            check=False,
        )
        assert master.returncode == 0, master.stderr.decode("utf-8", "replace")

        # En el destino (volumen nuevo), primero la clave maestra y luego la base.
        placed = subprocess.run(
            [
                "docker",
                "compose",
                "--project-name",
                target.name,
                "run",
                "--rm",
                "-T",
                "--entrypoint",
                "sh",
                "kronmcp",
                "-c",
                "umask 077 && cat > /data/master.key",
            ],
            cwd=target.folder,
            input=master.stdout,
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert placed.returncode == 0, placed.stderr.decode("utf-8", "replace")
        restored = subprocess.run(
            [
                "docker",
                "compose",
                "--project-name",
                target.name,
                "run",
                "--rm",
                "-T",
                "kronmcp",
                "backup",
                "restore",
                "-",
            ],
            cwd=target.folder,
            input=saved.stdout,
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert restored.returncode == 0, restored.stderr.decode("utf-8", "replace")

        target.compose("up", "--detach", "--wait")
        assert "Secretos verificados" in target.kronmcp("backup", "verify")
        diagnosis = json.loads(
            target.kronmcp(
                "doctor",
                "--json",
                "--call",
                "pedidos__buscar_pedido",
                "--arguments",
                '{"numero": 7}',
            )
        )
        assert (diagnosis["ok"], diagnosis["findings"]) == (True, [])

        url = f"http://{target.compose('port', 'kronmcp', '8090').strip()}/mcp"

        async def call() -> Any:
            async with (
                httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30) as http,
                Client(streamable_http_client(url, http_client=http)) as client,
            ):
                return await client.call_tool("pedidos__buscar_pedido", {"numero": 7})

        assert anyio.run(call).structured_content == {"numero": "7", "estado": "enviado"}
    finally:
        source.compose("down", "--volumes", "--timeout", "5")
        target.compose("down", "--volumes", "--timeout", "5")

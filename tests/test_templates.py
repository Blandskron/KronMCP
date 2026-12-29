"""T1-22: plantillas mínimas de servidor MCP en Python y en TypeScript."""

import importlib.util
import json
import re
import tomllib
from pathlib import Path

import httpx2
import pytest
from samples import serve
from test_init import decided
from test_installation import Instance, instance  # noqa: F401

ROOT = Path(__file__).parent.parent
TEMPLATES = ROOT / "templates"


def _version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


@pytest.mark.parametrize(
    ("language", "files"),
    [
        (
            "python",
            (
                "Dockerfile",
                ".dockerignore",
                "compose.yaml",
                "pyproject.toml",
                "uv.lock",
                "server.py",
            ),
        ),
        (
            "typescript",
            (
                "Dockerfile",
                ".dockerignore",
                "compose.yaml",
                "package.json",
                "package-lock.json",
                "tsconfig.json",
                "server.ts",
            ),
        ),
    ],
)
def test_each_template_is_complete_hardened_and_matches_the_version(
    language: str, files: tuple[str, ...]
) -> None:
    folder = TEMPLATES / language
    for name in files:
        assert (folder / name).is_file(), f"falta templates/{language}/{name}"

    dockerfile = (folder / "Dockerfile").read_text(encoding="utf-8")
    bases = re.findall(r"^FROM (\S+)", dockerfile, re.MULTILINE)
    assert bases
    assert all("@sha256:" in base for base in bases)
    assert re.search(r"^USER (?!root\b|0\b)\S+", dockerfile, re.MULTILINE)
    assert "HEALTHCHECK " in dockerfile

    compose = (folder / "compose.yaml").read_text(encoding="utf-8")
    assert f"image: kronmcp:{_version()}\n" in compose
    assert compose.count("read_only: true") == 2
    assert compose.count('cap_drop: ["ALL"]') == 2
    assert 'ports: ["127.0.0.1:8090:8090"]' in compose
    # El servidor MCP de ejemplo no expone puerto fuera de la red interna de Compose.
    assert compose.count("ports:") == 1


def test_python_template_runs_behind_kronmcp_and_passes_doctor(
    instance: Instance,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
    spec = importlib.util.spec_from_file_location(
        "template_python_server", TEMPLATES / "python/server.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    path = tmp_path / "kronmcp.toml"
    with serve(module.app) as host:
        # Protección contra DNS rebinding: rechaza Host y Origin ajenos.
        bad_host = httpx2.post(f"http://{host}/mcp", headers={"Host": "malo.example"}, json={})
        bad_origin = httpx2.post(
            f"http://{host}/mcp", headers={"Origin": "https://malo.example"}, json={}
        )
        assert bad_host.status_code == 421
        assert bad_origin.status_code == 403

        environment = {"KRONMCP_PRIVATE_SERVERS": host}

        def order(*words: str) -> str:
            done = instance.run(*words, **environment)
            assert done.returncode == 0, done.stdout + done.stderr
            return done.stdout

        draft = order("init", "mi-proyecto", "--server", "pedidos", "--mcp", f"http://{host}/mcp")
        text = decided(draft).replace("tools = []", 'tools = ["pedidos__buscar_pedido"]')
        path.write_text(text, encoding="utf-8")
        with instance.serving(**environment) as url:
            environment["KRONMCP_PORT"] = url.rpartition(":")[2]
            order("apply", str(path))
            order("client-key", "editor", str(path))
            diagnosis = json.loads(
                order(
                    "doctor",
                    str(path),
                    "--json",
                    "--call",
                    "pedidos__buscar_pedido",
                    "--arguments",
                    '{"numero": 7}',
                )
            )
    assert (diagnosis["ok"], diagnosis["findings"]) == (True, [])

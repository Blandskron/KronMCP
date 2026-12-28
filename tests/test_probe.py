"""T1-12: la sonda de la imagen dice la verdad, sin Docker. Con él, en ``test_image``."""

import os
from pathlib import Path

import pytest
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from config.probe import main


def app(status: int) -> Starlette:
    async def ready(request: Request) -> Response:
        return Response(status_code=status)

    return Starlette(routes=[Route("/readyz", ready)])


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Las de las pruebas no existen en la imagen, y una desconocida es un error.
    for name in [name for name in os.environ if name.startswith("KRONMCP_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("KRONMCP_DATA_DIR", str(tmp_path))
    # Como en la imagen: escucha en todas, y se llama a la propia.
    monkeypatch.setenv("KRONMCP_HOST", "0.0.0.0")
    # Docker puede poner un proxy en el entorno del contenedor.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")


@pytest.mark.parametrize(("status", "code"), [(200, 0), (503, 1), (307, 1)])
def test_only_a_ready_instance_is_healthy(
    status: int, code: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with serve(app(status)) as host:
        monkeypatch.setenv("KRONMCP_PORT", host.rpartition(":")[2])
        assert main() == code
    # Lo dice por lo que contestó, no por otro fallo.
    assert capsys.readouterr().out.strip() == str(status)


def test_nobody_listening_or_a_bad_setting_is_not_healthy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KRONMCP_PORT", "1")
    assert main() == 1
    assert "no contesta" in capsys.readouterr().err
    monkeypatch.setenv("KRONMCP_PORT", "secreto")
    assert main() == 1
    error = capsys.readouterr().err
    assert "KRONMCP_PORT" in error
    assert "secreto" not in error

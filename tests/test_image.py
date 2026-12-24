"""Pruebas de la imagen real. Necesitan Docker y ``KRONMCP_TEST_IMAGE=kronmcp:<versión>``."""

import json
import os
import subprocess

import pytest

IMAGE = os.environ.get("KRONMCP_TEST_IMAGE", "")
# Lo más estricto que se puede pedir a un contenedor sin que deje de funcionar.
HARDENED = [
    *("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"),
    *("--tmpfs=/tmp", "--network=none"),
]

pytestmark = pytest.mark.skipif(not IMAGE, reason="sin KRONMCP_TEST_IMAGE")


def run(*arguments: str, entrypoint: str = "kronmcp") -> subprocess.CompletedProcess[str]:
    command = ["docker", "run", "--rm", *HARDENED, "--entrypoint", entrypoint, IMAGE, *arguments]
    return subprocess.run(command, capture_output=True, encoding="utf-8", check=False)


def test_runs_without_privileges_network_nor_writable_root() -> None:
    result = run("--version")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"kronmcp {IMAGE.partition(':')[2]}"
    assert run("-u", entrypoint="id").stdout.strip() == "10001"
    assert "Read-only" in run("/opt/x", entrypoint="touch").stderr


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

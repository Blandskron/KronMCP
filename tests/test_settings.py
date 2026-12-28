"""T1-01: el entorno decide, y lo que esté mal escrito impide arrancar."""

import os
import runpy
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from core import master_key
from core.settings import KNOWN, ConfigurationError, Role, load

ROOT = Path(__file__).parent.parent
VALUE = "semilla-que-no-debe-salir"


def test_defaults_serve_this_machine_only(tmp_path: Path) -> None:
    settings = load({"KRONMCP_DATA_DIR": str(tmp_path), "PATH": "x"})

    assert (settings.host, settings.port, settings.role) == ("127.0.0.1", 8090, Role.ALL)
    assert settings.postgresql is None
    assert settings.master_key_file == tmp_path / "master.key"
    assert settings.private_servers == frozenset()
    assert (settings.calls_per_minute, settings.calls_at_once) == (600, 20)


def test_private_servers_are_listed_one_by_one(tmp_path: Path) -> None:
    listed = "MCP.lan:8000, 10.0.0.5:080"
    settings = load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_PRIVATE_SERVERS": listed})

    assert settings.private_servers == {"mcp.lan:8000", "10.0.0.5:80"}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("KRONMCP_DATA_DIR", ""),
        ("KRONMCP_DATA_DIR", "relativa"),
        ("KRONMCP_DATA_DIR", os.path.abspath("no-existe")),
        ("KRONMCP_MASTER_KEY_FILE", ""),
        ("KRONMCP_MASTER_KEY_FILE", "relativa"),
        ("KRONMCP_DATABASE_URL", ""),
        ("KRONMCP_DATABASE_URL", f"mysql://u:{VALUE}@h/b"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@h"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@/b"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@h:puerto/b"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@h/b?options=-csearch_path"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@h/b?sslmode"),
        ("KRONMCP_DATABASE_URL", f"postgresql://u:{VALUE}@h/b#x"),
        ("KRONMCP_PUBLIC_URL", "mcp.example.com"),
        ("KRONMCP_PUBLIC_URL", "https://*"),
        ("KRONMCP_PUBLIC_URL", "https://mcp.example.com/ruta"),
        ("KRONMCP_PUBLIC_URL", f"https://u:{VALUE}@mcp.example.com"),
        ("KRONMCP_ROLE", ""),
        ("KRONMCP_ROLE", "worker"),
        ("KRONMCP_HOST", "todas"),
        ("KRONMCP_PRIVATE_SERVERS", ""),
        ("KRONMCP_PRIVATE_SERVERS", "mcp.lan"),
        ("KRONMCP_PRIVATE_SERVERS", "mcp.lan:0"),
        ("KRONMCP_PRIVATE_SERVERS", "*:80"),
        ("KRONMCP_PRIVATE_SERVERS", "http://mcp.lan:80"),
        ("KRONMCP_PRIVATE_SERVERS", "mcp.lan:80,"),
        ("KRONMCP_PORT", "0"),
        ("KRONMCP_PORT", "65536"),
        ("KRONMCP_PORT", "+80"),
        # Quitar los límites no es una opción.
        ("KRONMCP_CALLS_PER_MINUTE", "0"),
        ("KRONMCP_CALLS_PER_MINUTE", "100001"),
        ("KRONMCP_CALLS_PER_MINUTE", ""),
        ("KRONMCP_CALLS_AT_ONCE", "-1"),
        ("KRONMCP_CALLS_AT_ONCE", "ilimitado"),
    ],
)
def test_a_wrong_value_names_the_variable_and_not_the_value(
    tmp_path: Path, name: str, value: str
) -> None:
    with pytest.raises(ConfigurationError) as error:
        load({"KRONMCP_DATA_DIR": str(tmp_path), name: value})

    assert name in str(error.value)
    assert VALUE not in str(error.value)


def test_a_misspelt_name_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="KRONMCP_DATABASE_ULR"):
        load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_DATABASE_ULR": VALUE})
    with pytest.raises(ConfigurationError, match="KRONMCP_DATA_DIR"):
        load({})


def test_the_database_address_is_taken_apart(tmp_path: Path) -> None:
    url = "postgresql://ana:a%40b%2F@db.local/kron?sslmode=verify-full"
    server = load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_DATABASE_URL": url}).postgresql

    assert server is not None
    assert (server.host, server.port, server.name, server.user) == ("db.local", 5432, "kron", "ana")
    assert server.password.reveal() == "a@b/"
    assert server.options == {"sslmode": "verify-full"}
    assert "a@b" not in repr(server)


def test_every_variable_is_documented() -> None:
    text = (ROOT / "docs/manual.md").read_text(encoding="utf-8")

    assert [name for name in sorted(KNOWN) if f"| `{name}` |" not in text] == []


# --- Lo que cambia en Django


def django(folder: Path, **extra: str) -> dict[str, Any]:
    environment = {"KRONMCP_DATA_DIR": str(folder), **extra}
    with mock.patch.dict(os.environ, environment, clear=True):
        return runpy.run_path(str(ROOT / "config" / "settings.py"))


def test_without_address_only_this_machine_enters(tmp_path: Path) -> None:
    settings = django(tmp_path)

    assert settings["ALLOWED_HOSTS"] == ["localhost", "127.0.0.1", "[::1]"]
    assert settings["CSRF_TRUSTED_ORIGINS"] == []


@pytest.mark.parametrize(
    ("address", "host"),
    [
        ("https://mcp.example.com", "mcp.example.com"),
        ("https://mcp.example.com:8443", "mcp.example.com"),
        ("https://[2001:db8::1]:8443", "[2001:db8::1]"),
        ("https://[2001:db8::1]", "[2001:db8::1]"),
    ],
)
def test_with_https_cookies_need_it(tmp_path: Path, address: str, host: str) -> None:
    settings = django(tmp_path, KRONMCP_PUBLIC_URL=address)

    assert settings["ALLOWED_HOSTS"] == [host]
    assert settings["CSRF_TRUSTED_ORIGINS"] == [address]
    for cookie in ("SESSION", "CSRF"):
        assert settings[f"{cookie}_COOKIE_SECURE"] is True
        assert settings[f"{cookie}_COOKIE_NAME"].startswith("__Host-")


def test_the_signing_key_comes_from_the_master_key(tmp_path: Path) -> None:
    assert django(tmp_path)["SECRET_KEY"] == ""

    key = master_key.create(load({"KRONMCP_DATA_DIR": str(tmp_path)})).current
    signing = django(tmp_path)["SECRET_KEY"]

    assert len(signing) == 64
    assert signing != key.value.reveal().hex()

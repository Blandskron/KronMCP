"""Secretos y clave maestra (docs/seguridad.md, A-11 y A-12)."""

import copy
import logging
import os
import pickle
import threading
from pathlib import Path

import pytest

from core import master_key
from core.master_key import MasterKeyError, MasterKeyMissing
from core.secret import HIDDEN, Secret
from core.settings import Settings, load

VALUE = "semilla-que-no-debe-salir"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load({"KRONMCP_DATA_DIR": str(tmp_path)})


# --- Secretos


def test_a_secret_is_not_printed(caplog: pytest.LogCaptureFixture) -> None:
    secret = Secret(VALUE)
    logging.getLogger("prueba").warning("%s %r %s", secret, secret, {"clave": [secret]})

    assert VALUE not in f"{secret} {secret!r} {secret:>40} {caplog.text}"
    assert caplog.text.count(HIDDEN) == 3
    assert secret.reveal() == VALUE


@pytest.mark.parametrize("leak", [pickle.dumps, copy.copy, copy.deepcopy])
def test_a_secret_is_not_serialized(leak: object) -> None:
    with pytest.raises(TypeError):
        leak(Secret(VALUE))  # type: ignore[operator]


# --- Clave maestra


def test_a_missing_key_is_never_replaced(settings: Settings) -> None:
    for _ in range(2):
        with pytest.raises(MasterKeyMissing):
            master_key.load(settings)

    assert list(settings.data_dir.iterdir()) == []


def test_creating_twice_keeps_the_first(settings: Settings) -> None:
    first = master_key.create(settings)

    assert master_key.create(settings).current.id == first.current.id
    assert [path.name for path in settings.data_dir.iterdir()] == ["master.key"]
    if os.name == "posix":
        assert settings.master_key_file.stat().st_mode & 0o777 == 0o600


def test_twenty_starts_at_once_share_one_key(settings: Settings) -> None:
    start, found = threading.Barrier(20), []

    def create() -> None:
        start.wait()
        found.append(master_key.create(settings).current.id)

    threads = [threading.Thread(target=create) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(found) == 20
    assert len(set(found)) == 1


@pytest.mark.parametrize(
    "content",
    [
        "",
        "\n\n",
        "contraseña",
        "kronmcp-master-1:corta",
        "kronmcp-master-1:" + "A" * 43,
        "kronmcp-master-2:" + "A" * 43 + "=",
        ("kronmcp-master-1:" + "A" * 43 + "=\n") * 2,
        "\n" * 5000,
    ],
)
def test_a_wrong_file_is_rejected_without_quoting_it(settings: Settings, content: str) -> None:
    settings.master_key_file.write_text(content, encoding="utf-8")

    with pytest.raises(MasterKeyError) as error:
        master_key.load(settings)

    assert "AAAA" not in str(error.value)
    assert "corta" not in str(error.value)


@pytest.mark.skipif(os.name != "posix", reason="Windows no tiene estos permisos")
def test_a_key_open_to_everyone_is_rejected(settings: Settings) -> None:
    master_key.create(settings)
    settings.master_key_file.chmod(0o644)

    with pytest.raises(MasterKeyError):
        master_key.load(settings)


def test_an_external_key_is_read_but_never_written(settings: Settings, tmp_path: Path) -> None:
    mine = master_key.create(settings)
    before = settings.master_key_file.read_bytes()
    external = load(
        {
            "KRONMCP_DATA_DIR": str(tmp_path),
            "KRONMCP_MASTER_KEY_FILE": str(settings.master_key_file),
        }
    )

    assert master_key.load(external).current.id == mine.current.id
    with pytest.raises(MasterKeyError):
        master_key.create(external)
    assert settings.master_key_file.read_bytes() == before


def test_a_derived_key_reveals_neither_the_master_nor_another(settings: Settings) -> None:
    key = master_key.create(settings).current

    derived = {key.derive("a"), key.derive("b"), key.value.reveal()}
    assert len(derived) == 3
    assert key.id not in {value[:6].hex() for value in derived}

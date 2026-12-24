"""Secretos y clave maestra (docs/seguridad.md, A-11 y A-12)."""

import base64
import copy
import logging
import os
import pickle
import threading
from pathlib import Path

import pytest

from core import master_key
from core.cipher import CannotOpen, Cipher, Place, Purpose, UnknownKey
from core.master_key import Keyring, MasterKeyError, MasterKeyMissing
from core.secret import HIDDEN, Secret
from core.settings import Settings, load

VALUE = "semilla-que-no-debe-salir"
PLACE = Place(table="credential", row="1", field="value", organization="a")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load({"KRONMCP_DATA_DIR": str(tmp_path)})


def cipher(keyring: Keyring) -> Cipher:
    return Cipher(keyring, Purpose.SERVER_CREDENTIAL)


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
    for change in (master_key.create, master_key.rotate, master_key.retire):
        with pytest.raises(MasterKeyError):
            change(external)
    assert settings.master_key_file.read_bytes() == before


def test_a_derived_key_reveals_neither_the_master_nor_another(settings: Settings) -> None:
    key = master_key.create(settings).current

    derived = {key.derive("a"), key.derive("b"), key.value.reveal()}
    assert len(derived) == 3
    assert key.id not in {value[:6].hex() for value in derived}


# --- Cifrado


def test_what_is_sealed_opens_and_shows_nothing(settings: Settings) -> None:
    box = cipher(master_key.create(settings))
    first, second = box.seal(Secret(VALUE), PLACE), box.seal(Secret(VALUE), PLACE)

    assert box.open(first, PLACE).reveal() == VALUE
    assert first != second
    assert VALUE not in first


@pytest.mark.parametrize(
    "other",
    [
        Place("other", "1", "value", "a"),
        Place("credential", "2", "value", "a"),
        Place("credential", "1", "other", "a"),
        Place("credential", "1", "value", "b"),
        # Las mismas letras, repartidas de otra forma.
        Place("credential1", "", "value", "a"),
        Place("credential", "1", "valuea", ""),
    ],
)
def test_a_moved_value_does_not_open(settings: Settings, other: Place) -> None:
    box = cipher(master_key.create(settings))

    with pytest.raises(CannotOpen):
        box.open(box.seal(Secret(VALUE), PLACE), other)


def test_any_changed_character_is_noticed(settings: Settings) -> None:
    box = cipher(master_key.create(settings))
    token = box.seal(Secret(VALUE), PLACE)

    changes = [
        token[:position] + letter + token[position + 1 :]
        for position in range(len(token))
        for letter in "ABCDabcd0189-_=."
        if letter != token[position]
    ]
    for changed in changes:
        with pytest.raises(CannotOpen) as error:
            box.open(changed, PLACE)
        assert VALUE not in str(error.value)


@pytest.mark.parametrize(
    "token", ["", "k1", "k1..", "k1.000000000000.AA", "k1.<b>." + "A" * 40, "ñ.ñ.ñ"]
)
def test_garbage_does_not_open(settings: Settings, token: str) -> None:
    with pytest.raises(CannotOpen) as error:
        cipher(master_key.create(settings)).open(token, PLACE)

    assert "<b>" not in str(error.value)


def test_the_format_does_not_change(settings: Settings) -> None:
    """Cifrado con otro código: HKDF escrito con ``hmac``. Si falla, lo ya guardado se pierde."""
    encoded = base64.b64encode(bytes(range(32))).decode()
    settings.master_key_file.write_text(f"kronmcp-master-1:{encoded}\n")
    settings.master_key_file.chmod(0o600)
    token = "k1.80bb03b360ed.AAAAAAAAAAAAAAAAyfuM1ywDi4hqd-kxnIY7FDZumXk="

    assert cipher(master_key.load(settings)).open(token, PLACE).reveal() == "hola"


def test_a_key_made_for_outside_is_accepted(settings: Settings) -> None:
    settings.master_key_file.write_text(master_key.new_line() + "\n", encoding="utf-8")
    settings.master_key_file.chmod(0o600)

    assert len(master_key.load(settings).keys) == 1


def test_a_whole_rotation(settings: Settings) -> None:
    old = master_key.create(settings)
    token = cipher(old).seal(Secret(VALUE), PLACE)

    both = master_key.rotate(settings)
    assert both.current.id != old.current.id
    assert cipher(both).open(token, PLACE).reveal() == VALUE

    renewed = cipher(both).renew(token, PLACE)
    assert renewed is not None
    assert cipher(both).renew(renewed, PLACE) is None

    new = master_key.retire(settings)
    assert cipher(new).open(renewed, PLACE).reveal() == VALUE
    with pytest.raises(UnknownKey) as error:
        cipher(new).open(token, PLACE)
    assert error.value.key_id == old.current.id

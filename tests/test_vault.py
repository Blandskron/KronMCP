"""T1-02: secretos en la base y rotación de la clave maestra (docs/seguridad.md, A-12)."""

import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from django.db import connection, transaction
from pytest_django import Settings as DjangoSettings
from vault_sample.models import Sample

from core import master_key
from core.cipher import CannotOpen
from core.master_key import MasterKeyError
from core.secret import Secret
from core.settings import Settings, load
from installation import keys, services
from installation.keys import KeysError
from vault import services as vault

VALUE = "semilla-que-no-debe-salir"


@pytest.fixture
def instance(tmp_path: Path, settings: DjangoSettings, transactional_db: None) -> Settings:
    """Una instancia recién preparada, con su propia clave: rotar aquí no afecta a las demás."""
    mine = load({"KRONMCP_DATA_DIR": str(tmp_path)})
    settings.KRONMCP = mine
    services.prepare(mine)
    return mine


def store(value: str = VALUE, organization: str = "a") -> Sample:
    row = Sample(organization_id=organization)
    with transaction.atomic():
        vault.seal(row, "value", Secret(value))
        row.save()
    return row


def read(row: Sample) -> str:
    return vault.open_(Sample.objects.get(pk=row.pk), "value").reveal()


def stored() -> str:
    with connection.cursor() as cursor:
        cursor.execute("SELECT value FROM vault_sample_sample")
        return "".join(row[0] for row in cursor.fetchall())


# --- La base robada


def test_the_database_alone_reveals_nothing(instance: Settings) -> None:
    row = store()
    assert read(row) == VALUE
    assert VALUE not in stored()

    # Con la base entera y otra clave maestra, tampoco.
    instance.master_key_file.unlink()
    master_key.create(instance)
    with pytest.raises(CannotOpen):
        read(row)


def test_a_value_copied_to_another_row_does_not_open(instance: Settings) -> None:
    """Quien escribe en la base no puede hacer que una organización use la credencial de otra."""
    mine, other = store("mía", "a"), store("suya", "b")
    Sample.objects.filter(pk=mine.pk).update(value=other.value)
    with pytest.raises(CannotOpen):
        read(mine)

    Sample.objects.filter(pk=other.pk).update(organization_id="a")
    with pytest.raises(CannotOpen):
        read(other)


@pytest.mark.parametrize("way", ["save", "update", "bulk"])
def test_plain_text_cannot_be_saved(instance: Settings, way: str) -> None:
    store()
    row = Sample(organization_id="a", value=VALUE)
    save: dict[str, Callable[[], object]] = {
        "save": row.save,
        "update": lambda: Sample.objects.update(value=VALUE),
        "bulk": lambda: Sample.objects.bulk_create([row]),
    }

    with pytest.raises(ValueError, match="solo guarda datos cifrados") as error:
        save[way]()
    assert VALUE not in str(error.value)


def test_sealing_needs_a_transaction(instance: Settings) -> None:
    with pytest.raises(RuntimeError, match="transacción"):
        vault.seal(Sample(organization_id="a"), "value", Secret(VALUE))


# --- Rotación


def ids(settings: Settings) -> list[str]:
    return [key.id for key in master_key.load(settings).keys]


def test_a_rotation_renews_everything_and_retires_the_old_key(instance: Settings) -> None:
    rows = [store(f"valor {number}") for number in range(5)]
    Sample.objects.create(organization_id="a", value="")
    [old] = ids(instance)

    rotated = keys.rotate()
    assert (rotated.renewed, rotated.spare) == (5, 1)
    assert ids(instance) == [rotated.key_id, old]
    assert old not in stored()

    assert keys.retire().spare == 0
    assert ids(instance) == [rotated.key_id]
    assert [read(row) for row in rows] == [f"valor {number}" for number in range(5)]
    services.check(instance)


def test_a_rotation_cut_halfway_is_finished_by_repeating(instance: Settings) -> None:
    rows = [store("uno"), store("dos")]
    # El proceso murió tras escribir el archivo, antes de renovar nada.
    master_key.rotate(instance)
    services.check(instance)
    assert [read(row) for row in rows] == ["uno", "dos"]

    # «retire» renueva lo pendiente antes de quitar nada.
    assert keys.retire().renewed == 2
    assert [read(row) for row in rows] == ["uno", "dos"]
    services.check(instance)


def test_a_row_read_before_the_rotation_still_opens(instance: Settings) -> None:
    row = store()
    keys.rotate()
    keys.retire()

    # Lleva en memoria lo cifrado con una clave que ya no existe.
    assert vault.open_(row, "value").reveal() == VALUE


def test_the_old_key_stays_if_something_appears_after_renewing(
    instance: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = store()
    master_key.rotate(instance)
    # Como si la fila se hubiera escrito justo después de la renovación.
    monkeypatch.setattr(vault, "renew", lambda: (0, []))

    with pytest.raises(KeysError, match="repite"):
        keys.retire()
    assert len(ids(instance)) == 2
    assert read(row) == VALUE


def test_an_unreadable_value_keeps_the_old_key(instance: Settings) -> None:
    good, bad = store("bien"), store("mal")
    Sample.objects.filter(pk=bad.pk).update(organization_id="otra")

    with pytest.raises(KeysError) as error:
        keys.rotate()
    assert str(bad.pk) in str(error.value)
    with pytest.raises(KeysError):
        keys.retire()

    assert len(ids(instance)) == 2
    assert read(good) == "bien"


def test_an_external_key_is_renewed_but_never_written(
    instance: Settings, settings: DjangoSettings, tmp_path: Path
) -> None:
    row = store()
    file = tmp_path / "secreto"
    old = instance.master_key_file.read_text("utf-8")
    file.write_text(f"{master_key.new_line()}\n{old}", "utf-8")
    external = load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_MASTER_KEY_FILE": str(file)})
    settings.KRONMCP = external
    before = file.read_bytes()

    with pytest.raises(MasterKeyError, match="externa"):
        keys.rotate()
    done = keys.retire()

    assert (done.renewed, done.spare) == (1, 1)
    assert file.read_bytes() == before
    # Ya se puede quitar la línea vieja donde se gestione.
    file.write_bytes(before.splitlines(keepends=True)[0])
    assert read(row) == VALUE
    services.check(external)


def run_together(*jobs: Callable[[], object]) -> list[BaseException]:
    errors: list[BaseException] = []

    def guarded(job: Callable[[], object]) -> None:
        try:
            job()
        except BaseException as error:
            errors.append(error)
        finally:
            connection.close()

    threads = [threading.Thread(target=guarded, args=(job,)) for job in jobs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(90)
    assert not any(thread.is_alive() for thread in threads)
    return errors


def test_the_service_goes_on_while_the_key_rotates(instance: Settings) -> None:
    """Leer y escribir durante varias rotaciones: ni un fallo ni un dato perdido."""
    shared = store("fijo")
    finished = threading.Event()
    written: dict[str, Sample] = {}
    reads = []

    def rotates() -> None:
        try:
            for _ in range(4):
                keys.rotate()
                keys.retire()
        finally:
            finished.set()

    def reads_all_the_time() -> None:
        while not finished.is_set():
            assert read(shared) == "fijo"
            reads.append(1)

    def writes(name: str) -> None:
        number = 0
        while not finished.is_set():
            value = f"{name} {number}"
            written[value] = store(value)
            number += 1
            # Sin pausa, renovar fila a fila nunca alcanzaría a dos escritores.
            time.sleep(0.02)

    errors = run_together(
        rotates, reads_all_the_time, lambda: writes("ana"), lambda: writes("luis")
    )

    assert errors == []
    assert reads
    assert written
    assert len(ids(instance)) == 1
    assert {value: read(row) for value, row in written.items()} == {v: v for v in written}


def test_two_rotations_at_once_lose_no_key(instance: Settings) -> None:
    row = store()

    assert run_together(keys.rotate, keys.rotate) == []
    assert len(ids(instance)) == 3
    assert read(row) == VALUE
    keys.retire()
    assert read(row) == VALUE


def test_a_late_writer_is_waited_for(instance: Settings) -> None:
    """Cifró con la clave vieja y aún no ha confirmado: la rotación espera y luego lo renueva."""
    sealed, rows = threading.Event(), []

    def slow() -> None:
        with transaction.atomic():
            row = Sample(organization_id="a")
            vault.seal(row, "value", Secret(VALUE))
            sealed.set()
            threading.Event().wait(1)
            row.save()
        rows.append(row)

    def retires() -> None:
        sealed.wait(30)
        keys.rotate()
        keys.retire()

    assert run_together(slow, retires) == []
    assert len(ids(instance)) == 1
    assert read(rows[0]) == VALUE

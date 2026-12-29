"""Cifrar y abrir columnas ``SealedField``.

La clave maestra se lee en cada operación: así una rotación vale para todos los procesos en el
momento, sin reiniciarlos. Cuesta una fracción de milisegundo.

Perder una clave que aún cifra algo no tiene arreglo. Por eso quien cifra retiene un cerrojo
compartido hasta confirmar su transacción, y quien cambia las claves espera a tenerlo en
exclusiva. En PostgreSQL es un cerrojo consultivo; en SQLite basta la transacción, que ya
impide otro escritor (``transaction_mode``).
"""

from collections.abc import Iterator
from itertools import batched

from django.apps import apps
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Model

from core import master_key
from core.cipher import CannotOpen, Cipher, Place, UnknownKey, key_of
from core.master_key import Keyring
from core.secret import Secret
from vault.fields import SealedField

# Cualquier número fijo: identifica el cerrojo en toda la base.
_LOCK = 0x6B726F6E
_BATCH = 100


def _hold(function: str) -> None:
    if not connection.in_atomic_block:
        raise RuntimeError("cifrar exige una transacción: el cerrojo dura lo que ella")
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute(f"SELECT {function}(%s)", [_LOCK])


def hold_exclusively() -> None:
    """Hasta el fin de la transacción nadie cifra ni cambia las claves."""
    _hold("pg_advisory_xact_lock")


def _field(row: Model, name: str) -> SealedField:
    field = row._meta.get_field(name)
    if not isinstance(field, SealedField):
        raise TypeError(f"{name} no es una columna cifrada")
    return field


def _place(row: Model, name: str) -> Place:
    if row.pk is None:
        raise ValueError("la fila necesita identificador antes de cifrar")
    return Place(
        table=row._meta.db_table,
        row=str(row.pk),
        field=name,
        # Las filas de la instancia no son de nadie.
        organization=str(getattr(row, "organization_id", "")),
    )


def _cipher(row: Model, name: str) -> Cipher:
    return Cipher(master_key.load(settings.KRONMCP), _field(row, name).purpose)


def seal(row: Model, name: str, value: Secret[str]) -> None:
    """Deja el valor cifrado en la fila. Hay que guardarla en la misma transacción."""
    _hold("pg_advisory_xact_lock_shared")
    setattr(row, name, _cipher(row, name).seal(value, _place(row, name)))


def open_(row: Model, name: str) -> Secret[str]:
    place = _place(row, name)
    try:
        return _cipher(row, name).open(getattr(row, name), place)
    except UnknownKey:
        # Entre leer la fila y abrirla pudo terminar una rotación. Lo guardado ya está renovado.
        row.refresh_from_db(fields=[name])
        return _cipher(row, name).open(getattr(row, name), place)


# --- Rotación


def _columns() -> Iterator[tuple[type[Model], str]]:
    for model in apps.get_models():
        if not model._meta.proxy:
            for field in model._meta.local_concrete_fields:
                if isinstance(field, SealedField):
                    yield model, field.name


def outdated(keyring: Keyring) -> Iterator[tuple[type[Model], str, object]]:
    """Modelo, columna e identificador de cada dato que no usa la clave actual."""
    for model, name in _columns():
        sealed = model._base_manager.exclude(**{name: ""}).exclude(**{f"{name}__isnull": True})
        for pk, token in sealed.values_list("pk", name).iterator():
            if key_of(token) != keyring.current.id:
                yield model, name, pk


def _renew(model: type[Model], name: str, pk: object) -> bool:
    row = model._base_manager.filter(pk=pk).first()
    if row is None:
        return False
    before = getattr(row, name)
    after = _cipher(row, name).renew(before, _place(row, name)) if before else None
    if after is None:
        return False
    # Si alguien la cambió mientras tanto, su valor gana: ya lleva la clave actual.
    return bool(model._base_manager.filter(pk=pk, **{name: before}).update(**{name: after}))


def verify() -> tuple[int, list[str]]:
    """Comprueba que todos los secretos guardados se abren con la clave actual, sin escribir."""
    checked, broken = 0, []
    for model, name in _columns():
        sealed = model._base_manager.exclude(**{name: ""}).exclude(**{f"{name}__isnull": True})
        for row in sealed.iterator():
            try:
                open_(row, name)
                checked += 1
            except CannotOpen as error:
                broken.append(f"{model._meta.db_table}, fila {row.pk}: {error}")
    return checked, broken


def renew() -> tuple[int, list[str]]:
    """Pasa todo a la clave actual. Devuelve cuántos y qué filas no se pueden abrir."""
    done, broken = 0, []
    # Lista cerrada antes de escribir: en SQLite, leer y escribir a la vez se estorban.
    pending = list(outdated(master_key.load(settings.KRONMCP)))
    # Por lotes: cada confirmación espera al disco, y uno solo retendría a los demás.
    for batch in batched(pending, _BATCH, strict=False):
        with transaction.atomic():
            _hold("pg_advisory_xact_lock_shared")
            for model, name, pk in batch:
                try:
                    done += _renew(model, name, pk)
                except CannotOpen as error:
                    broken.append(f"{model._meta.db_table}, fila {pk}: {error}")
    return done, broken

"""T1-03: todo cambio deja quién, qué y cuándo, sin secretos (SECURITY.md, A-21)."""

import ast
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from architecture import packages
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.utils import timezone
from pytest_django import Settings as DjangoSettings
from vault_sample.models import Sample

from audit.catalog import ACTIONS
from audit.models import AppendOnlyError, Event
from audit.services import SERVER, Actor, record
from core import master_key
from core.secret import Secret
from core.settings import Settings, load
from installation import keys, services
from installation.keys import KeysError
from installation.models import Installation
from vault import services as vault

ROOT = Path(__file__).parent.parent

# --- Ningún servicio cambia algo sin registrarlo

WRITES = {
    "save", "create", "create_user", "get_or_create", "update_or_create", "delete",
    "bulk_create", "bulk_update", "execute", "executemany", "call_command",
}  # fmt: skip
WRITES |= {f"a{name}" for name in WRITES}
# Funciones que cambian algo y no lo registran ellas. Cada una, con su motivo.
EXCEPTIONS = {
    "audit/services.py:record": "es el registro",
    "vault/services.py:_renew": "lo registra quien renueva: installation.keys.renew",
    "tenancy/scope.py:ScopedManager.create": "es el gestor: lo registra quien lo llama",
    "vault/services.py:_hold": "solo toma un cerrojo",
    "access/limits.py:spend": "cuenta intentos, no administra nada",
    "access/limits.py:forgive": "cuenta intentos, no administra nada",
    "access/limits.py:reset": "cuenta intentos, no administra nada",
    "access/limits.py:_purge": "cuenta intentos, no administra nada",
    "installation/setup.py:_install": "lo registra access al crear la cuenta",
    "installation/backup.py:_inspect_sqlite": "solo comprueba integridad y clave de una copia",
    "config/asgi.py:_database_answers": "solo pregunta si la base responde",
    "config/cli.py:_serve": "crea la aplicación web, no una fila",
}


def is_write(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in WRITES
    if not isinstance(func, ast.Attribute):
        return False
    if isinstance(func.value, ast.Name) and func.value.id == "master_key":
        # El archivo de la clave también es un cambio.
        return func.attr in {"create", "rotate", "retire"}
    if func.attr in {"update", "aupdate"}:
        # El de una consulta solo lleva nombres; el de un diccionario o un resumen, no.
        return bool(call.keywords) and not call.args
    return func.attr in WRITES


def functions(tree: ast.Module) -> Iterator[tuple[str, ast.AST]]:
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            yield from ((f"{node.name}.{getattr(n, 'name', '')}", n) for n in node.body)
        else:
            yield getattr(node, "name", "<módulo>"), node


def unrecorded(root: Path) -> set[str]:
    """Funciones que escriben en la base o en la clave maestra y no llaman a ``record``."""
    found = set()
    for module in packages(root):
        for path in (root / module).rglob("*.py"):
            # Las migraciones las registra ``prepare``. Un modelo solo puede guardarse a sí mismo.
            if "migrations" in path.parts or path.name == "models.py":
                continue
            text = path.read_text("utf-8")
            if "django" not in text and "services" not in text:
                continue
            for name, node in functions(ast.parse(text)):
                calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
                called = {getattr(c.func, "attr", getattr(c.func, "id", "")) for c in calls}
                if any(map(is_write, calls)) and "record" not in called:
                    found.add(f"{path.relative_to(root).as_posix()}:{name}")
    return found


def test_every_service_that_changes_something_records_it() -> None:
    # También al revés: una excepción que ya no hace falta se quita.
    assert unrecorded(ROOT) == set(EXCEPTIONS)


@pytest.mark.parametrize(
    "body",
    [
        "Server.objects.create(name='x')",
        "Server.objects.filter(pk=1).update(name='x')",
        "Server.objects.filter(pk=1).update(**{field: 'x'})",
        "Server(name='x').save()",
        "Server.objects.filter(pk=1).delete()",
        "with connection.cursor() as c:\n        c.execute('DELETE FROM server')",
        "master_key.rotate(settings)",
        "await Server.objects.acreate(name='x')",
    ],
)
def test_a_service_that_forgets_is_detected(tmp_path: Path, body: str) -> None:
    module = tmp_path / "registry"
    module.mkdir()
    (module / "__init__.py").touch()
    code = f"from django.db import connection\n\n\nasync def change():\n    {body}\n"
    (module / "services.py").write_text(code, "utf-8")
    assert unrecorded(tmp_path) == {"registry/services.py:change"}

    (module / "services.py").write_text(code + "    record('server.changed', actor)\n", "utf-8")
    assert unrecorded(tmp_path) == set()


# --- Lo que hacen hoy las órdenes


@pytest.fixture
def instance(tmp_path: Path, settings: DjangoSettings, transactional_db: None) -> Settings:
    mine = load({"KRONMCP_DATA_DIR": str(tmp_path)})
    settings.KRONMCP = mine
    services.prepare(mine)
    return mine


def events() -> list[tuple[str, str, dict[str, Any]]]:
    found = Event.objects.order_by("id")
    assert all(e.actor_type == "server" and e.actor_id is None for e in found)
    assert all(timezone.now() - e.created_at < timedelta(minutes=5) for e in found)
    return [(e.action, e.target_id, e.details) for e in found]


def current(instance: Settings) -> str:
    return master_key.load(instance).current.id


def test_preparing_is_recorded_once(instance: Settings) -> None:
    services.prepare(instance)

    ((action, _, details),) = events()
    assert action == "installation.prepared"
    assert details["key_id"] == current(instance)


def test_two_first_starts_record_it_once(
    instance: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    Installation.objects.all().delete()
    load_key = master_key.load

    def slower(settings: Settings) -> master_key.Keyring:
        # Otro proceso termina justo después de que este mirara si había instancia.
        keyring = load_key(settings)
        Installation.objects.get_or_create(id=1, defaults={"key_id": keyring.current.id})
        return keyring

    monkeypatch.setattr(master_key, "load", slower)
    services.prepare(instance)
    assert len(events()) == 1  # el de la preparación de la propia prueba


def test_updating_is_recorded(instance: Settings) -> None:
    # Una instancia de T1-02, que aún no tenía esta tabla.
    call_command("migrate", "audit", "zero", verbosity=0)
    services.prepare(instance)

    ((action, _, details),) = events()
    assert (action, details["migrations"]) == ("installation.updated", 1)


def test_a_whole_rotation_is_recorded_without_the_keys(instance: Settings) -> None:
    row = Sample(organization_id="a")
    with transaction.atomic():
        vault.seal(row, "value", Secret("no-debe-salir"))
        row.save()
    keys.rotate()
    secrets = [k.partition(":")[2] for k in instance.master_key_file.read_text().split()]
    keys.retire()
    keys.retire()  # ya no cambia nada

    key = current(instance)
    assert events()[1:] == [
        ("key.rotated", key, {}),
        ("key.renewed", key, {"renewed": 1, "broken": 0}),
        ("key.retired", key, {"removed": 1}),
    ]
    text = str(list(Event.objects.values()))
    assert len(secrets) == 2
    assert not [s for s in (*secrets, "no-debe-salir") if s in text]


def test_a_rotation_cut_halfway_leaves_a_trace(instance: Settings) -> None:
    # El archivo cambió y la orden murió antes de confirmar su registro.
    master_key.rotate(instance)
    keys.retire()

    key = current(instance)
    assert [e[:2] for e in events()[1:]] == [("key.renewed", key), ("key.retired", key)]


def test_what_could_not_be_renewed_is_recorded(instance: Settings) -> None:
    row = Sample(organization_id="a")
    with transaction.atomic():
        vault.seal(row, "value", Secret("x"))
        row.save()
    Sample.objects.update(organization_id="b")

    with pytest.raises(KeysError):
        keys.rotate()
    assert events()[-1][2] == {"renewed": 0, "broken": 1}


def test_if_it_cannot_be_recorded_nothing_changes(
    instance: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("auditoría caída")

    master_key.rotate(instance)
    before = Installation.objects.get().key_id
    monkeypatch.setattr(keys, "record", broken)

    with pytest.raises(RuntimeError, match="caída"):
        keys.renew()
    assert Installation.objects.get().key_id == before


# --- El registro


@pytest.mark.django_db
def test_who_what_and_where() -> None:
    person, organization = uuid4(), uuid4()
    event = record(
        "key.retired", Actor.user(person), target="abc", organization=organization, removed=1
    )

    saved = Event.objects.get(pk=event.pk)
    assert (saved.actor_type, saved.actor_id) == ("user", person)
    assert (saved.target_id, saved.organization_id) == ("abc", organization)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("action", "details"),
    [
        ("key.stolen", {}),
        ("key.retired", {"password": "hola"}),
        ("key.retired", {"removed": Secret("hola")}),
        ("key.retired", {"removed": "hola a todos"}),
        ("key.retired", {"removed": "hola\n"}),
        ("key.retired", {"removed": "hola" * 26}),
        ("key.retired", {"removed": ["hola"]}),
        ("key.retired", {"target": "hola a todos"}),
    ],
)
def test_only_what_the_catalog_admits(action: str, details: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"^\S") as error:
        record(action, SERVER, **details)

    assert "hola" not in str(error.value)
    assert not Event.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_it_goes_with_the_change_or_not_at_all() -> None:
    with pytest.raises(RuntimeError, match="transacción"):
        record("key.rotated", SERVER)

    with transaction.atomic():
        record("key.rotated", SERVER)
        transaction.set_rollback(True)
    assert not Event.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.save(),
        lambda e: e.delete(),
        lambda e: Event(id=e.id, action="x", actor_type="server").save(force_update=True),
        lambda e: Event.objects.update(action="x"),
        lambda e: Event.objects.filter(pk=e.pk).delete(),
        lambda e: Event._base_manager.filter(pk=e.pk).delete(),
        lambda e: Event.objects.bulk_update([e], ["action"]),
        lambda e: Event.objects.bulk_create([e], ignore_conflicts=True),
        lambda e: Event.objects.update_or_create(pk=e.pk, defaults={"action": "x"}),
    ],
)
def test_an_event_is_not_changed_or_deleted(change: Callable[[Event], object]) -> None:
    event = record("key.rotated", SERVER)

    with pytest.raises(AppendOnlyError):
        change(event)
    assert Event.objects.get().action == "key.rotated"


@pytest.mark.django_db
def test_the_same_identifier_does_not_overwrite() -> None:
    event = record("key.rotated", SERVER)

    with pytest.raises(IntegrityError), transaction.atomic():
        Event(id=event.id, action="x", actor_type="server").save()


@pytest.mark.django_db
def test_a_person_needs_an_identifier() -> None:
    with pytest.raises(IntegrityError), transaction.atomic():
        record("key.rotated", Actor(Event.ActorType.USER))


def test_actions_fit_in_their_column() -> None:
    assert all(len(name) <= 60 for name in ACTIONS)

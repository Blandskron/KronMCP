"""Una instancia está lista con la base al día y **su** clave maestra, no otra."""

from importlib.metadata import version

from django.core.management import call_command
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor

from audit.services import SERVER, record
from core import master_key
from core.master_key import Keyring, MasterKeyError, MasterKeyMissing
from core.settings import ConfigurationError, Settings
from installation.models import Installation


def _same_key(saved: Installation, keyring: Keyring) -> None:
    if saved.key_id not in {key.id for key in keyring.keys}:
        raise MasterKeyError(
            "clave maestra: no es la de esta base de datos. Recupera la suya de tu copia"
        )


def _pending() -> int:
    executor = MigrationExecutor(connection)
    return len(executor.migration_plan(executor.loader.graph.leaf_nodes()))


def prepare(settings: Settings) -> None:
    """Migra y, solo la primera vez, crea la clave. Repetirlo no cambia nada."""
    pending = _pending()
    call_command("migrate", interactive=False, verbosity=0)
    saved = Installation.objects.first()
    try:
        keyring = master_key.load(settings)
    except MasterKeyMissing:
        if saved is not None or settings.master_key_is_external:
            raise
        keyring = master_key.create(settings)
    release = version("kronmcp")
    with transaction.atomic():
        if saved is None:
            key_id = keyring.current.id
            # Si otro proceso se adelantó, manda su clave.
            saved, created = Installation.objects.get_or_create(id=1, defaults={"key_id": key_id})
            if created:
                record("installation.prepared", SERVER, key_id=key_id, version=release)
        elif pending:
            record("installation.updated", SERVER, migrations=pending, version=release)
    _same_key(saved, keyring)


def check(settings: Settings) -> None:
    """Antes de atender a nadie. No cambia nada."""
    if _pending():
        raise ConfigurationError("la base de datos no está al día: ejecuta «kronmcp migrate»")
    keyring = master_key.load(settings)
    saved = Installation.objects.first()
    if saved is None:
        raise ConfigurationError("la instancia no está preparada: ejecuta «kronmcp migrate»")
    _same_key(saved, keyring)

"""Una instancia está lista con la base al día y **su** clave maestra, no otra."""

from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from core import master_key
from core.master_key import Keyring, MasterKeyError, MasterKeyMissing
from core.settings import ConfigurationError, Settings
from installation.models import Installation


def _same_key(saved: Installation, keyring: Keyring) -> None:
    if saved.key_id not in {key.id for key in keyring.keys}:
        raise MasterKeyError(
            "clave maestra: no es la de esta base de datos. Recupera la suya de tu copia"
        )


def prepare(settings: Settings) -> None:
    """Migra y, solo la primera vez, crea la clave. Repetirlo no cambia nada."""
    call_command("migrate", interactive=False, verbosity=0)
    saved = Installation.objects.first()
    try:
        keyring = master_key.load(settings)
    except MasterKeyMissing:
        if saved is not None or settings.master_key_is_external:
            raise
        keyring = master_key.create(settings)
    if saved is None:
        # Si otro proceso se adelantó, manda su clave.
        saved, _ = Installation.objects.get_or_create(id=1, defaults={"key_id": keyring.current.id})
    _same_key(saved, keyring)


def check(settings: Settings) -> None:
    """Antes de atender a nadie. No cambia nada."""
    executor = MigrationExecutor(connection)
    if executor.migration_plan(executor.loader.graph.leaf_nodes()):
        raise ConfigurationError("la base de datos no está al día: ejecuta «kronmcp migrate»")
    keyring = master_key.load(settings)
    saved = Installation.objects.first()
    if saved is None:
        raise ConfigurationError("la instancia no está preparada: ejecuta «kronmcp migrate»")
    _same_key(saved, keyring)

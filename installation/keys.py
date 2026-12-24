"""Rotar la clave maestra sin parar el servicio.

1. ``rotate`` pone una clave nueva delante y pasa a ella todo lo cifrado. La vieja sigue
   abriendo lo que otro proceso tuviera a medias.
2. ``retire`` comprueba que la vieja ya no cifra nada y la quita.

Se puede cortar en cualquier punto: repetir la orden termina el trabajo.
"""

from dataclasses import dataclass

from django.conf import settings
from django.db import transaction

from audit.services import SERVER, record
from core import master_key
from core.settings import ConfigurationError
from installation.models import Installation
from vault import services as vault


class KeysError(ConfigurationError):
    """La rotación no puede seguir. No se ha perdido nada."""


@dataclass(frozen=True)
class Done:
    key_id: str
    renewed: int
    # Claves que ya no hacen falta y siguen en el archivo.
    spare: int


def renew() -> Done:
    """Pasa lo cifrado a la primera clave del archivo. Es lo que hace falta si es externa."""
    renewed, broken = vault.renew()
    keyring = master_key.load(settings.KRONMCP)
    key_id = keyring.current.id
    with transaction.atomic():
        # Cambia aquí y no al rotar: una clave nueva deja rastro aunque la orden se cortara.
        changed = Installation.objects.exclude(key_id=key_id).update(key_id=key_id)
        if changed or renewed:
            record("key.renewed", SERVER, target=key_id, renewed=renewed, broken=len(broken))
    if broken:
        raise KeysError(
            f"{len(broken)} datos no se pueden abrir; recupera su clave o vuelve a escribirlos:\n"
            + "\n".join(broken)
        )
    return Done(key_id, renewed, len(keyring.keys) - 1)


def rotate() -> Done:
    with transaction.atomic():
        # Dos a la vez se pisarían el archivo, y una clave ya usada desaparecería.
        vault.hold_exclusively()
        keyring = master_key.rotate(settings.KRONMCP)
        record("key.rotated", SERVER, target=keyring.current.id)
    return renew()


def retire() -> Done:
    done = renew()
    with transaction.atomic():
        vault.hold_exclusively()
        keyring = master_key.load(settings.KRONMCP)
        current = Installation.objects.filter(key_id=keyring.current.id).exists()
        if not current or any(vault.outdated(keyring)):
            raise KeysError("alguien ha cambiado las claves mientras tanto: repite la orden")
        removed = len(keyring.keys) - 1
        if removed and not settings.KRONMCP.master_key_is_external:
            keyring = master_key.retire(settings.KRONMCP)
            record("key.retired", SERVER, target=keyring.current.id, removed=removed)
    return Done(done.key_id, done.renewed, len(keyring.keys) - 1)

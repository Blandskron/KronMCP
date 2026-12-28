"""El primer administrador: nace uno, y solo si lo pide quien controla el servidor."""

import secrets
from datetime import timedelta
from hashlib import sha256

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from access.models import User
from access.services import NewUser, create_admin
from audit.services import SERVER, record
from core import master_key
from core.errors import KronError
from installation.models import Installation

CODE_LIFETIME = timedelta(minutes=30)
# 28 caracteres de 32 posibles: 140 bits. Sin I, L, O ni U, que se confunden.
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_LENGTH = 28


class AlreadyInstalled(KronError):
    code = "already_installed"

    def __init__(self) -> None:
        super().__init__("Esta instancia ya tiene quien la administre.")


class InvalidCode(KronError):
    """Lo mismo para un código erróneo, caducado, sustituido o ya usado."""

    code = "invalid_code"

    def __init__(self) -> None:
        super().__init__("El código no es válido o ha caducado.")


def is_installed() -> bool:
    return Installation.objects.filter(installed_at__isnull=False).exists()


def _hash(code: str) -> str:
    """Acepta minúsculas, espacios y las letras que se confunden con cifras.

    Basta SHA-256, sin límite de intentos: el código es aleatorio y tiene 140 bits. Un límite
    solo serviría para que un extraño impidiera instalar.
    """
    text = "".join(character for character in code.upper() if character.isalnum())
    return sha256(text.translate(str.maketrans("OIL", "011")).encode()).hexdigest()


def issue_code() -> str:
    """Un código nuevo, que anula el anterior. Solo se enseña en el registro y en la terminal."""
    characters = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    code = "-".join(characters[i : i + 4] for i in range(0, CODE_LENGTH, 4))
    with transaction.atomic():
        pending = Installation.objects.filter(installed_at=None)
        expires_at = timezone.now() + CODE_LIFETIME
        if not pending.update(code_hash=_hash(code), code_expires_at=expires_at):
            raise AlreadyInstalled
        record("installation.code_issued", SERVER)
    return code


def install_with_code(code: str, admin: NewUser) -> User:
    """Desde el navegador, donde solo el código demuestra que se controla el servidor."""
    admin.validate()
    try:
        return _install(admin, Q(code_hash=_hash(code), code_expires_at__gt=timezone.now()))
    except AlreadyInstalled:
        raise InvalidCode from None


def install_from_terminal(admin: NewUser) -> User:
    admin.validate()
    return _install(admin, Q())


def _install(admin: NewUser, condition: Q) -> User:
    # Sin ella no se abriría lo que se cifre después: se detecta antes de que haya algo.
    master_key.load(settings.KRONMCP)
    with transaction.atomic():
        # Una sola sentencia comprueba el código, lo gasta y decide quién gana.
        won = Installation.objects.filter(condition, installed_at=None).update(
            installed_at=timezone.now(), code_hash="", code_expires_at=None
        )
        if not won:
            raise AlreadyInstalled
        return create_admin(admin)

"""Bloqueo progresivo de lo que se puede adivinar: cada fallo de más dobla la espera."""

import math
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256

from django.db import transaction
from django.utils import timezone

from access.models import AttemptCounter
from core.errors import KronError

_PURGE = 100


@dataclass(frozen=True)
class Limit:
    name: str
    # Intentos antes de la primera espera.
    free: int
    first: timedelta
    longest: timedelta
    # Sin intentos durante este tiempo, se empieza de cero.
    memory: timedelta


class TooManyAttempts(KronError):
    code = "too_many_attempts"

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"Demasiados intentos. Espera {math.ceil(retry_after / 60)} min.")
        self.retry_after = retry_after


def _key(limit: Limit, subject: str) -> str:
    return sha256(f"{limit.name}\n{subject}".encode()).hexdigest()


def spend(limit: Limit, subject: str) -> None:
    """Cuenta un intento, o lanza ``TooManyAttempts`` sin contarlo.

    Se llama **antes** de comprobar nada y fuera de toda transacción: si lo demás se deshace, el
    intento sigue contado. La fila queda retenida, así que vale con varios procesos.
    """
    key = _key(limit, subject)
    with transaction.atomic(durable=True):
        counter, _ = AttemptCounter.objects.select_for_update().get_or_create(
            key=key, defaults={"expires_at": timezone.now() + limit.memory}
        )
        # Después de esperar por la fila, no antes.
        now = timezone.now()
        if counter.expires_at <= now:
            counter.count, counter.blocked_until = 0, None
        if counter.blocked_until and counter.blocked_until > now:
            raise TooManyAttempts(math.ceil((counter.blocked_until - now).total_seconds()))
        counter.count += 1
        if (extra := counter.count - limit.free) >= 0:
            # El tope del exponente solo evita números enormes.
            counter.blocked_until = now + min(limit.first * 2 ** min(extra, 20), limit.longest)
        counter.expires_at = now + limit.memory
        counter.save()
    _purge(key)


@transaction.atomic
def forgive(limit: Limit, subject: str) -> None:
    """Descuenta un intento que resultó bueno, sin olvidar los fallos anteriores."""
    counter = AttemptCounter.objects.select_for_update().filter(key=_key(limit, subject)).first()
    if counter and counter.count:
        counter.count -= 1
        counter.blocked_until = None
        counter.save()


def reset(limit: Limit, subject: str) -> None:
    AttemptCounter.objects.filter(key=_key(limit, subject)).delete()


@transaction.atomic
def _purge(own: str) -> None:
    """Poco a poco, para que probar correos al azar no llene la tabla."""
    old = AttemptCounter.objects.filter(expires_at__lte=timezone.now()).exclude(key=own)
    # Lo que otro proceso esté borrando se deja: esperarse mutuamente sería un bloqueo.
    keys = old.select_for_update(skip_locked=True).values_list("key", flat=True)[:_PURGE]
    AttemptCounter.objects.filter(key__in=list(keys)).delete()

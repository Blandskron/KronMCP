"""Todo servicio que cambia algo lo registra aquí, en la misma transacción que el cambio."""

import re
from dataclasses import dataclass
from uuid import UUID

from django.db import connection

from audit.catalog import ACTIONS
from audit.models import Event

# Identificadores y versiones: sin espacios ni saltos, no cabe un texto ajeno.
_WORD = re.compile(r"[\w.:-]{0,100}", re.ASCII)


@dataclass(frozen=True)
class Actor:
    type: Event.ActorType
    id: UUID | None = None

    @classmethod
    def user(cls, id: UUID) -> Actor:
        return cls(Event.ActorType.USER, id)


# Las órdenes de ``kronmcp``. No se sabe qué persona hay detrás.
SERVER = Actor(Event.ActorType.SERVER)


def _word(name: str, value: object) -> str:
    if not isinstance(value, str) or not _WORD.fullmatch(value):
        # Sin citar el valor: puede ser justo lo que no debía llegar.
        raise ValueError(f"{name}: no es un identificador")
    return value


def record(
    action: str,
    actor: Actor,
    *,
    target: str = "",
    organization: UUID | None = None,
    **details: str | int,
) -> Event:
    """Si el cambio se deshace, su registro también; si el registro falla, no hay cambio."""
    if not connection.in_atomic_block:
        raise RuntimeError("la auditoría va en la transacción del cambio")
    if action not in ACTIONS:
        raise ValueError(f"{action!r} no está en el catálogo de auditoría")
    if unknown := details.keys() - ACTIONS[action]:
        raise ValueError(f"{action} no admite {', '.join(sorted(unknown))}")
    event = Event(
        action=action,
        actor_type=actor.type,
        actor_id=actor.id,
        target_id=_word("target", target),
        organization_id=organization,
        details={
            name: value if isinstance(value, int) else _word(name, value)
            for name, value in details.items()
        },
    )
    event.save()
    return event

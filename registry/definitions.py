"""Las definiciones aceptadas, ya comprobadas, en memoria.

Comprobar una cuesta mucho más que leerla, y una revisión no cambia nunca: aceptar otra cosa es
otra fila. **Los permisos no se guardan aquí**: qué puede usar una clave se lee en cada petición.
"""

import threading
from collections.abc import Collection
from uuid import UUID

from core.errors import UnsafeDefinition
from registry.models import Revision
from tenancy.models import Organization
from tools.model import Definition

# De qué organización, y cuál.
type _Key = tuple[object, UUID]


class Definitions:
    """``room`` son los caracteres que ocupan como mucho. Al pasarse, sale la menos usada."""

    def __init__(self, room: int = 32 * 1024 * 1024) -> None:
        self._room = room
        self._used = 0
        # Se pregunta desde varios hilos. No se retiene mientras se lee la base.
        self._lock = threading.Lock()
        # ``None``: ya no es admisible. Se recuerda también, para no repetir el trabajo.
        self._found: dict[_Key, tuple[Definition | None, int]] = {}

    def get(
        self, organization: Organization, revisions: Collection[UUID]
    ) -> dict[UUID, Definition | None]:
        """De revisiones que quien pregunta ya sabe que se pueden usar. Las de otra no salen."""
        known = {}
        with self._lock:
            for revision in revisions:
                key = organization.pk, revision
                if item := self._found.pop(key, None):
                    # Al final: es la última usada.
                    self._found[key] = item
                    known[revision] = item[0]
        missing = set(revisions) - known.keys()
        if missing:
            rows = Revision.objects.in_organization(organization).filter(pk__in=missing)
            for pk, text in rows.values_list("pk", "definition"):
                known[pk] = definition = _load(text)
                self._keep((organization.pk, pk), definition, len(text))
        return known

    def _keep(self, key: _Key, definition: Definition | None, size: int) -> None:
        with self._lock:
            if key in self._found or size > self._room:
                return
            self._found[key] = definition, size
            self._used += size
            while self._used > self._room:
                oldest = next(iter(self._found))
                self._used -= self._found.pop(oldest)[1]


def _load(text: str) -> Definition | None:
    try:
        return Definition.load(text)
    except UnsafeDefinition:
        return None

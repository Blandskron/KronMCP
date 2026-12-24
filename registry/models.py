import uuid
from enum import StrEnum
from typing import Any

from django.db import models

from core.cipher import Purpose
from tenancy.models import OrganizationOwned
from tools.model import Definition, fingerprint
from vault.fields import SealedField

SLUG_LENGTH = 30
URL_LENGTH = 2000


class McpServer(OrganizationOwned):
    """Un servidor ajeno. Su dirección no cambia: otra dirección es otro servidor."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Prefijo de sus herramientas.
    slug = models.CharField(max_length=SLUG_LENGTH)
    url = models.CharField(max_length=URL_LENGTH)
    # Vacía si no pide ninguna. La cierra y la abre ``registry.services``.
    credential = SealedField(purpose=Purpose.SERVER_CREDENTIAL, blank=True)
    # La versión de MCP que se acordó la última vez.
    protocol = models.CharField(max_length=20, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    checked_at = models.DateTimeField(null=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "slug"), name="server_unique_slug"),
        )

    def __str__(self) -> str:
        return self.slug


class State(StrEnum):
    NEW = "new"
    ACCEPTED = "accepted"
    CHANGED = "changed"
    MISSING = "missing"


class ServerTool(OrganizationOwned):
    """Lo que el servidor ofrece hoy, junto a lo que una persona aceptó. Nunca se mezclan."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    server = models.ForeignKey(McpServer, on_delete=models.PROTECT, related_name="tools")
    name = models.CharField(max_length=128)
    # ``Definition.text``. Vacía si ya no la ofrece o ya no es admisible.
    offered = models.TextField(blank=True)
    accepted = models.ForeignKey("Revision", null=True, on_delete=models.PROTECT, related_name="+")

    class Meta:
        constraints = (models.UniqueConstraint(fields=("server", "name"), name="tool_unique_name"),)

    def __str__(self) -> str:
        return self.name

    @property
    def state(self) -> State:
        if not self.offered:
            return State.MISSING
        if self.accepted is None:
            return State.NEW
        return State.ACCEPTED if self.accepted.definition == self.offered else State.CHANGED

    @property
    def fingerprint(self) -> str:
        """De lo que ofrece hoy. Quien acepta la devuelve, para aceptar lo que leyó."""
        return fingerprint(self.offered)


class Revision(OrganizationOwned):
    """Una definición tal como se aceptó, con su clasificación. Cambiar algo es otra fila."""

    # UUIDv7: ordena por fecha.
    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="revisions")
    definition = models.TextField()
    # Valores de ``Effect``, ordenados.
    effects = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return str(self.id)

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise RuntimeError("una revisión no se cambia: se crea otra")
        super().save(*args, **kwargs)

    @property
    def content(self) -> Definition:
        return Definition.load(self.definition)

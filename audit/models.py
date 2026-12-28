import uuid
from typing import Any, NoReturn

from django.db import models
from django.db.models import Q


class AppendOnlyError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("un evento de auditoría no se cambia ni se borra")


class EventQuerySet(models.QuerySet["Event"]):
    def _refuse(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise AppendOnlyError

    # Las de crear también: se saltan ``save`` o pueden actualizar.
    update = delete = bulk_create = bulk_update = update_or_create = _refuse
    aupdate = adelete = abulk_create = abulk_update = aupdate_or_create = _refuse


class Event(models.Model):
    """Lo escribe ``audit.services.record``. KronMCP solo añade; quien entra en la base, no.

    Guarda identificadores y no claves foráneas: sobrevive a lo que describe.
    """

    class ActorType(models.TextChoices):
        USER = "user", "Una persona"
        SERVER = "server", "Alguien con acceso al servidor, o su arranque"

    # UUIDv7: ordena por fecha.
    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    action = models.CharField(max_length=60)
    actor_type = models.CharField(max_length=10, choices=ActorType)
    actor_id = models.UUIDField(null=True)
    # Lo que cambió. Su tipo lo dice la acción.
    target_id = models.CharField(max_length=100, blank=True)
    # Vacía si es de la instancia.
    organization_id = models.UUIDField(null=True)
    details = models.JSONField(default=dict)

    objects = EventQuerySet.as_manager()

    class Meta:
        base_manager_name = "objects"
        constraints = (
            models.CheckConstraint(
                condition=Q(actor_type="user", actor_id__isnull=False)
                | Q(actor_type="server", actor_id__isnull=True),
                name="audit_event_actor",
            ),
        )

    def __str__(self) -> str:
        return self.action

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding or args or kwargs.get("force_update"):
            raise AppendOnlyError
        super().save(**kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise AppendOnlyError

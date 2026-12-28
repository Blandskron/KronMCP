from django.db import models
from django.db.models import Q


class Installation(models.Model):
    """La única fila de la instancia. Dice con qué clave maestra se creó, sin revelarla."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    key_id = models.CharField(max_length=12)
    created_at = models.DateTimeField(auto_now_add=True)
    # Cuándo tuvo su primer administrador. Una sola vez en la vida de la instancia.
    installed_at = models.DateTimeField(null=True)
    # Huella del código vigente. El código no se guarda ni se puede volver a enseñar.
    code_hash = models.CharField(max_length=64, blank=True)
    code_expires_at = models.DateTimeField(null=True)

    class Meta:
        constraints = (
            models.CheckConstraint(condition=Q(id=1), name="installation_only_one"),
            models.CheckConstraint(
                condition=Q(installed_at__isnull=True) | Q(code_hash=""),
                name="installation_done_without_code",
            ),
        )

    def __str__(self) -> str:
        return "Instancia"

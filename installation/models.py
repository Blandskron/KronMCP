from django.db import models
from django.db.models import Q


class Installation(models.Model):
    """La única fila de la instancia. Dice con qué clave maestra se creó, sin revelarla."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    key_id = models.CharField(max_length=12)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (models.CheckConstraint(condition=Q(id=1), name="installation_only_one"),)

    def __str__(self) -> str:
        return "Instancia"

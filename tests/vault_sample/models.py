from uuid import uuid4

from django.db import models

from core.cipher import Purpose
from vault.fields import SealedField


class Sample(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid4)
    organization_id = models.CharField(max_length=20)
    value = SealedField(purpose=Purpose.SERVER_CREDENTIAL, blank=True)

    def __str__(self) -> str:
        return str(self.id)

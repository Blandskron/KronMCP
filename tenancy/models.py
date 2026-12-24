import uuid
from typing import ClassVar, Self

from django.db import models

from tenancy.scope import ScopedManager

NAME_LENGTH = 100


class Organization(models.Model):
    """Un cliente. Su nombre se puede repetir: decir que está cogido revelaría que existe otra."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=NAME_LENGTH)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return self.name


class OrganizationOwned(models.Model):
    """Base de **toda** tabla con datos de un cliente. Su organización nunca es nula."""

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="%(class)ss"
    )

    objects: ClassVar[ScopedManager[Self]] = ScopedManager()

    class Meta:
        abstract = True


class Project(OrganizationOwned):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=NAME_LENGTH)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "name"), name="project_unique_name"),
        )

    def __str__(self) -> str:
        return self.name

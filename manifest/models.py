import uuid

from django.db import models

from tenancy.models import OrganizationOwned, Project


class ManagedProject(OrganizationOwned):
    """El proyecto de un ``kronmcp.toml``. En su organización manda el archivo."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # ``project`` en el archivo. Único en la instancia: solo lo usa quien la instala.
    name = models.CharField(max_length=30, unique=True)
    project = models.OneToOneField(Project, on_delete=models.PROTECT, related_name="managed")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return self.name

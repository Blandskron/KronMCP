import uuid
from typing import ClassVar

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.db.models.functions import Lower

from access.policy import Permission, Role, RuleEffect
from core.secret import Secret
from tenancy.models import NAME_LENGTH, Organization, OrganizationOwned, Project


def normal_email(value: str) -> str:
    """Una sola escritura por persona. La base la exige también."""
    return value.strip().lower()


class UserManager(BaseUserManager["User"]):
    def get_by_natural_key(self, username: str | None) -> User:
        return self.get(email=normal_email(username or ""))

    def create_user(
        self,
        email: str,
        password: Secret[str],
        *,
        name: str = "",
        organization: Organization | None = None,
        is_admin: bool = False,
    ) -> User:
        user = self.model(
            email=normal_email(email), name=name, organization=organization, is_admin=is_admin
        )
        user.set_password(password.reveal())
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    """Una cuenta local (ADR-20)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField("correo", unique=True)
    name = models.CharField("nombre", max_length=100, blank=True)
    is_active = models.BooleanField(default=True)
    # Administra la instancia entera; los roles de organización viven en ``Membership``.
    is_admin = models.BooleanField(default=False)
    # Organización principal de la cuenta local; un administrador de instancia puede no tenerla.
    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, null=True, related_name="users"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    objects: ClassVar[UserManager] = UserManager()

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"

    class Meta:
        constraints = (
            models.CheckConstraint(
                condition=models.Q(email=Lower("email")), name="user_email_lowercase"
            ),
            models.CheckConstraint(
                condition=models.Q(is_admin=True) | models.Q(organization__isnull=False),
                name="user_has_a_place",
            ),
        )

    def __str__(self) -> str:
        return self.email


class ApiKey(OrganizationOwned):
    """Lo que presenta un cliente MCP. Es de un proyecto, no de quien la creó."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Lo pone ``access.api_keys`` junto con la organización: nunca son de dos distintas.
    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="api_keys")
    name = models.CharField(max_length=NAME_LENGTH)
    # Su principio, para reconocerla en una lista.
    hint = models.CharField(max_length=20)
    digest = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True)

    def __str__(self) -> str:
        return self.hint


class AttemptCounter(models.Model):
    """Fallos seguidos. En la base: reiniciar el proceso no los olvida."""

    # Huella del límite y de a quién se cuenta: aquí no se guardan correos ni direcciones.
    key = models.CharField(primary_key=True, max_length=64)
    count = models.PositiveIntegerField(default=0)
    blocked_until = models.DateTimeField(null=True)
    expires_at = models.DateTimeField(db_index=True)

    def __str__(self) -> str:
        return self.key[:8]


class Membership(OrganizationOwned):
    """Rol de una persona dentro de una organización. Sin fila, no tiene permisos de rol."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.PROTECT, related_name="memberships")
    role = models.CharField(max_length=20)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "user"), name="membership_unique_user"),
            models.CheckConstraint(
                condition=models.Q(role__in=sorted(item.value for item in Role)),
                name="membership_valid_role",
            ),
        )

    def __str__(self) -> str:
        return f"{self.user_id}:{self.role}"


class ScopedPermission(OrganizationOwned):
    """Permiso fino (concesión o denegación) por organización, servidor o herramienta."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.PROTECT, related_name="scoped_permissions")
    permission = models.CharField(max_length=32)
    effect = models.CharField(max_length=10)
    server_id = models.UUIDField(null=True)
    tool_id = models.UUIDField(null=True)
    scope_key = models.CharField(max_length=80)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(
                fields=("organization", "user", "permission", "scope_key"),
                name="scoped_permission_unique",
            ),
            models.CheckConstraint(
                condition=models.Q(permission__in=sorted(item.value for item in Permission)),
                name="scoped_permission_valid_permission",
            ),
            models.CheckConstraint(
                condition=models.Q(effect__in=sorted(item.value for item in RuleEffect)),
                name="scoped_permission_valid_effect",
            ),
            models.CheckConstraint(
                condition=models.Q(tool_id__isnull=True) | models.Q(server_id__isnull=False),
                name="scoped_permission_tool_needs_server",
            ),
        )

    def __str__(self) -> str:
        return f"{self.effect}:{self.permission}:{self.scope_key}"

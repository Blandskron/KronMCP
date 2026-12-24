import uuid
from typing import ClassVar

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.db.models.functions import Lower

from core.secret import Secret
from tenancy.models import Organization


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
    # Administra la instancia. Los permisos finos llegan con T2-02.
    is_admin = models.BooleanField(default=False)
    # Una por persona hasta T2-02. Quien administra la instancia puede no tener ninguna.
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


class AttemptCounter(models.Model):
    """Fallos seguidos. En la base: reiniciar el proceso no los olvida."""

    # Huella del límite y de a quién se cuenta: aquí no se guardan correos ni direcciones.
    key = models.CharField(primary_key=True, max_length=64)
    count = models.PositiveIntegerField(default=0)
    blocked_until = models.DateTimeField(null=True)
    expires_at = models.DateTimeField(db_index=True)

    def __str__(self) -> str:
        return self.key[:8]

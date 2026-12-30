"""Claves con las que entran los clientes MCP. Se enseñan una vez; después solo queda su resumen."""

import secrets
from datetime import timedelta
from hashlib import sha256
from uuid import UUID

from django.db import transaction
from django.utils import timezone

from access.models import ApiKey
from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.errors import KronError
from core.secret import Secret
from tenancy.models import Project
from tenancy.services import valid_name

# Reconocible, para que un buscador de secretos la encuentre si alguien la publica.
PREFIX = "kronmcp_"
_LENGTH = len(PREFIX) + 43
MAX_DAYS = 365


class InvalidDuration(KronError):
    code = "invalid_duration"

    def __init__(self) -> None:
        super().__init__(f"Una clave dura entre 1 y {MAX_DAYS} días.")


def _digest(key: str) -> str:
    """Basta SHA-256: la clave es aleatoria, de 256 bits, y no se puede adivinar."""
    return sha256(key.encode()).hexdigest()


def create_key(project: Project, name: str, days: int, by: Author) -> tuple[ApiKey, Secret[str]]:
    """La clave que devuelve no se puede volver a obtener."""
    actor = authorize(by, Permission.API_KEY_MANAGE, project.organization)
    if not 1 <= days <= MAX_DAYS:
        raise InvalidDuration
    value = PREFIX + secrets.token_urlsafe(32)
    with transaction.atomic():
        key = ApiKey.objects.create(
            organization_id=project.organization_id,
            project=project,
            name=valid_name(name),
            hint=value[: len(PREFIX) + 4],
            digest=_digest(value),
            expires_at=timezone.now() + timedelta(days=days),
        )
        record(
            "api_key.created",
            actor,
            target=str(key.id),
            organization=key.organization_id,
            days=days,
        )
    return key, Secret(value)


@transaction.atomic
def revoke_key(key: ApiKey, by: Author) -> None:
    """Para siempre: la petición siguiente ya no entra. Lo que esté en marcha termina."""
    actor = authorize(by, Permission.API_KEY_MANAGE, key.organization)
    valid = ApiKey.objects.in_organization(key.organization).filter(pk=key.pk, revoked_at=None)
    if valid.update(revoked_at=timezone.now()):
        record("api_key.revoked", actor, target=str(key.pk), organization=key.organization_id)


def identify(value: str) -> UUID | None:
    """La clave que es, si vale **ahora**. Sin caché: revocar y caducar se notan al momento."""
    if len(value) != _LENGTH or not value.startswith(PREFIX):
        return None
    # Es la clave la que dice de qué organización es: antes no se puede saber.
    keys = ApiKey.objects.across_organizations().filter(
        digest=_digest(value), revoked_at=None, expires_at__gt=timezone.now()
    )
    return keys.values_list("id", flat=True).first()


def key_organization(key_id: UUID) -> UUID | None:
    """Identificador de la organización dueña de una clave ya comprobada."""
    return (
        ApiKey.objects.across_organizations()
        .filter(pk=key_id)
        .values_list("organization_id", flat=True)
        .first()
    )


def key_context(key_id: UUID) -> tuple[UUID, UUID] | None:
    """Organización y proyecto dueños de una clave ya comprobada."""
    row = (
        ApiKey.objects.across_organizations()
        .filter(pk=key_id)
        .values_list("organization_id", "project_id")
        .first()
    )
    if row is None:
        return None
    return row[0], row[1]

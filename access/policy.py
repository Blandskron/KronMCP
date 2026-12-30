"""Roles, permisos finos y reglas de alcance. Vocabulario de la decisión única de acceso."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from core.errors import KronError


class Role(StrEnum):
    """Roles dentro de una organización. Nunca elevan a administrador de la instancia."""

    OWNER = "owner"
    OPERATOR = "operator"
    REVIEWER = "reviewer"
    VIEWER = "viewer"


class Permission(StrEnum):
    """Acciones administrativas que evalúa la decisión única de acceso."""

    ORG_VIEW = "org.view"
    PROJECT_MANAGE = "project.manage"
    MEMBER_VIEW = "member.view"
    MEMBER_MANAGE = "member.manage"
    AUDIT_VIEW = "audit.view"
    API_KEY_VIEW = "api_key.view"
    API_KEY_MANAGE = "api_key.manage"
    SERVER_VIEW = "server.view"
    SERVER_MANAGE = "server.manage"
    SERVER_CHECK = "server.check"
    TOOL_ACCEPT = "tool.accept"
    TOOL_PUBLISH = "tool.publish"
    TOOL_GRANT = "tool.grant"


class RuleEffect(StrEnum):
    """Una regla explícita concede o deniega; una denegación siempre prevalece."""

    ALLOW = "allow"
    DENY = "deny"


TOOL_SCOPABLE: frozenset[Permission] = frozenset(
    {Permission.TOOL_ACCEPT, Permission.TOOL_PUBLISH, Permission.TOOL_GRANT}
)
SERVER_SCOPABLE: frozenset[Permission] = TOOL_SCOPABLE | frozenset(
    {Permission.SERVER_VIEW, Permission.SERVER_MANAGE, Permission.SERVER_CHECK}
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.OPERATOR: frozenset(
        {
            Permission.ORG_VIEW,
            Permission.AUDIT_VIEW,
            Permission.API_KEY_VIEW,
            Permission.API_KEY_MANAGE,
            Permission.SERVER_VIEW,
            Permission.SERVER_MANAGE,
            Permission.SERVER_CHECK,
            Permission.TOOL_ACCEPT,
            Permission.TOOL_PUBLISH,
            Permission.TOOL_GRANT,
        }
    ),
    Role.REVIEWER: frozenset(
        {
            Permission.ORG_VIEW,
            Permission.AUDIT_VIEW,
            Permission.SERVER_VIEW,
            Permission.SERVER_CHECK,
            Permission.TOOL_ACCEPT,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.ORG_VIEW,
            Permission.MEMBER_VIEW,
            Permission.AUDIT_VIEW,
            Permission.API_KEY_VIEW,
            Permission.SERVER_VIEW,
        }
    ),
}

ORG_SCOPE = "org"


class InvalidRole(KronError):
    code = "invalid_role"

    def __init__(self) -> None:
        super().__init__("El rol indicado no existe.")


class InvalidPermissionScope(KronError):
    code = "invalid_permission_scope"


@dataclass(frozen=True)
class Decision:
    """Resultado de la única decisión de autorización."""

    allowed: bool
    reason: str


def scope_key_for(
    permission: Permission, *, server_id: UUID | None = None, tool_id: UUID | None = None
) -> str:
    """Clave canónica de alcance y validación de que el permiso admite ese nivel."""
    if tool_id is not None and server_id is None:
        raise InvalidPermissionScope(
            "Un permiso por herramienta requiere indicar también el servidor."
        )
    if tool_id is not None:
        if permission not in TOOL_SCOPABLE:
            raise InvalidPermissionScope(
                f"El permiso {permission.value} no se acota por herramienta."
            )
        return f"tool:{server_id}:{tool_id}"
    if server_id is not None:
        if permission not in SERVER_SCOPABLE:
            raise InvalidPermissionScope(f"El permiso {permission.value} no se acota por servidor.")
        return f"server:{server_id}"
    return ORG_SCOPE


def matching_scope_keys(
    *, server_id: UUID | None = None, tool_id: UUID | None = None
) -> tuple[str, ...]:
    """Claves de alcance que aplican al evaluar una acción sobre un destino."""
    if server_id is None:
        return (ORG_SCOPE,)
    if tool_id is None:
        return (ORG_SCOPE, f"server:{server_id}")
    return (ORG_SCOPE, f"server:{server_id}", f"tool:{server_id}:{tool_id}")

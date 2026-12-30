"""Decisión única de autorización y gestión de roles y permisos finos (T2-02).

Deniega por defecto. Todo servicio de administración pasa por ``authorize``: evalúa el rol de la
organización y las reglas finas por servidor y herramienta, donde una denegación explícita prevalece
siempre sobre cualquier concesión o rol.
"""

from uuid import UUID

from django.db import transaction

from access.models import Membership, ScopedPermission, User
from access.policy import (
    ROLE_PERMISSIONS,
    Decision,
    InvalidPermissionScope,
    InvalidRole,
    Permission,
    Role,
    RuleEffect,
    matching_scope_keys,
    scope_key_for,
)
from access.services import Author, NotAllowed
from audit.services import SERVER, Actor, record
from tenancy.models import Organization


def _valid_role(role: Role | str) -> Role:
    try:
        return Role(role)
    except ValueError:
        raise InvalidRole from None


def _valid_permission(permission: Permission | str) -> Permission:
    try:
        return Permission(permission)
    except ValueError:
        raise InvalidPermissionScope("El permiso indicado no existe.") from None


def _valid_effect(effect: RuleEffect | str) -> RuleEffect:
    try:
        return RuleEffect(effect)
    except ValueError:
        raise InvalidPermissionScope("El efecto debe ser «allow» o «deny».") from None


def _valid_organization(organization: object) -> bool:
    return isinstance(organization, Organization) and not organization._state.adding


def decide(
    author: Author,
    action: Permission,
    organization: Organization,
    *,
    server_id: UUID | None = None,
    tool_id: UUID | None = None,
) -> Decision:
    """Evalúa en un solo punto si ``author`` puede ejecutar ``action`` sobre ese destino."""
    if author == SERVER:
        return Decision(True, "server")
    if not isinstance(author, User) or not author.is_active:
        return Decision(False, "inactive_or_unknown")
    if not _valid_organization(organization):
        return Decision(False, "invalid_target")
    if tool_id is not None and server_id is None:
        return Decision(False, "invalid_target")
    if author.is_admin:
        return Decision(True, "platform_admin")

    keys = matching_scope_keys(server_id=server_id, tool_id=tool_id)
    effects = set(
        ScopedPermission.objects.in_organization(organization)
        .filter(user_id=author.pk, permission=action.value, scope_key__in=keys)
        .values_list("effect", flat=True)
    )
    if RuleEffect.DENY.value in effects:
        return Decision(False, "explicit_deny")
    if RuleEffect.ALLOW.value in effects:
        return Decision(True, "scoped_allow")

    role_name = (
        Membership.objects.in_organization(organization)
        .filter(user_id=author.pk)
        .values_list("role", flat=True)
        .first()
    )
    if role_name is not None:
        try:
            role = Role(role_name)
        except ValueError:
            return Decision(False, "default_deny")
        if action in ROLE_PERMISSIONS[role]:
            return Decision(True, f"role:{role.value}")

    return Decision(False, "default_deny")


def authorize(
    author: Author,
    action: Permission,
    organization: Organization,
    *,
    server_id: UUID | None = None,
    tool_id: UUID | None = None,
) -> Actor:
    """Comprueba permiso con ``decide`` y devuelve el ``Actor`` para auditoría, o ``NotAllowed``."""
    decision = decide(author, action, organization, server_id=server_id, tool_id=tool_id)
    if not decision.allowed:
        raise NotAllowed
    if author == SERVER:
        return SERVER
    if isinstance(author, User):
        return Actor.user(author.id)
    raise NotAllowed


def _scope_details(
    permission: Permission,
    effect: RuleEffect,
    *,
    server_id: UUID | None,
    tool_id: UUID | None,
) -> dict[str, str]:
    details: dict[str, str] = {"permission": permission.value, "effect": effect.value}
    if server_id is not None:
        details["server"] = str(server_id)
    if tool_id is not None:
        details["tool"] = str(tool_id)
    return details


@transaction.atomic
def assign_role(user: User, organization: Organization, role: Role | str, by: Author) -> Membership:
    """Asigna o actualiza el rol de una persona en una organización."""
    actor = authorize(by, Permission.MEMBER_MANAGE, organization)
    chosen = _valid_role(role)
    rows = Membership.objects.in_organization(organization).select_for_update()
    existing = rows.filter(user=user).first()
    if existing is None:
        membership = Membership.objects.create(
            organization=organization, user=user, role=chosen.value
        )
        record(
            "role.assigned",
            actor,
            target=str(user.pk),
            organization=organization.id,
            role=chosen.value,
        )
        return membership
    if existing.role != chosen.value:
        existing.role = chosen.value
        existing.save(update_fields=["role", "updated_at"])
        record(
            "role.assigned",
            actor,
            target=str(user.pk),
            organization=organization.id,
            role=chosen.value,
        )
    return existing


@transaction.atomic
def remove_role(user: User, organization: Organization, by: Author) -> None:
    """Retira el rol de una persona en la organización. Vuelve a denegar por defecto."""
    actor = authorize(by, Permission.MEMBER_MANAGE, organization)
    rows = Membership.objects.in_organization(organization).select_for_update()
    existing = rows.filter(user=user).first()
    if existing is None:
        return
    old_role = existing.role
    existing.delete()
    record(
        "role.removed",
        actor,
        target=str(user.pk),
        organization=organization.id,
        role=old_role,
    )


@transaction.atomic
def set_permission(
    user: User,
    organization: Organization,
    permission: Permission | str,
    *,
    effect: RuleEffect | str = RuleEffect.ALLOW,
    server_id: UUID | None = None,
    tool_id: UUID | None = None,
    by: Author,
) -> ScopedPermission:
    """Declara una regla fina (permitir o denegar) por organización, servidor o herramienta."""
    actor = authorize(by, Permission.MEMBER_MANAGE, organization)
    perm = _valid_permission(permission)
    chosen_effect = _valid_effect(effect)
    key = scope_key_for(perm, server_id=server_id, tool_id=tool_id)
    rows = ScopedPermission.objects.in_organization(organization).select_for_update()
    existing = rows.filter(user=user, permission=perm.value, scope_key=key).first()
    details = _scope_details(perm, chosen_effect, server_id=server_id, tool_id=tool_id)
    if existing is None:
        rule = ScopedPermission.objects.create(
            organization=organization,
            user=user,
            permission=perm.value,
            effect=chosen_effect.value,
            server_id=server_id,
            tool_id=tool_id,
            scope_key=key,
        )
        record(
            "permission.set",
            actor,
            target=str(user.pk),
            organization=organization.id,
            **details,
        )
        return rule
    if existing.effect != chosen_effect.value:
        existing.effect = chosen_effect.value
        existing.save(update_fields=["effect"])
        record(
            "permission.set",
            actor,
            target=str(user.pk),
            organization=organization.id,
            **details,
        )
    return existing


@transaction.atomic
def remove_permission(
    user: User,
    organization: Organization,
    permission: Permission | str,
    *,
    server_id: UUID | None = None,
    tool_id: UUID | None = None,
    by: Author,
) -> None:
    """Elimina una regla fina concreta."""
    actor = authorize(by, Permission.MEMBER_MANAGE, organization)
    perm = _valid_permission(permission)
    key = scope_key_for(perm, server_id=server_id, tool_id=tool_id)
    rows = ScopedPermission.objects.in_organization(organization).select_for_update()
    existing = rows.filter(user=user, permission=perm.value, scope_key=key).first()
    if existing is None:
        return
    old_effect = RuleEffect(existing.effect)
    existing.delete()
    record(
        "permission.removed",
        actor,
        target=str(user.pk),
        organization=organization.id,
        **_scope_details(perm, old_effect, server_id=server_id, tool_id=tool_id),
    )


@transaction.atomic
def clear_server_permissions(organization: Organization, server_id: UUID, actor: Actor) -> int:
    """Retira las reglas finas ligadas a un servidor al eliminarlo."""
    rows = ScopedPermission.objects.in_organization(organization).filter(server_id=server_id)
    removed, _ = rows.delete()
    if removed:
        record(
            "server.permissions_cleared",
            actor,
            target=str(server_id),
            organization=organization.id,
            removed=removed,
        )
    return removed

"""Revisión, aceptación, publicación y concesión de recursos, plantillas y prompts (T2-03).

Sigue el mismo camino que las herramientas (``registry/services.py`` y ``registry/publishing.py``):
- Separación estricta entre ``offered`` y ``accepted`` (huella SHA-256 obligatoria al aceptar).
- Las revisiones aceptadas son inmutables; un cambio del servidor nunca altera lo publicado.
- Publicar y conceder son dos pasos distintos; sin ambos, la capacidad no existe para el cliente.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from access.models import ApiKey
from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.changes import ChangeEvent, ChangeKind, emit_change
from core.errors import KronError
from registry.models import (
    CapabilityGrant,
    CapabilityRevision,
    McpServer,
    ServerCapability,
    State,
)
from registry.publishing import CannotGrant, CannotPublish, NameInUse
from registry.services import CannotAccept
from tools.capabilities import (
    CapabilityKind,
    PromptDefinition,
    PromptPublication,
    ResourceDefinition,
    ResourcePublication,
    TemplateDefinition,
    TemplatePublication,
    capability_differences,
    load_capability,
    public_prompt_name,
    public_resource_uri,
    public_template_uri,
)
from tools.model import Difference, Effect


@dataclass(frozen=True)
class GrantedCapabilities:
    """Recursos, plantillas y prompts concedidos a una clave, con los servidores que los sirven."""

    resources: tuple[ResourcePublication, ...] = ()
    templates: tuple[TemplatePublication, ...] = ()
    prompts: tuple[PromptPublication, ...] = ()
    servers: tuple[McpServer, ...] = ()


def _list_change_kind(cap_kind: str) -> ChangeKind:
    if cap_kind == CapabilityKind.PROMPT.value:
        return ChangeKind.PROMPTS_LIST_CHANGED
    return ChangeKind.RESOURCES_LIST_CHANGED


def pending_capability_differences(cap: ServerCapability) -> tuple[Difference, ...]:
    """Qué cambió desde la última revisión aceptada."""
    if cap.accepted is None or not cap.offered:
        return ()
    kind = CapabilityKind(cap.kind)
    return capability_differences(cap.accepted.content, load_capability(kind, cap.offered))


@transaction.atomic
def accept_capability(
    cap: ServerCapability,
    seen: str,
    effects: Iterable[Effect],
    by: Author,
) -> CapabilityRevision:
    """Acepta la huella leída de un recurso, plantilla o prompt con su clasificación."""
    actor = authorize(by, Permission.TOOL_ACCEPT, cap.organization, server_id=cap.server_id)
    classified = sorted({Effect(effect).value for effect in effects})
    if not classified:
        raise CannotAccept("Una capacidad sin clasificar no se acepta.")
    rows = ServerCapability.objects.in_organization(cap.organization)
    current = rows.select_for_update().filter(pk=cap.pk).first()
    if current is None or current.state is State.MISSING:
        raise CannotAccept("El servidor ya no ofrece ese recurso, plantilla o prompt.")
    if current.fingerprint != seen:
        raise CannotAccept("La definición cambió mientras la leías. Revísala otra vez.")
    before = current.accepted
    if before and (before.definition, before.effects) == (current.offered, classified):
        return before
    revision = CapabilityRevision.objects.create(
        organization_id=cap.organization_id,
        capability=current,
        definition=current.offered,
        effects=classified,
    )
    current.accepted = revision
    current.save(update_fields=["accepted"])
    record(
        "capability.accepted",
        actor,
        target=str(cap.pk),
        organization=cap.organization_id,
        kind=current.kind,
        revision=str(revision.id),
    )
    return revision


def publish_capability(cap: ServerCapability, by: Author, alias: str = "") -> str:
    """Publica un recurso, plantilla o prompt aceptado con prefijo inequívoco del servidor."""
    actor = authorize(by, Permission.TOOL_PUBLISH, cap.organization, server_id=cap.server_id)
    try:
        with transaction.atomic():
            current = (
                ServerCapability.objects.in_organization(cap.organization)
                .select_for_update()
                .filter(pk=cap.pk)
                .first()
            )
            if current is None or current.accepted is None:
                raise CannotPublish("Antes hay que revisarlo y aceptarlo.")
            if current.state is State.MISSING:
                raise CannotPublish("El servidor ya no ofrece ese elemento.")
            kind = CapabilityKind(current.kind)
            accepted_def = current.accepted.content
            try:
                if kind is CapabilityKind.RESOURCE and isinstance(accepted_def, ResourceDefinition):
                    public_id = public_resource_uri(current.server.slug, accepted_def.name, alias)
                elif kind is CapabilityKind.RESOURCE_TEMPLATE and isinstance(
                    accepted_def, TemplateDefinition
                ):
                    public_id = public_template_uri(
                        current.server.slug, accepted_def.name, accepted_def.variables, alias
                    )
                elif kind is CapabilityKind.PROMPT and isinstance(accepted_def, PromptDefinition):
                    public_id = public_prompt_name(current.server.slug, accepted_def.name, alias)
                else:
                    raise CannotPublish("La definición aceptada no coincide con su tipo.")
            except ValueError:
                raise CannotPublish(
                    "El identificador público no es válido o no cabe: ponle un alias."
                ) from None
            if current.public_id != public_id:
                current.public_id = public_id
                current.save(update_fields=["public_id"])
                record(
                    "capability.published",
                    actor,
                    target=str(current.pk),
                    organization=current.organization_id,
                    kind=current.kind,
                )
                org_id, change_kind = str(current.organization_id), _list_change_kind(current.kind)
                transaction.on_commit(lambda: emit_change(ChangeEvent(change_kind, org_id)))
    except IntegrityError:
        raise NameInUse("Ya hay otro elemento publicado con ese identificador.") from None
    return public_id


@transaction.atomic
def unpublish_capability(cap: ServerCapability, by: Author) -> None:
    """Retira un recurso, plantilla o prompt de /mcp junto con sus concesiones."""
    actor = authorize(by, Permission.TOOL_PUBLISH, cap.organization, server_id=cap.server_id)
    current = (
        ServerCapability.objects.in_organization(cap.organization)
        .select_for_update()
        .filter(pk=cap.pk)
        .first()
    )
    if current is None or current.public_id is None:
        return
    grants, _ = (
        CapabilityGrant.objects.in_organization(cap.organization)
        .filter(capability=current)
        .delete()
    )
    current.public_id = None
    current.save(update_fields=["public_id"])
    record(
        "capability.unpublished",
        actor,
        target=str(current.pk),
        organization=current.organization_id,
        kind=current.kind,
        grants=grants,
    )
    org_id, change_kind = str(current.organization_id), _list_change_kind(current.kind)
    transaction.on_commit(lambda: emit_change(ChangeEvent(change_kind, org_id)))


@transaction.atomic
def grant_capability(cap: ServerCapability, key: ApiKey, by: Author) -> None:
    """Concede a una clave un recurso, plantilla o prompt ya publicado."""
    actor = authorize(by, Permission.TOOL_GRANT, cap.organization, server_id=cap.server_id)
    current = (
        ServerCapability.objects.in_organization(cap.organization)
        .select_for_update()
        .filter(pk=cap.pk)
        .first()
    )
    if current is None or current.public_id is None:
        raise CannotGrant("Ese elemento no está publicado.")
    valid = ApiKey.objects.in_organization(cap.organization).filter(
        pk=key.pk, revoked_at=None, expires_at__gt=timezone.now()
    )
    if not valid.exists():
        raise CannotGrant("Esa clave no existe, caducó o se revocó.")
    rows = CapabilityGrant.objects.in_organization(cap.organization)
    if rows.filter(capability=current, key=key).exists():
        return
    CapabilityGrant.objects.create(organization_id=cap.organization_id, capability=current, key=key)
    record(
        "capability.granted",
        actor,
        target=str(current.pk),
        organization=cap.organization_id,
        kind=current.kind,
        key=str(key.pk),
    )
    org_id, key_id = str(cap.organization_id), str(key.pk)
    change_kind = _list_change_kind(current.kind)
    transaction.on_commit(lambda: emit_change(ChangeEvent(change_kind, org_id, identity_id=key_id)))


@transaction.atomic
def withdraw_capability(cap: ServerCapability, key: ApiKey, by: Author) -> None:
    """Retira a una clave el permiso sobre un recurso, plantilla o prompt."""
    actor = authorize(by, Permission.TOOL_GRANT, cap.organization, server_id=cap.server_id)
    rows = CapabilityGrant.objects.in_organization(cap.organization).filter(capability=cap, key=key)
    if rows.delete()[0]:
        record(
            "capability.withdrawn",
            actor,
            target=str(cap.pk),
            organization=cap.organization_id,
            kind=cap.kind,
            key=str(key.pk),
        )
        org_id, key_id = str(cap.organization_id), str(key.pk)
        change_kind = _list_change_kind(cap.kind)
        transaction.on_commit(
            lambda: emit_change(ChangeEvent(change_kind, org_id, identity_id=key_id))
        )


def granted_capabilities_to(key: UUID) -> GrantedCapabilities:
    """Lo que puede listar y usar ahora una clave en recursos, plantillas y prompts."""
    allowed = list(
        CapabilityGrant.objects.across_organizations()
        .filter(
            key_id=key,
            capability__public_id__isnull=False,
            capability__accepted__isnull=False,
            organization=F("key__organization"),
            capability__organization=F("key__organization"),
            capability__server__organization=F("key__organization"),
        )
        .exclude(capability__offered="")
        .values_list(
            "capability__kind",
            "capability__public_id",
            "capability__server_id",
            "capability__accepted__definition",
            "capability__accepted__effects",
        )
    )
    if not allowed:
        return GrantedCapabilities()
    servers = (
        McpServer.objects.across_organizations()
        .select_related("organization")
        .in_bulk({row[2] for row in allowed})
    )
    resources: list[ResourcePublication] = []
    templates: list[TemplatePublication] = []
    prompts: list[PromptPublication] = []
    used_servers: dict[UUID, McpServer] = {}
    for kind_str, public_id, server_id, raw_def, raw_effects in allowed:
        server = servers.get(server_id)
        if server is None or not public_id:
            continue
        try:
            kind = CapabilityKind(kind_str)
            parsed = load_capability(kind, raw_def)
            effects = frozenset(Effect(e) for e in raw_effects)
        except ValueError, KronError:
            continue
        used_servers[server.id] = server
        if kind is CapabilityKind.RESOURCE and isinstance(parsed, ResourceDefinition):
            resources.append(ResourcePublication(public_id, server.slug, parsed, effects))
        elif kind is CapabilityKind.RESOURCE_TEMPLATE and isinstance(parsed, TemplateDefinition):
            templates.append(TemplatePublication(public_id, server.slug, parsed, effects))
        elif kind is CapabilityKind.PROMPT and isinstance(parsed, PromptDefinition):
            prompts.append(PromptPublication(public_id, server.slug, parsed, effects))
    return GrantedCapabilities(
        resources=tuple(resources),
        templates=tuple(templates),
        prompts=tuple(prompts),
        servers=tuple(used_servers.values()),
    )

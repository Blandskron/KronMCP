"""Publicar una herramienta aceptada y concederla a una clave. Sin las dos cosas, no existe.

Se sirve siempre la última definición aceptada: aceptar otra es la decisión de una persona, y una
clasificación más grave tiene que notarse en el momento.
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
from registry.definitions import Definitions
from registry.models import Grant, McpServer, OAuthGrant, ServerTool, State
from tools.model import Effect, Publication, namespaced


class CannotPublish(KronError):
    code = "cannot_publish"


class NameInUse(KronError):
    """Solo entre las de la misma organización: no revela nada de otra."""

    code = "name_in_use"


class CannotGrant(KronError):
    code = "cannot_grant"


@dataclass(frozen=True)
class Granted:
    """Una herramienta que una clave puede usar, y el servidor que la ejecuta."""

    publication: Publication
    server: McpServer


def _locked(tool: ServerTool) -> ServerTool | None:
    """La fila de ahora. Publicar, retirar y conceder la misma herramienta van de uno en uno."""
    rows = ServerTool.objects.in_organization(tool.organization)
    return rows.select_for_update().filter(pk=tool.pk).first()


def publish_tool(tool: ServerTool, by: Author, alias: str = "") -> str:
    """Devuelve el nombre público. ``alias`` sustituye al de la herramienta, no al del servidor.

    Publicarla otra vez con otro alias la renombra y conserva a quién se concedió.
    """
    actor = authorize(
        by, Permission.TOOL_PUBLISH, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    try:
        name = namespaced(tool.server.slug, alias or tool.name)
    except ValueError:
        raise CannotPublish("El nombre no cabe o no es válido: ponle un alias.") from None
    try:
        with transaction.atomic():
            current = _locked(tool)
            if current is None or current.accepted_id is None:
                raise CannotPublish("Antes hay que revisarla y aceptarla.")
            if current.state is State.MISSING:
                raise CannotPublish("El servidor ya no ofrece esa herramienta.")
            if current.public_name != name:
                current.public_name = name
                current.save(update_fields=["public_name"])
                record(
                    "tool.published",
                    actor,
                    target=str(tool.pk),
                    organization=tool.organization_id,
                )
                org_id = str(tool.organization_id)
                transaction.on_commit(
                    lambda: emit_change(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id))
                )
    except IntegrityError:
        raise NameInUse("Ya hay otra herramienta publicada con ese nombre.") from None
    return name


@transaction.atomic
def unpublish_tool(tool: ServerTool, by: Author) -> None:
    """Se retira también a quien la tenía: publicarla de nuevo no devuelve permisos."""
    actor = authorize(
        by, Permission.TOOL_PUBLISH, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    current = _locked(tool)
    if current is None or current.public_name is None:
        return
    grants, _ = Grant.objects.in_organization(tool.organization).filter(tool=current).delete()
    OAuthGrant.objects.in_organization(tool.organization).filter(
        tool=current, gateway__isnull=True
    ).delete()
    current.public_name = None
    current.save(update_fields=["public_name"])
    record(
        "tool.unpublished",
        actor,
        target=str(tool.pk),
        organization=tool.organization_id,
        grants=grants,
    )
    org_id = str(tool.organization_id)
    transaction.on_commit(lambda: emit_change(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id)))


@transaction.atomic
def grant_tool(tool: ServerTool, key: ApiKey, by: Author) -> None:
    actor = authorize(
        by, Permission.TOOL_GRANT, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    current = _locked(tool)
    if current is None or current.public_name is None:
        raise CannotGrant("Esa herramienta no está publicada.")
    valid = ApiKey.objects.in_organization(tool.organization).filter(
        pk=key.pk, revoked_at=None, expires_at__gt=timezone.now()
    )
    if not valid.exists():
        # La de otra organización, igual que la que no existe.
        raise CannotGrant("Esa clave no existe, caducó o se revocó.")
    rows = Grant.objects.in_organization(tool.organization)
    if rows.filter(tool=current, key=key).exists():
        return
    Grant.objects.create(organization_id=tool.organization_id, tool=current, key=key)
    record(
        "tool.granted",
        actor,
        target=str(tool.pk),
        organization=tool.organization_id,
        key=str(key.pk),
    )
    org_id, key_id = str(tool.organization_id), str(key.pk)
    transaction.on_commit(
        lambda: emit_change(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, identity_id=key_id))
    )


@transaction.atomic
def withdraw_tool(tool: ServerTool, key: ApiKey, by: Author) -> None:
    actor = authorize(
        by, Permission.TOOL_GRANT, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    rows = Grant.objects.in_organization(tool.organization).filter(tool=tool, key=key)
    if rows.delete()[0]:
        record(
            "tool.withdrawn",
            actor,
            target=str(tool.pk),
            organization=tool.organization_id,
            key=str(key.pk),
        )
        org_id, key_id = str(tool.organization_id), str(key.pk)
        transaction.on_commit(
            lambda: emit_change(
                ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, identity_id=key_id)
            )
        )


_definitions = Definitions()


def materialize(
    allowed: Iterable[tuple[str | None, UUID, UUID, list[str], bool]],
) -> tuple[Granted, ...]:
    """Convierte filas ``(public_name, server_id, revision_id, effects, repeatable)``."""
    rows = list(allowed)
    if not rows:
        return ()
    servers = (
        McpServer.objects.across_organizations()
        .select_related("organization")
        .in_bulk({row[1] for row in rows})
    )
    if not servers:
        return ()
    organization = next(iter(servers.values())).organization
    definitions = _definitions.get(organization, {row[2] for row in rows})
    found = []
    for name, server_id, revision, effects, repeatable in rows:
        server, definition = servers.get(server_id), definitions.get(revision)
        # Se retiró entre una consulta y otra, o ya no es admisible. Se deja de servir esa.
        if name is None or server is None or definition is None:
            continue
        publication = Publication(
            name=name,
            server=server.slug,
            definition=definition,
            effects=frozenset(map(Effect, effects)),
            repeatable=repeatable,
        )
        found.append(Granted(publication, server))
    return tuple(found)


def granted_to(key: UUID) -> tuple[Granted, ...]:
    """Lo que puede usar **ahora** una clave ya comprobada. Se lee cada vez, como ella (ADR-21).

    Lo que su servidor dejó de ofrecer no se sirve: puede ser que ya no sea admisible.
    """
    # Es la clave la que dice de qué organización es. Se exige otra vez, por si la base se alteró.
    # Solo las columnas: montar cada fila entera cuesta cuatro veces más, y los textos ya están.
    allowed = list(
        Grant.objects.across_organizations()
        .filter(key_id=key, tool__public_name__isnull=False, tool__accepted__isnull=False)
        .filter(organization=F("key__organization"), tool__organization=F("key__organization"))
        .filter(tool__server__organization=F("key__organization"))
        .exclude(tool__offered="")
        .values_list(
            "tool__public_name",
            "tool__server_id",
            "tool__accepted_id",
            "tool__accepted__effects",
            "tool__accepted__repeatable",
        )
    )
    return materialize(allowed)

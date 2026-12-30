"""Varios gateways MCP por organización, proyecto o aplicación (T2-01).

Cada gateway tiene su propia dirección ``/g/<id>/mcp``, sus herramientas publicadas, sus alias y
sus concesiones a claves. Nada de un gateway ni del extremo general ``/mcp`` se ve desde otro.
"""

from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

from access.models import ApiKey
from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.changes import ChangeEvent, ChangeKind, emit_change
from core.errors import KronError
from registry.models import (
    SLUG_LENGTH,
    Gateway,
    GatewayGrant,
    GatewayTool,
    OAuthGrant,
    ServerTool,
    State,
)
from registry.publishing import (
    CannotGrant,
    CannotPublish,
    Granted,
    NameInUse,
    materialize,
)
from tenancy.models import Organization, Project
from tenancy.services import valid_name
from tools.model import SLUG, namespaced


class InvalidGateway(KronError):
    code = "invalid_gateway"


class GatewaySlugTaken(KronError):
    """Solo entre los de la misma organización: no revela nada de otra."""

    code = "gateway_slug_taken"


class UnknownGateway(KronError):
    code = "unknown_gateway"


def gateway_path(gateway: Gateway) -> str:
    """Ruta HTTP exclusiva de este gateway."""
    return f"/g/{gateway.id}/mcp"


def _locked_gateway(gateway: Gateway) -> Gateway | None:
    rows = Gateway.objects.in_organization(gateway.organization)
    return rows.select_for_update().filter(pk=gateway.pk).first()


def _locked_tool(organization: Organization, tool: ServerTool) -> ServerTool | None:
    rows = ServerTool.objects.in_organization(organization).select_related("server")
    return rows.select_for_update().filter(pk=tool.pk).first()


def create_gateway(
    organization: Organization,
    slug: str,
    by: Author,
    *,
    project: Project | None = None,
    name: str = "",
) -> Gateway:
    """Crea un gateway para la organización, un proyecto concreto o una aplicación."""
    actor = authorize(by, Permission.TOOL_PUBLISH, organization)
    if len(slug) > SLUG_LENGTH or not SLUG.fullmatch(slug):
        raise InvalidGateway(
            f"El identificador lleva minúsculas, números y guiones; {SLUG_LENGTH} como mucho."
        )
    display = valid_name(name) if name else ""
    if (
        project is not None
        and not Project.objects.in_organization(organization).filter(pk=project.pk).exists()
    ):
        # El proyecto de otra organización, igual que uno que no existe.
        raise InvalidGateway("Ese proyecto no existe en esta organización.")
    gateway = Gateway(organization=organization, project=project, slug=slug, name=display)
    details = {"project": str(project.id)} if project is not None else {}
    try:
        with transaction.atomic():
            gateway.save()
            record(
                "gateway.created",
                actor,
                target=str(gateway.id),
                organization=organization.id,
                **details,
            )
    except IntegrityError:
        raise GatewaySlugTaken("Ya hay un gateway con ese identificador.") from None
    return gateway


@transaction.atomic
def remove_gateway(gateway: Gateway, by: Author) -> None:
    """Retira un gateway, sus publicaciones y sus concesiones. Queda la auditoría."""
    actor = authorize(by, Permission.TOOL_PUBLISH, gateway.organization)
    current = _locked_gateway(gateway)
    if current is None:
        raise UnknownGateway("Ese gateway ya no existe.")
    grants, _ = (
        GatewayGrant.objects.in_organization(gateway.organization)
        .filter(gateway_tool__gateway=current)
        .delete()
    )
    OAuthGrant.objects.in_organization(gateway.organization).filter(gateway=current).delete()
    tools, _ = (
        GatewayTool.objects.in_organization(gateway.organization).filter(gateway=current).delete()
    )
    current.delete()
    record(
        "gateway.removed",
        actor,
        target=str(gateway.pk),
        organization=gateway.organization_id,
        tools=tools,
        grants=grants,
    )
    org_id, gw_id = str(gateway.organization_id), str(gateway.pk)
    transaction.on_commit(
        lambda: emit_change(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, gateway_id=gw_id))
    )


def publish_to_gateway(gateway: Gateway, tool: ServerTool, by: Author, alias: str = "") -> str:
    """Publica una herramienta aceptada en este gateway con su propio alias.

    Publicarla otra vez en el mismo gateway con otro alias la renombra allí y conserva sus
    concesiones en ese gateway, sin afectar a ningún otro.
    """
    actor = authorize(
        by,
        Permission.TOOL_PUBLISH,
        gateway.organization,
        server_id=tool.server_id,
        tool_id=tool.pk,
    )
    try:
        with transaction.atomic():
            current_gateway = _locked_gateway(gateway)
            if current_gateway is None:
                raise CannotPublish("Ese gateway ya no existe.")
            current_tool = _locked_tool(gateway.organization, tool)
            if current_tool is None or current_tool.accepted_id is None:
                raise CannotPublish("Antes hay que revisarla y aceptarla.")
            if current_tool.state is State.MISSING:
                raise CannotPublish("El servidor ya no ofrece esa herramienta.")
            try:
                name = namespaced(current_tool.server.slug, alias or current_tool.name)
            except ValueError:
                raise CannotPublish("El nombre no cabe o no es válido: ponle un alias.") from None
            rows = GatewayTool.objects.in_organization(gateway.organization).select_for_update()
            existing = rows.filter(gateway=current_gateway, tool=current_tool).first()
            if existing is None:
                GatewayTool.objects.create(
                    organization_id=gateway.organization_id,
                    gateway=current_gateway,
                    tool=current_tool,
                    public_name=name,
                )
                changed = True
            elif existing.public_name != name:
                existing.public_name = name
                existing.save(update_fields=["public_name"])
                changed = True
            else:
                changed = False
            if changed:
                record(
                    "gateway.tool_published",
                    actor,
                    target=str(current_tool.pk),
                    organization=gateway.organization_id,
                    gateway=str(current_gateway.pk),
                )
                org_id, gw_id = str(gateway.organization_id), str(current_gateway.pk)
                transaction.on_commit(
                    lambda: emit_change(
                        ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, gateway_id=gw_id)
                    )
                )
    except IntegrityError:
        raise NameInUse("Ya hay otra herramienta publicada con ese nombre en este gateway.") from (
            None
        )
    return name


@transaction.atomic
def unpublish_from_gateway(gateway: Gateway, tool: ServerTool, by: Author) -> None:
    """Retira la herramienta solo de este gateway, junto con sus concesiones aquí."""
    actor = authorize(
        by,
        Permission.TOOL_PUBLISH,
        gateway.organization,
        server_id=tool.server_id,
        tool_id=tool.pk,
    )
    current_gateway = _locked_gateway(gateway)
    if current_gateway is None:
        return
    published = (
        GatewayTool.objects.in_organization(gateway.organization)
        .select_for_update()
        .filter(gateway=current_gateway, tool_id=tool.pk)
        .first()
    )
    if published is None:
        return
    grants, _ = (
        GatewayGrant.objects.in_organization(gateway.organization)
        .filter(gateway_tool=published)
        .delete()
    )
    OAuthGrant.objects.in_organization(gateway.organization).filter(
        gateway=current_gateway, tool_id=tool.pk
    ).delete()
    published.delete()
    record(
        "gateway.tool_unpublished",
        actor,
        target=str(tool.pk),
        organization=gateway.organization_id,
        gateway=str(current_gateway.pk),
        grants=grants,
    )
    org_id, gw_id = str(gateway.organization_id), str(current_gateway.pk)
    transaction.on_commit(
        lambda: emit_change(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, gateway_id=gw_id))
    )


@transaction.atomic
def grant_in_gateway(gateway: Gateway, tool: ServerTool, key: ApiKey, by: Author) -> None:
    """Concede una herramienta publicada en este gateway a una clave compatible."""
    actor = authorize(
        by,
        Permission.TOOL_GRANT,
        gateway.organization,
        server_id=tool.server_id,
        tool_id=tool.pk,
    )
    current_gateway = _locked_gateway(gateway)
    if current_gateway is None:
        raise CannotGrant("Ese gateway ya no existe.")
    published = (
        GatewayTool.objects.in_organization(gateway.organization)
        .select_for_update()
        .filter(gateway=current_gateway, tool_id=tool.pk)
        .first()
    )
    if published is None:
        raise CannotGrant("Esa herramienta no está publicada en este gateway.")
    valid = ApiKey.objects.in_organization(gateway.organization).filter(
        pk=key.pk, revoked_at=None, expires_at__gt=timezone.now()
    )
    if current_gateway.project_id is not None:
        valid = valid.filter(project_id=current_gateway.project_id)
    if not valid.exists():
        # La de otra organización o de otro proyecto, igual que la que no existe.
        raise CannotGrant("Esa clave no existe, caducó, se revocó o no vale para este gateway.")
    rows = GatewayGrant.objects.in_organization(gateway.organization)
    if rows.filter(gateway_tool=published, key=key).exists():
        return
    GatewayGrant.objects.create(
        organization_id=gateway.organization_id, gateway_tool=published, key=key
    )
    record(
        "gateway.tool_granted",
        actor,
        target=str(tool.pk),
        organization=gateway.organization_id,
        gateway=str(current_gateway.pk),
        key=str(key.pk),
    )
    org_id, gw_id, key_id = str(gateway.organization_id), str(current_gateway.pk), str(key.pk)
    transaction.on_commit(
        lambda: emit_change(
            ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, gateway_id=gw_id, identity_id=key_id)
        )
    )


@transaction.atomic
def withdraw_from_gateway(gateway: Gateway, tool: ServerTool, key: ApiKey, by: Author) -> None:
    """Retira a una clave el uso de esa herramienta solo en este gateway."""
    actor = authorize(
        by,
        Permission.TOOL_GRANT,
        gateway.organization,
        server_id=tool.server_id,
        tool_id=tool.pk,
    )
    current_gateway = _locked_gateway(gateway)
    if current_gateway is None:
        return
    rows = GatewayGrant.objects.in_organization(gateway.organization).filter(
        gateway_tool__gateway=current_gateway, gateway_tool__tool_id=tool.pk, key=key
    )
    if rows.delete()[0]:
        record(
            "gateway.tool_withdrawn",
            actor,
            target=str(tool.pk),
            organization=gateway.organization_id,
            gateway=str(current_gateway.pk),
            key=str(key.pk),
        )
        org_id, gw_id, key_id = (
            str(gateway.organization_id),
            str(current_gateway.pk),
            str(key.pk),
        )
        transaction.on_commit(
            lambda: emit_change(
                ChangeEvent(
                    ChangeKind.TOOLS_LIST_CHANGED,
                    org_id,
                    gateway_id=gw_id,
                    identity_id=key_id,
                )
            )
        )


def granted_in_gateway(key: UUID, gateway: UUID) -> tuple[Granted, ...] | None:
    """Lo que puede usar **ahora** una clave ya comprobada en un gateway concreto.

    Devuelve ``None`` si el gateway no existe o no pertenece a la organización (y proyecto, si es
    de proyecto) de esa clave: así el extremo contesta el mismo 401 sin revelar nada.
    """
    key_row = (
        ApiKey.objects.across_organizations()
        .filter(pk=key, revoked_at=None, expires_at__gt=timezone.now())
        .values_list("organization_id", "project_id")
        .first()
    )
    if key_row is None:
        return None
    organization_id, project_id = key_row
    owns_gateway = (
        Gateway.objects.across_organizations()
        .filter(pk=gateway, organization_id=organization_id)
        .filter(
            Q(project_id__isnull=True)
            | Q(project_id=project_id, project__organization_id=organization_id)
        )
        .exists()
    )
    if not owns_gateway:
        return None
    allowed = list(
        GatewayGrant.objects.across_organizations()
        .filter(
            key_id=key,
            gateway_tool__gateway_id=gateway,
            gateway_tool__tool__accepted__isnull=False,
        )
        .filter(
            organization_id=organization_id,
            gateway_tool__organization_id=organization_id,
            gateway_tool__gateway__organization_id=organization_id,
            gateway_tool__tool__organization_id=organization_id,
            gateway_tool__tool__server__organization_id=organization_id,
            key__organization_id=organization_id,
        )
        .exclude(gateway_tool__tool__offered="")
        .values_list(
            "gateway_tool__public_name",
            "gateway_tool__tool__server_id",
            "gateway_tool__tool__accepted_id",
            "gateway_tool__tool__accepted__effects",
            "gateway_tool__tool__accepted__repeatable",
        )
    )
    return materialize(allowed)

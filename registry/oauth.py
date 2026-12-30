"""Concesiones explícitas de herramientas a principales OAuth / OIDC / KronIAM (T2-06).

Reglas invariables:
- Sin concesión explícita coincidente, una identidad OAuth no ve ni ejecuta ninguna herramienta.
- Una concesión por ``role`` exige ``external_org``: un rol solo vale en la organización que lo
  acompaña (contrato de KronIAM 1.1.0).
- Si las concesiones coincidentes abarcan más de una organización de KronMCP, se deniega en bloque
  para no mezclar herramientas ni políticas de red entre clientes.
"""

from uuid import UUID

from django.db import transaction
from django.db.models import F

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.errors import KronError
from core.oauth import OAuthClaims
from registry.models import (
    Gateway,
    GatewayTool,
    OAuthGrant,
    OAuthMatchType,
    ServerTool,
)
from registry.publishing import Granted, materialize

_VALID_SUBJECT_TYPES = frozenset({"", "person", "service", "agent"})


class InvalidOAuthGrant(KronError):
    code = "invalid_oauth_grant"


def _clean_text(value: str, max_length: int, label: str) -> str:
    clean = value.strip()
    if not clean or len(clean) > max_length or any(ord(ch) < 32 for ch in clean):
        raise InvalidOAuthGrant(f"{label} no es válido.")
    return clean


@transaction.atomic
def grant_tool_oauth(
    tool: ServerTool,
    issuer: str,
    match_type: OAuthMatchType | str,
    match_value: str,
    by: Author,
    *,
    gateway: Gateway | None = None,
    external_org: str = "",
    subject_type: str = "",
) -> OAuthGrant:
    """Concede una herramienta publicada a un principal OAuth identificado por sub, rol o scope."""
    actor = authorize(
        by, Permission.TOOL_GRANT, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    try:
        kind = OAuthMatchType(match_type)
    except ValueError:
        raise InvalidOAuthGrant("El tipo de coincidencia OAuth debe ser sub, role o scope.") from (
            None
        )
    clean_issuer = _clean_text(issuer, 500, "El emisor OAuth").rstrip("/")
    clean_value = _clean_text(match_value, 200, "El valor de coincidencia")
    clean_org = external_org.strip()
    if len(clean_org) > 128 or any(ord(ch) < 32 for ch in clean_org):
        raise InvalidOAuthGrant("La organización externa no es válida.")
    if kind is OAuthMatchType.ROLE and not clean_org:
        raise InvalidOAuthGrant(
            "Una concesión por rol exige indicar la organización externa del proveedor."
        )
    clean_subject_type = subject_type.strip()
    if clean_subject_type not in _VALID_SUBJECT_TYPES:
        raise InvalidOAuthGrant("El tipo de sujeto debe ser person, service, agent o vacío.")

    current_tool = (
        ServerTool.objects.in_organization(tool.organization)
        .select_for_update()
        .filter(pk=tool.pk)
        .first()
    )
    if current_tool is None or current_tool.accepted_id is None:
        raise InvalidOAuthGrant("La herramienta debe estar aceptada y publicada.")

    gateway_key = ""
    current_gateway: Gateway | None = None
    if gateway is not None:
        current_gateway = (
            Gateway.objects.in_organization(tool.organization).filter(pk=gateway.pk).first()
        )
        if current_gateway is None:
            raise InvalidOAuthGrant("Ese gateway no existe en esta organización.")
        if (
            not GatewayTool.objects.in_organization(tool.organization)
            .filter(gateway=current_gateway, tool=current_tool)
            .exists()
        ):
            raise InvalidOAuthGrant("Esa herramienta no está publicada en este gateway.")
        gateway_key = str(current_gateway.id)
    elif current_tool.public_name is None:
        raise InvalidOAuthGrant("Esa herramienta no está publicada en /mcp.")

    rows = OAuthGrant.objects.in_organization(tool.organization)
    existing = rows.filter(
        tool=current_tool,
        gateway_key=gateway_key,
        issuer=clean_issuer,
        external_org=clean_org,
        match_type=kind.value,
        match_value=clean_value,
        subject_type=clean_subject_type,
    ).first()
    if existing is not None:
        return existing

    grant = OAuthGrant.objects.create(
        organization=tool.organization,
        tool=current_tool,
        gateway=current_gateway,
        gateway_key=gateway_key,
        issuer=clean_issuer,
        external_org=clean_org,
        match_type=kind.value,
        match_value=clean_value,
        subject_type=clean_subject_type,
    )
    details: dict[str, str] = {"match_type": kind.value}
    if current_gateway is not None:
        details["gateway"] = str(current_gateway.id)
    record(
        "oauth.granted",
        actor,
        target=str(current_tool.id),
        organization=tool.organization_id,
        **details,
    )
    return grant


@transaction.atomic
def withdraw_tool_oauth(grant: OAuthGrant, by: Author) -> None:
    """Retira una concesión OAuth existente."""
    actor = authorize(
        by,
        Permission.TOOL_GRANT,
        grant.organization,
        server_id=grant.tool.server_id,
        tool_id=grant.tool_id,
    )
    rows = OAuthGrant.objects.in_organization(grant.organization).filter(pk=grant.pk)
    if rows.delete()[0]:
        details: dict[str, str] = {"match_type": grant.match_type}
        if grant.gateway_id is not None:
            details["gateway"] = str(grant.gateway_id)
        record(
            "oauth.withdrawn",
            actor,
            target=str(grant.tool_id),
            organization=grant.organization_id,
            **details,
        )


def _matches(
    claims: OAuthClaims,
    match_type: str,
    match_value: str,
    external_org: str,
    subject_type: str,
) -> bool:
    if external_org and claims.organization != external_org:
        return False
    if subject_type and claims.subject_type != subject_type:
        return False
    if match_type == OAuthMatchType.SUB.value:
        return claims.subject == match_value
    if match_type == OAuthMatchType.ROLE.value:
        return (
            bool(external_org)
            and claims.organization == external_org
            and (match_value in claims.roles)
        )
    if match_type == OAuthMatchType.SCOPE.value:
        return match_value in claims.scopes
    return False


def granted_to_oauth(
    claims: OAuthClaims, *, gateway_id: UUID | None = None
) -> tuple[UUID | None, tuple[Granted, ...]] | None:
    """Devuelve ``(organization_id, herramientas)`` concedidas al principal OAuth verificado.

    En un gateway dedicado inexistente devuelve ``None`` (401). Si el token coincide con más de
    una organización de KronMCP se deniega (``None``) para no mezclar datos ni políticas de red.
    """
    if gateway_id is not None:
        gateway = Gateway.objects.across_organizations().filter(pk=gateway_id).first()
        if gateway is None:
            return None
        gateway_key = str(gateway.id)
        # En un gateway dedicado, el nombre público sale de GatewayTool, no de ServerTool.
        gw_tools = dict(
            GatewayTool.objects.across_organizations()
            .filter(
                gateway_id=gateway.id,
                organization_id=gateway.organization_id,
                tool__accepted__isnull=False,
            )
            .exclude(tool__offered="")
            .values_list("tool_id", "public_name")
        )
        raw = list(
            OAuthGrant.objects.across_organizations()
            .filter(
                issuer=claims.issuer,
                gateway_key=gateway_key,
                organization_id=gateway.organization_id,
                tool__organization_id=gateway.organization_id,
                tool__server__organization_id=gateway.organization_id,
                tool__accepted__isnull=False,
            )
            .exclude(tool__offered="")
            .values_list(
                "organization_id",
                "tool_id",
                "tool__server_id",
                "tool__accepted_id",
                "tool__accepted__effects",
                "tool__accepted__repeatable",
                "match_type",
                "match_value",
                "external_org",
                "subject_type",
            )
        )
        matched_rows: list[tuple[str | None, UUID, UUID, list[str], bool]] = []
        seen_tools: set[UUID] = set()
        for (
            _org_id,
            tool_id,
            server_id,
            rev_id,
            effects,
            repeatable,
            m_type,
            m_value,
            ext_org,
            s_type,
        ) in raw:
            public_name = gw_tools.get(tool_id)
            if public_name is None or tool_id in seen_tools:
                continue
            if _matches(claims, m_type, m_value, ext_org, s_type):
                seen_tools.add(tool_id)
                matched_rows.append((public_name, server_id, rev_id, effects, repeatable))
        return gateway.organization_id, materialize(matched_rows)

    raw_default = list(
        OAuthGrant.objects.across_organizations()
        .filter(
            issuer=claims.issuer,
            gateway_key="",
            tool__public_name__isnull=False,
            tool__accepted__isnull=False,
            tool__organization=F("organization"),
            tool__server__organization=F("organization"),
        )
        .exclude(tool__offered="")
        .values_list(
            "organization_id",
            "tool_id",
            "tool__public_name",
            "tool__server_id",
            "tool__accepted_id",
            "tool__accepted__effects",
            "tool__accepted__repeatable",
            "match_type",
            "match_value",
            "external_org",
            "subject_type",
        )
    )
    org_ids: set[UUID] = set()
    rows_default: list[tuple[str | None, UUID, UUID, list[str], bool]] = []
    seen_default: set[UUID] = set()
    for (
        org_id,
        tool_id,
        public_name,
        server_id,
        rev_id,
        effects,
        repeatable,
        m_type,
        m_value,
        ext_org,
        s_type,
    ) in raw_default:
        if not _matches(claims, m_type, m_value, ext_org, s_type):
            continue
        org_ids.add(org_id)
        if tool_id not in seen_default:
            seen_default.add(tool_id)
            rows_default.append((public_name, server_id, rev_id, effects, repeatable))

    if len(org_ids) > 1:
        # Ante ambigüedad entre organizaciones, se deniega en bloque.
        return None
    if not org_ids:
        return None, ()
    return next(iter(org_ids)), materialize(rows_default)

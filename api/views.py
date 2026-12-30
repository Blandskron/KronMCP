"""Vistas de la API de administración v1.

Reglas invariables:
- Llaman exclusivamente a los servicios de dominio; ninguna vista escribe modelos directamente.
- Toda ruta de organización comprueba pertenencia y devuelve el mismo 404 para organizaciones o
  recursos ajenos que para los inexistentes (SECURITY.md, A-02).
- Nunca devuelven secretos guardados ni credenciales de servidores.
"""

from typing import Any
from uuid import UUID

from django.conf import settings as django_settings
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from access.api_keys import create_key, revoke_key
from access.models import ApiKey, Membership, ScopedPermission, User
from access.permissions import (
    assign_role,
    authorize,
    remove_permission,
    remove_role,
    set_permission,
)
from access.policy import Permission
from access.services import NewUser, NotAllowed, create_account
from api import serializers as s
from audit.models import Event
from audit.services import Actor
from core.net import Guard
from core.secret import Secret
from registry.capabilities import (
    accept_capability,
    grant_capability,
    pending_capability_differences,
    publish_capability,
    unpublish_capability,
    withdraw_capability,
)
from registry.catalog import (
    activate_catalog_entry,
    add_catalog_version,
    adopt_catalog_version,
    create_catalog_entry,
    deprecate_catalog_entry,
    import_official_catalog,
    retire_catalog_entry,
)
from registry.gateways import (
    create_gateway,
    gateway_path,
    grant_in_gateway,
    publish_to_gateway,
    remove_gateway,
    unpublish_from_gateway,
    withdraw_from_gateway,
)
from registry.models import (
    CapabilityGrant,
    CatalogEntry,
    CatalogHistory,
    CatalogVersion,
    Gateway,
    GatewayTool,
    Grant,
    McpServer,
    OAuthGrant,
    ServerCapability,
    ServerTool,
    UpstreamOAuthCredential,
    WebhookEndpoint,
)
from registry.oauth import grant_tool_oauth, withdraw_tool_oauth
from registry.publishing import grant_tool, publish_tool, unpublish_tool, withdraw_tool
from registry.services import (
    accept_tool,
    create_server,
    pending_differences,
    remove_server,
    replace_credential,
)
from registry.testing import list_playground_history, run_tool_test, simulate_tool_test
from registry.upstream_auth import (
    refresh_upstream_oauth,
    revoke_upstream_oauth,
    save_upstream_oauth,
)
from registry.webhooks import (
    create_webhook,
    deliver_outgoing_webhook,
    receive_incoming_webhook,
    remove_webhook,
    rotate_webhook_secret,
)
from tenancy.models import Organization, Project
from tenancy.network import effective_network, get_network_policy, set_network_policy
from tenancy.services import create_organization, create_project
from tools.catalog import CatalogProvenance
from tools.model import Effect
from tools.presets import list_presets
from tools.server import Credential


def _user(request: Request) -> User:
    user = request.user
    if not isinstance(user, User) or not user.is_authenticated or not user.is_active:
        raise NotAllowed
    return user


def _organization(request: Request, org_id: UUID) -> Organization:
    """Devuelve la organización si quien llama pertenece a ella o es admin; si no, 404."""
    user = _user(request)
    org = Organization.objects.filter(pk=org_id).first()
    if org is None:
        raise Http404
    if user.is_admin:
        return org
    belongs = (
        user.organization_id == org.id
        or Membership.objects.in_organization(org).filter(user=user).exists()
        or ScopedPermission.objects.in_organization(org).filter(user=user).exists()
    )
    if not belongs:
        raise Http404
    return org


def _credential(data: dict[str, Any] | None) -> Credential | None:
    if data is None:
        return None
    secret = Secret(str(data["value"]))
    if data.get("bearer"):
        return Credential.bearer(secret)
    return Credential(str(data.get("header") or "Authorization"), secret)


def _server_payload(server: McpServer) -> dict[str, Any]:
    return {
        "id": server.id,
        "organization_id": server.organization_id,
        "slug": server.slug,
        "url": server.url,
        "has_credential": bool(server.credential),
        "protocol": server.protocol,
        "created_at": server.created_at,
        "checked_at": server.checked_at,
    }


def _tool_payload(tool: ServerTool, *, with_differences: bool = False) -> dict[str, Any]:
    accepted = None
    if tool.accepted is not None:
        accepted = {
            "id": tool.accepted.id,
            "effects": list(tool.accepted.effects),
            "repeatable": tool.accepted.repeatable,
            "created_at": tool.accepted.created_at,
        }
    payload: dict[str, Any] = {
        "id": tool.id,
        "server_id": tool.server_id,
        "name": tool.name,
        "state": tool.state.value,
        "fingerprint": tool.fingerprint,
        "public_name": tool.public_name,
        "accepted": accepted,
    }
    if with_differences:
        payload["pending_differences"] = [
            {"path": diff.path, "before": diff.before, "after": diff.after}
            for diff in pending_differences(tool)
        ]
    return payload


def _gateway_payload(gateway: Gateway, *, tools: list[GatewayTool] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": gateway.id,
        "organization_id": gateway.organization_id,
        "project_id": gateway.project_id,
        "slug": gateway.slug,
        "name": gateway.name,
        "path": gateway_path(gateway),
        "created_at": gateway.created_at,
    }
    if tools is not None:
        payload["tools"] = [
            {"tool_id": item.tool_id, "public_name": item.public_name} for item in tools
        ]
    return payload


def _api_key_payload(key: ApiKey, *, secret: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": key.id,
        "organization_id": key.organization_id,
        "project_id": key.project_id,
        "name": key.name,
        "hint": key.hint,
        "created_at": key.created_at,
        "expires_at": key.expires_at,
        "revoked_at": key.revoked_at,
    }
    if secret is not None:
        payload["secret"] = secret
    return payload


def _org_member(org: Organization, user_id: UUID) -> User:
    """Solo usuarios vinculados a esta organización; cualquier otro devuelve 404."""
    member = (
        User.objects.filter(pk=user_id)
        .filter(
            Q(organization_id=org.id)
            | Q(memberships__organization_id=org.id)
            | Q(scoped_permissions__organization_id=org.id)
        )
        .distinct()
        .first()
    )
    if member is None:
        raise Http404
    return member


class AdminView(APIView):
    """Base para las vistas JSON de la API v1: sesión de Django, nunca claves de cliente MCP."""

    authentication_classes = (SessionAuthentication,)
    permission_classes = (IsAuthenticated,)
    # Evita que LoginRequiredMiddleware redirija con 302 a /login/; DRF responde JSON 403.
    login_required = False


# --- Organizaciones y proyectos


class OrganizationListView(AdminView):
    @extend_schema(
        operation_id="list_organizations",
        summary="Lista las organizaciones accesibles por la persona autenticada.",
        responses={200: s.OrganizationSerializer(many=True)},
    )
    def get(self, request: Request) -> Response:
        user = _user(request)
        if user.is_admin:
            orgs = Organization.objects.order_by("created_at")
        else:
            orgs = (
                Organization.objects.filter(
                    Q(pk=user.organization_id)
                    | Q(memberships__user=user)
                    | Q(scopedpermissions__user=user)
                )
                .distinct()
                .order_by("created_at")
            )
        data = [{"id": o.id, "name": o.name, "created_at": o.created_at} for o in orgs]
        return Response(s.OrganizationSerializer(data, many=True).data)

    @extend_schema(
        operation_id="create_organization",
        summary="Crea una organización (solo administración de instancia).",
        request=s.OrganizationCreateSerializer,
        responses={201: s.OrganizationSerializer, 400: s.ErrorSerializer, 403: s.ErrorSerializer},
    )
    def post(self, request: Request) -> Response:
        user = _user(request)
        if not user.is_admin:
            raise NotAllowed
        body = s.OrganizationCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        org = create_organization(body.validated_data["name"], Actor.user(user.id))
        return Response(
            s.OrganizationSerializer(
                {"id": org.id, "name": org.name, "created_at": org.created_at}
            ).data,
            status=status.HTTP_201_CREATED,
        )


class OrganizationDetailView(AdminView):
    @extend_schema(
        operation_id="get_organization",
        summary="Devuelve una organización si quien llama pertenece a ella.",
        responses={200: s.OrganizationSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.ORG_VIEW, org)
        return Response(
            s.OrganizationSerializer(
                {"id": org.id, "name": org.name, "created_at": org.created_at}
            ).data
        )


class ProjectListView(AdminView):
    @extend_schema(
        operation_id="list_projects",
        summary="Lista los proyectos de la organización.",
        responses={200: s.ProjectSerializer(many=True)},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        rows = Project.objects.in_organization(org).order_by("created_at")
        data = [
            {
                "id": p.id,
                "organization_id": p.organization_id,
                "name": p.name,
                "created_at": p.created_at,
            }
            for p in rows
        ]
        return Response(s.ProjectSerializer(data, many=True).data)

    @extend_schema(
        operation_id="create_project",
        summary="Crea un proyecto en la organización.",
        request=s.ProjectCreateSerializer,
        responses={
            201: s.ProjectSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        actor = authorize(_user(request), Permission.PROJECT_MANAGE, org)
        body = s.ProjectCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        project = create_project(org, body.validated_data["name"], actor)
        return Response(
            s.ProjectSerializer(
                {
                    "id": project.id,
                    "organization_id": project.organization_id,
                    "name": project.name,
                    "created_at": project.created_at,
                }
            ).data,
            status=status.HTTP_201_CREATED,
        )


# --- Servidores


class ServerListView(AdminView):
    @extend_schema(
        operation_id="list_servers",
        summary="Lista los servidores MCP o API registrados en la organización.",
        responses={200: s.ServerSerializer(many=True)},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        rows = McpServer.objects.in_organization(org).order_by("slug")
        return Response(s.ServerSerializer([_server_payload(row) for row in rows], many=True).data)

    @extend_schema(
        operation_id="create_server",
        summary="Registra un servidor ajeno en la organización sin publicar sus herramientas.",
        request=s.ServerCreateSerializer,
        responses={
            201: s.ServerSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.ServerCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        server = create_server(
            org,
            data["slug"],
            data["url"],
            _credential(data.get("credential")),
            _user(request),
        )
        return Response(
            s.ServerSerializer(_server_payload(server)).data, status=status.HTTP_201_CREATED
        )


class ServerDetailView(AdminView):
    @extend_schema(
        operation_id="get_server",
        summary="Devuelve los datos de un servidor sin su credencial.",
        responses={200: s.ServerSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        authorize(_user(request), Permission.SERVER_VIEW, org, server_id=server.id)
        return Response(s.ServerSerializer(_server_payload(server)).data)

    @extend_schema(
        operation_id="delete_server",
        summary="Elimina un servidor junto con su credencial, herramientas y concesiones.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        remove_server(server, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class ServerCredentialView(AdminView):
    @extend_schema(
        operation_id="replace_server_credential",
        summary="Sustituye o borra la credencial cifrada de un servidor.",
        request=s.ServerCredentialUpdateSerializer,
        responses={
            204: None,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def put(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        body = s.ServerCredentialUpdateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        replace_credential(server, _credential(body.validated_data["credential"]), _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


# --- Herramientas, aceptación, publicación y concesiones en /mcp


class ServerToolListView(AdminView):
    @extend_schema(
        operation_id="list_server_tools",
        summary="Lista las herramientas ofrecidas y aceptadas de un servidor.",
        responses={200: s.ToolSummarySerializer(many=True), 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        authorize(_user(request), Permission.SERVER_VIEW, org, server_id=server.id)
        rows = (
            ServerTool.objects.in_organization(org)
            .filter(server=server)
            .select_related("accepted")
            .order_by("name")
        )
        return Response(
            s.ToolSummarySerializer([_tool_payload(row) for row in rows], many=True).data
        )


class ToolDetailView(AdminView):
    @extend_schema(
        operation_id="get_tool",
        summary="Detalle de una herramienta, su revisión aceptada y diferencias pendientes.",
        responses={200: s.ToolDetailSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("accepted", "server"),
            pk=tool_id,
        )
        authorize(
            _user(request), Permission.SERVER_VIEW, org, server_id=tool.server_id, tool_id=tool.id
        )
        return Response(s.ToolDetailSerializer(_tool_payload(tool, with_differences=True)).data)


class ToolAcceptView(AdminView):
    @extend_schema(
        operation_id="accept_tool",
        summary="Acepta la huella leída de una herramienta con su clasificación de efectos.",
        request=s.ToolAcceptSerializer,
        responses={
            200: s.RevisionSummarySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization"), pk=tool_id
        )
        body = s.ToolAcceptSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        revision = accept_tool(
            tool,
            data["fingerprint"],
            [Effect(item) for item in data["effects"]],
            _user(request),
            repeatable=data["repeatable"],
        )
        return Response(
            s.RevisionSummarySerializer(
                {
                    "id": revision.id,
                    "effects": list(revision.effects),
                    "repeatable": revision.repeatable,
                    "created_at": revision.created_at,
                }
            ).data
        )


class ToolPublishView(AdminView):
    @extend_schema(
        operation_id="publish_tool",
        summary="Publica o renombra una herramienta aceptada en el extremo general /mcp.",
        request=s.ToolPublishSerializer,
        responses={
            200: s.ToolPublishedSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization", "server"),
            pk=tool_id,
        )
        body = s.ToolPublishSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        public_name = publish_tool(tool, _user(request), alias=body.validated_data["alias"])
        return Response(s.ToolPublishedSerializer({"public_name": public_name}).data)

    @extend_schema(
        operation_id="unpublish_tool",
        summary="Despublica una herramienta de /mcp y retira sus concesiones.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization"), pk=tool_id
        )
        unpublish_tool(tool, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class ToolTestView(AdminView):
    @extend_schema(
        operation_id="test_tool",
        summary=(
            "Ejecuta de verdad una herramienta aceptada con los mismos controles que un cliente."
        ),
        request=s.ToolTestRequestSerializer,
        responses={
            200: s.ToolTestOutcomeSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related(
                "organization", "server", "accepted"
            ),
            pk=tool_id,
        )
        body = s.ToolTestRequestSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        outcome = run_tool_test(
            tool,
            data["arguments"],
            _user(request),
            confirmed_real=bool(data["confirm_real"]),
            runner=django_settings.KRONMCP_TOOL_RUNNER,
            installation_private=django_settings.KRONMCP.private_servers,
        )
        payload = {
            "execution": outcome.execution,
            "tool_name": outcome.tool_name,
            "ok": outcome.ok,
            "milliseconds": outcome.milliseconds,
            "code": outcome.code,
            "message": outcome.message,
            "is_error": bool(outcome.result.is_error) if outcome.result is not None else False,
            "content": list(outcome.result.content) if outcome.result is not None else [],
            "structured": outcome.result.structured if outcome.result is not None else None,
        }
        return Response(s.ToolTestOutcomeSerializer(payload).data)


class ToolSimulateView(AdminView):
    @extend_schema(
        operation_id="simulate_tool",
        summary=(
            "Simula validación, aprobación y red de una herramienta aceptada "
            "sin llamar al servidor."
        ),
        request=s.ToolSimulateRequestSerializer,
        responses={
            200: s.ToolSimulationOutcomeSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related(
                "organization", "server", "accepted"
            ),
            pk=tool_id,
        )
        body = s.ToolSimulateRequestSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        outcome = simulate_tool_test(
            tool,
            body.validated_data["arguments"],
            _user(request),
            installation_private=django_settings.KRONMCP.private_servers,
        )
        payload = {
            "execution": outcome.execution,
            "tool_name": outcome.tool_name,
            "would_execute": outcome.would_execute,
            "valid_input": outcome.valid_input,
            "needs_approval": outcome.needs_approval,
            "effects": list(outcome.effects),
            "repeatable": outcome.repeatable,
            "milliseconds": outcome.milliseconds,
            "code": outcome.code,
            "message": outcome.message,
            "operation_preview": outcome.operation_preview,
        }
        return Response(s.ToolSimulationOutcomeSerializer(payload).data)


class PlaygroundHistoryView(AdminView):
    @extend_schema(
        operation_id="list_playground_history",
        summary="Lista el historial reciente sin secretos de simulaciones y pruebas reales.",
        parameters=[
            OpenApiParameter(
                name="tool_id",
                type=str,
                required=False,
                description="Filtra por el identificador UUID de una herramienta.",
            )
        ],
        responses={
            200: s.PlaygroundRunSerializer(many=True),
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        raw_tool_id = request.query_params.get("tool_id", "").strip()
        tool_obj: ServerTool | None = None
        if raw_tool_id:
            try:
                tool_uuid = UUID(raw_tool_id)
            except ValueError:
                raise Http404 from None
            tool_obj = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_uuid)
        runs = list_playground_history(org, _user(request), tool=tool_obj, limit=50)
        return Response(
            s.PlaygroundRunSerializer(
                [
                    {
                        "id": r.id,
                        "tool_id": r.tool_id,
                        "tool_name": r.tool_name,
                        "mode": r.mode,
                        "execution_id": r.execution_id,
                        "outcome": r.outcome,
                        "argument_count": r.argument_count,
                        "milliseconds": r.milliseconds,
                        "actor_type": r.actor_type,
                        "actor_id": r.actor_id,
                        "created_at": r.created_at,
                    }
                    for r in runs
                ],
                many=True,
            ).data
        )


def _oauth_grant_payload(grant: OAuthGrant) -> dict[str, Any]:
    return {
        "id": grant.id,
        "tool_id": grant.tool_id,
        "gateway_id": grant.gateway_id,
        "issuer": grant.issuer,
        "external_org": grant.external_org,
        "match_type": grant.match_type,
        "match_value": grant.match_value,
        "subject_type": grant.subject_type,
        "created_at": grant.created_at,
    }


class ToolOAuthGrantListView(AdminView):
    @extend_schema(
        operation_id="list_tool_oauth_grants",
        summary="Lista las concesiones OAuth/OIDC/KronIAM activas de una herramienta.",
        responses={
            200: s.OAuthGrantSerializer(many=True),
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def get(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_id)
        authorize(
            _user(request), Permission.SERVER_VIEW, org, server_id=tool.server_id, tool_id=tool.id
        )
        rows = OAuthGrant.objects.in_organization(org).filter(tool=tool).order_by("created_at")
        return Response(
            s.OAuthGrantSerializer([_oauth_grant_payload(row) for row in rows], many=True).data
        )

    @extend_schema(
        operation_id="grant_tool_oauth",
        summary="Concede una herramienta publicada a un principal OAuth (sub, role o scope).",
        request=s.OAuthGrantCreateSerializer,
        responses={
            201: s.OAuthGrantSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization"), pk=tool_id
        )
        body = s.OAuthGrantCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        gw = None
        if data["gateway_id"] is not None:
            gw = get_object_or_404(Gateway.objects.in_organization(org), pk=data["gateway_id"])
        grant = grant_tool_oauth(
            tool,
            data["issuer"],
            data["match_type"],
            data["match_value"],
            _user(request),
            gateway=gw,
            external_org=data["external_org"],
            subject_type=data["subject_type"],
        )
        return Response(
            s.OAuthGrantSerializer(_oauth_grant_payload(grant)).data,
            status=status.HTTP_201_CREATED,
        )


class ToolOAuthGrantDetailView(AdminView):
    @extend_schema(
        operation_id="withdraw_tool_oauth",
        summary="Retira una concesión OAuth/OIDC/KronIAM de una herramienta.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, tool_id: UUID, grant_id: UUID) -> Response:
        org = _organization(request, org_id)
        grant = get_object_or_404(
            OAuthGrant.objects.in_organization(org).select_related("organization", "tool"),
            pk=grant_id,
            tool_id=tool_id,
        )
        withdraw_tool_oauth(grant, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


def _upstream_oauth_payload(cred: UpstreamOAuthCredential) -> dict[str, Any]:
    return {
        "id": cred.id,
        "server_id": cred.server_id,
        "scope": cred.scope,
        "project_id": cred.project_id,
        "principal_subject": cred.principal_subject,
        "grant_type": cred.grant_type,
        "token_endpoint": cred.token_endpoint,
        "revocation_endpoint": cred.revocation_endpoint,
        "client_id": cred.client_id,
        "oauth_scope": cred.oauth_scope,
        "resource": cred.resource,
        "has_client_secret": bool(cred.client_secret),
        "has_access_token": bool(cred.access_token),
        "has_refresh_token": bool(cred.refresh_token),
        "active": cred.revoked_at is None,
        "expires_at": cred.expires_at,
        "revoked_at": cred.revoked_at,
        "updated_at": cred.updated_at,
    }


class ServerOAuthCredentialListView(AdminView):
    @extend_schema(
        operation_id="list_server_oauth_credentials",
        summary=(
            "Lista las credenciales OAuth hacia un servidor (por servidor, proyecto o persona) "
            "sin mostrar secretos."
        ),
        responses={
            200: s.UpstreamOAuthSerializer(many=True),
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def get(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        authorize(_user(request), Permission.SERVER_VIEW, org, server_id=server.id)
        rows = (
            UpstreamOAuthCredential.objects.in_organization(org)
            .filter(server=server)
            .order_by("scope", "created_at")
        )
        return Response(
            s.UpstreamOAuthSerializer(
                [_upstream_oauth_payload(row) for row in rows], many=True
            ).data
        )

    @extend_schema(
        operation_id="save_server_oauth_credential",
        summary="Guarda o sustituye una credencial OAuth cifrada hacia un servidor remoto.",
        request=s.UpstreamOAuthSaveSerializer,
        responses={
            201: s.UpstreamOAuthSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(
            McpServer.objects.in_organization(org).select_related("organization"), pk=server_id
        )
        body = s.UpstreamOAuthSaveSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        proj = None
        if data["project_id"] is not None:
            proj = get_object_or_404(Project.objects.in_organization(org), pk=data["project_id"])
        cred = save_upstream_oauth(
            server,
            scope=data["scope"],
            grant_type=data["grant_type"],
            token_endpoint=data["token_endpoint"],
            revocation_endpoint=data["revocation_endpoint"],
            client_id=data["client_id"],
            client_secret=Secret(data["client_secret"]) if data["client_secret"] else None,
            access_token=Secret(data["access_token"]) if data["access_token"] else None,
            refresh_token=Secret(data["refresh_token"]) if data["refresh_token"] else None,
            expires_at=data["expires_at"],
            oauth_scope=data["oauth_scope"],
            resource=data["resource"],
            project=proj,
            principal_subject=data["principal_subject"],
            by=_user(request),
        )
        return Response(
            s.UpstreamOAuthSerializer(_upstream_oauth_payload(cred)).data,
            status=status.HTTP_201_CREATED,
        )


class ServerOAuthCredentialDetailView(AdminView):
    @extend_schema(
        operation_id="revoke_server_oauth_credential",
        summary="Revoca de inmediato una credencial OAuth hacia un servidor y borra sus secretos.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, server_id: UUID, cred_id: UUID) -> Response:
        org = _organization(request, org_id)
        cred = get_object_or_404(
            UpstreamOAuthCredential.objects.in_organization(org).select_related("organization"),
            pk=cred_id,
            server_id=server_id,
        )
        revoke_upstream_oauth(
            cred,
            _user(request),
            installation_private=django_settings.KRONMCP.private_servers,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class ServerOAuthCredentialRefreshView(AdminView):
    @extend_schema(
        operation_id="refresh_server_oauth_credential",
        summary=(
            "Renueva manualmente el token de acceso de una credencial OAuth pasando por "
            "la salida protegida."
        ),
        request=None,
        responses={
            200: s.UpstreamOAuthSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, server_id: UUID, cred_id: UUID) -> Response:
        org = _organization(request, org_id)
        cred = get_object_or_404(
            UpstreamOAuthCredential.objects.in_organization(org).select_related("organization"),
            pk=cred_id,
            server_id=server_id,
        )
        refresh_upstream_oauth(
            cred,
            _user(request),
            installation_private=django_settings.KRONMCP.private_servers,
        )
        cred.refresh_from_db()
        return Response(s.UpstreamOAuthSerializer(_upstream_oauth_payload(cred)).data)


def _capability_payload(cap: ServerCapability) -> dict[str, Any]:
    return {
        "id": cap.id,
        "server_id": cap.server_id,
        "kind": cap.kind,
        "key": cap.key,
        "name": cap.name,
        "state": cap.state.value,
        "fingerprint": cap.fingerprint,
        "public_id": cap.public_id,
        "accepted_effects": list(cap.accepted.effects) if cap.accepted is not None else [],
        "differences": [
            {"path": d.path, "before": d.before, "after": d.after}
            for d in pending_capability_differences(cap)
        ],
    }


class ServerCapabilityListView(AdminView):
    @extend_schema(
        operation_id="list_server_capabilities",
        summary="Lista recursos, plantillas de URI y prompts descubiertos en un servidor.",
        responses={
            200: s.CapabilitySummarySerializer(many=True),
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def get(self, request: Request, org_id: UUID, server_id: UUID) -> Response:
        org = _organization(request, org_id)
        server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
        authorize(_user(request), Permission.SERVER_VIEW, org, server_id=server.id)
        rows = (
            ServerCapability.objects.in_organization(org)
            .filter(server=server)
            .select_related("accepted")
            .order_by("kind", "name")
        )
        return Response(
            s.CapabilitySummarySerializer(
                [_capability_payload(row) for row in rows], many=True
            ).data
        )


class CapabilityAcceptView(AdminView):
    @extend_schema(
        operation_id="accept_capability",
        summary="Acepta la huella leída de un recurso, plantilla o prompt con su clasificación.",
        request=s.CapabilityAcceptSerializer,
        responses={
            200: s.CapabilitySummarySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, cap_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related(
                "organization", "accepted"
            ),
            pk=cap_id,
        )
        body = s.CapabilityAcceptSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        accept_capability(
            cap,
            data["fingerprint"],
            [Effect(item) for item in data["effects"]],
            _user(request),
        )
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related("accepted"), pk=cap_id
        )
        return Response(s.CapabilitySummarySerializer(_capability_payload(cap)).data)


class CapabilityPublishView(AdminView):
    @extend_schema(
        operation_id="publish_capability",
        summary="Publica un recurso, plantilla o prompt aceptado en /mcp con prefijo del servidor.",
        request=s.CapabilityPublishSerializer,
        responses={
            200: s.CapabilityPublishedSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, cap_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related(
                "organization", "server", "accepted"
            ),
            pk=cap_id,
        )
        body = s.CapabilityPublishSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        public_id = publish_capability(cap, _user(request), alias=body.validated_data["alias"])
        return Response(s.CapabilityPublishedSerializer({"public_id": public_id}).data)

    @extend_schema(
        operation_id="unpublish_capability",
        summary="Despublica un recurso, plantilla o prompt de /mcp y retira sus concesiones.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, cap_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related("organization"),
            pk=cap_id,
        )
        unpublish_capability(cap, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class CapabilityGrantListView(AdminView):
    @extend_schema(
        operation_id="list_capability_grants",
        summary="Lista las claves de API con permiso sobre un recurso, plantilla o prompt.",
        responses={
            200: s.CapabilityGrantSerializer(many=True),
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def get(self, request: Request, org_id: UUID, cap_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(ServerCapability.objects.in_organization(org), pk=cap_id)
        authorize(_user(request), Permission.SERVER_VIEW, org, server_id=cap.server_id)
        rows = (
            CapabilityGrant.objects.in_organization(org)
            .filter(capability=cap)
            .select_related("key")
            .order_by("created_at")
        )
        return Response(
            s.CapabilityGrantSerializer(
                [
                    {
                        "key_id": g.key_id,
                        "key_name": g.key.name,
                        "key_hint": g.key.hint,
                        "created_at": g.created_at,
                    }
                    for g in rows
                ],
                many=True,
            ).data
        )

    @extend_schema(
        operation_id="grant_capability",
        summary="Concede a una clave de API un recurso, plantilla o prompt publicado.",
        request=s.GrantCreateSerializer,
        responses={
            201: s.CapabilityGrantSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, cap_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related("organization"),
            pk=cap_id,
        )
        body = s.GrantCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        key = get_object_or_404(
            ApiKey.objects.in_organization(org), pk=body.validated_data["key_id"]
        )
        grant_capability(cap, key, _user(request))
        row = get_object_or_404(
            CapabilityGrant.objects.in_organization(org).select_related("key"),
            capability=cap,
            key=key,
        )
        return Response(
            s.CapabilityGrantSerializer(
                {
                    "key_id": row.key_id,
                    "key_name": row.key.name,
                    "key_hint": row.key.hint,
                    "created_at": row.created_at,
                }
            ).data,
            status=status.HTTP_201_CREATED,
        )


class CapabilityGrantDetailView(AdminView):
    @extend_schema(
        operation_id="withdraw_capability",
        summary="Retira a una clave de API el permiso sobre un recurso, plantilla o prompt.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, cap_id: UUID, key_id: UUID) -> Response:
        org = _organization(request, org_id)
        cap = get_object_or_404(
            ServerCapability.objects.in_organization(org).select_related("organization"),
            pk=cap_id,
        )
        key = get_object_or_404(ApiKey.objects.in_organization(org), pk=key_id)
        withdraw_capability(cap, key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class ToolGrantListView(AdminView):
    @extend_schema(
        operation_id="list_tool_grants",
        summary="Lista las claves que tienen concedida la herramienta en /mcp.",
        responses={200: s.GrantListSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_id)
        authorize(
            _user(request), Permission.SERVER_VIEW, org, server_id=tool.server_id, tool_id=tool.id
        )
        key_ids = list(
            Grant.objects.in_organization(org).filter(tool=tool).values_list("key_id", flat=True)
        )
        return Response(s.GrantListSerializer({"key_ids": key_ids}).data)

    @extend_schema(
        operation_id="grant_tool",
        summary="Concede una herramienta publicada en /mcp a una clave de API.",
        request=s.GrantCreateSerializer,
        responses={
            204: None,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization"), pk=tool_id
        )
        body = s.GrantCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        key = get_object_or_404(
            ApiKey.objects.in_organization(org), pk=body.validated_data["key_id"]
        )
        grant_tool(tool, key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class ToolGrantDetailView(AdminView):
    @extend_schema(
        operation_id="withdraw_tool",
        summary="Retira a una clave el uso de una herramienta en /mcp.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, tool_id: UUID, key_id: UUID) -> Response:
        org = _organization(request, org_id)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("organization"), pk=tool_id
        )
        key = get_object_or_404(ApiKey.objects.in_organization(org), pk=key_id)
        withdraw_tool(tool, key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


# --- Gateways dedicados (/g/<id>/mcp)


class GatewayListView(AdminView):
    @extend_schema(
        operation_id="list_gateways",
        summary="Lista los gateways dedicados de la organización.",
        responses={200: s.GatewaySerializer(many=True)},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        rows = Gateway.objects.in_organization(org).order_by("slug")
        return Response(
            s.GatewaySerializer([_gateway_payload(row) for row in rows], many=True).data
        )

    @extend_schema(
        operation_id="create_gateway",
        summary="Crea un gateway MCP para la organización, un proyecto o una aplicación.",
        request=s.GatewayCreateSerializer,
        responses={
            201: s.GatewaySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.GatewayCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        project = (
            get_object_or_404(Project.objects.in_organization(org), pk=data["project_id"])
            if data["project_id"] is not None
            else None
        )
        gateway = create_gateway(
            org, data["slug"], _user(request), project=project, name=data["name"]
        )
        return Response(
            s.GatewaySerializer(_gateway_payload(gateway)).data, status=status.HTTP_201_CREATED
        )


class GatewayDetailView(AdminView):
    @extend_schema(
        operation_id="get_gateway",
        summary="Devuelve un gateway dedicado y sus herramientas publicadas.",
        responses={200: s.GatewayDetailSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, gateway_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        gateway = get_object_or_404(Gateway.objects.in_organization(org), pk=gateway_id)
        gw_tools = list(
            GatewayTool.objects.in_organization(org).filter(gateway=gateway).order_by("public_name")
        )
        return Response(s.GatewayDetailSerializer(_gateway_payload(gateway, tools=gw_tools)).data)

    @extend_schema(
        operation_id="delete_gateway",
        summary="Retira un gateway dedicado junto con sus publicaciones y concesiones.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, gateway_id: UUID) -> Response:
        org = _organization(request, org_id)
        gateway = get_object_or_404(
            Gateway.objects.in_organization(org).select_related("organization"), pk=gateway_id
        )
        remove_gateway(gateway, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class GatewayToolListView(AdminView):
    @extend_schema(
        operation_id="publish_gateway_tool",
        summary="Publica o renombra una herramienta aceptada en este gateway.",
        request=s.GatewayToolPublishSerializer,
        responses={
            200: s.ToolPublishedSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, gateway_id: UUID) -> Response:
        org = _organization(request, org_id)
        gateway = get_object_or_404(
            Gateway.objects.in_organization(org).select_related("organization"), pk=gateway_id
        )
        body = s.GatewayToolPublishSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related("server"),
            pk=body.validated_data["tool_id"],
        )
        public_name = publish_to_gateway(
            gateway, tool, _user(request), alias=body.validated_data["alias"]
        )
        return Response(s.ToolPublishedSerializer({"public_name": public_name}).data)


class GatewayToolDetailView(AdminView):
    @extend_schema(
        operation_id="unpublish_gateway_tool",
        summary="Retira una herramienta de este gateway y sus concesiones en él.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, gateway_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        gateway = get_object_or_404(
            Gateway.objects.in_organization(org).select_related("organization"), pk=gateway_id
        )
        tool = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_id)
        unpublish_from_gateway(gateway, tool, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class GatewayGrantListView(AdminView):
    @extend_schema(
        operation_id="grant_gateway_tool",
        summary="Concede una herramienta publicada en este gateway a una clave compatible.",
        request=s.GrantCreateSerializer,
        responses={
            204: None,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, gateway_id: UUID, tool_id: UUID) -> Response:
        org = _organization(request, org_id)
        gateway = get_object_or_404(
            Gateway.objects.in_organization(org).select_related("organization"), pk=gateway_id
        )
        tool = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_id)
        body = s.GrantCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        key = get_object_or_404(
            ApiKey.objects.in_organization(org), pk=body.validated_data["key_id"]
        )
        grant_in_gateway(gateway, tool, key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class GatewayGrantDetailView(AdminView):
    @extend_schema(
        operation_id="withdraw_gateway_tool",
        summary="Retira a una clave una herramienta dentro de este gateway.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(
        self, request: Request, org_id: UUID, gateway_id: UUID, tool_id: UUID, key_id: UUID
    ) -> Response:
        org = _organization(request, org_id)
        gateway = get_object_or_404(
            Gateway.objects.in_organization(org).select_related("organization"), pk=gateway_id
        )
        tool = get_object_or_404(ServerTool.objects.in_organization(org), pk=tool_id)
        key = get_object_or_404(ApiKey.objects.in_organization(org), pk=key_id)
        withdraw_from_gateway(gateway, tool, key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


# --- Claves de API


class ApiKeyListView(AdminView):
    @extend_schema(
        operation_id="list_api_keys",
        summary="Lista las claves de API de la organización (solo pista, nunca el secreto).",
        responses={200: s.ApiKeySerializer(many=True)},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.API_KEY_VIEW, org)
        rows = ApiKey.objects.in_organization(org).order_by("-created_at")
        return Response(s.ApiKeySerializer([_api_key_payload(row) for row in rows], many=True).data)

    @extend_schema(
        operation_id="create_api_key",
        summary="Crea una clave de API para un proyecto y muestra su secreto una única vez.",
        request=s.ApiKeyCreateSerializer,
        responses={
            201: s.ApiKeyCreatedSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.ApiKeyCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        project = get_object_or_404(
            Project.objects.in_organization(org).select_related("organization"),
            pk=data["project_id"],
        )
        key, secret = create_key(project, data["name"], data["days"], _user(request))
        return Response(
            s.ApiKeyCreatedSerializer(_api_key_payload(key, secret=secret.reveal())).data,
            status=status.HTTP_201_CREATED,
        )


class ApiKeyDetailView(AdminView):
    @extend_schema(
        operation_id="revoke_api_key",
        summary="Revoca de inmediato y para siempre una clave de API.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, key_id: UUID) -> Response:
        org = _organization(request, org_id)
        key = get_object_or_404(
            ApiKey.objects.in_organization(org).select_related("organization"), pk=key_id
        )
        revoke_key(key, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


# --- Miembros, roles y permisos finos


class MemberListView(AdminView):
    @extend_schema(
        operation_id="list_members",
        summary="Lista las cuentas vinculadas a la organización con su rol actual.",
        responses={200: s.MemberSerializer(many=True)},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.MEMBER_VIEW, org)
        memberships = {
            m.user_id: m.role
            for m in Membership.objects.in_organization(org).only("user_id", "role")
        }
        users = (
            User.objects.filter(
                Q(organization_id=org.id)
                | Q(memberships__organization_id=org.id)
                | Q(scoped_permissions__organization_id=org.id)
            )
            .distinct()
            .order_by("created_at")
        )
        data = [
            {
                "id": u.id,
                "email": u.email,
                "name": u.name,
                "is_active": u.is_active,
                "role": memberships.get(u.id),
                "created_at": u.created_at,
            }
            for u in users
        ]
        return Response(s.MemberSerializer(data, many=True).data)

    @extend_schema(
        operation_id="create_member",
        summary="Crea una cuenta local en la organización (sin permisos salvo rol explícito).",
        request=s.MemberCreateSerializer,
        responses={201: s.MemberSerializer, 400: s.ErrorSerializer, 403: s.ErrorSerializer},
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.MemberCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        created = create_account(
            NewUser(data["email"], Secret(data["password"]), data["name"]),
            org,
            _user(request),
            role=data["role"],
        )
        return Response(
            s.MemberSerializer(
                {
                    "id": created.id,
                    "email": created.email,
                    "name": created.name,
                    "is_active": created.is_active,
                    "role": data["role"],
                    "created_at": created.created_at,
                }
            ).data,
            status=status.HTTP_201_CREATED,
        )


class MemberRoleView(AdminView):
    @extend_schema(
        operation_id="assign_member_role",
        summary="Asigna o cambia el rol de una persona dentro de la organización.",
        request=s.RoleAssignSerializer,
        responses={
            204: None,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def put(self, request: Request, org_id: UUID, user_id: UUID) -> Response:
        org = _organization(request, org_id)
        member = _org_member(org, user_id)
        body = s.RoleAssignSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        assign_role(member, org, body.validated_data["role"], _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(
        operation_id="remove_member_role",
        summary="Retira el rol de una persona en la organización.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, user_id: UUID) -> Response:
        org = _organization(request, org_id)
        member = _org_member(org, user_id)
        remove_role(member, org, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class MemberPermissionListView(AdminView):
    @extend_schema(
        operation_id="list_member_permissions",
        summary="Lista las reglas finas de una persona en la organización.",
        responses={200: s.ScopedPermissionSerializer(many=True), 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, user_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.MEMBER_VIEW, org)
        member = _org_member(org, user_id)
        rows = (
            ScopedPermission.objects.in_organization(org).filter(user=member).order_by("created_at")
        )
        data = [
            {
                "id": r.id,
                "permission": r.permission,
                "effect": r.effect,
                "server_id": r.server_id,
                "tool_id": r.tool_id,
                "created_at": r.created_at,
            }
            for r in rows
        ]
        return Response(s.ScopedPermissionSerializer(data, many=True).data)

    @extend_schema(
        operation_id="set_member_permission",
        summary="Declara una regla fina (allow/deny) por organización, servidor o herramienta.",
        request=s.ScopedPermissionInputSerializer,
        responses={
            200: s.ScopedPermissionSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, user_id: UUID) -> Response:
        org = _organization(request, org_id)
        member = _org_member(org, user_id)
        body = s.ScopedPermissionInputSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        rule = set_permission(
            member,
            org,
            data["permission"],
            effect=data["effect"],
            server_id=data["server_id"],
            tool_id=data["tool_id"],
            by=_user(request),
        )
        return Response(
            s.ScopedPermissionSerializer(
                {
                    "id": rule.id,
                    "permission": rule.permission,
                    "effect": rule.effect,
                    "server_id": rule.server_id,
                    "tool_id": rule.tool_id,
                    "created_at": rule.created_at,
                }
            ).data
        )

    @extend_schema(
        operation_id="remove_member_permission",
        summary="Elimina una regla fina concreta de una persona.",
        request=s.ScopedPermissionRemoveSerializer,
        responses={
            204: None,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def delete(self, request: Request, org_id: UUID, user_id: UUID) -> Response:
        org = _organization(request, org_id)
        member = _org_member(org, user_id)
        body = s.ScopedPermissionRemoveSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        remove_permission(
            member,
            org,
            data["permission"],
            server_id=data["server_id"],
            tool_id=data["tool_id"],
            by=_user(request),
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


# --- Auditoría


class AuditEventListView(AdminView):
    @extend_schema(
        operation_id="list_audit_events",
        summary="Lista los eventos de auditoría de la organización (más recientes primero).",
        parameters=[
            OpenApiParameter(
                name="limit",
                type=int,
                location=OpenApiParameter.QUERY,
                required=False,
                description="Número máximo de eventos (1 a 200; por defecto 50).",
            )
        ],
        responses={200: s.AuditEventSerializer(many=True), 400: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.AUDIT_VIEW, org)
        raw_limit = request.query_params.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError:
            return Response(
                {"code": "invalid_limit", "detail": "limit debe ser un entero entre 1 y 200."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not 1 <= limit <= 200:
            return Response(
                {"code": "invalid_limit", "detail": "limit debe ser un entero entre 1 y 200."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        rows = Event.objects.filter(organization_id=org.id).order_by("-id")[:limit]
        data = [
            {
                "id": e.id,
                "action": e.action,
                "actor_type": e.actor_type,
                "actor_id": e.actor_id,
                "target_id": e.target_id,
                "details": e.details,
                "created_at": e.created_at,
            }
            for e in rows
        ]
        return Response(s.AuditEventSerializer(data, many=True).data)


# --- Red por organización


class NetworkPolicyView(AdminView):
    @extend_schema(
        operation_id="get_network_policy",
        summary="Devuelve la política de red declarada y efectiva de la organización.",
        responses={200: s.NetworkPolicySerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.ORG_VIEW, org)
        stored = get_network_policy(org)
        cfg = django_settings.KRONMCP
        eff = effective_network(
            org,
            installation_private=cfg.private_servers,
            installation_origins=cfg.allowed_origins,
        )
        return Response(
            s.NetworkPolicySerializer(
                {
                    "private_servers": stored.private_servers if stored is not None else None,
                    "allowed_origins": list(stored.allowed_origins) if stored is not None else [],
                    "effective_private_servers": sorted(eff.private_servers),
                    "effective_allowed_origins": sorted(eff.allowed_origins),
                }
            ).data
        )

    @extend_schema(
        operation_id="update_network_policy",
        summary="Actualiza destinos privados y orígenes admitidos dentro del techo de instalación.",
        request=s.NetworkPolicyInputSerializer,
        responses={
            200: s.NetworkPolicySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def put(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        actor = authorize(_user(request), Permission.PROJECT_MANAGE, org)
        body = s.NetworkPolicyInputSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        cfg = django_settings.KRONMCP
        stored = set_network_policy(
            org,
            actor,
            private_servers=data["private_servers"],
            allowed_origins=data["allowed_origins"],
            installation_private=cfg.private_servers,
            installation_origins=cfg.allowed_origins,
        )
        eff = effective_network(
            org,
            installation_private=cfg.private_servers,
            installation_origins=cfg.allowed_origins,
        )
        return Response(
            s.NetworkPolicySerializer(
                {
                    "private_servers": stored.private_servers,
                    "allowed_origins": list(stored.allowed_origins),
                    "effective_private_servers": sorted(eff.private_servers),
                    "effective_allowed_origins": sorted(eff.allowed_origins),
                }
            ).data
        )


# --- Registro privado (T2-12)


def _catalog_entry_dict(entry: CatalogEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "slug": entry.slug,
        "name": entry.name,
        "description": entry.description,
        "provenance": entry.provenance,
        "source_url": entry.source_url,
        "upstream_name": entry.upstream_name,
        "status": entry.status,
        "deprecation_notice": entry.deprecation_notice,
        "replacement_slug": entry.replacement_slug,
        "current_version": entry.current_version.version if entry.current_version else None,
        "created_at": entry.created_at,
        "updated_at": entry.updated_at,
    }


def _catalog_version_dict(ver: CatalogVersion) -> dict[str, Any]:
    return {
        "id": ver.id,
        "version": ver.version,
        "url": ver.url,
        "digest": ver.digest,
        "provenance_note": ver.provenance_note,
        "changelog": ver.changelog,
        "imported_from": ver.imported_from,
        "status": ver.status,
        "deprecation_notice": ver.deprecation_notice,
        "created_at": ver.created_at,
    }


def _catalog_entry(org: Organization, entry_id: UUID) -> CatalogEntry:
    return get_object_or_404(
        CatalogEntry.objects.in_organization(org).select_related("current_version", "organization"),
        pk=entry_id,
    )


class CatalogEntryListView(AdminView):
    @extend_schema(
        operation_id="list_catalog_entries",
        summary="Lista las entradas del registro privado de la organización.",
        responses={200: s.CatalogEntrySerializer(many=True), 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.ORG_VIEW, org)
        rows = (
            CatalogEntry.objects.in_organization(org)
            .select_related("current_version")
            .order_by("slug")
        )
        return Response(
            s.CatalogEntrySerializer([_catalog_entry_dict(e) for e in rows], many=True).data
        )

    @extend_schema(
        operation_id="create_catalog_entry",
        summary="Crea una entrada en el registro privado (nace apagada hasta activar una versión).",
        request=s.CatalogEntryCreateSerializer,
        responses={
            201: s.CatalogEntrySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.CatalogEntryCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        entry = create_catalog_entry(
            org,
            data["slug"],
            data["name"],
            _user(request),
            provenance=CatalogProvenance(data["provenance"]),
            source_url=data["source_url"],
            description=data["description"],
            upstream_name=data["upstream_name"],
        )
        return Response(
            s.CatalogEntrySerializer(_catalog_entry_dict(entry)).data,
            status=status.HTTP_201_CREATED,
        )


class CatalogEntryDetailView(AdminView):
    @extend_schema(
        operation_id="get_catalog_entry",
        summary="Devuelve una entrada del catálogo privado con sus versiones e historial.",
        responses={200: s.CatalogEntryDetailSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, entry_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.ORG_VIEW, org)
        entry = _catalog_entry(org, entry_id)
        versions = list(CatalogVersion.objects.in_organization(org).filter(entry=entry))
        history = list(CatalogHistory.objects.in_organization(org).filter(entry=entry)[:100])
        payload = {
            **_catalog_entry_dict(entry),
            "versions": [_catalog_version_dict(v) for v in versions],
            "history": [
                {
                    "id": h.id,
                    "action": h.action,
                    "version": h.version,
                    "status": h.status,
                    "notice": h.notice,
                    "actor": h.actor,
                    "created_at": h.created_at,
                }
                for h in history
            ],
        }
        return Response(s.CatalogEntryDetailSerializer(payload).data)


class CatalogVersionListView(AdminView):
    @extend_schema(
        operation_id="add_catalog_version",
        summary="Añade una versión inmutable con procedencia al historial de la entrada.",
        request=s.CatalogVersionCreateSerializer,
        responses={
            201: s.CatalogVersionSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, entry_id: UUID) -> Response:
        org = _organization(request, org_id)
        entry = _catalog_entry(org, entry_id)
        body = s.CatalogVersionCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        ver = add_catalog_version(
            entry,
            data["version"],
            data["url"],
            _user(request),
            provenance_note=data["provenance_note"],
            changelog=data["changelog"],
        )
        return Response(
            s.CatalogVersionSerializer(_catalog_version_dict(ver)).data,
            status=status.HTTP_201_CREATED,
        )


class CatalogStatusView(AdminView):
    @extend_schema(
        operation_id="update_catalog_status",
        summary="Activa, marca como obsoleta o retira con aviso una entrada del catálogo.",
        request=s.CatalogStatusUpdateSerializer,
        responses={
            200: s.CatalogEntrySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, entry_id: UUID) -> Response:
        org = _organization(request, org_id)
        entry = _catalog_entry(org, entry_id)
        body = s.CatalogStatusUpdateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        act = data["action"]
        if act == "activate":
            updated = activate_catalog_entry(entry, data["version"], _user(request))
        elif act == "deprecate":
            updated = deprecate_catalog_entry(
                entry,
                data["notice"],
                _user(request),
                replacement_slug=data["replacement_slug"],
                version=data["version"] or None,
            )
        else:
            updated = retire_catalog_entry(entry, data["notice"], _user(request))
        updated = _catalog_entry(org, updated.id)
        return Response(s.CatalogEntrySerializer(_catalog_entry_dict(updated)).data)


class CatalogAdoptView(AdminView):
    @extend_schema(
        operation_id="adopt_catalog_version",
        summary="Registra un servidor MCP a partir de una versión activa del catálogo privado.",
        request=s.CatalogAdoptSerializer,
        responses={
            201: s.CatalogAdoptResponseSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, entry_id: UUID) -> Response:
        org = _organization(request, org_id)
        entry = _catalog_entry(org, entry_id)
        body = s.CatalogAdoptSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        outcome = adopt_catalog_version(
            entry,
            data["server_slug"],
            _user(request),
            version=data["version"] or None,
        )
        return Response(
            s.CatalogAdoptResponseSerializer(
                {
                    "server_id": outcome.server.id,
                    "server_slug": outcome.server.slug,
                    "version": outcome.version.version,
                    "warning": outcome.warning,
                }
            ).data,
            status=status.HTTP_201_CREATED,
        )


class CatalogImportView(AdminView):
    @extend_schema(
        operation_id="import_official_catalog",
        summary="Importa servidores del registro oficial configurado (apagado por defecto).",
        request=s.CatalogImportRequestSerializer,
        responses={
            200: s.CatalogImportResponseSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.CatalogImportRequestSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        cfg = django_settings.KRONMCP
        eff = effective_network(
            org,
            installation_private=cfg.private_servers,
            installation_origins=cfg.allowed_origins,
        )
        result = import_official_catalog(
            org,
            cfg.registry_url,
            _user(request),
            guard=Guard(private=eff.private_servers),
            query=data["query"],
            limit=data["limit"],
        )
        entries = list(
            CatalogEntry.objects.in_organization(org)
            .filter(pk__in=[e.id for e in result.entries])
            .select_related("current_version")
            .order_by("slug")
        )
        return Response(
            s.CatalogImportResponseSerializer(
                {
                    "imported": result.imported,
                    "skipped": list(result.skipped),
                    "entries": [_catalog_entry_dict(e) for e in entries],
                }
            ).data
        )


class ServicePresetListView(AdminView):
    @extend_schema(
        operation_id="list_service_presets",
        summary="Lista las plantillas verificadas para servicios con servidor MCP oficial.",
        responses={200: s.ServicePresetSerializer(many=True)},
    )
    def get(self, request: Request) -> Response:
        _user(request)
        data = [
            {
                "slug": p.slug,
                "name": p.name,
                "url": p.url,
                "docs_url": p.docs_url,
                "auth_mode": p.auth_mode,
                "env_var": p.env_var,
                "minimal_scopes": list(p.minimal_scopes),
                "write_scopes": list(p.write_scopes),
                "suggestions": [
                    {
                        "pattern": item.pattern,
                        "effects": [e.value for e in item.effects],
                        "reason": item.reason,
                    }
                    for item in p.suggestions
                ],
                "notes": p.notes,
                "self_hosted_hint": p.self_hosted_hint,
            }
            for p in list_presets()
        ]
        return Response(s.ServicePresetSerializer(data, many=True).data)


# --- Webhooks firmados (T3-10)


def _webhook_payload(endpoint: WebhookEndpoint) -> dict[str, Any]:
    return {
        "id": endpoint.id,
        "organization_id": endpoint.organization_id,
        "slug": endpoint.slug,
        "direction": endpoint.direction,
        "url": endpoint.url,
        "events": list(endpoint.events),
        "enabled": endpoint.enabled,
        "created_at": endpoint.created_at,
    }


def _webhook(org: Organization, webhook_id: UUID) -> WebhookEndpoint:
    return get_object_or_404(WebhookEndpoint.objects.in_organization(org), pk=webhook_id)


class WebhookListView(AdminView):
    @extend_schema(
        operation_id="list_webhooks",
        summary="Lista los webhooks configurados en la organización sin sus secretos.",
        responses={200: s.WebhookEndpointSerializer(many=True), 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        rows = WebhookEndpoint.objects.in_organization(org).order_by("slug")
        return Response(
            s.WebhookEndpointSerializer([_webhook_payload(r) for r in rows], many=True).data
        )

    @extend_schema(
        operation_id="create_webhook",
        summary="Crea un webhook saliente o entrante y devuelve su secreto HMAC una sola vez.",
        request=s.WebhookCreateSerializer,
        responses={
            201: s.WebhookCreatedSerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID) -> Response:
        org = _organization(request, org_id)
        body = s.WebhookCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        endpoint, secret = create_webhook(
            org,
            data["slug"],
            data["direction"],
            _user(request),
            url=data["url"],
            events=data["events"],
            enabled=data["enabled"],
        )
        return Response(
            s.WebhookCreatedSerializer(
                {**_webhook_payload(endpoint), "secret": secret.reveal()}
            ).data,
            status=status.HTTP_201_CREATED,
        )


class WebhookDetailView(AdminView):
    @extend_schema(
        operation_id="get_webhook",
        summary="Devuelve los datos de un webhook sin su secreto.",
        responses={200: s.WebhookEndpointSerializer, 404: s.ErrorSerializer},
    )
    def get(self, request: Request, org_id: UUID, webhook_id: UUID) -> Response:
        org = _organization(request, org_id)
        authorize(_user(request), Permission.SERVER_VIEW, org)
        endpoint = _webhook(org, webhook_id)
        return Response(s.WebhookEndpointSerializer(_webhook_payload(endpoint)).data)

    @extend_schema(
        operation_id="delete_webhook",
        summary="Elimina un webhook y sus entregas o recibos asociados.",
        responses={204: None, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def delete(self, request: Request, org_id: UUID, webhook_id: UUID) -> Response:
        org = _organization(request, org_id)
        endpoint = _webhook(org, webhook_id)
        remove_webhook(endpoint, _user(request))
        return Response(status=status.HTTP_204_NO_CONTENT)


class WebhookRotateSecretView(AdminView):
    @extend_schema(
        operation_id="rotate_webhook_secret",
        summary="Rota el secreto HMAC de un webhook y devuelve el nuevo una única vez.",
        request=None,
        responses={200: s.WebhookSecretSerializer, 403: s.ErrorSerializer, 404: s.ErrorSerializer},
    )
    def post(self, request: Request, org_id: UUID, webhook_id: UUID) -> Response:
        org = _organization(request, org_id)
        endpoint = _webhook(org, webhook_id)
        secret = rotate_webhook_secret(endpoint, _user(request))
        return Response(s.WebhookSecretSerializer({"secret": secret.reveal()}).data)


class WebhookDeliverView(AdminView):
    @extend_schema(
        operation_id="deliver_webhook",
        summary="Envía un evento firmado a un webhook saliente con reintentos.",
        request=s.WebhookDeliverSerializer,
        responses={
            200: s.WebhookDeliverySerializer,
            400: s.ErrorSerializer,
            403: s.ErrorSerializer,
            404: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, org_id: UUID, webhook_id: UUID) -> Response:
        org = _organization(request, org_id)
        endpoint = _webhook(org, webhook_id)
        body = s.WebhookDeliverSerializer(data=request.data)
        body.is_valid(raise_exception=True)
        data = body.validated_data
        cfg = django_settings.KRONMCP
        eff = effective_network(
            org,
            installation_private=cfg.private_servers,
            installation_origins=cfg.allowed_origins,
        )
        outcome = deliver_outgoing_webhook(
            endpoint,
            data["event"],
            data["payload"],
            Guard(private=eff.private_servers),
            _user(request),
        )
        return Response(
            s.WebhookDeliverySerializer(
                {
                    "delivery_id": outcome.delivery_id,
                    "event": outcome.event,
                    "delivered": outcome.delivered,
                    "attempts": outcome.attempts,
                    "status_code": outcome.status_code,
                    "error_code": outcome.error_code,
                }
            ).data
        )


class WebhookIncomingReceiveView(APIView):
    """Recibe webhooks entrantes autenticados por firma HMAC, fecha y sin repetición."""

    authentication_classes = ()
    permission_classes = ()

    @extend_schema(
        operation_id="receive_incoming_webhook",
        summary="Recibe y verifica un webhook entrante firmado con HMAC-SHA256.",
        request={"application/json": {"type": "object"}},
        responses={
            202: s.WebhookIncomingResponseSerializer,
            401: s.ErrorSerializer,
            404: s.ErrorSerializer,
            409: s.ErrorSerializer,
        },
    )
    def post(self, request: Request, webhook_id: UUID) -> Response:
        headers = {k: str(v) for k, v in request.headers.items()}
        verified = receive_incoming_webhook(webhook_id, headers, request.body)
        if verified is None:
            raise Http404
        return Response(
            s.WebhookIncomingResponseSerializer(
                {
                    "accepted": True,
                    "delivery_id": verified.webhook_id,
                    "event": verified.event,
                }
            ).data,
            status=status.HTTP_202_ACCEPTED,
        )

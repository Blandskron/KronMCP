"""Pantallas de administración sobre KronDesignSystem y los mismos servicios de dominio (T1-10).

Reglas invariables:
- Ninguna vista escribe modelos directamente: todas llaman a los servicios de dominio.
- Toda pantalla de organización comprueba pertenencia y devuelve el mismo 404 ante cualquier
  organización o recurso ajeno (SECURITY.md, A-02).
- Todo texto proveniente de servidores ajenos se escapa con el autoescape de Django y sin código
  en línea (SECURITY.md, A-19).
"""

import json
from importlib.resources import files
from typing import Any
from uuid import UUID

from django.conf import settings as django_settings
from django.contrib.auth.decorators import login_not_required
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from access.api_keys import create_key, revoke_key
from access.limits import TooManyAttempts
from access.models import ApiKey, Membership, ScopedPermission, User
from access.permissions import (
    assign_role,
    authorize,
    decide,
    remove_permission,
    remove_role,
    set_permission,
)
from access.policy import Permission, Role
from access.services import (
    InvalidCredentials,
    NewUser,
    NotAllowed,
    create_account,
    log_in,
    log_out,
)
from audit.catalog import ACTIONS
from audit.models import Event
from audit.services import Actor
from console.forms import (
    ApiKeyCreateForm,
    CredentialReplaceForm,
    GatewayCreateForm,
    LoginForm,
    MemberCreateForm,
    NameForm,
    ScopedPermissionForm,
    ServerCreateForm,
    SetupForm,
    ToolAcceptForm,
    ToolPublishForm,
    ToolTestForm,
)
from core.errors import KronError
from core.net import Guard
from core.secret import Secret
from installation.setup import InvalidCode, install_with_code, is_installed
from registry.capabilities import accept_capability, publish_capability, unpublish_capability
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
    CatalogEntry,
    CatalogHistory,
    CatalogVersion,
    Gateway,
    GatewayGrant,
    GatewayTool,
    Grant,
    McpServer,
    OAuthGrant,
    ServerCapability,
    ServerTool,
    UpstreamOAuthCredential,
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
from registry.testing import (
    ToolSimulationOutcome,
    ToolTestOutcome,
    list_playground_history,
    run_tool_test,
    simulate_tool_test,
)
from registry.upstream_auth import (
    refresh_upstream_oauth,
    revoke_upstream_oauth,
    save_upstream_oauth,
)
from tenancy.models import Organization, Project
from tenancy.network import effective_network, get_network_policy, set_network_policy
from tenancy.services import create_organization, create_project
from tools.catalog import CatalogProvenance
from tools.form import extract_fields, parse_form_arguments
from tools.model import NEEDS_APPROVAL, Definition, Effect
from tools.presets import get_preset, list_presets
from tools.server import Credential

_ASSETS: dict[str, tuple[str, str]] = {
    "kron.css": ("kron.css", "text/css; charset=utf-8"),
    "console.css": ("console.css", "text/css; charset=utf-8"),
    "interactions.js": ("interactions.js", "application/javascript; charset=utf-8"),
    "console.js": ("console.js", "application/javascript; charset=utf-8"),
    "playground.js": ("playground.js", "application/javascript; charset=utf-8"),
}


@login_not_required
@require_GET
def asset(request: HttpRequest, asset: str) -> HttpResponse:
    """Sirve los activos estáticos fijados de KronDesignSystem sin CDN ni Node (ADR-13)."""
    entry = _ASSETS.get(asset)
    if entry is None:
        raise Http404
    filename, content_type = entry
    data = files("console").joinpath("static", "console", filename).read_bytes()
    response = HttpResponse(data, content_type=content_type)
    response["Cache-Control"] = "public, max-age=3600"
    return response


def _user(request: HttpRequest) -> User:
    user = request.user
    if not isinstance(user, User) or not user.is_authenticated or not user.is_active:
        raise Http404
    return user


def _organization(request: HttpRequest, org_id: UUID) -> Organization:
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


def _org_member(org: Organization, user_id: UUID) -> User:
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


def _credential_from(header: str, value: str, bearer: bool) -> Credential | None:
    if not value:
        return None
    secret = Secret(value)
    if bearer or not header.strip():
        return Credential.bearer(secret)
    return Credential(header.strip(), secret)


def _ctx(
    title: str,
    *,
    org: Organization | None = None,
    section: str = "",
    notice: str = "",
    error: str = "",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "title": title,
        "org": org,
        "section": section,
        "notice": notice,
        "error": error,
        **extra,
    }


def _page(
    request: HttpRequest, title: str, form: LoginForm | SetupForm, status: int = 200
) -> HttpResponse:
    context = {"title": title, "form": form, "installed": is_installed()}
    return render(request, "console/form.html", context, status=status)


# --- Alta inicial y sesión


@login_not_required
@never_cache
@require_http_methods(["GET", "POST"])
def setup(request: HttpRequest) -> HttpResponse:
    if is_installed():
        raise Http404
    title = "Crea el primer administrador"
    form = SetupForm(request.POST or None)
    if not form.is_valid():
        return _page(request, title, form, 400 if form.is_bound else 200)
    data = form.cleaned_data
    try:
        install_with_code(
            data["code"], NewUser(data["email"], Secret(data["password"]), data["name"])
        )
    except InvalidCode as error:
        form.add_error("code", str(error))
    except ValidationError as error:
        form.add_error(None if hasattr(error, "error_dict") else "password", error)
    else:
        return redirect("login")
    return _page(request, title, form, 400)


@login_not_required
@never_cache
@require_http_methods(["GET", "POST"])
def login(request: HttpRequest) -> HttpResponse:
    form = LoginForm(request.POST or None)
    if not form.is_valid():
        return _page(request, "Entra", form, 400 if form.is_bound else 200)
    try:
        log_in(request, form.cleaned_data["email"], Secret(form.cleaned_data["password"]))
    except InvalidCredentials as error:
        form.add_error(None, str(error))
        return _page(request, "Entra", form, 400)
    except TooManyAttempts as error:
        form.add_error(None, str(error))
        response = _page(request, "Entra", form, 429)
        response["Retry-After"] = str(error.retry_after)
        return response
    return redirect("home")


@require_POST
def logout(request: HttpRequest) -> HttpResponse:
    log_out(request)
    return redirect("login")


# --- Inicio y organizaciones


@never_cache
@require_http_methods(["GET", "POST"])
def home(request: HttpRequest) -> HttpResponse:
    user = _user(request)
    error = ""
    notice = ""
    form = NameForm(request.POST or None if request.method == "POST" else None)
    status_code = 200
    if request.method == "POST":
        if not user.is_admin:
            error = "Solo quien administra la instancia puede crear organizaciones."
            status_code = 403
        elif form.is_valid():
            try:
                created = create_organization(form.cleaned_data["name"], Actor.user(user.id))
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                return redirect("console-org", org_id=created.id)
        else:
            status_code = 400
    if user.is_admin:
        orgs = list(Organization.objects.order_by("created_at"))
    else:
        orgs = list(
            Organization.objects.filter(
                Q(pk=user.organization_id)
                | Q(memberships__user=user)
                | Q(scopedpermissions__user=user)
            )
            .distinct()
            .order_by("created_at")
        )
    return render(
        request,
        "console/home.html",
        _ctx("KronMCP", notice=notice, error=error, organizations=orgs, org_form=form),
        status=status_code,
    )


@never_cache
@require_http_methods(["GET", "POST"])
def org_overview(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.ORG_VIEW, org).allowed:
        return render(
            request,
            "console/org_overview.html",
            _ctx(
                org.name,
                org=org,
                section="overview",
                error="No tienes permiso para ver esta organización.",
                projects=[],
                stats={},
                project_form=NameForm(),
                can_manage_projects=False,
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    project_form = NameForm(request.POST or None if request.method == "POST" else None)
    if request.method == "POST":
        if project_form.is_valid():
            try:
                actor = authorize(user, Permission.PROJECT_MANAGE, org)
                create_project(org, project_form.cleaned_data["name"], actor)
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Proyecto creado."
                project_form = NameForm()
        else:
            status_code = 400
    projects = list(Project.objects.in_organization(org).order_by("created_at"))
    all_tools = list(ServerTool.objects.in_organization(org).select_related("accepted"))
    pending_review = sum(1 for item in all_tools if item.state.value in {"new", "changed"})
    active_keys = (
        ApiKey.objects.in_organization(org)
        .filter(revoked_at=None, expires_at__gt=timezone.now())
        .count()
    )
    stats = {
        "projects": len(projects),
        "servers": McpServer.objects.in_organization(org).count(),
        "pending_tools": pending_review,
        "gateways": Gateway.objects.in_organization(org).count(),
        "active_keys": active_keys,
        "members": User.objects.filter(
            Q(organization_id=org.id)
            | Q(memberships__organization_id=org.id)
            | Q(scoped_permissions__organization_id=org.id)
        )
        .distinct()
        .count(),
    }
    return render(
        request,
        "console/org_overview.html",
        _ctx(
            org.name,
            org=org,
            section="overview",
            notice=notice,
            error=error,
            projects=projects,
            stats=stats,
            project_form=project_form,
            can_manage_projects=decide(user, Permission.PROJECT_MANAGE, org).allowed,
        ),
        status=status_code,
    )


# --- Servidores y revisión de herramientas


@never_cache
@require_http_methods(["GET", "POST"])
def servers(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.SERVER_VIEW, org).allowed:
        return render(
            request,
            "console/servers.html",
            _ctx(
                "Servidores",
                org=org,
                section="servers",
                error="No tienes permiso para ver los servidores.",
                servers=[],
                form=ServerCreateForm(),
                can_manage=False,
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    form = ServerCreateForm()
    if request.method == "POST":
        action = request.POST.get("action", "create")
        if action == "delete":
            raw_id = request.POST.get("server_id", "")
            try:
                server = get_object_or_404(McpServer.objects.in_organization(org), pk=UUID(raw_id))
            except ValueError:
                raise Http404 from None
            try:
                remove_server(server, user)
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Servidor eliminado."
        else:
            form = ServerCreateForm(request.POST)
            if form.is_valid():
                data = form.cleaned_data
                try:
                    cred = _credential_from(
                        data["credential_header"],
                        data["credential_value"],
                        bool(data["credential_bearer"]),
                    )
                    create_server(org, data["slug"], data["url"], cred, user)
                except NotAllowed as exc:
                    error = str(exc)
                    status_code = 403
                except KronError as exc:
                    error = str(exc)
                    status_code = 400
                else:
                    notice = "Servidor registrado."
                    form = ServerCreateForm()
            else:
                status_code = 400
    rows = list(McpServer.objects.in_organization(org).order_by("slug"))
    return render(
        request,
        "console/servers.html",
        _ctx(
            "Servidores",
            org=org,
            section="servers",
            notice=notice,
            error=error,
            servers=rows,
            form=form,
            can_manage=decide(user, Permission.SERVER_MANAGE, org).allowed,
        ),
        status=status_code,
    )


@never_cache
@require_http_methods(["GET", "POST"])
def server_detail(request: HttpRequest, org_id: UUID, server_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    server = get_object_or_404(McpServer.objects.in_organization(org), pk=server_id)
    if not decide(user, Permission.SERVER_VIEW, org, server_id=server.id).allowed:
        return render(
            request,
            "console/server_detail.html",
            _ctx(
                server.slug,
                org=org,
                section="servers",
                error="No tienes permiso para ver este servidor.",
                server=server,
                tools=[],
                cred_form=CredentialReplaceForm(),
                can_manage=False,
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    cred_form = CredentialReplaceForm()
    if request.method == "POST":
        action = request.POST.get("action", "")
        if action == "delete":
            try:
                remove_server(server, user)
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                return redirect("console-servers", org_id=org.id)
        elif action == "credential":
            cred_form = CredentialReplaceForm(request.POST)
            if cred_form.is_valid():
                data = cred_form.cleaned_data
                try:
                    cred = _credential_from(
                        data["credential_header"],
                        data["credential_value"],
                        bool(data["credential_bearer"]),
                    )
                    replace_credential(server, cred, user)
                except NotAllowed as exc:
                    error = str(exc)
                    status_code = 403
                except KronError as exc:
                    error = str(exc)
                    status_code = 400
                else:
                    notice = "Credencial actualizada."
                    cred_form = CredentialReplaceForm()
            else:
                status_code = 400
        elif action == "save_oauth":
            try:
                proj_raw = request.POST.get("project_id", "").strip()
                proj_obj = (
                    get_object_or_404(Project.objects.in_organization(org), pk=UUID(proj_raw))
                    if proj_raw
                    else None
                )
                raw_cs = request.POST.get("client_secret", "")
                raw_at = request.POST.get("access_token", "")
                raw_rt = request.POST.get("refresh_token", "")
                save_upstream_oauth(
                    server,
                    scope=request.POST.get("scope", "server"),
                    grant_type=request.POST.get("grant_type", "client_credentials"),
                    token_endpoint=request.POST.get("token_endpoint", ""),
                    revocation_endpoint=request.POST.get("revocation_endpoint", ""),
                    client_id=request.POST.get("client_id", ""),
                    client_secret=Secret(raw_cs) if raw_cs else None,
                    access_token=Secret(raw_at) if raw_at else None,
                    refresh_token=Secret(raw_rt) if raw_rt else None,
                    oauth_scope=request.POST.get("oauth_scope", ""),
                    resource=request.POST.get("resource", ""),
                    project=proj_obj,
                    principal_subject=request.POST.get("principal_subject", ""),
                    by=user,
                )
            except ValueError:
                raise Http404 from None
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Credencial OAuth guardada cifrada."
        elif action == "refresh_oauth":
            try:
                cred_obj = get_object_or_404(
                    UpstreamOAuthCredential.objects.in_organization(org).select_related(
                        "organization"
                    ),
                    pk=UUID(request.POST.get("cred_id", "")),
                    server=server,
                )
                refresh_upstream_oauth(
                    cred_obj,
                    user,
                    installation_private=django_settings.KRONMCP.private_servers,
                )
            except ValueError:
                raise Http404 from None
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Token OAuth renovado."
        elif action == "revoke_oauth":
            try:
                cred_obj = get_object_or_404(
                    UpstreamOAuthCredential.objects.in_organization(org).select_related(
                        "organization"
                    ),
                    pk=UUID(request.POST.get("cred_id", "")),
                    server=server,
                )
                revoke_upstream_oauth(
                    cred_obj,
                    user,
                    installation_private=django_settings.KRONMCP.private_servers,
                )
            except ValueError:
                raise Http404 from None
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Credencial OAuth revocada."
        elif action in {"accept_cap", "publish_cap", "unpublish_cap"}:
            try:
                cap = get_object_or_404(
                    ServerCapability.objects.in_organization(org).select_related(
                        "organization", "server", "accepted"
                    ),
                    pk=UUID(request.POST.get("cap_id", "")),
                    server=server,
                )
                if action == "accept_cap":
                    accept_capability(cap, cap.fingerprint, [Effect.READ], user)
                    notice = "Recurso, plantilla o prompt aceptado como lectura."
                elif action == "publish_cap":
                    pub_id = publish_capability(cap, user)
                    notice = f"Publicado en /mcp como {pub_id}."
                else:
                    unpublish_capability(cap, user)
                    notice = "Retirado de /mcp."
            except ValueError:
                raise Http404 from None
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
    rows = list(
        ServerTool.objects.in_organization(org)
        .filter(server=server)
        .select_related("accepted")
        .order_by("name")
    )
    cap_rows = list(
        ServerCapability.objects.in_organization(org)
        .filter(server=server)
        .select_related("accepted")
        .order_by("kind", "name")
    )
    oauth_creds = list(
        UpstreamOAuthCredential.objects.in_organization(org)
        .filter(server=server)
        .select_related("project")
        .order_by("scope", "created_at")
    )
    org_projects = list(Project.objects.in_organization(org).order_by("name"))
    return render(
        request,
        "console/server_detail.html",
        _ctx(
            f"Servidor {server.slug}",
            org=org,
            section="servers",
            notice=notice,
            error=error,
            server=server,
            tools=rows,
            capabilities=cap_rows,
            oauth_creds=oauth_creds,
            org_projects=org_projects,
            cred_form=cred_form,
            can_manage=decide(user, Permission.SERVER_MANAGE, org, server_id=server.id).allowed,
        ),
        status=status_code,
    )


@never_cache
@require_http_methods(["GET", "POST"])
def tool_review(request: HttpRequest, org_id: UUID, tool_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    tool = get_object_or_404(
        ServerTool.objects.in_organization(org).select_related(
            "server", "accepted", "organization"
        ),
        pk=tool_id,
    )
    if not decide(
        user, Permission.SERVER_VIEW, org, server_id=tool.server_id, tool_id=tool.id
    ).allowed:
        return render(
            request,
            "console/tool_review.html",
            _ctx(
                tool.name,
                org=org,
                section="servers",
                error="No tienes permiso para ver esta herramienta.",
                tool=tool,
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    test_form = ToolTestForm()
    test_outcome: ToolTestOutcome | None = None
    if request.method == "POST":
        action = request.POST.get("action", "")
        try:
            if action == "accept":
                accept_form = ToolAcceptForm(request.POST)
                if accept_form.is_valid():
                    data = accept_form.cleaned_data
                    accept_tool(
                        tool,
                        data["fingerprint"],
                        [Effect(item) for item in data["effects"]],
                        user,
                        repeatable=bool(data["repeatable"]),
                    )
                    notice = "Definición aceptada."
                else:
                    error = "Selecciona al menos un efecto válido."
                    status_code = 400
            elif action == "publish":
                pub_form = ToolPublishForm(request.POST)
                if pub_form.is_valid():
                    name = publish_tool(tool, user, alias=pub_form.cleaned_data["alias"])
                    notice = f"Publicada en /mcp como {name}."
                else:
                    error = "Alias no válido."
                    status_code = 400
            elif action == "unpublish":
                unpublish_tool(tool, user)
                notice = "Herramienta retirada de /mcp."
            elif action == "grant":
                key_id = UUID(request.POST.get("key_id", ""))
                key = get_object_or_404(ApiKey.objects.in_organization(org), pk=key_id)
                grant_tool(tool, key, user)
                notice = "Permiso concedido a la clave."
            elif action == "withdraw":
                key_id = UUID(request.POST.get("key_id", ""))
                key = get_object_or_404(ApiKey.objects.in_organization(org), pk=key_id)
                withdraw_tool(tool, key, user)
                notice = "Permiso retirado a la clave."
            elif action == "grant_oauth":
                gw_raw = request.POST.get("gateway_id", "").strip()
                gw_obj = (
                    get_object_or_404(Gateway.objects.in_organization(org), pk=UUID(gw_raw))
                    if gw_raw
                    else None
                )
                grant_tool_oauth(
                    tool,
                    request.POST.get("issuer", ""),
                    request.POST.get("match_type", ""),
                    request.POST.get("match_value", ""),
                    user,
                    gateway=gw_obj,
                    external_org=request.POST.get("external_org", ""),
                    subject_type=request.POST.get("subject_type", ""),
                )
                notice = "Concesión OAuth añadida."
            elif action == "withdraw_oauth":
                grant_id = UUID(request.POST.get("grant_id", ""))
                oauth_grant = get_object_or_404(
                    OAuthGrant.objects.in_organization(org).select_related("organization", "tool"),
                    pk=grant_id,
                    tool=tool,
                )
                withdraw_tool_oauth(oauth_grant, user)
                notice = "Concesión OAuth retirada."
            elif action == "test":
                test_form = ToolTestForm(request.POST)
                if test_form.is_valid():
                    raw_args = test_form.cleaned_data["arguments_json"].strip() or "{}"
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        error = "Los argumentos deben ser un objeto JSON válido."
                        status_code = 400
                    else:
                        if not isinstance(parsed_args, dict):
                            error = "Los argumentos deben formar un objeto JSON."
                            status_code = 400
                        else:
                            test_outcome = run_tool_test(
                                tool,
                                parsed_args,
                                user,
                                confirmed_real=bool(test_form.cleaned_data["confirm_real"]),
                                runner=django_settings.KRONMCP_TOOL_RUNNER,
                                installation_private=django_settings.KRONMCP.private_servers,
                            )
                            if test_outcome.ok:
                                notice = (
                                    f"Prueba real completada en {test_outcome.milliseconds} ms."
                                )
                            else:
                                error = (
                                    test_outcome.message
                                    or "La herramienta devolvió un error en la prueba real."
                                )
                else:
                    error = "Datos de prueba no válidos."
                    status_code = 400
        except ValueError:
            raise Http404 from None
        except NotAllowed as exc:
            error = str(exc)
            status_code = 403
        except KronError as exc:
            error = str(exc)
            status_code = 400
        # Recarga el estado actualizado tras cualquier acción.
        tool = get_object_or_404(
            ServerTool.objects.in_organization(org).select_related(
                "server", "accepted", "organization"
            ),
            pk=tool_id,
        )

    offered_def = Definition.load(tool.offered) if tool.offered else None
    input_json = (
        json.dumps(offered_def.input.document, indent=2, ensure_ascii=False) if offered_def else ""
    )
    output_json = (
        json.dumps(offered_def.output.document, indent=2, ensure_ascii=False)
        if offered_def and offered_def.output
        else ""
    )
    diffs = pending_differences(tool)
    initial_effects = list(tool.accepted.effects) if tool.accepted else []
    accept_form = ToolAcceptForm(
        initial={
            "fingerprint": tool.fingerprint,
            "effects": initial_effects,
            "repeatable": bool(tool.accepted and tool.accepted.repeatable),
        }
    )
    publish_form = ToolPublishForm()
    grants = list(
        Grant.objects.in_organization(org)
        .filter(tool=tool)
        .select_related("key", "key__project")
        .order_by("created_at")
    )
    oauth_grants = list(
        OAuthGrant.objects.in_organization(org)
        .filter(tool=tool)
        .select_related("gateway")
        .order_by("created_at")
    )
    org_gateways = list(Gateway.objects.in_organization(org).order_by("slug"))
    oauth_default_issuer = (
        django_settings.KRONMCP.oauth.issuer if django_settings.KRONMCP.oauth else ""
    )
    active_keys = list(
        ApiKey.objects.in_organization(org)
        .filter(revoked_at=None, expires_at__gt=timezone.now())
        .select_related("project")
        .order_by("name")
    )
    test_content_json = (
        json.dumps(list(test_outcome.result.content), indent=2, ensure_ascii=False)
        if test_outcome is not None and test_outcome.result is not None
        else ""
    )
    test_structured_json = (
        json.dumps(test_outcome.result.structured, indent=2, ensure_ascii=False)
        if test_outcome is not None
        and test_outcome.result is not None
        and test_outcome.result.structured is not None
        else ""
    )
    return render(
        request,
        "console/tool_review.html",
        _ctx(
            f"Revisar {tool.name}",
            org=org,
            section="servers",
            notice=notice,
            error=error,
            tool=tool,
            offered_def=offered_def,
            input_json=input_json,
            output_json=output_json,
            diffs=diffs,
            accept_form=accept_form,
            publish_form=publish_form,
            test_form=test_form,
            test_outcome=test_outcome,
            test_content_json=test_content_json,
            test_structured_json=test_structured_json,
            grants=grants,
            oauth_grants=oauth_grants,
            org_gateways=org_gateways,
            oauth_default_issuer=oauth_default_issuer,
            active_keys=active_keys,
            approval_effects=sorted(e.value for e in NEEDS_APPROVAL),
            can_accept=decide(
                user, Permission.TOOL_ACCEPT, org, server_id=tool.server_id, tool_id=tool.id
            ).allowed,
            can_publish=decide(
                user, Permission.TOOL_PUBLISH, org, server_id=tool.server_id, tool_id=tool.id
            ).allowed,
            can_grant=decide(
                user, Permission.TOOL_GRANT, org, server_id=tool.server_id, tool_id=tool.id
            ).allowed,
        ),
        status=status_code,
    )


# --- Playground (T2-08)


@never_cache
@require_http_methods(["GET", "POST"])
def playground(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.SERVER_VIEW, org).allowed:
        return render(
            request,
            "console/playground.html",
            _ctx(
                "Playground",
                org=org,
                section="playground",
                error="No tienes permiso para acceder al Playground.",
                available_tools=[],
                selected_tool=None,
                history=[],
            ),
            status=403,
        )

    available = list(
        ServerTool.objects.in_organization(org)
        .filter(accepted__isnull=False)
        .exclude(offered="")
        .select_related("server", "accepted", "organization")
        .order_by("server__slug", "name")
    )
    requested_tool_id = (
        request.POST.get("tool_id", "").strip()
        if request.method == "POST"
        else request.GET.get("tool", "").strip()
    )
    selected_tool: ServerTool | None = None
    if requested_tool_id:
        try:
            selected_uuid = UUID(requested_tool_id)
        except ValueError:
            raise Http404 from None
        selected_tool = next((item for item in available if item.id == selected_uuid), None)
        if selected_tool is None:
            # Recurso inexistente o de otra organización: siempre 404 (A-02).
            raise Http404
    elif available:
        selected_tool = available[0]

    schema_specs = (
        extract_fields(selected_tool.accepted.content.input.document)
        if selected_tool is not None and selected_tool.accepted is not None
        else ()
    )
    mode = request.POST.get("mode", "simulate") if request.method == "POST" else "simulate"
    if mode not in {"simulate", "real"}:
        mode = "simulate"
    default_source = "form" if schema_specs else "json"
    input_source = (
        request.POST.get("input_source", default_source)
        if request.method == "POST"
        else default_source
    )
    confirm_real = request.POST.get("confirm_real") == "on" if request.method == "POST" else False
    arguments_json = request.POST.get("arguments_json", "{}") if request.method == "POST" else "{}"

    error = ""
    notice = ""
    status_code = 200
    simulation: ToolSimulationOutcome | None = None
    real_outcome: ToolTestOutcome | None = None

    if request.method == "POST":
        if selected_tool is None:
            error = "Selecciona una herramienta aceptada para probar."
            status_code = 400
        else:
            parsed_args: dict[str, Any] | None = None
            try:
                if input_source == "form" and schema_specs:
                    parsed_args = parse_form_arguments(schema_specs, request.POST)
                    arguments_json = json.dumps(parsed_args, indent=2, ensure_ascii=False)
                else:
                    raw = arguments_json.strip() or "{}"
                    loaded = json.loads(raw)
                    if not isinstance(loaded, dict):
                        error = "Los argumentos deben formar un objeto JSON."
                        status_code = 400
                    else:
                        parsed_args = loaded
            except json.JSONDecodeError:
                error = "Los argumentos deben ser un objeto JSON válido."
                status_code = 400
            except KronError as exc:
                error = str(exc)
                status_code = 400

            if parsed_args is not None:
                try:
                    if mode == "real":
                        real_outcome = run_tool_test(
                            selected_tool,
                            parsed_args,
                            user,
                            confirmed_real=confirm_real,
                            runner=django_settings.KRONMCP_TOOL_RUNNER,
                            installation_private=django_settings.KRONMCP.private_servers,
                        )
                        if real_outcome.ok:
                            notice = f"Ejecución real completada en {real_outcome.milliseconds} ms."
                        else:
                            error = (
                                real_outcome.message
                                or "La herramienta devolvió un error en la ejecución real."
                            )
                    else:
                        simulation = simulate_tool_test(
                            selected_tool,
                            parsed_args,
                            user,
                            installation_private=django_settings.KRONMCP.private_servers,
                        )
                        if simulation.would_execute:
                            notice = f"Simulación correcta en {simulation.milliseconds} ms."
                        else:
                            error = simulation.message
                except NotAllowed as exc:
                    error = str(exc)
                    status_code = 403
                except KronError as exc:
                    error = str(exc)
                    status_code = 400

    rendered_fields = [
        {
            "name": field.name,
            "field_type": field.field_type,
            "required": field.required,
            "title": field.title,
            "description": field.description,
            "enum": field.enum,
            "minimum": field.minimum,
            "maximum": field.maximum,
            "current_value": (
                request.POST.get(f"field__{field.name}", "")
                if request.method == "POST"
                else field.default_text
            ),
        }
        for field in schema_specs
    ]
    real_content_json = (
        json.dumps(list(real_outcome.result.content), indent=2, ensure_ascii=False)
        if real_outcome is not None and real_outcome.result is not None
        else ""
    )
    real_structured_json = (
        json.dumps(real_outcome.result.structured, indent=2, ensure_ascii=False)
        if real_outcome is not None
        and real_outcome.result is not None
        and real_outcome.result.structured is not None
        else ""
    )
    can_real = (
        decide(
            user,
            Permission.TOOL_PUBLISH,
            org,
            server_id=selected_tool.server_id,
            tool_id=selected_tool.id,
        ).allowed
        if selected_tool is not None
        else False
    )
    selected_needs_approval = (
        bool({Effect(e) for e in selected_tool.accepted.effects} & NEEDS_APPROVAL)
        if selected_tool is not None and selected_tool.accepted is not None
        else False
    )
    history = list_playground_history(org, user, limit=50)
    return render(
        request,
        "console/playground.html",
        _ctx(
            "Playground",
            org=org,
            section="playground",
            notice=notice,
            error=error,
            available_tools=available,
            selected_tool=selected_tool,
            selected_needs_approval=selected_needs_approval,
            schema_fields=rendered_fields,
            mode=mode,
            input_source=input_source,
            confirm_real=confirm_real,
            arguments_json=arguments_json,
            can_real=can_real,
            simulation=simulation,
            real_outcome=real_outcome,
            real_content_json=real_content_json,
            real_structured_json=real_structured_json,
            history=history,
        ),
        status=status_code,
    )


# --- Gateways dedicados


@never_cache
@require_http_methods(["GET", "POST"])
def gateways(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.SERVER_VIEW, org).allowed:
        return render(
            request,
            "console/gateways.html",
            _ctx(
                "Gateways",
                org=org,
                section="gateways",
                error="No tienes permiso para ver los gateways.",
                gateways=[],
                form=GatewayCreateForm(),
                can_manage=False,
            ),
            status=403,
        )
    projects = list(Project.objects.in_organization(org).order_by("name"))
    project_choices = [("", "Toda la organización"), *((str(p.id), p.name) for p in projects)]
    error = ""
    notice = ""
    status_code = 200
    form = GatewayCreateForm()
    form.fields["project_id"].widget = forms_select(project_choices)
    if request.method == "POST":
        action = request.POST.get("action", "create")
        if action == "delete":
            try:
                gw = get_object_or_404(
                    Gateway.objects.in_organization(org).select_related("organization"),
                    pk=UUID(request.POST.get("gateway_id", "")),
                )
            except ValueError:
                raise Http404 from None
            try:
                remove_gateway(gw, user)
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Gateway retirado."
        else:
            form = GatewayCreateForm(request.POST)
            form.fields["project_id"].widget = forms_select(project_choices)
            if form.is_valid():
                data = form.cleaned_data
                proj = None
                if data["project_id"]:
                    try:
                        proj = get_object_or_404(
                            Project.objects.in_organization(org), pk=UUID(data["project_id"])
                        )
                    except ValueError:
                        raise Http404 from None
                try:
                    create_gateway(org, data["slug"], user, project=proj, name=data["name"])
                except NotAllowed as exc:
                    error = str(exc)
                    status_code = 403
                except KronError as exc:
                    error = str(exc)
                    status_code = 400
                else:
                    notice = "Gateway creado."
                    form = GatewayCreateForm()
                    form.fields["project_id"].widget = forms_select(project_choices)
            else:
                status_code = 400
    rows = [
        {"gateway": gw, "path": gateway_path(gw)}
        for gw in Gateway.objects.in_organization(org).select_related("project").order_by("slug")
    ]
    return render(
        request,
        "console/gateways.html",
        _ctx(
            "Gateways",
            org=org,
            section="gateways",
            notice=notice,
            error=error,
            gateways=rows,
            form=form,
            can_manage=decide(user, Permission.TOOL_PUBLISH, org).allowed,
        ),
        status=status_code,
    )


def forms_select(choices: list[tuple[str, str]]) -> Any:
    from django import forms

    return forms.Select(choices=choices, attrs={"class": "k-input"})


@never_cache
@require_http_methods(["GET", "POST"])
def gateway_detail(request: HttpRequest, org_id: UUID, gateway_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    gw = get_object_or_404(
        Gateway.objects.in_organization(org).select_related("organization", "project"),
        pk=gateway_id,
    )
    if not decide(user, Permission.SERVER_VIEW, org).allowed:
        return render(
            request,
            "console/gateway_detail.html",
            _ctx(
                gw.slug,
                org=org,
                section="gateways",
                error="No tienes permiso para ver este gateway.",
                gateway=gw,
                gw_path=gateway_path(gw),
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    if request.method == "POST":
        action = request.POST.get("action", "")
        try:
            if action == "publish":
                tool = get_object_or_404(
                    ServerTool.objects.in_organization(org).select_related("server"),
                    pk=UUID(request.POST.get("tool_id", "")),
                )
                alias = request.POST.get("alias", "").strip()
                public_name = publish_to_gateway(gw, tool, user, alias=alias)
                notice = f"Publicada en este gateway como {public_name}."
            elif action == "unpublish":
                tool = get_object_or_404(
                    ServerTool.objects.in_organization(org),
                    pk=UUID(request.POST.get("tool_id", "")),
                )
                unpublish_from_gateway(gw, tool, user)
                notice = "Herramienta retirada de este gateway."
            elif action == "grant":
                tool = get_object_or_404(
                    ServerTool.objects.in_organization(org),
                    pk=UUID(request.POST.get("tool_id", "")),
                )
                key = get_object_or_404(
                    ApiKey.objects.in_organization(org), pk=UUID(request.POST.get("key_id", ""))
                )
                grant_in_gateway(gw, tool, key, user)
                notice = "Concesión añadida en este gateway."
            elif action == "withdraw":
                tool = get_object_or_404(
                    ServerTool.objects.in_organization(org),
                    pk=UUID(request.POST.get("tool_id", "")),
                )
                key = get_object_or_404(
                    ApiKey.objects.in_organization(org), pk=UUID(request.POST.get("key_id", ""))
                )
                withdraw_from_gateway(gw, tool, key, user)
                notice = "Concesión retirada de este gateway."
        except ValueError:
            raise Http404 from None
        except NotAllowed as exc:
            error = str(exc)
            status_code = 403
        except KronError as exc:
            error = str(exc)
            status_code = 400

    gw_tools = list(
        GatewayTool.objects.in_organization(org)
        .filter(gateway=gw)
        .select_related("tool", "tool__server")
        .order_by("public_name")
    )
    grants_by_tool: dict[UUID, list[GatewayGrant]] = {}
    for grant in (
        GatewayGrant.objects.in_organization(org)
        .filter(gateway_tool__gateway=gw)
        .select_related("key", "gateway_tool")
        .order_by("created_at")
    ):
        grants_by_tool.setdefault(grant.gateway_tool_id, []).append(grant)
    accepted_tools = list(
        ServerTool.objects.in_organization(org)
        .filter(accepted__isnull=False)
        .exclude(offered="")
        .select_related("server")
        .order_by("server__slug", "name")
    )
    keys_qs = ApiKey.objects.in_organization(org).filter(
        revoked_at=None, expires_at__gt=timezone.now()
    )
    if gw.project_id is not None:
        keys_qs = keys_qs.filter(project_id=gw.project_id)
    compatible_keys = list(keys_qs.select_related("project").order_by("name"))
    return render(
        request,
        "console/gateway_detail.html",
        _ctx(
            f"Gateway {gw.slug}",
            org=org,
            section="gateways",
            notice=notice,
            error=error,
            gateway=gw,
            gw_path=gateway_path(gw),
            entries=[{"item": gt, "grants": grants_by_tool.get(gt.id, [])} for gt in gw_tools],
            accepted_tools=accepted_tools,
            compatible_keys=compatible_keys,
            can_publish=decide(user, Permission.TOOL_PUBLISH, org).allowed,
            can_grant=decide(user, Permission.TOOL_GRANT, org).allowed,
        ),
        status=status_code,
    )


# --- Claves de API


@never_cache
@require_http_methods(["GET", "POST"])
def keys(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.API_KEY_VIEW, org).allowed:
        return render(
            request,
            "console/keys.html",
            _ctx(
                "Claves de API",
                org=org,
                section="keys",
                error="No tienes permiso para ver las claves de API.",
                keys=[],
                form=ApiKeyCreateForm(),
                can_manage=False,
            ),
            status=403,
        )
    projects = list(Project.objects.in_organization(org).order_by("name"))
    project_choices = [(str(p.id), p.name) for p in projects]
    error = ""
    notice = ""
    created_secret = ""
    status_code = 200
    form = ApiKeyCreateForm()
    form.fields["project_id"].widget = forms_select(project_choices)
    if request.method == "POST":
        action = request.POST.get("action", "create")
        if action == "revoke":
            try:
                key = get_object_or_404(
                    ApiKey.objects.in_organization(org).select_related("organization"),
                    pk=UUID(request.POST.get("key_id", "")),
                )
            except ValueError:
                raise Http404 from None
            try:
                revoke_key(key, user)
            except NotAllowed as exc:
                error = str(exc)
                status_code = 403
            except KronError as exc:
                error = str(exc)
                status_code = 400
            else:
                notice = "Clave revocada."
        else:
            form = ApiKeyCreateForm(request.POST)
            form.fields["project_id"].widget = forms_select(project_choices)
            if form.is_valid():
                data = form.cleaned_data
                project = get_object_or_404(
                    Project.objects.in_organization(org).select_related("organization"),
                    pk=data["project_id"],
                )
                try:
                    _, secret = create_key(project, data["name"], data["days"], user)
                except NotAllowed as exc:
                    error = str(exc)
                    status_code = 403
                except KronError as exc:
                    error = str(exc)
                    status_code = 400
                else:
                    created_secret = secret.reveal()
                    notice = "Clave creada. Cópiala ahora: no volverá a mostrarse."
                    form = ApiKeyCreateForm()
                    form.fields["project_id"].widget = forms_select(project_choices)
            else:
                status_code = 400
    now = timezone.now()
    rows = [
        {
            "key": k,
            "active": k.revoked_at is None and k.expires_at > now,
            "expired": k.revoked_at is None and k.expires_at <= now,
        }
        for k in ApiKey.objects.in_organization(org)
        .select_related("project")
        .order_by("-created_at")
    ]
    return render(
        request,
        "console/keys.html",
        _ctx(
            "Claves de API",
            org=org,
            section="keys",
            notice=notice,
            error=error,
            created_secret=created_secret,
            keys=rows,
            projects=projects,
            form=form,
            can_manage=decide(user, Permission.API_KEY_MANAGE, org).allowed,
        ),
        status=status_code,
    )


# --- Personas, roles y permisos finos


@never_cache
@require_http_methods(["GET", "POST"])
def members(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.MEMBER_VIEW, org).allowed:
        return render(
            request,
            "console/members.html",
            _ctx(
                "Personas y permisos",
                org=org,
                section="members",
                error="No tienes permiso para ver las personas de esta organización.",
                members=[],
                rules=[],
                can_manage=False,
            ),
            status=403,
        )
    error = ""
    notice = ""
    status_code = 200
    create_form = MemberCreateForm()
    if request.method == "POST":
        action = request.POST.get("action", "")
        try:
            if action == "create_member":
                create_form = MemberCreateForm(request.POST)
                if create_form.is_valid():
                    data = create_form.cleaned_data
                    create_account(
                        NewUser(data["email"], Secret(data["password"]), data["name"]),
                        org,
                        user,
                        role=data["role"] or None,
                    )
                    notice = "Cuenta creada."
                    create_form = MemberCreateForm()
                else:
                    status_code = 400
            elif action == "set_role":
                member = _org_member(org, UUID(request.POST.get("user_id", "")))
                role_value = request.POST.get("role", "")
                if role_value:
                    assign_role(member, org, role_value, user)
                    notice = "Rol actualizado."
                else:
                    remove_role(member, org, user)
                    notice = "Rol retirado."
            elif action == "set_permission":
                member = _org_member(org, UUID(request.POST.get("user_id", "")))
                srv_raw = request.POST.get("server_id", "").strip()
                tool_raw = request.POST.get("tool_id", "").strip()
                srv_id = UUID(srv_raw) if srv_raw else None
                tool_id = UUID(tool_raw) if tool_raw else None
                if srv_id is not None:
                    get_object_or_404(McpServer.objects.in_organization(org), pk=srv_id)
                if tool_id is not None:
                    tool_obj = get_object_or_404(
                        ServerTool.objects.in_organization(org), pk=tool_id
                    )
                    if srv_id is None:
                        srv_id = tool_obj.server_id
                set_permission(
                    member,
                    org,
                    request.POST.get("permission", ""),
                    effect=request.POST.get("effect", "allow"),
                    server_id=srv_id,
                    tool_id=tool_id,
                    by=user,
                )
                notice = "Permiso fino guardado."
            elif action == "remove_permission":
                rule = get_object_or_404(
                    ScopedPermission.objects.in_organization(org).select_related("user"),
                    pk=UUID(request.POST.get("rule_id", "")),
                )
                remove_permission(
                    rule.user,
                    org,
                    rule.permission,
                    server_id=rule.server_id,
                    tool_id=rule.tool_id,
                    by=user,
                )
                notice = "Permiso fino eliminado."
        except ValueError:
            raise Http404 from None
        except NotAllowed as exc:
            error = str(exc)
            status_code = 403
        except (KronError, ValidationError) as exc:
            error = " ".join(exc.messages) if isinstance(exc, ValidationError) else str(exc)
            status_code = 400

    memberships = {
        m.user_id: m.role for m in Membership.objects.in_organization(org).only("user_id", "role")
    }
    org_users = list(
        User.objects.filter(
            Q(organization_id=org.id)
            | Q(memberships__organization_id=org.id)
            | Q(scoped_permissions__organization_id=org.id)
        )
        .distinct()
        .order_by("created_at")
    )
    rules = list(
        ScopedPermission.objects.in_organization(org).select_related("user").order_by("-created_at")
    )
    org_servers = list(McpServer.objects.in_organization(org).order_by("slug"))
    org_tools = list(
        ServerTool.objects.in_organization(org).select_related("server").order_by("name")
    )
    perm_form = ScopedPermissionForm()
    perm_form.fields["user_id"].widget = forms_select([(str(u.id), u.email) for u in org_users])
    perm_form.fields["server_id"].widget = forms_select(
        [("", "Toda la organización"), *((str(s.id), s.slug) for s in org_servers)]
    )
    perm_form.fields["tool_id"].widget = forms_select(
        [
            ("", "Todas las herramientas"),
            *((str(t.id), f"{t.server.slug}:{t.name}") for t in org_tools),
        ]
    )
    return render(
        request,
        "console/members.html",
        _ctx(
            "Personas y permisos",
            org=org,
            section="members",
            notice=notice,
            error=error,
            members=[{"user": u, "role": memberships.get(u.id, "")} for u in org_users],
            roles=[r.value for r in Role],
            rules=rules,
            create_form=create_form,
            perm_form=perm_form,
            can_manage=decide(user, Permission.MEMBER_MANAGE, org).allowed,
        ),
        status=status_code,
    )


# --- Red por organización


@never_cache
@require_http_methods(["GET", "POST"])
def network(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.ORG_VIEW, org).allowed:
        return render(
            request,
            "console/network.html",
            _ctx(
                "Red",
                org=org,
                section="network",
                error="No tienes permiso para ver la política de red.",
                can_manage=False,
            ),
            status=403,
        )
    cfg = django_settings.KRONMCP
    error = ""
    notice = ""
    status_code = 200
    if request.method == "POST":
        try:
            actor = authorize(user, Permission.PROJECT_MANAGE, org)
            inherit = request.POST.get("inherit_private") == "on"
            selected_private = None if inherit else request.POST.getlist("private_servers")
            selected_origins = request.POST.getlist("allowed_origins")
            set_network_policy(
                org,
                actor,
                private_servers=selected_private,
                allowed_origins=selected_origins,
                installation_private=cfg.private_servers,
                installation_origins=cfg.allowed_origins,
            )
        except NotAllowed as exc:
            error = str(exc)
            status_code = 403
        except KronError as exc:
            error = str(exc)
            status_code = 400
        else:
            notice = "Política de red guardada."
    stored = get_network_policy(org)
    eff = effective_network(
        org,
        installation_private=cfg.private_servers,
        installation_origins=cfg.allowed_origins,
    )
    return render(
        request,
        "console/network.html",
        _ctx(
            "Red por organización",
            org=org,
            section="network",
            notice=notice,
            error=error,
            inherits_private=stored is None or stored.private_servers is None,
            installation_private=sorted(cfg.private_servers),
            installation_origins=sorted(cfg.allowed_origins),
            effective_private=sorted(eff.private_servers),
            effective_origins=sorted(eff.allowed_origins),
            can_manage=decide(user, Permission.PROJECT_MANAGE, org).allowed,
        ),
        status=status_code,
    )


# --- Auditoría


@never_cache
@require_GET
def audit_log(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    if not decide(user, Permission.AUDIT_VIEW, org).allowed:
        return render(
            request,
            "console/audit.html",
            _ctx(
                "Auditoría",
                org=org,
                section="audit",
                error="No tienes permiso para ver la auditoría.",
                events=[],
                selected_action="",
                known_actions=sorted(ACTIONS),
            ),
            status=403,
        )
    selected = request.GET.get("action", "").strip()
    qs = Event.objects.filter(organization_id=org.id).order_by("-id")
    if selected:
        qs = qs.filter(action=selected)
    rows = [
        {
            "event": e,
            "details_json": json.dumps(e.details, ensure_ascii=False, sort_keys=True)
            if e.details
            else "—",
        }
        for e in qs[:100]
    ]
    return render(
        request,
        "console/audit.html",
        _ctx(
            "Auditoría",
            org=org,
            section="audit",
            events=rows,
            selected_action=selected,
            known_actions=sorted(ACTIONS),
        ),
    )


# --- Registro privado (T2-12)


@never_cache
@require_http_methods(["GET", "POST"])
def catalog(request: HttpRequest, org_id: UUID) -> HttpResponse:
    user = _user(request)
    org = _organization(request, org_id)
    notice = ""
    error = ""
    status_code = 200
    cfg = django_settings.KRONMCP
    if request.method == "POST":
        action = request.POST.get("action", "")
        try:
            if action == "create_entry":
                create_catalog_entry(
                    org,
                    request.POST.get("slug", ""),
                    request.POST.get("name", ""),
                    user,
                    provenance=CatalogProvenance(request.POST.get("provenance", "manual")),
                    source_url=request.POST.get("source_url", ""),
                    description=request.POST.get("description", ""),
                )
                notice = "Entrada añadida al catálogo privado (apagada hasta activar versión)."
            elif action == "add_version":
                entry = get_object_or_404(
                    CatalogEntry.objects.in_organization(org),
                    pk=UUID(request.POST.get("entry_id", "")),
                )
                add_catalog_version(
                    entry,
                    request.POST.get("version", ""),
                    request.POST.get("url", ""),
                    user,
                    provenance_note=request.POST.get("provenance_note", ""),
                )
                notice = "Versión añadida al historial."
            elif action == "activate":
                entry = get_object_or_404(
                    CatalogEntry.objects.in_organization(org),
                    pk=UUID(request.POST.get("entry_id", "")),
                )
                activate_catalog_entry(entry, request.POST.get("version", ""), user)
                notice = "Versión activada en el catálogo privado."
            elif action == "deprecate":
                entry = get_object_or_404(
                    CatalogEntry.objects.in_organization(org),
                    pk=UUID(request.POST.get("entry_id", "")),
                )
                deprecate_catalog_entry(
                    entry,
                    request.POST.get("notice", ""),
                    user,
                    replacement_slug=request.POST.get("replacement_slug", ""),
                )
                notice = "Entrada marcada como obsoleta con aviso."
            elif action == "retire":
                entry = get_object_or_404(
                    CatalogEntry.objects.in_organization(org),
                    pk=UUID(request.POST.get("entry_id", "")),
                )
                retire_catalog_entry(entry, request.POST.get("notice", ""), user)
                notice = "Entrada retirada con aviso."
            elif action == "adopt":
                entry = get_object_or_404(
                    CatalogEntry.objects.in_organization(org),
                    pk=UUID(request.POST.get("entry_id", "")),
                )
                adopted = adopt_catalog_version(entry, request.POST.get("server_slug", ""), user)
                notice = f"Servidor «{adopted.server.slug}» creado desde el catálogo."
            elif action == "import_official":
                eff = effective_network(
                    org,
                    installation_private=cfg.private_servers,
                    installation_origins=cfg.allowed_origins,
                )
                result = import_official_catalog(
                    org,
                    cfg.registry_url,
                    user,
                    guard=Guard(private=eff.private_servers),
                    query=request.POST.get("query", ""),
                )
                notice = (
                    f"Importadas {result.imported} versiones en estado apagado "
                    f"(omitidas: {len(result.skipped)})."
                )
            elif action == "add_preset":
                preset = get_preset(request.POST.get("preset_slug", ""))
                if preset is None:
                    raise ValueError
                entry = create_catalog_entry(
                    org,
                    preset.slug,
                    preset.name,
                    user,
                    provenance=CatalogProvenance.OFFICIAL_REGISTRY,
                    source_url=preset.docs_url,
                    description=preset.notes,
                )
                add_catalog_version(
                    entry,
                    "official",
                    preset.url,
                    user,
                    provenance_note=(
                        f"MCP oficial · permisos mínimos: {', '.join(preset.minimal_scopes)}"
                    ),
                )
                notice = f"Plantilla «{preset.name}» añadida al catálogo privado en estado apagado."
        except ValueError:
            raise Http404 from None
        except NotAllowed as exc:
            error = str(exc)
            status_code = 403
        except KronError as exc:
            error = str(exc)
            status_code = 400

    items = []
    for entry in (
        CatalogEntry.objects.in_organization(org).select_related("current_version").order_by("slug")
    ):
        items.append(
            {
                "entry": entry,
                "versions": list(CatalogVersion.objects.in_organization(org).filter(entry=entry)),
                "history": list(
                    CatalogHistory.objects.in_organization(org).filter(entry=entry)[:30]
                ),
            }
        )
    return render(
        request,
        "console/catalog.html",
        _ctx(
            "Catálogo privado",
            org=org,
            section="catalog",
            notice=notice,
            error=error,
            entries=items,
            presets=list_presets(),
            registry_url=cfg.registry_url,
            can_manage=decide(user, Permission.SERVER_MANAGE, org).allowed,
        ),
        status=status_code,
    )

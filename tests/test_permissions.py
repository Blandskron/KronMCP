"""T2-02: roles y permisos finos en una sola decisión, por servidor y herramienta."""

from __future__ import annotations

from uuid import uuid4

import pytest
from django.db import IntegrityError, transaction
from samples import definition
from test_registry import PASSWORD, READ, URL, Remote, tools

from access.api_keys import create_key, revoke_key
from access.models import Membership, ScopedPermission, User
from access.permissions import (
    assign_role,
    authorize,
    decide,
    remove_permission,
    remove_role,
    set_permission,
)
from access.policy import (
    ROLE_PERMISSIONS,
    InvalidPermissionScope,
    InvalidRole,
    Permission,
    Role,
    RuleEffect,
)
from access.services import NewUser, NotAllowed, create_account, create_admin, set_active
from audit.models import Event
from audit.services import SERVER, Actor
from registry.models import McpServer
from registry.publishing import grant_tool, publish_tool, unpublish_tool, withdraw_tool
from registry.services import (
    accept_tool,
    check_server,
    create_server,
    remove_server,
    replace_credential,
)
from tenancy.models import Organization, Project
from tenancy.services import create_organization, create_project
from tools.model import Effect

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin() -> User:
    return create_admin(NewUser("admin@example.com", PASSWORD))


@pytest.fixture
def org() -> Organization:
    return create_organization("Alfa", SERVER)


@pytest.fixture
def other_org() -> Organization:
    return create_organization("Beta", SERVER)


@pytest.fixture
def project(org: Organization) -> Project:
    return create_project(org, "Principal", SERVER)


def _make_server(org: Organization, slug: str, admin: User, *tool_names: str) -> McpServer:
    srv = create_server(org, slug, URL, None, admin)
    check_server(srv, admin, Remote(*(definition(name) for name in tool_names)))
    return srv


# --- Deniega por defecto y precedencia de la única decisión


def test_denies_everything_by_default(admin: User, org: Organization, project: Project) -> None:
    person = create_account(NewUser("eva@example.com", PASSWORD), org, admin)
    srv = _make_server(org, "srv", admin, "echo")
    echo = tools(srv)["echo"]
    key, _ = create_key(project, "cli", 1, admin)

    for perm in Permission:
        decision = decide(person, perm, org)
        assert not decision.allowed
        assert decision.reason == "default_deny"

    for action in (
        lambda: create_key(project, "otra", 1, person),
        lambda: revoke_key(key, person),
        lambda: create_server(org, "nuevo", URL, None, person),
        lambda: replace_credential(srv, None, person),
        lambda: check_server(srv, person, Remote(definition("echo"))),
        lambda: accept_tool(echo, echo.fingerprint, READ, person),
        lambda: publish_tool(echo, person),
        lambda: grant_tool(echo, key, person),
        lambda: assign_role(person, org, Role.VIEWER, person),
    ):
        with pytest.raises(NotAllowed):
            action()


def test_invalid_targets_and_inactive_users_are_denied(admin: User, org: Organization) -> None:
    # Usuario inactivo no entra ni aunque sea administrador o tenga rol/regla allow.
    owner = create_account(NewUser("owner@example.com", PASSWORD), org, admin, role=Role.OWNER)
    set_permission(owner, org, Permission.SERVER_MANAGE, effect=RuleEffect.ALLOW, by=admin)
    set_active(owner, False, admin)
    owner.refresh_from_db()
    assert not decide(owner, Permission.ORG_VIEW, org).allowed
    assert not decide(owner, Permission.SERVER_MANAGE, org).allowed

    admin.is_active = False
    assert not decide(admin, Permission.ORG_VIEW, org).allowed

    # Organización sin guardar o tool_id sin server_id: fail-closed.
    admin.is_active = True
    unsaved = Organization(name="NoGuardada")
    assert not decide(admin, Permission.ORG_VIEW, unsaved).allowed
    assert not decide(admin, Permission.TOOL_ACCEPT, org, tool_id=uuid4()).allowed
    # Actor arbitrario distinto de SERVER y User: denegado.
    assert not decide(Actor.user(uuid4()), Permission.ORG_VIEW, org).allowed
    assert decide(SERVER, Permission.TOOL_GRANT, org).allowed


# --- Matriz de roles y aislamiento entre organizaciones


@pytest.mark.parametrize("role", list(Role))
def test_each_role_grants_exact_documented_permissions(
    admin: User, org: Organization, other_org: Organization, role: Role
) -> None:
    person = create_account(NewUser(f"{role.value}@example.com", PASSWORD), org, admin, role=role)
    expected = ROLE_PERMISSIONS[role]

    for perm in Permission:
        decision = decide(person, perm, org)
        assert decision.allowed is (perm in expected), f"{role} -> {perm}"
        if perm in expected:
            assert decision.reason == f"role:{role.value}"
        else:
            assert decision.reason == "default_deny"
        # Nunca cruza a otra organización.
        assert not decide(person, perm, other_org).allowed


def test_reviewer_can_check_and_accept_but_not_publish_grant_or_manage_keys(
    admin: User, org: Organization, project: Project
) -> None:
    reviewer = create_account(NewUser("rev@example.com", PASSWORD), org, admin, role=Role.REVIEWER)
    srv = _make_server(org, "srv", admin, "echo")
    key, _ = create_key(project, "cli", 1, admin)

    check_server(srv, reviewer, Remote(definition("echo")))
    echo = tools(srv)["echo"]
    accept_tool(echo, echo.fingerprint, READ, reviewer)

    for forbidden in (
        lambda: create_server(org, "otro", URL, None, reviewer),
        lambda: replace_credential(srv, None, reviewer),
        lambda: remove_server(srv, reviewer),
        lambda: publish_tool(echo, reviewer),
        lambda: grant_tool(echo, key, reviewer),
        lambda: create_key(project, "nueva", 1, reviewer),
        lambda: assign_role(reviewer, org, Role.OWNER, reviewer),
    ):
        with pytest.raises(NotAllowed):
            forbidden()


def test_multi_organization_roles_remain_strictly_isolated(
    admin: User, org: Organization, other_org: Organization
) -> None:
    person = create_account(NewUser("multi@example.com", PASSWORD), org, admin, role=Role.OWNER)
    assign_role(person, other_org, Role.VIEWER, admin)

    assert decide(person, Permission.SERVER_MANAGE, org).allowed
    assert decide(person, Permission.MEMBER_MANAGE, org).allowed
    assert decide(person, Permission.SERVER_VIEW, other_org).allowed
    assert not decide(person, Permission.SERVER_MANAGE, other_org).allowed
    assert not decide(person, Permission.MEMBER_MANAGE, other_org).allowed

    # Un OWNER de org gestiona roles en org, pero nunca en other_org ni cuentas de plataforma.
    teammate = create_account(NewUser("team@example.com", PASSWORD), org, admin)
    assign_role(teammate, org, Role.REVIEWER, person)
    assert decide(teammate, Permission.TOOL_ACCEPT, org).allowed

    with pytest.raises(NotAllowed):
        assign_role(teammate, other_org, Role.VIEWER, person)
    with pytest.raises(NotAllowed):
        create_account(NewUser("extra@example.com", PASSWORD), org, person)

    remove_role(teammate, org, person)
    assert not decide(teammate, Permission.TOOL_ACCEPT, org).allowed


# --- Permisos finos por servidor y por herramienta


def test_server_scoped_permissions_restrict_to_a_single_server(
    admin: User, org: Organization
) -> None:
    person = create_account(NewUser("srv-op@example.com", PASSWORD), org, admin)
    srv_a = _make_server(org, "srv-a", admin, "leer")
    srv_b = _make_server(org, "srv-b", admin, "leer")

    set_permission(person, org, Permission.SERVER_CHECK, server_id=srv_a.pk, by=admin)
    set_permission(person, org, Permission.TOOL_ACCEPT, server_id=srv_a.pk, by=admin)

    # Puede operar srv_a, pero NO srv_b ni crear servidores nuevos ni publicar.
    check_server(srv_a, person, Remote(definition("leer")))
    tool_a = tools(srv_a)["leer"]
    accept_tool(tool_a, tool_a.fingerprint, READ, person)

    tool_b = tools(srv_b)["leer"]
    with pytest.raises(NotAllowed):
        check_server(srv_b, person, Remote(definition("leer")))
    with pytest.raises(NotAllowed):
        accept_tool(tool_b, tool_b.fingerprint, READ, person)
    with pytest.raises(NotAllowed):
        create_server(org, "srv-c", URL, None, person)
    with pytest.raises(NotAllowed):
        publish_tool(tool_a, person)


def test_tool_scoped_permissions_restrict_to_a_single_tool(
    admin: User, org: Organization, project: Project
) -> None:
    person = create_account(NewUser("tool-op@example.com", PASSWORD), org, admin)
    srv = _make_server(org, "srv", admin, "buscar", "borrar")
    buscar = tools(srv)["buscar"]
    borrar = tools(srv)["borrar"]
    accept_tool(buscar, buscar.fingerprint, READ, admin)
    accept_tool(borrar, borrar.fingerprint, {Effect.DELETE}, admin)
    key, _ = create_key(project, "cli", 1, admin)

    set_permission(
        person, org, Permission.TOOL_PUBLISH, server_id=srv.pk, tool_id=buscar.pk, by=admin
    )
    set_permission(
        person, org, Permission.TOOL_GRANT, server_id=srv.pk, tool_id=buscar.pk, by=admin
    )

    assert publish_tool(buscar, person) == "srv__buscar"
    grant_tool(buscar, key, person)
    withdraw_tool(buscar, key, person)
    unpublish_tool(buscar, person)

    # Ni borrar del mismo servidor ni aceptar buscar.
    with pytest.raises(NotAllowed):
        publish_tool(borrar, person)
    with pytest.raises(NotAllowed):
        accept_tool(buscar, buscar.fingerprint, READ, person)

    # Retirar el permiso fino surte efecto de inmediato.
    remove_permission(
        person, org, Permission.TOOL_PUBLISH, server_id=srv.pk, tool_id=buscar.pk, by=admin
    )
    with pytest.raises(NotAllowed):
        publish_tool(buscar, person)


def test_explicit_deny_overrides_roles_and_broader_allows(
    admin: User, org: Organization, project: Project
) -> None:
    operator = create_account(NewUser("op@example.com", PASSWORD), org, admin, role=Role.OPERATOR)
    srv = _make_server(org, "srv", admin, "buscar", "pagar")
    buscar = tools(srv)["buscar"]
    pagar = tools(srv)["pagar"]
    accept_tool(buscar, buscar.fingerprint, READ, operator)
    accept_tool(pagar, pagar.fingerprint, {Effect.FINANCIAL}, operator)
    publish_tool(buscar, operator)
    publish_tool(pagar, operator)
    key, _ = create_key(project, "cli", 1, operator)

    # Denegar explícitamente grant sobre pagar (a nivel herramienta) bloquea incluso al OPERATOR.
    set_permission(
        operator,
        org,
        Permission.TOOL_GRANT,
        effect=RuleEffect.DENY,
        server_id=srv.pk,
        tool_id=pagar.pk,
        by=admin,
    )
    grant_tool(buscar, key, operator)
    with pytest.raises(NotAllowed):
        grant_tool(pagar, key, operator)
    assert (
        decide(operator, Permission.TOOL_GRANT, org, server_id=srv.pk, tool_id=pagar.pk).reason
        == "explicit_deny"
    )

    # Un allow por servidor + deny por herramienta concreta sigue denegando esa herramienta.
    specialist = create_account(NewUser("esp@example.com", PASSWORD), org, admin)
    set_permission(specialist, org, Permission.TOOL_ACCEPT, server_id=srv.pk, by=admin)
    set_permission(
        specialist,
        org,
        Permission.TOOL_ACCEPT,
        effect=RuleEffect.DENY,
        server_id=srv.pk,
        tool_id=pagar.pk,
        by=admin,
    )
    assert decide(
        specialist, Permission.TOOL_ACCEPT, org, server_id=srv.pk, tool_id=buscar.pk
    ).allowed
    assert not decide(
        specialist, Permission.TOOL_ACCEPT, org, server_id=srv.pk, tool_id=pagar.pk
    ).allowed

    # Cambiar el efecto de DENY a ALLOW en la misma regla vuelve a permitir.
    set_permission(
        operator,
        org,
        Permission.TOOL_GRANT,
        effect=RuleEffect.ALLOW,
        server_id=srv.pk,
        tool_id=pagar.pk,
        by=admin,
    )
    grant_tool(pagar, key, operator)


# --- Validaciones de alcance, limpieza y auditoría


def test_invalid_roles_and_scopes_are_rejected(admin: User, org: Organization) -> None:
    person = create_account(NewUser("val@example.com", PASSWORD), org, admin)
    srv_id, tool_id = uuid4(), uuid4()

    with pytest.raises(InvalidRole):
        assign_role(person, org, "superadmin", admin)
    with pytest.raises(InvalidRole):
        create_account(NewUser("otro@example.com", PASSWORD), org, admin, role="superadmin")
    with pytest.raises(InvalidPermissionScope):
        set_permission(person, org, "permiso.inventado", by=admin)
    with pytest.raises(InvalidPermissionScope):
        set_permission(person, org, Permission.TOOL_ACCEPT, effect="maybe", by=admin)
    # tool_id sin server_id
    with pytest.raises(InvalidPermissionScope):
        set_permission(person, org, Permission.TOOL_ACCEPT, tool_id=tool_id, by=admin)
    # Permiso de organización no acepta server_id
    with pytest.raises(InvalidPermissionScope):
        set_permission(person, org, Permission.API_KEY_MANAGE, server_id=srv_id, by=admin)
    # Permiso de servidor no acepta tool_id
    with pytest.raises(InvalidPermissionScope):
        set_permission(
            person, org, Permission.SERVER_CHECK, server_id=srv_id, tool_id=tool_id, by=admin
        )

    # Restricciones a nivel de base de datos.
    with pytest.raises(IntegrityError), transaction.atomic():
        Membership.objects.create(organization=org, user=person, role="inventado")
    with pytest.raises(IntegrityError), transaction.atomic():
        ScopedPermission.objects.create(
            organization=org,
            user=person,
            permission=Permission.TOOL_ACCEPT.value,
            effect=RuleEffect.ALLOW.value,
            server_id=None,
            tool_id=tool_id,
            scope_key=f"tool:none:{tool_id}",
        )


def test_removing_server_clears_its_scoped_permissions_and_audits(
    admin: User, org: Organization
) -> None:
    person = create_account(NewUser("clean@example.com", PASSWORD), org, admin)
    srv = _make_server(org, "srv", admin, "echo")
    echo = tools(srv)["echo"]
    set_permission(person, org, Permission.SERVER_CHECK, server_id=srv.pk, by=admin)
    set_permission(person, org, Permission.TOOL_ACCEPT, server_id=srv.pk, tool_id=echo.pk, by=admin)

    remove_server(srv, admin)

    assert not ScopedPermission.objects.in_organization(org).filter(server_id=srv.pk).exists()
    cleared = Event.objects.get(action="server.permissions_cleared", target_id=str(srv.pk))
    assert (cleared.organization_id, cleared.details) == (org.id, {"removed": 2})


def test_role_and_permission_changes_are_idempotent_and_audited(
    admin: User, org: Organization
) -> None:
    person = create_account(NewUser("aud@example.com", PASSWORD), org, admin)
    srv_id = uuid4()

    assign_role(person, org, Role.VIEWER, admin)
    assign_role(person, org, Role.VIEWER, admin)  # repetido: sin evento extra
    assign_role(person, org, Role.REVIEWER, admin)
    remove_role(person, org, admin)
    remove_role(person, org, admin)  # ya no existe: sin evento extra

    set_permission(person, org, Permission.SERVER_CHECK, server_id=srv_id, by=admin)
    set_permission(person, org, Permission.SERVER_CHECK, server_id=srv_id, by=admin)
    set_permission(
        person, org, Permission.SERVER_CHECK, effect=RuleEffect.DENY, server_id=srv_id, by=admin
    )
    remove_permission(person, org, Permission.SERVER_CHECK, server_id=srv_id, by=admin)
    remove_permission(person, org, Permission.SERVER_CHECK, server_id=srv_id, by=admin)

    events = list(
        Event.objects.filter(target_id=str(person.pk))
        .exclude(action="account.created")
        .order_by("id")
    )
    assert [(e.action, e.details) for e in events] == [
        ("role.assigned", {"role": "viewer"}),
        ("role.assigned", {"role": "reviewer"}),
        ("role.removed", {"role": "reviewer"}),
        (
            "permission.set",
            {"permission": "server.check", "effect": "allow", "server": str(srv_id)},
        ),
        ("permission.set", {"permission": "server.check", "effect": "deny", "server": str(srv_id)}),
        (
            "permission.removed",
            {"permission": "server.check", "effect": "deny", "server": str(srv_id)},
        ),
    ]
    assert "@" not in str([e.details for e in events])


def test_authorize_returns_correct_actor(admin: User, org: Organization) -> None:
    assert authorize(SERVER, Permission.ORG_VIEW, org) == SERVER
    assert authorize(admin, Permission.ORG_VIEW, org) == Actor.user(admin.id)

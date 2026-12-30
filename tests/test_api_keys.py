"""T1-06: claves de API, y el gateway de verdad con ellas (SECURITY.md, A-02, A-12 y A-18)."""

import re
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import anyio
import httpx2
import pytest
from django.db import OperationalError
from django.utils import timezone
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve

from access import api_keys
from access.api_keys import InvalidDuration, create_key, identify, revoke_key
from access.models import ApiKey, User
from access.policy import Role
from access.services import NewUser, NotAllowed, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config import asgi
from core.secret import Secret
from tenancy.models import Project
from tenancy.services import InvalidName, create_organization, create_project

PASSWORD = Secret("caballo-grapa-bateria")
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


@pytest.fixture
def admin(request: pytest.FixtureRequest) -> User:
    transactional = "gateway" in request.fixturenames
    request.getfixturevalue("transactional_db" if transactional else "db")
    return create_admin(NewUser("ana@example.com", PASSWORD))


@pytest.fixture
def project(admin: User) -> Project:
    return create_project(create_organization("Una", SERVER), "Web", SERVER)


# --- La clave


def test_it_is_shown_once_and_only_its_digest_is_kept(admin: User, project: Project) -> None:
    key, value = create_key(project, " Portátil ", 30, admin)
    clear = value.reveal()

    assert re.fullmatch(r"kronmcp_[\w-]{43}", clear)
    assert create_key(project, "Otra", 30, admin)[1].reveal() != clear
    assert (key.name, key.project, key.organization) == ("Portátil", project, project.organization)
    stored = str([*ApiKey.objects.across_organizations().values(), *Event.objects.values()])
    assert key.hint in stored
    # De los 43 caracteres aleatorios se guardan cuatro, para reconocerla.
    assert clear[: len(api_keys.PREFIX) + 5] not in stored
    assert clear not in repr((key, value))
    assert identify(clear) == key.pk


def test_it_expires(admin: User, project: Project) -> None:
    key, value = create_key(project, "a", 1, admin)
    left = key.expires_at - timezone.now()
    assert timedelta(hours=23) < left <= timedelta(days=1)

    ApiKey.objects.across_organizations().update(expires_at=timezone.now())
    assert identify(value.reveal()) is None


@pytest.mark.parametrize("days", [0, -1, 366])
def test_no_key_is_forever(admin: User, project: Project, days: int) -> None:
    with pytest.raises(InvalidDuration):
        create_key(project, "a", days, admin)


def test_a_misleading_name_is_rejected(admin: User, project: Project) -> None:
    with pytest.raises(InvalidName):
        create_key(project, "a\u202eb", 1, admin)
    assert not ApiKey.objects.across_organizations().exists()


def test_revoking_is_final_and_recorded_once(admin: User, project: Project) -> None:
    key, value = create_key(project, "a", 7, admin)
    _, other = create_key(project, "b", 7, admin)
    revoke_key(key, admin)
    revoke_key(key, admin)

    assert identify(value.reveal()) is None
    assert identify(other.reveal()) is not None
    events = Event.objects.filter(target_id=str(key.pk)).order_by("id")
    assert [(e.action, e.actor_id, e.organization_id, e.details) for e in events] == [
        ("api_key.created", admin.pk, project.organization_id, {"days": 7}),
        ("api_key.revoked", admin.pk, project.organization_id, {}),
    ]


@pytest.mark.parametrize("change", ["", "x", "kronmcp_", "corta", "larga", "otra", "mayúsculas"])
def test_only_the_exact_key_is_valid(admin: User, project: Project, change: str) -> None:
    good = create_key(project, "a", 1, admin)[1].reveal()
    values = {
        "corta": good[:-1],
        "larga": good + "a",
        "otra": good[:-1] + ("A" if good[-1] != "A" else "E"),
        "mayúsculas": good.upper(),
    }

    assert identify(values.get(change, change)) is None


def test_the_digest_does_not_open_anything(admin: User, project: Project) -> None:
    """Quien robe la base no puede usar lo que hay en ella."""
    key, _ = create_key(project, "a", 1, admin)

    assert identify(key.digest) is None
    assert identify((api_keys.PREFIX + key.digest)[: api_keys._LENGTH]) is None


# --- Quién puede


def test_each_one_manages_only_the_keys_of_their_organization(
    admin: User, project: Project
) -> None:
    other = create_organization("Otra", SERVER)
    mine = create_account(
        NewUser("eva@example.com", PASSWORD), project.organization, admin, role=Role.OPERATOR
    )
    unassigned = create_account(NewUser("noa@example.com", PASSWORD), project.organization, admin)
    stranger = create_account(NewUser("leo@example.com", PASSWORD), other, admin, role=Role.OWNER)
    key, value = create_key(project, "a", 1, mine)

    for forbidden in (unassigned, stranger):
        with pytest.raises(NotAllowed):
            create_key(project, "b", 1, forbidden)
        with pytest.raises(NotAllowed):
            revoke_key(key, forbidden)
    mine.is_active = False
    with pytest.raises(NotAllowed):
        revoke_key(key, mine)
    assert identify(value.reveal()) == key.pk
    assert not ApiKey.objects.in_organization(other).exists()


# --- El gateway


@pytest.fixture
def gateway(settings: DjangoSettings, transactional_db: None) -> Iterator[str]:
    with serve(asgi.create(settings.KRONMCP)) as host:
        yield f"http://{host}/mcp"


def knock(url: str, key: str) -> httpx2.Response:
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json, text/event-stream"}
    return httpx2.post(url, json=LIST, headers=headers, timeout=30)


def test_a_key_enters_until_it_is_revoked(gateway: str, admin: User, project: Project) -> None:
    key, value = create_key(project, "a", 1, admin)

    async def tools() -> Any:
        headers = {"Authorization": f"Bearer {value.reveal()}"}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=30) as http,
            Client(streamable_http_client(gateway, http_client=http)) as client,
        ):
            return (await client.list_tools()).tools

    # Entra, pero no se le ha concedido nada.
    assert anyio.run(tools) == []
    assert knock(gateway, value.reveal()).status_code != 401

    revoke_key(key, admin)
    refused = knock(gateway, value.reveal())
    assert refused.status_code == 401
    # Lo mismo que una que nunca existió.
    unknown = knock(gateway, api_keys.PREFIX + "a" * 43)
    assert (unknown.status_code, unknown.content) == (401, refused.content)
    assert value.reveal() not in refused.text


def test_an_expired_key_does_not_enter(gateway: str, admin: User, project: Project) -> None:
    _, value = create_key(project, "a", 1, admin)
    ApiKey.objects.across_organizations().update(expires_at=timezone.now())

    assert knock(gateway, value.reveal()).status_code == 401


def test_without_a_database_nobody_enters_and_the_key_is_not_blamed(
    gateway: str,
    admin: User,
    project: Project,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, value = create_key(project, "a", 1, admin)

    def down(key: str) -> None:
        raise OperationalError("usuario=ana servidor=10.0.0.5")

    monkeypatch.setattr(asgi, "identify", down)
    answer = knock(gateway, value.reveal())

    assert answer.status_code == 503
    assert "10.0.0.5" not in answer.text + caplog.text

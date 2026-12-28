"""T1-05: nace un administrador y solo uno, con un código que solo ve quien controla el servidor."""

import os
import re
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import Client
from django.utils import timezone
from pytest_django import Settings as DjangoSettings
from simultaneous import simultaneous

from access.models import AttemptCounter, User
from access.services import NewUser
from audit.models import Event
from config import cli
from core.master_key import MasterKeyMissing
from core.secret import Secret
from core.settings import load
from installation import setup
from installation.models import Installation
from installation.setup import (
    AlreadyInstalled,
    InvalidCode,
    install_from_terminal,
    install_with_code,
    is_installed,
    issue_code,
)

PASSWORD = "caballo-grapa-bateria"
ADMIN = NewUser("ana@example.com", Secret(PASSWORD), "Ana")
FORM = {"name": "Ana", "email": "ana@example.com", "password": PASSWORD}


@pytest.fixture(autouse=True)
def pending(request: pytest.FixtureRequest) -> None:
    """Una instancia ya migrada y sin administrador."""
    marker = request.node.get_closest_marker("django_db")
    transactional = marker is not None and marker.kwargs.get("transaction")
    request.getfixturevalue("transactional_db" if transactional else "db")
    Installation.objects.create(key_id="a")


def wrong(code: str) -> None:
    with pytest.raises(InvalidCode):
        install_with_code(code, ADMIN)


# --- Código


def test_the_code_creates_the_admin_once() -> None:
    code = issue_code()

    admin = install_with_code(code, ADMIN)

    assert (admin.is_admin, admin.is_active, admin.organization) == (True, True, None)
    assert is_installed()
    wrong(code)  # y no dice que ese correo ya existe
    with pytest.raises(AlreadyInstalled):
        issue_code()
    with pytest.raises(AlreadyInstalled):
        install_from_terminal(ADMIN)
    assert User.objects.count() == 1
    events = Event.objects.order_by("id")
    assert [(e.action, e.actor_type) for e in events] == [
        ("installation.code_issued", "server"),
        ("account.created", "server"),
    ]
    assert events[1].details == {"admin": True}


def test_a_code_is_long_and_is_not_stored() -> None:
    code = issue_code()
    stored = str([*Installation.objects.values(), *Event.objects.values()])

    assert re.fullmatch(r"([0-9A-HJKMNP-TV-Z]{4}-){6}[0-9A-HJKMNP-TV-Z]{4}", code)
    assert code != issue_code()
    assert code not in stored
    assert code.replace("-", "") not in stored


def test_the_code_admits_how_people_write(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup, "CODE_ALPHABET", "01")
    written = issue_code().lower().replace("0", "o").replace("1", "l").replace("-", " ")

    install_with_code(f" {written} ", ADMIN)


def test_an_expired_or_replaced_code_is_wrong() -> None:
    first, second = issue_code(), issue_code()
    wrong(first)

    Installation.objects.update(code_expires_at=timezone.now())
    wrong(second)
    assert not is_installed()


@pytest.mark.parametrize("code", ["", "-", "0" * 28])
def test_without_an_issued_code_nothing_opens(code: str) -> None:
    wrong(code)
    assert not User.objects.exists()


def test_a_stranger_guessing_does_not_prevent_installing() -> None:
    code = issue_code()
    for _ in range(100):
        wrong("0000")

    assert not AttemptCounter.objects.exists()
    install_with_code(code, ADMIN)


def test_a_failure_halfway_leaves_everything_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    code = issue_code()
    with pytest.raises(ValidationError):
        install_with_code(code, NewUser("ana@example.com", Secret("corta")))

    def broken(_: NewUser) -> User:
        raise RuntimeError

    with monkeypatch.context() as patch:
        patch.setattr(setup, "create_admin", broken)
        with pytest.raises(RuntimeError):
            install_with_code(code, ADMIN)

    assert not is_installed()
    install_with_code(code, ADMIN)


def test_without_the_master_key_there_is_no_admin(tmp_path: Path, settings: DjangoSettings) -> None:
    settings.KRONMCP = load({"KRONMCP_DATA_DIR": str(tmp_path)})

    with pytest.raises(MasterKeyMissing):
        install_from_terminal(ADMIN)
    assert not is_installed()


def through_browser() -> Callable[[int], User]:
    code = issue_code()
    return lambda n: install_with_code(code, NewUser(f"p{n}@example.com", Secret(PASSWORD)))


def through_terminal() -> Callable[[int], User]:
    return lambda n: install_from_terminal(NewUser(f"p{n}@example.com", Secret(PASSWORD)))


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("way", [through_browser, through_terminal])
def test_twenty_at_once_create_one(way: Callable[[], Callable[[int], User]]) -> None:
    results = simultaneous(20, way())

    admins = [result for result in results if isinstance(result, User)]
    assert list(User.objects.all()) == admins
    assert len(admins) == 1
    losers = {type(result) for result in results if not isinstance(result, User)}
    assert losers <= {AlreadyInstalled, InvalidCode}


def test_the_database_itself_enforces_the_rules() -> None:
    with pytest.raises(IntegrityError), transaction.atomic():
        Installation.objects.update(installed_at=timezone.now(), code_hash="a")


# --- Página


@pytest.fixture
def browser() -> Client:
    return Client(HTTP_HOST="localhost")


def test_the_page_creates_the_admin_and_disappears(browser: Client) -> None:
    assert "kronmcp admin code" in browser.get("/setup/").content.decode()

    done = browser.post("/setup/", {**FORM, "code": issue_code()})
    assert (done.status_code, done.headers["Location"]) == (302, "/login/")
    assert browser.get("/setup/").status_code == 404
    assert browser.post("/setup/", FORM).status_code == 404
    entered = browser.post("/login/", {"email": FORM["email"], "password": PASSWORD})
    assert entered.headers["Location"] == "/"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"code": "0000"}, "no es válido o ha caducado"),
        ({"password": "corta"}, "demasiado corta"),
        ({"email": "sin-arroba"}, "correo electrónico"),
        ({"name": "a" * 101}, "100"),
        ({"code": ""}, "obligatorio"),
    ],
)
def test_the_page_says_what_is_wrong(browser: Client, change: dict[str, str], message: str) -> None:
    page = browser.post("/setup/", {**FORM, "code": issue_code(), **change})
    text = page.content.decode()

    assert (page.status_code, message in text) == (400, True), text
    assert PASSWORD not in text
    assert not is_installed()


# --- Terminal


@pytest.fixture
def secret(tmp_path: Path) -> Path:
    file = tmp_path / "clave"
    file.write_text(f"{PASSWORD}\n", encoding="utf-8")
    return file


@pytest.fixture
def order(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Callable[..., tuple[int, str, str]]:
    monkeypatch.setattr(cli, "_ready", lambda: None)
    monkeypatch.setattr(os, "umask", lambda _: 0)
    monkeypatch.setenv("DJANGO_SETTINGS_MODULE", "kronmcp_test_settings")

    def run(*arguments: object) -> tuple[int, str, str]:
        code = cli.main(["admin", *map(str, arguments)])
        return code, *capsys.readouterr()

    return run


def test_recovering_without_email_needs_only_one_admin(
    order: Callable[..., tuple[int, str, str]], secret: Path
) -> None:
    recover = ("recover", "--password-file", secret)
    assert "aún no hay administrador" in order(*recover)[2]
    install_from_terminal(ADMIN)
    assert order(*recover)[:2] == (
        0,
        "Contraseña cambiada y sesiones cerradas: ana@example.com\n",
    )

    User.objects.create_user("eva@example.com", Secret(PASSWORD), is_admin=True)
    code, _, error = order(*recover)
    assert (code, "ana@example.com, eva@example.com" in error) == (1, True)
    assert order(*recover, "--email", "eva@example.com")[0] == 0
    assert order(*recover, "--email", "nadie@example.com")[0] == 1


def test_a_password_is_asked_twice_and_never_an_argument(
    order: Callable[..., tuple[int, str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    create = ("create", "--email", "ana@example.com")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert "--password-file" in order(*create)[2]

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    typed = iter([PASSWORD, "otra", PASSWORD, PASSWORD])
    monkeypatch.setattr("getpass.getpass", lambda _: next(typed))
    assert "no coinciden" in order(*create)[2]
    assert order(*create)[0] == 0
    assert "ya tiene quien la administre" in order(*create)[2]
    assert order("code")[0] == 1
    with pytest.raises(SystemExit):
        order(*create, "--password", PASSWORD)


@pytest.mark.parametrize("content", [b"corta", b"\xff\xfe"])
def test_a_wrong_password_file_says_why(
    order: Callable[..., tuple[int, str, str]], tmp_path: Path, content: bytes
) -> None:
    file = tmp_path / "x"
    file.write_bytes(content)

    code, _, error = order("create", "--email", "a@example.com", "--password-file", file)

    assert (code, error.startswith("kronmcp: "), "Traceback" in error) == (1, True, False)

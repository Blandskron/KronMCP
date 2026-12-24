"""T1-05: cuentas locales, sesión y bloqueo progresivo (docs/seguridad.md, A-18)."""

import re
from datetime import datetime, timedelta

import pytest
from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import Client, override_settings
from django.utils import timezone
from simultaneous import simultaneous

from access import limits
from access.limits import Limit, TooManyAttempts, forgive, reset, spend
from access.models import AttemptCounter, User
from access.services import (
    ACCOUNT,
    ADDRESS,
    EmailTaken,
    NewUser,
    NotAllowed,
    NotAnAdmin,
    create_account,
    create_admin,
    recover_admin,
    set_active,
)
from audit.models import Event
from audit.services import SERVER
from config.settings import PASSWORD_HASHERS
from core.secret import Secret
from tenancy.models import Organization
from tenancy.services import create_organization

EMAIL = "ana@example.com"
PASSWORD = "caballo-grapa-bateria"
NEW = "otra-frase-bien-larga"
MINUTE = timedelta(minutes=1)
SMALL = Limit("prueba", 3, MINUTE, 15 * MINUTE, timedelta(days=1))
pytestmark = pytest.mark.django_db


def new(email: str = EMAIL, password: str = PASSWORD) -> NewUser:
    return NewUser(email, Secret(password), "Ana")


@pytest.fixture
def admin() -> User:
    return create_admin(new())


@pytest.fixture
def organization() -> Organization:
    return create_organization("Una", SERVER)


def client(address: str = "10.0.0.1") -> Client:
    return Client(REMOTE_ADDR=address, HTTP_HOST="localhost")


def enter(browser: Client, email: str = EMAIL, password: str = PASSWORD) -> int:
    """302 si entra; 400 si no; 429 si hay que esperar."""
    return browser.post("/login/", {"email": email, "password": password}).status_code


def inside(browser: Client) -> bool:
    return browser.get("/").status_code == 200


# --- Sesión


def test_a_session_from_start_to_end(admin: User) -> None:
    browser = client()
    assert browser.get("/").headers["Location"] == "/login/?next=/"

    assert enter(browser, " ANA@example.com ") == 302
    page = browser.get("/")
    assert EMAIL in page.content.decode()
    assert "no-store" in page.headers["Cache-Control"]

    key = browser.session.session_key
    assert browser.get("/logout/").status_code == 405
    assert browser.post("/logout/").headers["Location"] == "/login/"
    assert not inside(browser)
    assert not Session.objects.filter(pk=key).exists()
    event = Event.objects.get(action="session.started")
    assert (event.actor_type, event.actor_id) == ("user", admin.pk)


def test_a_session_identifier_planted_before_is_useless(admin: User) -> None:
    browser = client()
    session = browser.session
    session["algo"] = 1
    session.save()
    planted = session.session_key
    browser.cookies[settings.SESSION_COOKIE_NAME] = str(planted)

    assert enter(browser) == 302

    assert browser.session.session_key != planted
    assert not Session.objects.filter(pk=planted).exists()


def test_every_failure_looks_the_same(admin: User) -> None:
    def answer(email: str, password: str) -> str:
        page = client().post("/login/", {"email": email, "password": password})
        assert page.status_code == 400
        # Lo único que cambia es lo que se escribió y la marca del formulario.
        return re.sub(r'value="[^"]*"', "", page.content.decode())

    wrong = answer(EMAIL, "equivocada-del-todo")
    assert "no son correctos" in wrong
    assert answer("nadie@example.com", PASSWORD) == wrong
    User.objects.update(is_active=False)
    assert answer(EMAIL, PASSWORD) == wrong


def test_a_session_ends_even_if_it_is_used(admin: User) -> None:
    browser = client()
    enter(browser)
    until = Session.objects.get().expire_date

    assert timedelta(hours=11) < until - timezone.now() <= timedelta(hours=12)
    assert inside(browser)
    assert Session.objects.get().expire_date == until
    Session.objects.update(expire_date=timezone.now())
    assert not inside(browser)
    enter(client())
    assert Session.objects.count() == 1  # la caducada se borra al entrar otra vez


def test_a_rotated_key_keeps_sessions_until_it_is_retired(admin: User) -> None:
    browser = client()
    enter(browser)

    with override_settings(SECRET_KEY="nueva", SECRET_KEY_FALLBACKS=[settings.SECRET_KEY]):
        assert inside(browser)
    browser = client()
    enter(browser)
    with override_settings(SECRET_KEY="nueva", SECRET_KEY_FALLBACKS=[]):
        assert not inside(browser)


def test_a_form_from_another_site_is_rejected(admin: User) -> None:
    browser = Client(enforce_csrf_checks=True, HTTP_HOST="localhost")

    assert enter(browser) == 403


def test_the_session_cookie_is_not_for_scripts(admin: User) -> None:
    browser = client()
    enter(browser)
    cookie = browser.cookies["kronmcp_session"]

    assert cookie["httponly"] is True
    assert cookie["samesite"] == "Lax"


# --- Bloqueo progresivo


class Clock:
    def __init__(self) -> None:
        self.time = timezone.now()

    def now(self) -> datetime:
        return self.time


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    mine = Clock()
    monkeypatch.setattr(limits, "timezone", mine)
    return mine


def waits(clock: Clock, limit: Limit, times: int) -> list[int]:
    """Minutos de espera tras cada intento, haciéndolo en cuanto se puede."""
    found = []
    for _ in range(times):
        spend(limit, "a")
        try:
            spend(limit, "a")
        except TooManyAttempts as error:
            found.append(error.retry_after // 60)
            clock.time += timedelta(seconds=error.retry_after)
        else:
            raise AssertionError("no hubo espera")
    return found


def test_each_failure_doubles_the_wait(clock: Clock) -> None:
    for _ in range(SMALL.free - 1):
        spend(SMALL, "a")

    assert waits(clock, SMALL, 7) == [1, 2, 4, 8, 15, 15, 15]
    spend(SMALL, "b")  # a otro no le afecta


def test_waiting_does_not_forgive_but_a_day_does(clock: Clock) -> None:
    for _ in range(SMALL.free):
        spend(SMALL, "a")
    clock.time += 2 * MINUTE
    assert waits(clock, SMALL, 1) == [2]

    clock.time += SMALL.memory
    for _ in range(SMALL.free):
        spend(SMALL, "a")
    with pytest.raises(TooManyAttempts):
        spend(SMALL, "a")
    reset(SMALL, "a")
    spend(SMALL, "a")


def test_insisting_while_blocked_does_not_lengthen_it(clock: Clock) -> None:
    for _ in range(SMALL.free):
        spend(SMALL, "a")
    for _ in range(5):
        with pytest.raises(TooManyAttempts):
            spend(SMALL, "a")

    clock.time += MINUTE
    assert waits(clock, SMALL, 1) == [2]


def test_a_good_attempt_does_not_erase_the_bad_ones(clock: Clock) -> None:
    """Quien tiene una cuenta no puede entrar con ella para seguir probando otras."""
    for _ in range(SMALL.free):
        spend(SMALL, "a")
    clock.time += MINUTE
    spend(SMALL, "a")
    forgive(SMALL, "a")

    assert AttemptCounter.objects.get().count == SMALL.free
    assert waits(clock, SMALL, 1) == [2]


def test_an_account_is_blocked_from_any_address(admin: User) -> None:
    for number in range(ACCOUNT.free):
        assert enter(client(f"10.0.1.{number}"), password="mala") == 400

    browser = client("10.0.2.1")
    # Ni con la contraseña buena.
    answer = browser.post("/login/", {"email": EMAIL, "password": PASSWORD})
    assert answer.status_code == 429
    assert 0 < int(answer.headers["Retry-After"]) <= 60
    assert "Demasiados intentos" in answer.content.decode()
    assert not inside(browser)


@pytest.mark.parametrize(
    ("address", "neighbour"),
    [("10.0.0.1", "::ffff:10.0.0.1"), ("2001:db8::1", "2001:db8::ffff:1")],
)
def test_an_address_is_blocked_with_any_account(
    address: str, neighbour: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    few = Limit(ADDRESS.name, 2, ADDRESS.first, ADDRESS.longest, ADDRESS.memory)
    monkeypatch.setattr("access.services.ADDRESS", few)

    assert [enter(client(address), f"{n}@example.com", "x") for n in range(2)] == [400, 400]
    assert enter(client(neighbour), "otra@example.com", "x") == 429
    for stranger in ("192.0.2.9", "2001:db8:0:1::1"):
        assert enter(client(stranger), "otra@example.com", "x") == 400


def test_an_office_that_logs_in_all_day_is_not_blocked(
    admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    few = Limit(ADDRESS.name, 3, ADDRESS.first, ADDRESS.longest, ADDRESS.memory)
    monkeypatch.setattr("access.services.ADDRESS", few)

    assert [enter(client()) for _ in range(6)] == [302] * 6


def test_entering_forgets_the_mistakes_of_that_account(admin: User) -> None:
    for _ in range(2):
        for _ in range(ACCOUNT.free - 1):
            enter(client(), password="mala")
        assert enter(client()) == 302


def test_old_counters_are_removed_and_hold_no_personal_data() -> None:
    for number in range(5):
        spend(SMALL, f"persona{number}@example.com")
    AttemptCounter.objects.update(expires_at=timezone.now())

    spend(SMALL, EMAIL)

    counter = AttemptCounter.objects.get()
    assert "@" not in f"{counter.key} {counter}"


@pytest.mark.django_db(transaction=True)
def test_simultaneous_attempts_are_all_counted() -> None:
    results = simultaneous(20, lambda _: spend(SMALL, "a"))

    assert results.count(None) == SMALL.free
    assert sum(isinstance(result, TooManyAttempts) for result in results) == 20 - SMALL.free


# --- Cuentas


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("sin-arroba", PASSWORD),
        ("", PASSWORD),
        (EMAIL, "catorce-letras"),
        (EMAIL, "ana@example.com"),
        (EMAIL, ""),
    ],
)
def test_weak_accounts_are_rejected(email: str, password: str) -> None:
    with pytest.raises(ValidationError):
        new(email, password).validate()


def test_the_password_is_never_visible(admin: User) -> None:
    assert PASSWORD not in repr(new())
    assert PASSWORD not in admin.password
    page = client().post("/login/", {"email": EMAIL, "password": "equivocada-del-todo"})
    assert "equivocada-del-todo" not in page.content.decode()
    assert "@" not in str(list(Event.objects.values()))


def test_passwords_are_expensive_to_guess() -> None:
    # Los ajustes de verdad; el resto de la suite usa un coste mínimo.
    with override_settings(PASSWORD_HASHERS=PASSWORD_HASHERS):
        stored = make_password(PASSWORD)

        assert re.match(r"scrypt\$16384\$[^$]{20,}\$8\$5\$", stored)
        assert check_password(PASSWORD, stored)


def test_an_admin_adds_people_to_an_organization(admin: User, organization: Organization) -> None:
    person = create_account(new("eva@example.com"), organization, admin)

    assert (person.organization, person.is_admin) == (organization, False)
    event = Event.objects.get(action="account.created", target_id=str(person.pk))
    assert (event.actor_id, event.organization_id) == (admin.pk, organization.pk)
    assert enter(client(), "eva@example.com") == 302
    with pytest.raises(EmailTaken):
        create_account(new("EVA@example.com"), organization, admin)
    with pytest.raises(ValidationError):
        create_account(new("leo@example.com", "corta"), organization, admin)


def test_only_an_active_admin_manages_accounts(admin: User, organization: Organization) -> None:
    person = create_account(new("eva@example.com"), organization, admin)
    former = User(is_admin=True, is_active=False)

    for who in (person, former):
        with pytest.raises(NotAllowed):
            create_account(new("leo@example.com"), organization, who)
        with pytest.raises(NotAllowed):
            set_active(admin, False, who)
    assert User.objects.count() == 2


def test_a_disabled_account_loses_its_session(admin: User, organization: Organization) -> None:
    person = create_account(new("eva@example.com"), organization, admin)
    browser = client()
    enter(browser, "eva@example.com")

    set_active(person, False, admin)
    assert not inside(browser)
    assert enter(client(), "eva@example.com") == 400
    set_active(person, False, admin)  # ya lo estaba: no se registra otra vez
    set_active(person, True, admin)
    assert enter(client(), "eva@example.com") == 302
    changes = Event.objects.filter(target_id=str(person.pk)).order_by("id")
    assert [e.action for e in changes] == ["account.created", "account.disabled", "account.enabled"]


def test_the_database_itself_enforces_the_rules(admin: User) -> None:
    secret = Secret(PASSWORD)
    # Alguien que ni administra ni pertenece a una organización no podría hacer nada.
    with pytest.raises(IntegrityError), transaction.atomic():
        User.objects.create_user("eva@example.com", secret)
    with pytest.raises(IntegrityError), transaction.atomic():
        User.objects.create_user("ANA@Example.com", secret, is_admin=True)
    with pytest.raises(IntegrityError), transaction.atomic():
        User.objects.filter(pk=admin.pk).update(email="Ana@example.com")


# --- Recuperación


def test_recovering_closes_sessions_and_unlocks(admin: User) -> None:
    browser = client()
    enter(browser)
    for _ in range(ACCOUNT.free):
        enter(client(), password="mala")
    User.objects.update(is_active=False)

    recover_admin("Ana@example.com", Secret(NEW))

    assert not inside(browser)
    assert enter(client()) == 400
    assert enter(client(), password=NEW) == 302
    assert Event.objects.filter(action="account.recovered", target_id=str(admin.pk)).exists()


def test_only_an_admin_is_recovered(admin: User, organization: Organization) -> None:
    create_account(new("eva@example.com"), organization, admin)

    for email in ("eva@example.com", "nadie@example.com"):
        with pytest.raises(NotAnAdmin):
            recover_admin(email, Secret(NEW))
    with pytest.raises(ValidationError):
        recover_admin(EMAIL, Secret("corta"))
    assert enter(client()) == 302

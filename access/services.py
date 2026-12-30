"""Cuentas locales y sesión de la consola. Un cliente MCP no usa nada de esto."""

from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv6Address, IPv6Network, ip_address

from django.contrib import auth
from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.utils import timezone

from access.limits import Limit, forgive, reset, spend
from access.models import Membership, User, normal_email
from access.policy import InvalidRole, Role
from audit.services import SERVER, Actor, record
from core.errors import KronError
from core.secret import Secret
from tenancy.models import Organization

# Por cuenta, aunque cambie de dirección; y por dirección, aunque cambie de cuenta.
ACCOUNT = Limit("login.account", 5, timedelta(minutes=1), timedelta(minutes=15), timedelta(days=1))
ADDRESS = Limit("login.address", 50, timedelta(minutes=1), timedelta(minutes=15), timedelta(days=1))


# Una persona, o ``SERVER``. Ningún otro ``Actor`` vale: quién es una persona lo dice su cuenta.
type Author = User | Actor


class InvalidCredentials(KronError):
    """La misma respuesta si la cuenta no existe, está desactivada o la contraseña es otra."""

    code = "invalid_credentials"

    def __init__(self) -> None:
        super().__init__("El correo o la contraseña no son correctos.")


class NotAllowed(KronError):
    code = "not_allowed"

    def __init__(self) -> None:
        super().__init__("No tienes permiso para hacerlo.")


class EmailTaken(KronError):
    code = "email_taken"

    def __init__(self) -> None:
        super().__init__("Ya hay una cuenta con ese correo.")


class NotAnAdmin(KronError):
    code = "not_an_admin"

    def __init__(self) -> None:
        super().__init__("Nadie administra la instancia con ese correo.")


@dataclass(frozen=True)
class NewUser:
    email: str
    password: Secret[str]
    name: str = ""

    def validate(self) -> None:
        """Lanza ``ValidationError``. No dice si el correo ya existe: podría preguntarlo otro."""
        user = User(email=normal_email(self.email), name=self.name)
        user.clean_fields(exclude=["password", "organization"])
        validate_password(self.password.reveal(), user)


# --- Cuentas


def _create(
    new: NewUser,
    by: Actor,
    organization: Organization | None,
    *,
    admin: bool,
    role: Role | None = None,
) -> User:
    try:
        with transaction.atomic():
            user = User.objects.create_user(
                new.email, new.password, name=new.name, organization=organization, is_admin=admin
            )
            place = organization.id if organization else None
            record("account.created", by, target=str(user.id), organization=place, admin=admin)
            if role is not None and organization is not None:
                Membership.objects.create(organization=organization, user=user, role=role.value)
                record(
                    "role.assigned",
                    by,
                    target=str(user.id),
                    organization=organization.id,
                    role=role.value,
                )
    except IntegrityError:
        raise EmailTaken from None
    return user


def create_admin(new: NewUser) -> User:
    """Solo desde ``installation``, que garantiza que ocurre una vez y quién lo pide."""
    return _create(new, SERVER, None, admin=True)


def _require_admin(user: User) -> Actor:
    if not (user.is_admin and user.is_active):
        raise NotAllowed
    return Actor.user(user.id)


def create_account(
    new: NewUser, organization: Organization, by: User, *, role: Role | str | None = None
) -> User:
    """Sin ``role``, la cuenta nace sin permisos en la organización (deniega por defecto)."""
    actor = _require_admin(by)
    chosen: Role | None = None
    if role is not None:
        try:
            chosen = Role(role)
        except ValueError:
            raise InvalidRole from None
    new.validate()
    return _create(new, actor, organization, admin=False, role=chosen)


@transaction.atomic
def set_active(user: User, active: bool, by: User) -> None:
    """Desactivada, no entra y sus sesiones dejan de valer en la petición siguiente."""
    actor = _require_admin(by)
    if User.objects.filter(pk=user.pk, is_active=not active).update(is_active=active):
        action = "account.enabled" if active else "account.disabled"
        record(action, actor, target=str(user.pk), organization=user.organization_id)


def admin_emails() -> list[str]:
    admins = User.objects.filter(is_admin=True).order_by("created_at")
    return list(admins.values_list("email", flat=True))


def recover_admin(email: str, password: Secret[str]) -> User:
    """Desde la terminal. La contraseña nueva cierra sus sesiones: cada una lleva su huella."""
    user = User.objects.filter(email=normal_email(email), is_admin=True).first()
    if user is None:
        raise NotAnAdmin
    validate_password(password.reveal(), user)
    user.set_password(password.reveal())
    user.is_active = True
    with transaction.atomic():
        user.save(update_fields=["password", "is_active"])
        record("account.recovered", SERVER, target=str(user.id))
    reset(ACCOUNT, user.email)
    return user


# --- Sesión


def _network(address: str) -> str:
    """En IPv6 cada cliente dispone de una red /64 entera: contar direcciones no limita nada."""
    try:
        found = ip_address(address)
    except ValueError:
        return "desconocida"
    if isinstance(found, IPv6Address):
        if found.ipv4_mapped is None:
            return str(IPv6Network((int(found), 64), strict=False))
        found = found.ipv4_mapped
    return str(found)


def log_in(request: HttpRequest, email: str, password: Secret[str]) -> User:
    """Abre una sesión nueva, o lanza ``InvalidCredentials`` o ``TooManyAttempts``."""
    account, network = normal_email(email), _network(request.META.get("REMOTE_ADDR", ""))
    spend(ADDRESS, network)
    spend(ACCOUNT, account)
    user = auth.authenticate(request, username=account, password=password.reveal())
    if not isinstance(user, User):
        raise InvalidCredentials
    reset(ACCOUNT, account)
    forgive(ADDRESS, network)
    with transaction.atomic():
        Session.objects.filter(expire_date__lte=timezone.now()).delete()
        # Django cambia el identificador: uno puesto por otro antes de entrar no sirve después.
        auth.login(request, user)
        record("session.started", Actor.user(user.id), organization=user.organization_id)
    return user


def log_out(request: HttpRequest) -> None:
    auth.logout(request)

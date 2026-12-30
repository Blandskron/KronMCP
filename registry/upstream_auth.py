"""Credenciales OAuth hacia servidores remotos por servidor, proyecto o persona (T2-07).

Reglas invariables:
- Orden estricto de resolución: persona > proyecto > servidor > credencial estática del servidor.
- Si existe una credencial OAuth en un ámbito concreto y está revocada, se deniega en vez de
  escalar en silencio a un ámbito más amplio.
- Toda petición al extremo de tokens o revocación pasa por ``core.net.Guard`` con la política de
  red efectiva de la organización (A-04).
- Todos los secretos viven cifrados en ``SealedField`` (A-12) y jamás se muestran tras guardarse.
- La credencial del cliente MCP nunca se reenvía al servidor remoto (A-03).
"""

from datetime import datetime, timedelta
from uuid import UUID

from django.db import transaction
from django.utils import timezone

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import SERVER, record
from core.errors import KronError
from core.net import Guard, address
from core.oauth_client import request_token_sync, revoke_token_sync
from core.secret import Secret
from registry.models import (
    URL_LENGTH,
    CredentialScope,
    McpServer,
    OAuthGrantKind,
    UpstreamOAuthCredential,
)
from registry.services import reach
from tenancy.models import Project
from tenancy.network import effective_private_servers
from tools.server import Credential, Server
from vault.services import open_, seal

# Renueva antes de caducar para evitar fallos en mitad de una llamada.
_REFRESH_MARGIN = timedelta(seconds=60)
_DEFAULT_TTL = timedelta(minutes=10)


class InvalidUpstreamOAuth(KronError):
    code = "invalid_upstream_oauth"


class UpstreamCredentialUnavailable(KronError):
    code = "upstream_credential_unavailable"


def _endpoint(url: str, *, required: bool, label: str) -> str:
    clean = url.strip()
    if not clean:
        if required:
            raise InvalidUpstreamOAuth(f"Falta la dirección de {label}.")
        return ""
    if len(clean) > URL_LENGTH or "?" in clean or "#" in clean:
        raise InvalidUpstreamOAuth(
            f"La dirección de {label} no puede superar {URL_LENGTH} caracteres ni llevar ? o #."
        )
    return address(clean)


def _clean_text(value: str, max_length: int, label: str, *, required: bool = False) -> str:
    clean = value.strip()
    if not clean:
        if required:
            raise InvalidUpstreamOAuth(f"Falta {label}.")
        return ""
    if len(clean) > max_length or any(ord(ch) < 32 for ch in clean):
        raise InvalidUpstreamOAuth(f"{label} no es válido.")
    return clean


def _scope_key(scope: CredentialScope, project: Project | None, principal_subject: str) -> str:
    if scope is CredentialScope.SERVER:
        return "server"
    if scope is CredentialScope.PROJECT:
        if project is None:
            raise InvalidUpstreamOAuth("Una credencial por proyecto exige indicar el proyecto.")
        return f"project:{project.id}"
    if not principal_subject:
        raise InvalidUpstreamOAuth("Una credencial por persona exige indicar el sujeto (sub).")
    return f"person:{principal_subject}"


@transaction.atomic
def save_upstream_oauth(
    server: McpServer,
    *,
    scope: CredentialScope | str,
    grant_type: OAuthGrantKind | str,
    token_endpoint: str,
    client_id: str,
    by: Author,
    project: Project | None = None,
    principal_subject: str = "",
    client_secret: Secret[str] | None = None,
    access_token: Secret[str] | None = None,
    refresh_token: Secret[str] | None = None,
    expires_at: datetime | None = None,
    oauth_scope: str = "",
    resource: str = "",
    revocation_endpoint: str = "",
) -> UpstreamOAuthCredential:
    """Guarda o reemplaza una credencial OAuth cifrada para un servidor, proyecto o persona."""
    actor = authorize(by, Permission.SERVER_MANAGE, server.organization, server_id=server.pk)
    try:
        scope_enum = CredentialScope(scope)
    except ValueError:
        raise InvalidUpstreamOAuth("El ámbito debe ser server, project o person.") from None
    try:
        grant_enum = OAuthGrantKind(grant_type)
    except ValueError:
        raise InvalidUpstreamOAuth(
            "El flujo OAuth debe ser client_credentials o refresh_token."
        ) from None

    current_server = (
        McpServer.objects.in_organization(server.organization)
        .select_for_update()
        .filter(pk=server.pk)
        .first()
    )
    if current_server is None:
        raise InvalidUpstreamOAuth("Ese servidor no existe en esta organización.")

    target_project: Project | None = None
    clean_subject = ""
    if scope_enum is CredentialScope.PROJECT:
        if project is None:
            raise InvalidUpstreamOAuth("Debes elegir un proyecto de la organización.")
        target_project = (
            Project.objects.in_organization(server.organization).filter(pk=project.pk).first()
        )
        if target_project is None:
            raise InvalidUpstreamOAuth("Ese proyecto no existe en esta organización.")
    elif scope_enum is CredentialScope.PERSON:
        clean_subject = _clean_text(principal_subject, 200, "el sujeto (sub)", required=True)
    elif project is not None or principal_subject.strip():
        raise InvalidUpstreamOAuth("Una credencial de servidor no lleva proyecto ni persona.")

    clean_token_url = _endpoint(token_endpoint, required=True, label="tokens")
    clean_revoke_url = _endpoint(revocation_endpoint, required=False, label="revocación")
    clean_client_id = _clean_text(client_id, 200, "client_id", required=True)
    clean_oauth_scope = _clean_text(oauth_scope, 500, "scope")
    clean_resource = _clean_text(resource, 500, "resource")

    if grant_enum is OAuthGrantKind.CLIENT_CREDENTIALS and client_secret is None:
        raise InvalidUpstreamOAuth("El flujo client_credentials exige un client_secret.")
    if (
        grant_enum is OAuthGrantKind.REFRESH_TOKEN
        and refresh_token is None
        and access_token is None
    ):
        raise InvalidUpstreamOAuth(
            "El flujo refresh_token exige un refresh_token o un access_token inicial."
        )

    skey = _scope_key(scope_enum, target_project, clean_subject)
    rows = UpstreamOAuthCredential.objects.in_organization(server.organization).select_for_update()
    row = rows.filter(server=current_server, scope_key=skey).first()
    if row is None:
        row = UpstreamOAuthCredential(
            organization=server.organization,
            server=current_server,
            scope=scope_enum.value,
            project=target_project,
            principal_subject=clean_subject,
            scope_key=skey,
        )
    row.grant_type = grant_enum.value
    row.token_endpoint = clean_token_url
    row.revocation_endpoint = clean_revoke_url
    row.client_id = clean_client_id
    row.oauth_scope = clean_oauth_scope
    row.resource = clean_resource
    row.expires_at = expires_at
    row.revoked_at = None

    if client_secret is not None:
        seal(row, "client_secret", client_secret)
    else:
        row.client_secret = ""
    if access_token is not None:
        seal(row, "access_token", access_token)
    else:
        row.access_token = ""
    if refresh_token is not None:
        seal(row, "refresh_token", refresh_token)
    else:
        row.refresh_token = ""

    row.save()
    record(
        "upstream_oauth.saved",
        actor,
        target=str(row.id),
        organization=server.organization_id,
        scope=scope_enum.value,
        grant_type=grant_enum.value,
        server=str(current_server.id),
    )
    return row


def refresh_upstream_oauth(
    cred: UpstreamOAuthCredential,
    by: Author,
    *,
    installation_private: frozenset[str],
) -> Secret[str]:
    """Renueva el token de acceso pasando por ``core.net.Guard`` y persiste la rotación."""
    actor = authorize(by, Permission.SERVER_MANAGE, cred.organization, server_id=cred.server_id)
    current = (
        UpstreamOAuthCredential.objects.in_organization(cred.organization)
        .select_related("organization")
        .filter(pk=cred.pk)
        .first()
    )
    if current is None or current.revoked_at is not None:
        raise UpstreamCredentialUnavailable(
            "La credencial OAuth del servidor está revocada o no existe."
        )
    client_secret = open_(current, "client_secret") if current.client_secret else None
    refresh_secret = open_(current, "refresh_token") if current.refresh_token else None
    if current.grant_type == OAuthGrantKind.REFRESH_TOKEN.value and refresh_secret is None:
        raise UpstreamCredentialUnavailable(
            "La credencial caducó y no dispone de token de renovación."
        )
    if current.grant_type == OAuthGrantKind.CLIENT_CREDENTIALS.value and client_secret is None:
        raise UpstreamCredentialUnavailable("Falta el secreto de cliente para renovar el token.")

    private = effective_private_servers(current.organization, installation_private)
    guard = Guard(private=private)
    # Petición de red fuera de la transacción: nunca bloquea la base de datos.
    token_resp = request_token_sync(
        current.token_endpoint,
        guard,
        grant_type=current.grant_type,
        client_id=current.client_id,
        client_secret=client_secret,
        refresh_token=refresh_secret,
        scope=current.oauth_scope,
        resource=current.resource,
    )
    ttl = (
        timedelta(seconds=token_resp.expires_in)
        if token_resp.expires_in is not None
        else _DEFAULT_TTL
    )
    next_expiry = timezone.now() + ttl

    # Guarda el refresh_token rotado ANTES de devolver el nuevo access_token (contrato KronIAM).
    with transaction.atomic():
        locked = (
            UpstreamOAuthCredential.objects.in_organization(cred.organization)
            .select_for_update()
            .filter(pk=cred.pk)
            .first()
        )
        if locked is None or locked.revoked_at is not None:
            raise UpstreamCredentialUnavailable("La credencial OAuth fue revocada durante el uso.")
        seal(locked, "access_token", token_resp.access_token)
        if token_resp.refresh_token is not None:
            seal(locked, "refresh_token", token_resp.refresh_token)
        locked.expires_at = next_expiry
        locked.save(update_fields=["access_token", "refresh_token", "expires_at", "updated_at"])
        record(
            "upstream_oauth.refreshed",
            actor,
            target=str(locked.id),
            organization=locked.organization_id,
            scope=locked.scope,
            server=str(locked.server_id),
        )
    return token_resp.access_token


def revoke_upstream_oauth(
    cred: UpstreamOAuthCredential,
    by: Author,
    *,
    installation_private: frozenset[str] = frozenset(),
) -> bool:
    """Revoca de inmediato la credencial, borra sus secretos cifrados y avisa por RFC 7009."""
    actor = authorize(by, Permission.SERVER_MANAGE, cred.organization, server_id=cred.server_id)
    revoke_url = ""
    client_id = ""
    client_secret: Secret[str] | None = None
    token_to_revoke: Secret[str] | None = None
    token_hint = "refresh_token"  # noqa: S105
    organization = cred.organization

    with transaction.atomic():
        locked = (
            UpstreamOAuthCredential.objects.in_organization(cred.organization)
            .select_related("organization")
            .select_for_update()
            .filter(pk=cred.pk)
            .first()
        )
        if locked is None or locked.revoked_at is not None:
            return False
        organization = locked.organization
        if locked.revocation_endpoint:
            revoke_url = locked.revocation_endpoint
            client_id = locked.client_id
            client_secret = open_(locked, "client_secret") if locked.client_secret else None
            if locked.refresh_token:
                token_to_revoke = open_(locked, "refresh_token")
                token_hint = "refresh_token"  # noqa: S105
            elif locked.access_token:
                token_to_revoke = open_(locked, "access_token")
                token_hint = "access_token"  # noqa: S105
        locked.revoked_at = timezone.now()
        locked.access_token = ""
        locked.refresh_token = ""
        locked.client_secret = ""
        locked.expires_at = None
        locked.save(
            update_fields=[
                "revoked_at",
                "access_token",
                "refresh_token",
                "client_secret",
                "expires_at",
                "updated_at",
            ]
        )
        record(
            "upstream_oauth.revoked",
            actor,
            target=str(locked.id),
            organization=locked.organization_id,
            scope=locked.scope,
            server=str(locked.server_id),
            remote=bool(revoke_url and token_to_revoke is not None),
        )

    if revoke_url and token_to_revoke is not None:
        private = effective_private_servers(organization, installation_private)
        return revoke_token_sync(
            revoke_url,
            Guard(private=private),
            token=token_to_revoke,
            client_id=client_id,
            client_secret=client_secret,
            token_type_hint=token_hint,
        )
    return False


def resolve_server_for_caller(
    server: McpServer,
    *,
    project_id: UUID | None = None,
    principal_subject: str | None = None,
    installation_private: frozenset[str] = frozenset(),
) -> Server:
    """Resuelve la credencial hacia ``server`` (persona > proyecto > servidor > estática).

    Si existe una credencial OAuth en el ámbito más específico y está revocada, falla cerrado
    en lugar de usar una credencial compartida de ámbito más amplio.
    """
    candidates: list[str] = []
    if principal_subject:
        candidates.append(f"person:{principal_subject}")
    if project_id is not None:
        candidates.append(f"project:{project_id}")
    candidates.append("server")

    rows = {
        row.scope_key: row
        for row in UpstreamOAuthCredential.objects.in_organization(server.organization)
        .select_related("organization")
        .filter(server=server, scope_key__in=candidates)
    }
    chosen: UpstreamOAuthCredential | None = None
    for key in candidates:
        if key in rows:
            chosen = rows[key]
            break

    if chosen is None:
        return reach(server)
    if chosen.revoked_at is not None:
        raise UpstreamCredentialUnavailable(
            "La credencial OAuth configurada para este servidor ha sido revocada."
        )

    now = timezone.now()
    needs_refresh = not chosen.access_token or (
        chosen.expires_at is not None and chosen.expires_at <= now + _REFRESH_MARGIN
    )
    if needs_refresh:
        token = refresh_upstream_oauth(chosen, SERVER, installation_private=installation_private)
    else:
        token = open_(chosen, "access_token")
    return Server(server.slug, server.url, Credential.bearer(token), server.protocol or None)


def resolve_person_oauth_token(
    server: McpServer,
    *,
    principal_subject: str | None,
    installation_private: frozenset[str] = frozenset(),
) -> Secret[str] | None:
    """Devuelve solo el token OAuth personal de ``principal_subject`` para ``server``.

    Nunca cae a credenciales de proyecto, servidor ni estáticas: si la credencial personal existe
    y fue revocada, falla cerrado; si no existe, devuelve ``None``.
    """
    if not principal_subject:
        return None
    chosen = (
        UpstreamOAuthCredential.objects.in_organization(server.organization)
        .select_related("organization")
        .filter(server=server, scope_key=f"person:{principal_subject}")
        .first()
    )
    if chosen is None:
        return None
    if chosen.revoked_at is not None:
        raise UpstreamCredentialUnavailable(
            "La credencial OAuth personal para este servidor ha sido revocada."
        )
    now = timezone.now()
    needs_refresh = not chosen.access_token or (
        chosen.expires_at is not None and chosen.expires_at <= now + _REFRESH_MARGIN
    )
    if needs_refresh:
        return refresh_upstream_oauth(chosen, SERVER, installation_private=installation_private)
    return open_(chosen, "access_token")

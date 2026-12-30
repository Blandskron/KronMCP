"""Registrar servidores ajenos, preguntarles qué ofrecen y aceptar cada herramienta tras leerla.

Quien pregunta por la red es ``upstream``, que este módulo no conoce: recibe la función.
"""

import json
from collections.abc import Callable, Iterable

from django.db import IntegrityError, transaction
from django.utils import timezone

from access.permissions import authorize, clear_server_permissions
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.changes import ChangeEvent, ChangeKind, emit_change
from core.cipher import CannotOpen
from core.errors import KronError
from core.net import address
from core.secret import Secret
from registry.models import (
    SLUG_LENGTH,
    URL_LENGTH,
    CapabilityGrant,
    CapabilityRevision,
    GatewayGrant,
    GatewayTool,
    Grant,
    McpServer,
    OAuthGrant,
    PlaygroundRun,
    Revision,
    ServerCapability,
    ServerTool,
    State,
    UpstreamOAuthCredential,
)
from tenancy.models import Organization
from tools.capabilities import CapabilityKind
from tools.model import SLUG, Definition, Difference, Effect, differences
from tools.server import Credential, Discovery, Server
from vault.services import open_, seal

type Discover = Callable[[Server], Discovery]


class InvalidServer(KronError):
    code = "invalid_server"


class SlugTaken(KronError):
    """Solo entre los de la misma organización: no revela nada de otra."""

    code = "slug_taken"


class UnknownServer(KronError):
    code = "unknown_server"


class UnreadableCredential(KronError):
    code = "unreadable_credential"


class CannotAccept(KronError):
    code = "cannot_accept"


def _seal(server: McpServer, credential: Credential | None) -> None:
    if credential is None:
        server.credential = ""
        return
    # Con su dirección: quien escriba en la base no puede enviarla a otro sitio.
    parts = [server.url, credential.header, credential.value.reveal()]
    seal(server, "credential", Secret(json.dumps(parts)))


def reach(server: McpServer) -> Server:
    """Cómo llegar a él, con su credencial abierta."""
    return Server(server.slug, server.url, _open(server), server.protocol or None)


def _open(server: McpServer) -> Credential | None:
    if not server.credential:
        return None
    try:
        url, header, value = json.loads(open_(server, "credential").reveal())
    except CannotOpen:
        url = None
    if url != server.url:
        raise UnreadableCredential("La credencial guardada no se puede leer. Escríbela otra vez.")
    return Credential(header, Secret(value))


def create_server(
    organization: Organization, slug: str, url: str, credential: Credential | None, by: Author
) -> McpServer:
    """No se conecta: entra sin herramientas, y ninguna se usa hasta aceptarla."""
    actor = authorize(by, Permission.SERVER_MANAGE, organization)
    if len(slug) > SLUG_LENGTH or not SLUG.fullmatch(slug):
        raise InvalidServer(
            f"El identificador lleva minúsculas, números y guiones; {SLUG_LENGTH} como mucho."
        )
    url = address(url)
    if len(url) > URL_LENGTH or "?" in url or "#" in url:
        # Ahí suelen ir claves, y la dirección se guarda y se enseña en claro.
        raise InvalidServer(
            f"La dirección no admite «?» ni «#», ni más de {URL_LENGTH} caracteres. "
            "Una clave va como credencial."
        )
    server = McpServer(organization=organization, slug=slug, url=url)
    try:
        with transaction.atomic():
            _seal(server, credential)
            server.save()
            record(
                "server.created",
                actor,
                target=str(server.id),
                organization=organization.id,
                credential=credential is not None,
            )
    except IntegrityError:
        raise SlugTaken("Ya hay un servidor con ese identificador.") from None
    return server


def _locked(server: McpServer) -> McpServer:
    """La fila de ahora: entre leerla y cambiarla pudo borrarse."""
    rows = McpServer.objects.in_organization(server.organization)
    found = rows.select_for_update().filter(pk=server.pk).first()
    if found is None:
        raise UnknownServer("Ese servidor ya no existe.")
    return found


@transaction.atomic
def replace_credential(server: McpServer, credential: Credential | None, by: Author) -> None:
    actor = authorize(by, Permission.SERVER_MANAGE, server.organization, server_id=server.pk)
    current = _locked(server)
    _seal(current, credential)
    current.save(update_fields=["credential"])
    server.credential = current.credential
    record(
        "server.credential_replaced",
        actor,
        target=str(server.pk),
        organization=server.organization_id,
        credential=credential is not None,
    )


@transaction.atomic
def remove_server(server: McpServer, by: Author) -> None:
    """Con su credencial, sus herramientas, sus revisiones y sus permisos. Queda la auditoría."""
    actor = authorize(by, Permission.SERVER_MANAGE, server.organization, server_id=server.pk)
    current = _locked(server)
    tools = ServerTool.objects.in_organization(server.organization).filter(server=current)
    GatewayGrant.objects.in_organization(server.organization).filter(
        gateway_tool__tool__server=current
    ).delete()
    GatewayTool.objects.in_organization(server.organization).filter(tool__server=current).delete()
    Grant.objects.in_organization(server.organization).filter(tool__server=current).delete()
    OAuthGrant.objects.in_organization(server.organization).filter(tool__server=current).delete()
    PlaygroundRun.objects.in_organization(server.organization).filter(tool__server=current).delete()
    UpstreamOAuthCredential.objects.in_organization(server.organization).filter(
        server=current
    ).delete()
    caps = ServerCapability.objects.in_organization(server.organization).filter(server=current)
    CapabilityGrant.objects.in_organization(server.organization).filter(
        capability__server=current
    ).delete()
    caps.update(accepted=None)
    CapabilityRevision.objects.in_organization(server.organization).filter(
        capability__server=current
    ).delete()
    caps.delete()
    tools.update(accepted=None)
    Revision.objects.in_organization(server.organization).filter(tool__server=current).delete()
    tools.delete()
    clear_server_permissions(server.organization, current.pk, actor)
    current.delete()
    record("server.removed", actor, target=str(server.pk), organization=server.organization_id)
    org_id = str(server.organization_id)
    transaction.on_commit(
        lambda: [
            emit_change(ChangeEvent(kind, org_id, gateway_id=None))
            for kind in (
                ChangeKind.TOOLS_LIST_CHANGED,
                ChangeKind.RESOURCES_LIST_CHANGED,
                ChangeKind.PROMPTS_LIST_CHANGED,
            )
        ]
    )


def check_server(server: McpServer, by: Author, discover: Discover) -> Discovery:
    """Apunta lo que ofrece hoy. Lo aceptado no cambia, ofrezca lo que ofrezca.

    Si no contesta, no se toca nada. Lo que se rechaza se devuelve, pero no se guarda.
    """
    actor = authorize(by, Permission.SERVER_CHECK, server.organization, server_id=server.pk)
    # Fuera de la transacción: un servidor lento no puede retener la base.
    found = discover(Server(server.slug, server.url, _open(server)))
    offered = {item.name: item.text for item in found.tools}
    with transaction.atomic():
        current = _locked(server)
        rows = ServerTool.objects.in_organization(server.organization)
        known = {tool.name: tool for tool in rows.filter(server=current)}
        changed = [tool for name, tool in known.items() if tool.offered != offered.get(name, "")]
        gone = [tool for tool in changed if tool.name not in offered]
        for tool in changed:
            tool.offered = offered.get(tool.name, "")
        rows.bulk_update(changed, ["offered"], batch_size=100)
        # Lo que nadie aceptó y ya no está no deja nada que revisar.
        rows.filter(server=current, offered="", accepted=None).delete()
        new = [
            ServerTool(
                organization_id=server.organization_id, server=current, name=name, offered=text
            )
            for name, text in offered.items()
            if name not in known
        ]
        rows.bulk_create(new, batch_size=100)
        # Sincroniza también recursos, plantillas y prompts sin alterar revisiones aceptadas.
        cap_offered: dict[tuple[str, str], tuple[str, str]] = {}
        for res in found.resources:
            cap_offered[(CapabilityKind.RESOURCE.value, res.uri)] = (res.name, res.text)
        for tpl in found.resource_templates:
            cap_offered[(CapabilityKind.RESOURCE_TEMPLATE.value, tpl.uri_template)] = (
                tpl.name,
                tpl.text,
            )
        for prompt in found.prompts:
            cap_offered[(CapabilityKind.PROMPT.value, prompt.name)] = (prompt.name, prompt.text)
        cap_rows = ServerCapability.objects.in_organization(server.organization)
        known_caps = {(c.kind, c.key): c for c in cap_rows.filter(server=current)}
        changed_caps = []
        for pair, cap in known_caps.items():
            next_name, next_text = cap_offered.get(pair, (cap.name, ""))
            if cap.offered != next_text or cap.name != next_name:
                cap.name, cap.offered = next_name, next_text
                changed_caps.append(cap)
        if changed_caps:
            cap_rows.bulk_update(changed_caps, ["name", "offered"], batch_size=100)
        cap_rows.filter(server=current, offered="", accepted=None).delete()
        new_caps = [
            ServerCapability(
                organization_id=server.organization_id,
                server=current,
                kind=kind,
                key=key,
                name=name,
                offered=text,
            )
            for (kind, key), (name, text) in cap_offered.items()
            if (kind, key) not in known_caps
        ]
        if new_caps:
            cap_rows.bulk_create(new_caps, batch_size=100)
        current.protocol, current.checked_at = found.protocol, timezone.now()
        current.save(update_fields=["protocol", "checked_at"])
        record(
            "server.checked",
            actor,
            target=str(server.pk),
            organization=server.organization_id,
            added=len(new),
            changed=len(changed) - len(gone),
            removed=len(gone),
            rejected=len(found.rejected),
        )
        org_id = str(server.organization_id)
        events: list[ChangeEvent] = []
        if any(tool.public_name for tool in gone):
            events.append(ChangeEvent(ChangeKind.TOOLS_LIST_CHANGED, org_id, gateway_id=None))
        for cap in changed_caps:
            if not cap.public_id:
                continue
            if not cap.offered:
                kind = (
                    ChangeKind.PROMPTS_LIST_CHANGED
                    if cap.kind == CapabilityKind.PROMPT.value
                    else ChangeKind.RESOURCES_LIST_CHANGED
                )
                events.append(ChangeEvent(kind, org_id))
            elif cap.kind == CapabilityKind.RESOURCE.value:
                events.append(ChangeEvent(ChangeKind.RESOURCE_UPDATED, org_id, uri=cap.public_id))
        if events:
            batch = tuple(events)

            def _notify_checked() -> None:
                for ev in batch:
                    emit_change(ev)

            transaction.on_commit(_notify_checked)
    return found


@transaction.atomic
def accept_tool(
    tool: ServerTool,
    seen: str,
    effects: Iterable[Effect],
    by: Author,
    *,
    repeatable: bool = False,
) -> Revision:
    """``seen`` es la huella de lo que la persona leyó: si ya no es lo que hay, no vale."""
    actor = authorize(
        by, Permission.TOOL_ACCEPT, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    classified = sorted({Effect(effect).value for effect in effects})
    if not classified:
        raise CannotAccept("Una herramienta sin clasificar no se acepta.")
    if repeatable and Effect.IRREVERSIBLE.value in classified:
        raise CannotAccept("Una herramienta irreversible no puede declararse repetible.")
    rows = ServerTool.objects.in_organization(tool.organization)
    current = rows.select_for_update().filter(pk=tool.pk).first()
    if current is None or current.state is State.MISSING:
        raise CannotAccept("El servidor ya no ofrece esa herramienta.")
    if current.fingerprint != seen:
        raise CannotAccept("La definición cambió mientras la leías. Revísala otra vez.")
    before = current.accepted
    if before and (before.definition, before.effects, before.repeatable) == (
        current.offered,
        classified,
        repeatable,
    ):
        return before
    revision = Revision.objects.create(
        organization_id=tool.organization_id,
        tool=current,
        definition=current.offered,
        effects=classified,
        repeatable=repeatable,
    )
    current.accepted = revision
    current.save(update_fields=["accepted"])
    details: dict[str, str | int] = {"revision": str(revision.id)}
    if repeatable:
        details["repeatable"] = True
    record(
        "tool.accepted",
        actor,
        target=str(tool.pk),
        organization=tool.organization_id,
        **details,
    )
    return revision


def pending_differences(tool: ServerTool) -> tuple[Difference, ...]:
    """Qué cambió desde lo que se aceptó. Los valores son texto ajeno: no se interpretan."""
    if tool.accepted is None or not tool.offered:
        return ()
    return differences(tool.accepted.content, Definition.load(tool.offered))

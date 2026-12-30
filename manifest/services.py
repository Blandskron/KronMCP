"""Llevar la instancia a lo que dice ``kronmcp.toml``. Con los servicios de siempre (ADR-22).

El archivo describe **todo** su proyecto: lo que se quita de él se retira. Ver los cambios es
aplicarlos y deshacer la transacción, así que lo que se enseña es lo que pasaría.
"""

from collections.abc import Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field

from django.db import IntegrityError, transaction
from django.utils import timezone

from access.api_keys import create_key, revoke_key
from access.models import ApiKey
from audit.services import SERVER, record
from core.errors import KronError
from core.secret import Secret
from manifest.model import ClientEntry, InvalidManifest, Manifest, ServerEntry, ToolEntry
from manifest.models import ManagedProject
from registry.models import Grant, McpServer, ServerTool, State
from registry.publishing import grant_tool, publish_tool, unpublish_tool, withdraw_tool
from registry.services import (
    Discover,
    UnreadableCredential,
    accept_tool,
    check_server,
    create_server,
    reach,
    remove_server,
    replace_credential,
)
from tenancy.services import create_organization, create_project
from tools.model import Definition, Effect, fingerprint
from tools.server import Credential, Discovery, Rejected, Server

_AT_ONCE = 8


class CannotApply(InvalidManifest):
    """El archivo es válido, pero no encaja con lo que hay. No se cambió nada."""

    code = "cannot_apply"


class NotApplied(KronError):
    code = "not_applied"


@dataclass(frozen=True)
class Change:
    """``action`` es estable; ``target`` es un nombre del archivo o uno público."""

    action: str
    target: str
    detail: str = ""


@dataclass(frozen=True)
class Notice:
    """``code`` es estable; ``text``, no."""

    code: str
    text: str


@dataclass
class Report:
    changes: list[Change] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)
    # Lo que cada servidor ofrece y el archivo no menciona. Texto ajeno.
    undeclared: dict[str, list[Definition]] = field(default_factory=dict)
    rejected: dict[str, tuple[Rejected, ...]] = field(default_factory=dict)


type Asked = Discovery | KronError


def ask(manifest: Manifest, servers: Mapping[str, Server], discover: Discover) -> dict[str, Asked]:
    """Fuera de la transacción: un servidor lento no puede retener la base."""

    def one(server: ServerEntry) -> Asked:
        try:
            return discover(servers[server.slug])
        except KronError as error:
            return error

    with ThreadPoolExecutor(_AT_ONCE) as pool:
        return dict(
            zip((s.slug for s in manifest.servers), pool.map(one, manifest.servers), strict=True)
        )


def _managed(name: str) -> ManagedProject | None:
    # Quien instala dice qué proyecto es; todavía no hay organización por la que buscar.
    rows = ManagedProject.objects.across_organizations().select_for_update()
    return rows.filter(name=name).first()


def _create(name: str) -> ManagedProject:
    organization = create_organization(name, SERVER)
    project = create_project(organization, name, SERVER)
    managed = ManagedProject.objects.create(organization=organization, name=name, project=project)
    record("manifest.created", SERVER, target=str(managed.id), organization=organization.id)
    return managed


class _Work:
    """Un pase, dentro de una transacción."""

    def __init__(self, managed: ManagedProject, asked: Mapping[str, Asked], report: Report) -> None:
        self.managed, self.asked, self.report = managed, asked, report
        self.organization = managed.organization
        self.problems: list[str] = []

    def change(self, action: str, target: str, detail: str = "") -> None:
        self.report.changes.append(Change(action, target, detail))

    def notice(self, code: str, text: str) -> None:
        self.report.notices.append(Notice(code, text))

    def tools(self) -> list[ServerTool]:
        rows = ServerTool.objects.in_organization(self.organization)
        return list(rows.select_related("server", "accepted", "organization").order_by("name"))

    # --- Servidores

    def servers(self, wanted: Manifest, servers: Mapping[str, Server]) -> None:
        rows = McpServer.objects.in_organization(self.organization).order_by("slug")
        existing = {row.slug: row for row in rows}
        for slug in existing.keys() - {entry.slug for entry in wanted.servers}:
            remove_server(existing[slug], SERVER)
            self.change("server.remove", slug)
        for entry in wanted.servers:
            self._server(entry, existing.get(entry.slug), servers[entry.slug].credential)

    def _server(
        self, entry: ServerEntry, row: McpServer | None, credential: Credential | None
    ) -> None:
        action = "server.create"
        if row is not None and row.url != entry.url:
            # Otra dirección es otro servidor: lo aceptado de aquel no vale para este.
            remove_server(row, SERVER)
            row, action = None, "server.replace"
        if row is None:
            row = create_server(self.organization, entry.slug, entry.url, credential, SERVER)
            self.change(action, entry.slug, entry.url)
        elif not _same_credential(row, credential):
            replace_credential(row, credential, SERVER)
            self.change("server.credential", entry.slug)
        found = self.asked[entry.slug]
        if isinstance(found, KronError):
            self.notice("server_silent", f"servers.{entry.slug}: no se pudo preguntar. {found}")
            return
        stored = {tool.name: tool.offered for tool in self.tools() if tool.server_id == row.pk}
        offered = {item.name: item.text for item in found.tools}
        same = stored == dict.fromkeys(stored, "") | offered
        if row.checked_at is None or row.protocol != found.protocol or not same:
            check_server(row, SERVER, lambda _: found)
        declared = {tool.name for tool in entry.tools}
        self.report.undeclared[entry.slug] = [t for t in found.tools if t.name not in declared]
        self.report.rejected[entry.slug] = found.rejected

    # --- Herramientas

    def accept(self, wanted: Manifest) -> None:
        rows = {(tool.server.slug, tool.name): tool for tool in self.tools()}
        for server in wanted.servers:
            for entry in server.tools:
                self._accept(server.slug, entry, rows.get((server.slug, entry.name)))

    def _accept(self, slug: str, entry: ToolEntry, tool: ServerTool | None) -> None:
        where = f"servers.{slug}.tools.{entry.name}"
        if tool is not None and _is_accepted(tool, entry):
            if tool.state is State.CHANGED:
                self.notice(
                    "tool_changed",
                    f"{where}: el servidor la cambió. Se sirve la aceptada; la nueva tiene la "
                    f"huella {tool.fingerprint}.",
                )
            elif tool.state is State.MISSING:
                self.notice("tool_missing", f"{where}: el servidor ya no la ofrece. No se sirve.")
            return
        found = self.asked[slug]
        if isinstance(found, KronError):
            self.problems.append(f"{where}: hay que revisarla y su servidor no contesta. {found}")
        elif tool is None or not tool.offered:
            reasons = [item.reason for item in found.rejected if item.name == entry.name]
            why = f"no se admite. {reasons[0]}" if reasons else "su servidor no la ofrece."
            self.problems.append(f"{where}: {why}")
        elif tool.fingerprint != entry.fingerprint:
            self.problems.append(
                f"{where}: la huella no es la de lo que ofrece hoy, {tool.fingerprint}. "
                "Léela otra vez antes de cambiarla."
            )
        else:
            accept_tool(tool, entry.fingerprint, entry.effects, SERVER, repeatable=entry.repeatable)
            effects = ", ".join(sorted(entry.effects))
            operation = Definition.load(tool.offered).operation
            self.change("tool.accept", where, f"{effects}  {operation or ''}".rstrip())
            if operation and operation.method != "GET" and entry.effects == {Effect.READ}:
                self.notice(
                    "not_only_reads",
                    f"{where}: usa {operation.method} y se acepta como solo lectura. Compruébalo.",
                )

    def publish(self, wanted: Manifest) -> None:
        names = {(s.slug, t.name): t for s in wanted.servers for t in s.tools}
        # Antes se retiran todas las que sobran: así dos pueden intercambiar su nombre.
        for tool in self.tools():
            entry = names.get((tool.server.slug, tool.name))
            if tool.public_name and (entry is None or entry.public != tool.public_name):
                unpublish_tool(tool, SERVER)
                self.change("tool.unpublish", tool.public_name)
        for tool in self.tools():
            entry = names.get((tool.server.slug, tool.name))
            if entry is None or tool.public_name or not _is_accepted(tool, entry):
                continue
            if tool.state is State.MISSING:
                self.problems.append(
                    f"servers.{tool.server.slug}.tools.{tool.name}: su servidor ya no la ofrece."
                )
                continue
            publish_tool(tool, SERVER, entry.alias)
            self.change("tool.publish", entry.public)

    # --- Clientes

    def clients(self, wanted: Manifest) -> None:
        keys = _valid_keys(self.managed)
        known = {client.name for client in wanted.clients}
        for name in sorted({key.name for key in keys} - known):
            for key in (key for key in keys if key.name == name):
                revoke_key(key, SERVER)
            self.change("client.revoke", name)
        published = {tool.public_name: tool for tool in self.tools() if tool.public_name}
        for client in wanted.clients:
            mine = [key for key in keys if key.name == client.name]
            if not mine:
                self.notice(
                    "client_without_key",
                    f"clients.{client.name}: no tiene clave. Se la da "
                    f"«kronmcp client-key {client.name}».",
                )
            self._grants(client, mine, published)

    def _grants(
        self, client: ClientEntry, keys: list[ApiKey], published: Mapping[str, ServerTool]
    ) -> None:
        granted, withdrawn = set(), set()
        for key in keys:
            rows = Grant.objects.in_organization(self.organization).filter(key=key)
            has = {row.tool.public_name or "": row.tool for row in rows.select_related("tool")}
            for name in has.keys() - client.tools:
                withdraw_tool(has[name], key, SERVER)
                withdrawn.add(name)
            for name in (client.tools & published.keys()) - has.keys():
                grant_tool(published[name], key, SERVER)
                granted.add(name)
        for name in sorted(withdrawn):
            self.change("client.withdraw", client.name, name)
        for name in sorted(granted):
            self.change("client.grant", client.name, name)


def _valid_keys(managed: ManagedProject) -> list[ApiKey]:
    rows = ApiKey.objects.in_organization(managed.organization)
    return list(rows.filter(revoked_at=None, expires_at__gt=timezone.now()).order_by("created_at"))


def _same_credential(row: McpServer, wanted: Credential | None) -> bool:
    try:
        stored = reach(row).credential
    except UnreadableCredential:
        return False
    if stored is None or wanted is None:
        return stored is wanted
    return (stored.header, stored.value.reveal()) == (wanted.header, wanted.value.reveal())


def _is_accepted(tool: ServerTool, entry: ToolEntry) -> bool:
    return (
        tool.accepted is not None
        and fingerprint(tool.accepted.definition) == entry.fingerprint
        and tool.accepted.effects == sorted(entry.effects)
        and tool.accepted.repeatable == entry.repeatable
    )


def apply(
    manifest: Manifest,
    servers: Mapping[str, Server],
    discover: Discover,
    *,
    dry_run: bool = False,
) -> Report:
    """Todo o nada. Que un servidor no conteste solo impide aceptar algo suyo, no retirarlo."""
    return _run(manifest, servers, ask(manifest, servers, discover), dry_run=dry_run)


def plan(manifest: Manifest, servers: Mapping[str, Server], asked: Mapping[str, Asked]) -> Report:
    """Qué cambiaría, con lo que los servidores ya contestaron."""
    return _run(manifest, servers, asked, dry_run=True)


def _run(
    manifest: Manifest,
    servers: Mapping[str, Server],
    asked: Mapping[str, Asked],
    *,
    dry_run: bool,
) -> Report:
    report = Report()
    try:
        with transaction.atomic():
            managed = _managed(manifest.project)
            if managed is None:
                managed = _create(manifest.project)
                report.changes.append(Change("project.create", manifest.project))
            work = _Work(managed, asked, report)
            work.servers(manifest, servers)
            work.accept(manifest)
            work.publish(manifest)
            work.clients(manifest)
            if work.problems:
                raise CannotApply(work.problems)
            transaction.set_rollback(dry_run)
    except IntegrityError:
        raise NotApplied("Otro proceso lo está aplicando. Repítelo.") from None
    return report


def issue_key(manifest: Manifest, name: str, days: int, *, replace: bool) -> Secret[str]:
    """Una clave para un cliente del archivo, con sus permisos. No se puede volver a enseñar."""
    return _issue(manifest, name, name, days, replace=replace)[1]


# Con espacios: ningún cliente del archivo se puede llamar así. Si el proceso muere antes de
# revocarla, el siguiente «apply» la retira, y si no caduca en un día.
CHECK = "kronmcp doctor"


@contextmanager
def temporary_key(manifest: Manifest, name: str) -> Iterator[Secret[str]]:
    """Para probar lo que ve un cliente sin conocer su clave, que nadie guarda."""
    key, value = _issue(manifest, name, CHECK, 1, replace=False)
    try:
        yield value
    finally:
        revoke_key(key, SERVER)


@transaction.atomic
def _issue(
    manifest: Manifest, name: str, label: str, days: int, *, replace: bool
) -> tuple[ApiKey, Secret[str]]:
    client = next((client for client in manifest.clients if client.name == name), None)
    if client is None:
        raise NotApplied("El archivo no declara ese cliente.")
    managed = _managed(manifest.project)
    rows = ServerTool.objects.in_organization(managed.organization) if managed else None
    published = {} if rows is None else {tool.public_name: tool for tool in rows}
    if managed is None or client.tools - published.keys():
        raise NotApplied("El archivo no está aplicado: ejecuta antes «kronmcp apply».")
    if replace:
        for old in _valid_keys(managed):
            if old.name == name:
                revoke_key(old, SERVER)
    key, value = create_key(managed.project, label, days, SERVER)
    for public in sorted(client.tools):
        grant_tool(published[public], key, SERVER)
    return key, value

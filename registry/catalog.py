"""Servicios del registro privado de servidores MCP por organización (T2-12, ADR-15).

- Gestiona entradas con versiones inmutables, procedencia, historial y retirada con aviso.
- Permite importar del registro oficial MCP solo si la instalación habilita ``KRONMCP_REGISTRY_URL``
  y pasando toda salida por ``core.net.Guard``; lo importado entra siempre apagado (``disabled``)
  y jamás crea servidores activos ni concede herramientas sin revisión humana.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from django.db import IntegrityError, transaction

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.errors import BlockedAddress, KronError, UnsafeDefinition
from core.net import Guard, address
from core.registry_client import fetch_official_registry_sync
from registry.models import (
    SLUG_LENGTH,
    URL_LENGTH,
    CatalogEntry,
    CatalogHistory,
    CatalogVersion,
    McpServer,
)
from registry.services import create_server
from tenancy.models import Organization
from tenancy.services import valid_name
from tools.catalog import (
    MAX_DESCRIPTION,
    MAX_PROVENANCE,
    CatalogProvenance,
    CatalogStatus,
    catalog_version_digest,
    clean_text,
    parse_official_registry_payload,
    valid_version,
)
from tools.model import SLUG


class CatalogError(KronError):
    code = "catalog_error"


class CatalogImportDisabled(CatalogError):
    code = "catalog_import_disabled"


@dataclass(frozen=True)
class OfficialImportResult:
    imported: int
    skipped: tuple[str, ...]
    entries: tuple[CatalogEntry, ...]


@dataclass(frozen=True)
class AdoptionResult:
    server: McpServer
    version: CatalogVersion
    warning: str = ""


RegistryFetcher = Callable[..., Any]


def _check_slug(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) > SLUG_LENGTH or not SLUG.fullmatch(cleaned):
        raise CatalogError(
            f"El identificador lleva minúsculas, cifras y guiones; {SLUG_LENGTH} como mucho."
        )
    return cleaned


def _check_url(value: str) -> str:
    try:
        normalized = address(value)
    except BlockedAddress as err:
        raise CatalogError(str(err)) from None
    if len(normalized) > URL_LENGTH:
        raise CatalogError("La dirección es demasiado larga.")
    return normalized


def _actor_label(by: Author) -> str:
    return str(getattr(by, "email", "") or getattr(by, "id", "system"))


def create_catalog_entry(
    organization: Organization,
    slug: str,
    name: str,
    by: Author,
    *,
    provenance: CatalogProvenance = CatalogProvenance.MANUAL,
    source_url: str = "",
    description: str = "",
    upstream_name: str = "",
) -> CatalogEntry:
    """Crea una entrada en el catálogo privado (nace en estado ``disabled`` hasta tener versión)."""
    actor = authorize(by, Permission.SERVER_MANAGE, organization)
    clean_slug = _check_slug(slug)
    try:
        clean_name = valid_name(name)
        clean_desc = clean_text(description, max_length=MAX_DESCRIPTION, label="La descripción")
        clean_upstream = clean_text(upstream_name, max_length=200, label="El nombre de origen")
    except (ValueError, UnsafeDefinition) as err:
        raise CatalogError(str(err)) from None
    clean_source = _check_url(source_url) if source_url.strip() else ""
    prov = CatalogProvenance(provenance)
    try:
        with transaction.atomic():
            entry = CatalogEntry.objects.create(
                organization=organization,
                slug=clean_slug,
                name=clean_name,
                description=clean_desc,
                provenance=prov.value,
                source_url=clean_source,
                upstream_name=clean_upstream,
                status=CatalogStatus.DISABLED.value,
            )
            CatalogHistory.objects.create(
                organization_id=entry.organization_id,
                entry=entry,
                action="created",
                status=entry.status,
                actor=_actor_label(by)[:160],
            )
            record(
                "catalog.entry_created",
                actor,
                target=str(entry.id),
                organization=organization.id,
                provenance=prov.value,
            )
    except IntegrityError:
        raise CatalogError("Ya existe una entrada con ese identificador en el catálogo.") from None
    return entry


def add_catalog_version(
    entry: CatalogEntry,
    version: str,
    url: str,
    by: Author,
    *,
    provenance_note: str = "",
    changelog: str = "",
    imported_from: str = "",
) -> CatalogVersion:
    """Añade una versión inmutable al historial de una entrada del catálogo."""
    actor = authorize(by, Permission.SERVER_MANAGE, entry.organization)
    try:
        clean_ver = valid_version(version)
        clean_note = clean_text(
            provenance_note, max_length=MAX_PROVENANCE, label="La nota de procedencia"
        )
        clean_log = clean_text(
            changelog, max_length=MAX_DESCRIPTION, label="El registro de cambios"
        )
    except UnsafeDefinition as err:
        raise CatalogError(str(err)) from None
    clean_url = _check_url(url)
    clean_imported = _check_url(imported_from) if imported_from.strip() else ""
    try:
        with transaction.atomic():
            current = (
                CatalogEntry.objects.in_organization(entry.organization)
                .select_for_update()
                .filter(pk=entry.pk)
                .first()
            )
            if current is None:
                raise CatalogError("Esa entrada ya no existe en el catálogo.")
            if current.status == CatalogStatus.RETIRED.value:
                raise CatalogError("No se pueden añadir versiones a una entrada retirada.")
            digest = catalog_version_digest(current.slug, clean_ver, clean_url, clean_note)
            ver = CatalogVersion.objects.create(
                organization_id=current.organization_id,
                entry=current,
                version=clean_ver,
                url=clean_url,
                digest=digest,
                provenance_note=clean_note,
                changelog=clean_log,
                imported_from=clean_imported,
                status=CatalogStatus.DISABLED.value,
            )
            CatalogHistory.objects.create(
                organization_id=current.organization_id,
                entry=current,
                action="version_added",
                version=clean_ver,
                status=ver.status,
                actor=_actor_label(by)[:160],
            )
            record(
                "catalog.version_added",
                actor,
                target=str(current.id),
                organization=current.organization_id,
                version=clean_ver,
            )
    except IntegrityError:
        raise CatalogError("Esa versión ya existe para esta entrada del catálogo.") from None
    return ver


@transaction.atomic
def activate_catalog_entry(entry: CatalogEntry, version: str, by: Author) -> CatalogEntry:
    """Activa explícitamente una versión revisada de la entrada para que pueda adoptarse."""
    actor = authorize(by, Permission.SERVER_MANAGE, entry.organization)
    current = (
        CatalogEntry.objects.in_organization(entry.organization)
        .select_for_update()
        .filter(pk=entry.pk)
        .first()
    )
    if current is None:
        raise CatalogError("Esa entrada ya no existe en el catálogo.")
    if current.status == CatalogStatus.RETIRED.value:
        raise CatalogError("Una entrada retirada no puede reactivarse; crea otra nueva.")
    ver = (
        CatalogVersion.objects.in_organization(entry.organization)
        .select_for_update()
        .filter(entry=current, version=version.strip())
        .first()
    )
    if ver is None:
        raise CatalogError("No existe esa versión en el catálogo.")
    if ver.status == CatalogStatus.RETIRED.value:
        raise CatalogError("Esa versión está retirada y no puede activarse.")
    ver.status = CatalogStatus.ACTIVE.value
    ver.save(update_fields=["status"])
    current.current_version = ver
    current.status = CatalogStatus.ACTIVE.value
    current.deprecation_notice = ""
    current.save(update_fields=["current_version", "status", "deprecation_notice", "updated_at"])
    CatalogHistory.objects.create(
        organization_id=current.organization_id,
        entry=current,
        action="activated",
        version=ver.version,
        status=current.status,
        actor=_actor_label(by)[:160],
    )
    record(
        "catalog.entry_activated",
        actor,
        target=str(current.id),
        organization=current.organization_id,
        version=ver.version,
    )
    return current


@transaction.atomic
def deprecate_catalog_entry(
    entry: CatalogEntry,
    notice: str,
    by: Author,
    *,
    replacement_slug: str = "",
    version: str | None = None,
) -> CatalogEntry:
    """Marca como obsoleta una entrada o versión exigiendo un aviso claro de migración."""
    actor = authorize(by, Permission.SERVER_MANAGE, entry.organization)
    try:
        clean_notice = clean_text(notice, max_length=MAX_DESCRIPTION, label="El aviso")
    except UnsafeDefinition as err:
        raise CatalogError(str(err)) from None
    if not clean_notice:
        raise CatalogError("La obsolescencia exige un aviso visible para quien la use.")
    clean_replacement = _check_slug(replacement_slug) if replacement_slug.strip() else ""
    current = (
        CatalogEntry.objects.in_organization(entry.organization)
        .select_for_update()
        .filter(pk=entry.pk)
        .first()
    )
    if current is None:
        raise CatalogError("Esa entrada ya no existe en el catálogo.")
    if current.status == CatalogStatus.RETIRED.value:
        raise CatalogError("La entrada ya está retirada.")
    target_version = ""
    if version is not None and version.strip():
        ver = (
            CatalogVersion.objects.in_organization(entry.organization)
            .select_for_update()
            .filter(entry=current, version=version.strip())
            .first()
        )
        if ver is None:
            raise CatalogError("No existe esa versión en el catálogo.")
        ver.status = CatalogStatus.DEPRECATED.value
        ver.deprecation_notice = clean_notice
        ver.save(update_fields=["status", "deprecation_notice"])
        target_version = ver.version
        if current.current_version_id == ver.id:
            current.status = CatalogStatus.DEPRECATED.value
            current.deprecation_notice = clean_notice
            current.replacement_slug = clean_replacement
            current.save(
                update_fields=["status", "deprecation_notice", "replacement_slug", "updated_at"]
            )
    else:
        current.status = CatalogStatus.DEPRECATED.value
        current.deprecation_notice = clean_notice
        current.replacement_slug = clean_replacement
        current.save(
            update_fields=["status", "deprecation_notice", "replacement_slug", "updated_at"]
        )
        if current.current_version_id is not None:
            CatalogVersion.objects.in_organization(entry.organization).filter(
                pk=current.current_version_id
            ).update(status=CatalogStatus.DEPRECATED.value, deprecation_notice=clean_notice)
            target_version = (
                CatalogVersion.objects.in_organization(entry.organization)
                .filter(pk=current.current_version_id)
                .values_list("version", flat=True)
                .first()
                or ""
            )
    CatalogHistory.objects.create(
        organization_id=current.organization_id,
        entry=current,
        action="deprecated",
        version=target_version,
        status=CatalogStatus.DEPRECATED.value,
        notice=clean_notice,
        actor=_actor_label(by)[:160],
    )
    record(
        "catalog.entry_deprecated",
        actor,
        target=str(current.id),
        organization=current.organization_id,
        version=target_version or "entry",
    )
    return current


@transaction.atomic
def retire_catalog_entry(entry: CatalogEntry, notice: str, by: Author) -> CatalogEntry:
    """Retira definitivamente una entrada con aviso obligatorio; impide nuevas adopciones."""
    actor = authorize(by, Permission.SERVER_MANAGE, entry.organization)
    try:
        clean_notice = clean_text(notice, max_length=MAX_DESCRIPTION, label="El aviso de retirada")
    except UnsafeDefinition as err:
        raise CatalogError(str(err)) from None
    if not clean_notice:
        raise CatalogError("Retirar una entrada del catálogo exige escribir el motivo o aviso.")
    current = (
        CatalogEntry.objects.in_organization(entry.organization)
        .select_for_update()
        .filter(pk=entry.pk)
        .first()
    )
    if current is None:
        raise CatalogError("Esa entrada ya no existe en el catálogo.")
    current.status = CatalogStatus.RETIRED.value
    current.deprecation_notice = clean_notice
    current.save(update_fields=["status", "deprecation_notice", "updated_at"])
    CatalogVersion.objects.in_organization(entry.organization).filter(entry=current).update(
        status=CatalogStatus.RETIRED.value, deprecation_notice=clean_notice
    )
    CatalogHistory.objects.create(
        organization_id=current.organization_id,
        entry=current,
        action="retired",
        status=CatalogStatus.RETIRED.value,
        notice=clean_notice,
        actor=_actor_label(by)[:160],
    )
    record(
        "catalog.entry_retired",
        actor,
        target=str(current.id),
        organization=current.organization_id,
    )
    return current


def import_official_catalog(
    organization: Organization,
    registry_url: str | None,
    by: Author,
    *,
    guard: Guard,
    query: str = "",
    limit: int = 25,
    fetcher: RegistryFetcher = fetch_official_registry_sync,
) -> OfficialImportResult:
    """Importa metadatos del registro oficial MCP (requiere configuración explícita).

    ADR-15: todo lo importado entra siempre apagado (``disabled``) y nunca crea servidores activos.
    """
    actor = authorize(by, Permission.SERVER_MANAGE, organization)
    if not registry_url:
        raise CatalogImportDisabled(
            "La importación del registro oficial está apagada. "
            "Define KRONMCP_REGISTRY_URL para activarla."
        )
    payload = fetcher(registry_url, guard, query=query, limit=limit)
    try:
        specs, skipped = parse_official_registry_payload(payload)
    except UnsafeDefinition as err:
        raise CatalogError(str(err)) from None

    touched: list[CatalogEntry] = []
    imported_count = 0
    actor_text = _actor_label(by)
    clean_registry = _check_url(registry_url)

    with transaction.atomic():
        for spec in specs:
            entry = (
                CatalogEntry.objects.in_organization(organization)
                .select_for_update()
                .filter(slug=spec.slug)
                .first()
            )
            if entry is None:
                entry = CatalogEntry.objects.create(
                    organization=organization,
                    slug=spec.slug,
                    name=spec.name,
                    description=spec.description,
                    provenance=CatalogProvenance.OFFICIAL_REGISTRY.value,
                    source_url=spec.repository_url or clean_registry,
                    upstream_name=spec.upstream_name,
                    # ADR-15: siempre apagado al importar.
                    status=CatalogStatus.DISABLED.value,
                )
            elif entry.status == CatalogStatus.RETIRED.value:
                continue
            exists_ver = (
                CatalogVersion.objects.in_organization(organization)
                .filter(entry=entry, version=spec.version)
                .exists()
            )
            if not exists_ver:
                CatalogVersion.objects.create(
                    organization=organization,
                    entry=entry,
                    version=spec.version,
                    url=spec.url,
                    digest=spec.digest,
                    provenance_note=spec.repository_url or spec.upstream_name,
                    imported_from=clean_registry,
                    # ADR-15: la versión importada entra siempre apagada.
                    status=CatalogStatus.DISABLED.value,
                )
                CatalogHistory.objects.create(
                    organization_id=entry.organization_id,
                    entry=entry,
                    action="imported",
                    version=spec.version,
                    status=CatalogStatus.DISABLED.value,
                    actor=actor_text[:160],
                )
                imported_count += 1
            touched.append(entry)
        record(
            "catalog.official_imported",
            actor,
            target=str(organization.id),
            organization=organization.id,
            imported=imported_count,
            skipped=len(skipped),
        )
    return OfficialImportResult(imported=imported_count, skipped=skipped, entries=tuple(touched))


@transaction.atomic
def adopt_catalog_version(
    entry: CatalogEntry,
    server_slug: str,
    by: Author,
    *,
    version: str | None = None,
) -> AdoptionResult:
    """Registra un servidor MCP a partir de una versión activa (o con aviso si está obsoleta).

    El servidor nacido sigue el camino normal: comprobar, revisar, aceptar, publicar y conceder.
    """
    actor = authorize(by, Permission.SERVER_MANAGE, entry.organization)
    current = (
        CatalogEntry.objects.in_organization(entry.organization)
        .select_for_update()
        .filter(pk=entry.pk)
        .first()
    )
    if current is None:
        raise CatalogError("Esa entrada ya no existe en el catálogo.")
    if current.status == CatalogStatus.DISABLED.value:
        raise CatalogError("Esta entrada está apagada: revísala y actívala antes de adoptarla.")
    if current.status == CatalogStatus.RETIRED.value:
        raise CatalogError(
            f"Esta entrada está retirada y no puede adoptarse: {current.deprecation_notice}"
        )
    if version is not None and version.strip():
        ver = (
            CatalogVersion.objects.in_organization(entry.organization)
            .filter(entry=current, version=version.strip())
            .first()
        )
    elif current.current_version_id is not None:
        ver = (
            CatalogVersion.objects.in_organization(entry.organization)
            .filter(pk=current.current_version_id)
            .first()
        )
    else:
        ver = None
    if ver is None:
        raise CatalogError("No hay una versión seleccionada válida para adoptar.")
    if ver.status == CatalogStatus.DISABLED.value:
        raise CatalogError("Esa versión está apagada: actívala primero.")
    if ver.status == CatalogStatus.RETIRED.value:
        raise CatalogError("Esa versión está retirada y no puede adoptarse.")

    warning = ""
    if (
        current.status == CatalogStatus.DEPRECATED.value
        or ver.status == CatalogStatus.DEPRECATED.value
    ):
        warning = ver.deprecation_notice or current.deprecation_notice

    server = create_server(current.organization, server_slug, ver.url, None, by)
    CatalogHistory.objects.create(
        organization_id=current.organization_id,
        entry=current,
        action="adopted",
        version=ver.version,
        status=current.status,
        notice=warning,
        actor=_actor_label(by)[:160],
    )
    record(
        "catalog.server_adopted",
        actor,
        target=str(current.id),
        organization=current.organization_id,
        server=str(server.id),
        version=ver.version,
    )
    return AdoptionResult(server=server, version=ver, warning=warning)

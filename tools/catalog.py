"""Validación y análisis puro del catálogo privado e importación oficial MCP (T2-12, ADR-15).

Todo lo recibido de un registro externo es dato hostil: se rechazan caracteres invisibles,
URLs inválidas o con credenciales, nombres vacíos y servidores solo STDIO (hasta T3-01).
"""

import hashlib
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from core.errors import BlockedAddress, UnsafeDefinition
from core.net import address
from tools.model import SLUG, hidden
from tools.schema import canonical

VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
MAX_IMPORT_ITEMS = 100
MAX_DESCRIPTION = 1000
MAX_PROVENANCE = 500
_REMOTE_TYPES = frozenset({"streamable-http", "http", "sse"})


class CatalogProvenance(StrEnum):
    MANUAL = "manual"
    INTERNAL = "internal"
    OFFICIAL_REGISTRY = "official_registry"


class CatalogStatus(StrEnum):
    DISABLED = "disabled"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    RETIRED = "retired"


@dataclass(frozen=True)
class ImportedServerSpec:
    """Entrada verificada procedente de un registro MCP externo; entra siempre apagada."""

    slug: str
    upstream_name: str
    name: str
    version: str
    url: str
    description: str
    repository_url: str
    digest: str


def valid_version(value: str) -> str:
    cleaned = value.strip()
    if not VERSION_RE.fullmatch(cleaned) or hidden(cleaned):
        raise UnsafeDefinition(
            "La versión debe empezar por letra o cifra y usar solo letras, cifras, ., _, + o -."
        )
    return cleaned


def clean_text(value: str, *, max_length: int, label: str) -> str:
    cleaned = value.strip()
    if len(cleaned) > max_length:
        raise UnsafeDefinition(f"{label} supera {max_length} caracteres.")
    if hidden(cleaned):
        raise UnsafeDefinition(f"{label} contiene caracteres invisibles o de control.")
    return cleaned


def catalog_version_digest(
    slug: str,
    version: str,
    url: str,
    provenance_note: str = "",
) -> str:
    payload = canonical([slug, version, url, provenance_note])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _slug_from_upstream(raw_name: str) -> str:
    lowered = raw_name.lower()
    collapsed = re.sub(r"[^a-z0-9]+", "-", lowered).strip("-")
    slug = collapsed[:30].strip("-")
    if not slug or not SLUG.fullmatch(slug):
        digest = hashlib.sha256(raw_name.encode("utf-8")).hexdigest()[:8]
        return f"srv-{digest}"
    return slug


def _extract_remote_url(server_obj: dict[str, Any]) -> str | None:
    remotes = server_obj.get("remotes")
    if isinstance(remotes, list):
        for remote in remotes:
            if not isinstance(remote, dict):
                continue
            rtype = str(remote.get("type", "")).lower()
            raw_url = remote.get("url")
            if rtype in _REMOTE_TYPES and isinstance(raw_url, str) and raw_url.strip():
                return raw_url.strip()
    direct = server_obj.get("url")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    return None


def parse_official_registry_payload(
    payload: Any, *, max_items: int = MAX_IMPORT_ITEMS
) -> tuple[tuple[ImportedServerSpec, ...], tuple[str, ...]]:
    """Convierte JSON del registro oficial MCP en especificaciones verificadas y omitidas."""
    if not isinstance(payload, dict) or not isinstance(payload.get("servers"), list):
        raise UnsafeDefinition("El documento del registro MCP debe incluir una lista «servers».")
    raw_servers = payload["servers"]
    if len(raw_servers) > max_items:
        raise UnsafeDefinition(f"El registro devolvió más de {max_items} servidores por página.")

    imported: list[ImportedServerSpec] = []
    skipped: list[str] = []
    seen_pairs: set[tuple[str, str]] = set()

    for entry in raw_servers:
        if not isinstance(entry, dict):
            skipped.append("entrada inválida")
            continue
        raw_inner = entry.get("server")
        server_obj: dict[str, Any] = raw_inner if isinstance(raw_inner, dict) else entry
        raw_name = server_obj.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip() or hidden(raw_name):
            skipped.append("nombre inválido")
            continue
        upstream_name = raw_name.strip()[:200]
        raw_version = server_obj.get("version")
        if not isinstance(raw_version, str):
            skipped.append(f"{upstream_name}: sin versión")
            continue
        try:
            version = valid_version(raw_version)
        except UnsafeDefinition:
            skipped.append(f"{upstream_name}: versión no válida")
            continue

        raw_remote = _extract_remote_url(server_obj)
        if raw_remote is None:
            skipped.append(f"{upstream_name}: sin extremo HTTP remoto")
            continue
        try:
            normalized_url = address(raw_remote)
        except BlockedAddress:
            skipped.append(f"{upstream_name}: dirección no válida")
            continue

        raw_desc = server_obj.get("description")
        desc = ""
        if isinstance(raw_desc, str):
            if hidden(raw_desc):
                skipped.append(f"{upstream_name}: descripción con caracteres invisibles")
                continue
            desc = raw_desc.strip()[:MAX_DESCRIPTION]

        repo_url = ""
        repo = server_obj.get("repository")
        if isinstance(repo, dict) and isinstance(repo.get("url"), str) and repo["url"].strip():
            try:
                repo_url = address(repo["url"].strip())[:MAX_PROVENANCE]
            except BlockedAddress:
                repo_url = ""

        slug = _slug_from_upstream(upstream_name)
        pair = (slug, version)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)

        raw_title = server_obj.get("title")
        display = (
            raw_title.strip()[:120]
            if isinstance(raw_title, str) and raw_title.strip() and not hidden(raw_title)
            else upstream_name[:120]
        )
        digest = catalog_version_digest(slug, version, normalized_url, repo_url or upstream_name)
        imported.append(
            ImportedServerSpec(
                slug=slug,
                upstream_name=upstream_name,
                name=display,
                version=version,
                url=normalized_url,
                description=desc,
                repository_url=repo_url,
                digest=digest,
            )
        )
    return tuple(imported), tuple(skipped)

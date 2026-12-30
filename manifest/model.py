"""Leer ``kronmcp.toml`` y comprobarlo, sin red ni base de datos (ADR-22).

Los avisos dicen dónde está el fallo y qué se admite, nunca el valor: puede ser un secreto que
alguien escribió ahí.
"""

import json
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

from core.errors import InvalidCredential, KronError, UnsafeDefinition
from core.net import address
from core.secret import Secret
from tools.model import Effect, namespaced
from tools.schema import Checker, InvalidValue, Schema, canonical
from tools.server import Credential, Document, Server

SCHEMA: dict[str, Any] = json.loads(files("manifest").joinpath("schema.json").read_text("utf-8"))
_CHECKER = Checker(Schema.accept(SCHEMA))
MAX_SECRET = 8 * 1024
MAX_DOCUMENT = 8 * 1024 * 1024


class InvalidManifest(KronError):
    """Todos los fallos que se conocen a la vez: quien corrige no va de uno en uno."""

    code = "invalid_manifest"

    def __init__(self, problems: list[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class SecretSource:
    header: str | None
    file: str | None
    env: str | None


@dataclass(frozen=True)
class ToolEntry:
    name: str
    public: str
    effects: frozenset[Effect]
    fingerprint: str
    alias: str
    repeatable: bool = False


@dataclass(frozen=True)
class ServerEntry:
    slug: str
    url: str
    # Solo en una API: dirección o archivo OpenAPI.
    openapi: str | None
    credential: SecretSource | None
    tools: tuple[ToolEntry, ...]
    # Solo en una API: archivo local REST escrito a mano o GraphQL fijado.
    rest: str | None = None
    graphql: str | None = None


@dataclass(frozen=True)
class ClientEntry:
    name: str
    tools: frozenset[str]


@dataclass(frozen=True)
class Manifest:
    project: str
    servers: tuple[ServerEntry, ...]
    clients: tuple[ClientEntry, ...]


def _where(path: tuple[str, ...]) -> str:
    text = ".".join(path) or "kronmcp.toml"
    return "".join(char if char.isprintable() else "�" for char in text)[:200]


def _explain(error: InvalidValue, document: Any) -> str:
    """Del esquema sale también qué se admite: es la única descripción del formato."""
    node, value = SCHEMA, document
    for step in error.path:
        properties = node.get("properties", {})
        node = properties.get(step) or node.get("additionalProperties") or node.get("items") or {}
        value = value[int(step)] if isinstance(value, list) else value[step]
    where = _where(error.path)
    if error.rule == "additionalProperties":
        return f"{where}: tiene un campo que no existe. Admite: {', '.join(node['properties'])}."
    if error.rule == "required":
        missing = [name for name in node["required"] if name not in value]
        return f"{where}: falta {', '.join(missing)}."
    if "enum" in node:
        return f"{where}: no es válido. Admite: {', '.join(node['enum'])}."
    return f"{where}: no es válido. {node.get('description', '')}".strip()


def _credential(where: str, data: Mapping[str, str], problems: list[str]) -> SecretSource:
    if ("file" in data) == ("env" in data):
        problems.append(f"{where}: hace falta «file» o «env», uno de los dos.")
    return SecretSource(data.get("header"), data.get("file"), data.get("env"))


def _is_address(text: str) -> bool:
    return text.lower().startswith(("http://", "https://"))


def _address(where: str, text: str, problems: list[str]) -> str:
    try:
        url = address(text)
    except KronError as error:
        problems.append(f"{where}: {error}")
        return ""
    if "?" in url or "#" in url:
        problems.append(f"{where}: no admite «?» ni «#». Una clave va en credential.")
    return url


def _server(slug: str, data: Mapping[str, Any], problems: list[str]) -> ServerEntry:
    where = f"servers.{slug}"
    url = ""
    openapi = data.get("openapi")
    rest = data.get("rest")
    graphql = data.get("graphql")
    specs = [item for item in (openapi, rest, graphql) if item is not None]
    if ("mcp" in data) == ("api" in data):
        problems.append(f"{where}: hace falta «mcp» o «api», uno de los dos.")
    elif "mcp" in data and specs:
        problems.append(f"{where}: «api» y «openapi», «rest» o «graphql» van juntos.")
    elif "api" in data and len(specs) != 1:
        problems.append(
            f"{where}: «api» y uno (y solo uno) de «openapi», «rest» o «graphql» van juntos."
        )
    else:
        kind = "mcp" if "mcp" in data else "api"
        url = _address(f"{where}.{kind}", data[kind], problems)
    if openapi is not None and _is_address(openapi):
        openapi = _address(f"{where}.openapi", openapi, problems)
    if rest is not None and _is_address(rest):
        problems.append(f"{where}.rest: debe ser un archivo local, no una dirección de red.")
    if graphql is not None and _is_address(graphql):
        problems.append(f"{where}.graphql: debe ser un archivo local, no una dirección de red.")
    credential = data.get("credential")
    tools = []
    for name, entry in data.get("tools", {}).items():
        alias = entry.get("alias", "")
        try:
            public = namespaced(slug, alias or name)
        except ValueError:
            problems.append(f"{where}.tools.{name}: el nombre público no cabe. Ponle un alias.")
            continue
        effects = frozenset(map(Effect, entry["effects"]))
        repeatable = bool(entry.get("repeatable", False))
        if repeatable and Effect.IRREVERSIBLE in effects:
            problems.append(
                f"{where}.tools.{name}: una herramienta irreversible no puede ser repetible."
            )
            continue
        tools.append(ToolEntry(name, public, effects, entry["fingerprint"], alias, repeatable))
    return ServerEntry(
        slug,
        url,
        openapi,
        None if credential is None else _credential(f"{where}.credential", credential, problems),
        tuple(tools),
        rest=rest,
        graphql=graphql,
    )


def parse(text: str) -> Manifest:
    try:
        document = tomllib.loads(text)
        canonical(document)
        _CHECKER.check(document)
    except tomllib.TOMLDecodeError as error:
        # Sin el mensaje original: puede citar lo que hay en la línea.
        place = f"línea {error.lineno}, columna {error.colno}"
        raise InvalidManifest([f"kronmcp.toml: no es TOML válido en la {place}."]) from None
    except UnsafeDefinition:
        raise InvalidManifest(["kronmcp.toml: no admite fechas ni números especiales."]) from None
    except InvalidValue as error:
        raise InvalidManifest([_explain(error, document)]) from None
    problems: list[str] = []
    servers = tuple(
        _server(slug, data, problems) for slug, data in document.get("servers", {}).items()
    )
    names = [tool.public for server in servers for tool in server.tools]
    problems += [
        f"servers: dos herramientas se publicarían como {name}. Ponle un alias a una."
        for name in sorted({name for name in names if names.count(name) > 1})
    ]
    clients = tuple(
        ClientEntry(name, frozenset(data["tools"]))
        for name, data in document.get("clients", {}).items()
    )
    for client in clients:
        problems += [
            f"clients.{client.name}.tools: {name} no está declarada en ningún servidor."
            for name in sorted(client.tools - set(names))
        ]
    if problems:
        raise InvalidManifest(problems)
    return Manifest(document["project"], servers, clients)


def read_credential(
    server: ServerEntry, folder: Path, environment: Mapping[str, str]
) -> Credential | None:
    source = server.credential
    if source is None:
        return None
    where = f"servers.{server.slug}.credential"
    if source.env is not None:
        value = environment.get(source.env, "")
    else:
        try:
            with (folder / (source.file or "")).open(encoding="utf-8") as file:
                value = file.read(MAX_SECRET).rstrip("\r\n")
        except OSError, UnicodeDecodeError, ValueError:
            raise InvalidManifest([f"{where}.file: no se puede leer ese archivo."]) from None
    try:
        if not value:
            raise InvalidCredential("está vacía o no existe.")
        secret = Secret(value)
        return Credential(source.header, secret) if source.header else Credential.bearer(secret)
    except InvalidCredential as error:
        raise InvalidManifest([f"{where}: {error}"]) from None


def _read_local_document(where: str, relative: str, folder: Path, fmt: str) -> Document:
    try:
        with (folder / relative).open(encoding="utf-8-sig") as file:
            text = file.read(MAX_DOCUMENT + 1)
    except OSError, UnicodeDecodeError, ValueError:
        raise InvalidManifest([f"{where}: no se puede leer ese archivo."]) from None
    if not text or len(text) > MAX_DOCUMENT:
        raise InvalidManifest([f"{where}: ese archivo está vacío o es enorme."])
    return Document(text=text, format=fmt)


def read_server(server: ServerEntry, folder: Path, environment: Mapping[str, str]) -> Server:
    """Con lo que el archivo solo cita: su secreto y su OpenAPI, REST o GraphQL."""
    credential = read_credential(server, folder, environment)
    document = None
    if server.openapi is not None and _is_address(server.openapi):
        document = Document(url=server.openapi, format="openapi")
    elif server.openapi is not None:
        document = _read_local_document(
            f"servers.{server.slug}.openapi", server.openapi, folder, "openapi"
        )
    elif server.rest is not None:
        document = _read_local_document(f"servers.{server.slug}.rest", server.rest, folder, "rest")
    elif server.graphql is not None:
        document = _read_local_document(
            f"servers.{server.slug}.graphql", server.graphql, folder, "graphql"
        )
    return Server(server.slug, server.url, credential, openapi=document)

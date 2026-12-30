"""Definición, validación, diferencias y publicación de recursos, plantillas y prompts (T2-03).

Mismo principio que las herramientas (``tools/model.py``): todo lo que viene de un servidor ajeno
es texto hostil; se rechazan caracteres invisibles, se descartan anotaciones ajenas, se aplica
prefijo inequívoco del servidor (A-20) y en plantillas de URI se prohíbe el cruce de rutas (A-23).
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import quote, unquote

from core.errors import UnsafeDefinition
from tools.model import (
    MAX_TEXT,
    NEEDS_APPROVAL,
    PUBLIC_NAME,
    SLUG,
    UPSTREAM_NAME,
    Difference,
    Effect,
    fingerprint,
    hidden,
    namespaced,
)
from tools.schema import canonical

MAX_URI = 2000
MAX_ARGS = 50
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]{0,31}:.+")
_VAR = re.compile(r"\{([A-Za-z0-9_.-]{1,64})\}")
_FORBIDDEN_VALUE = re.compile(r"[/\\%;?#\x00-\x1f\x7f]")
_SAFE_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class CapabilityKind(StrEnum):
    RESOURCE = "resource"
    RESOURCE_TEMPLATE = "resource_template"
    PROMPT = "prompt"


def _check_text(value: str | None, *, label: str, max_len: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    if len(value) > max_len:
        raise UnsafeDefinition(f"{label} supera {max_len} caracteres.")
    if hidden(value):
        raise UnsafeDefinition(f"{label} contiene caracteres invisibles o de control.")
    return value


def _check_uri(value: str, *, allow_braces: bool) -> str:
    if not value or len(value) > MAX_URI:
        raise UnsafeDefinition("La URI está vacía o supera el máximo permitido.")
    if any(ch.isspace() for ch in value) or hidden(value):
        raise UnsafeDefinition("La URI contiene espacios o caracteres invisibles.")
    if not _SCHEME.fullmatch(value):
        raise UnsafeDefinition("La URI debe incluir un esquema válido (p. ej. docs://…).")
    if not allow_braces and ("{" in value or "}" in value):
        raise UnsafeDefinition("Un recurso fijo no puede llevar variables entre llaves.")
    return value


def _slug_part(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
    if not cleaned:
        cleaned = "item"
    return cleaned[:64]


def public_resource_uri(server: str, name: str, alias: str = "") -> str:
    """URI pública con prefijo del servidor: ``kronmcp://<server>/resources/<name>`` (A-20)."""
    if not SLUG.fullmatch(server):
        raise ValueError("identificador de servidor no válido")
    chosen = alias.strip() if alias else _slug_part(name)
    if not _SAFE_SLUG.fullmatch(chosen):
        raise ValueError("el nombre del recurso no es válido: ponle un alias")
    return f"kronmcp://{server}/resources/{chosen}"


def public_template_uri(server: str, name: str, variables: tuple[str, ...], alias: str = "") -> str:
    """Plantilla pública con prefijo inequívoco del servidor y las variables declaradas."""
    if not SLUG.fullmatch(server):
        raise ValueError("identificador de servidor no válido")
    chosen = alias.strip() if alias else _slug_part(name)
    if not _SAFE_SLUG.fullmatch(chosen):
        raise ValueError("el nombre de la plantilla no es válido: ponle un alias")
    tail = "/".join(f"{{{var}}}" for var in variables)
    return f"kronmcp://{server}/templates/{chosen}/{tail}"


def public_prompt_name(server: str, name: str, alias: str = "") -> str:
    """Nombre público de un prompt: el mismo prefijo ``<server>__<name>`` que las herramientas."""
    return namespaced(server, alias or name)


@dataclass(frozen=True)
class ResourceDefinition:
    """Un recurso fijo ofrecido por un servidor MCP, ya comprobado."""

    name: str
    uri: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = None

    @classmethod
    def accept(
        cls,
        name: str,
        uri: str,
        *,
        title: str | None = None,
        description: str | None = None,
        mime_type: str | None = None,
    ) -> ResourceDefinition:
        clean_name = _check_text(name, label="El nombre del recurso", max_len=200)
        if not clean_name:
            raise UnsafeDefinition("El recurso necesita un nombre.")
        return cls(
            name=clean_name,
            uri=_check_uri(uri, allow_braces=False),
            title=_check_text(title, label="El título"),
            description=_check_text(description, label="La descripción"),
            mime_type=_check_text(mime_type, label="El tipo MIME", max_len=128),
        )

    @property
    def text(self) -> str:
        return canonical([self.name, self.uri, self.title, self.description, self.mime_type])

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.text)

    @classmethod
    def load(cls, text: str) -> ResourceDefinition:
        name, uri, title, description, mime_type = json.loads(text)
        return cls.accept(name, uri, title=title, description=description, mime_type=mime_type)


@dataclass(frozen=True)
class TemplateDefinition:
    """Una plantilla de recursos MCP (RFC 6570 simple), ya comprobada."""

    name: str
    uri_template: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = None

    @classmethod
    def accept(
        cls,
        name: str,
        uri_template: str,
        *,
        title: str | None = None,
        description: str | None = None,
        mime_type: str | None = None,
    ) -> TemplateDefinition:
        clean_name = _check_text(name, label="El nombre de la plantilla", max_len=200)
        if not clean_name:
            raise UnsafeDefinition("La plantilla necesita un nombre.")
        checked = _check_uri(uri_template, allow_braces=True)
        # Solo expansión simple {nombre}; rechaza llaves sueltas o expresiones complejas.
        stripped = _VAR.sub("", checked)
        if "{" in stripped or "}" in stripped:
            raise UnsafeDefinition("La plantilla solo admite variables simples como {id}.")
        if not _VAR.search(checked):
            raise UnsafeDefinition("La plantilla debe declarar al menos una variable {nombre}.")
        return cls(
            name=clean_name,
            uri_template=checked,
            title=_check_text(title, label="El título"),
            description=_check_text(description, label="La descripción"),
            mime_type=_check_text(mime_type, label="El tipo MIME", max_len=128),
        )

    @property
    def variables(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_VAR.findall(self.uri_template)))

    @property
    def text(self) -> str:
        return canonical(
            [self.name, self.uri_template, self.title, self.description, self.mime_type]
        )

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.text)

    @classmethod
    def load(cls, text: str) -> TemplateDefinition:
        name, uri_template, title, description, mime_type = json.loads(text)
        return cls.accept(
            name, uri_template, title=title, description=description, mime_type=mime_type
        )


@dataclass(frozen=True)
class PromptArg:
    name: str
    title: str | None = None
    description: str | None = None
    required: bool = False


@dataclass(frozen=True)
class PromptDefinition:
    """Un prompt ofrecido por un servidor MCP, ya comprobado."""

    name: str
    title: str | None = None
    description: str | None = None
    arguments: tuple[PromptArg, ...] = ()

    @classmethod
    def accept(
        cls,
        name: str,
        *,
        title: str | None = None,
        description: str | None = None,
        arguments: tuple[PromptArg, ...] = (),
    ) -> PromptDefinition:
        if not UPSTREAM_NAME.fullmatch(name):
            raise UnsafeDefinition("El nombre del prompt tiene caracteres no admitidos.")
        if len(arguments) > MAX_ARGS:
            raise UnsafeDefinition(f"El prompt declara más de {MAX_ARGS} argumentos.")
        seen: set[str] = set()
        checked_args: list[PromptArg] = []
        for arg in arguments:
            if not UPSTREAM_NAME.fullmatch(arg.name) or arg.name in seen:
                raise UnsafeDefinition("El prompt tiene un argumento repetido o no válido.")
            seen.add(arg.name)
            checked_args.append(
                PromptArg(
                    name=arg.name,
                    title=_check_text(arg.title, label="El título del argumento"),
                    description=_check_text(arg.description, label="La descripción del argumento"),
                    required=bool(arg.required),
                )
            )
        return cls(
            name=name,
            title=_check_text(title, label="El título"),
            description=_check_text(description, label="La descripción"),
            arguments=tuple(checked_args),
        )

    @property
    def text(self) -> str:
        args_data = [[arg.name, arg.title, arg.description, arg.required] for arg in self.arguments]
        return canonical([self.name, self.title, self.description, args_data])

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.text)

    @classmethod
    def load(cls, text: str) -> PromptDefinition:
        name, title, description, raw_args = json.loads(text)
        args = tuple(PromptArg(a[0], a[1], a[2], bool(a[3])) for a in raw_args)
        return cls.accept(name, title=title, description=description, arguments=args)


CapabilityDefinition = ResourceDefinition | TemplateDefinition | PromptDefinition


def load_capability(kind: CapabilityKind, text: str) -> CapabilityDefinition:
    if kind is CapabilityKind.RESOURCE:
        return ResourceDefinition.load(text)
    if kind is CapabilityKind.RESOURCE_TEMPLATE:
        return TemplateDefinition.load(text)
    return PromptDefinition.load(text)


def capability_differences(
    before: CapabilityDefinition, after: CapabilityDefinition
) -> tuple[Difference, ...]:
    """Compara dos versiones de un recurso, plantilla o prompt campo a campo."""
    old = _as_map(before)
    new = _as_map(after)
    return tuple(
        Difference(f"/{key}", old.get(key), new.get(key))
        for key in sorted(old.keys() | new.keys())
        if old.get(key) != new.get(key)
    )


def _as_map(item: CapabilityDefinition) -> dict[str, str]:
    data: dict[str, Any]
    if isinstance(item, ResourceDefinition):
        data = {
            "name": item.name,
            "uri": item.uri,
            "title": item.title,
            "description": item.description,
            "mime_type": item.mime_type,
        }
    elif isinstance(item, TemplateDefinition):
        data = {
            "name": item.name,
            "uri_template": item.uri_template,
            "title": item.title,
            "description": item.description,
            "mime_type": item.mime_type,
        }
    else:
        data = {
            "name": item.name,
            "title": item.title,
            "description": item.description,
            "arguments": [[a.name, a.title, a.description, a.required] for a in item.arguments],
        }
    return {k: canonical(v) for k, v in data.items() if v is not None}


@dataclass(frozen=True)
class ResourcePublication:
    uri: str
    server: str
    definition: ResourceDefinition
    effects: frozenset[Effect]

    def __post_init__(self) -> None:
        if not SLUG.fullmatch(self.server):
            raise ValueError("identificador de servidor no válido")
        if not self.effects:
            raise ValueError("un recurso sin clasificar no se publica")

    @property
    def needs_approval(self) -> bool:
        return bool(self.effects & NEEDS_APPROVAL)


@dataclass(frozen=True)
class TemplatePublication:
    uri_template: str
    server: str
    definition: TemplateDefinition
    effects: frozenset[Effect]

    def __post_init__(self) -> None:
        if not SLUG.fullmatch(self.server):
            raise ValueError("identificador de servidor no válido")
        if not self.effects:
            raise ValueError("una plantilla sin clasificar no se publica")

    @property
    def needs_approval(self) -> bool:
        return bool(self.effects & NEEDS_APPROVAL)

    def match_and_expand(self, requested_uri: str) -> str | None:
        """Si ``requested_uri`` encaja con esta plantilla, devuelve la URI upstream segura."""
        if not requested_uri or len(requested_uri) > MAX_URI or hidden(requested_uri):
            return None
        prefix = self.uri_template.split("{", 1)[0]
        if not requested_uri.startswith(prefix):
            return None
        tail = requested_uri[len(prefix) :]
        variables = self.definition.variables
        segments = tail.split("/")
        if len(segments) != len(variables):
            return None
        values: dict[str, str] = {}
        for var, raw_seg in zip(variables, segments, strict=True):
            decoded = unquote(raw_seg)
            if not decoded or decoded in {".", ".."} or _FORBIDDEN_VALUE.search(decoded):
                return None
            values[var] = decoded

        def replace(match: re.Match[str]) -> str:
            return quote(values[match[1]], safe="!$&'()*+,=:@")

        return _VAR.sub(replace, self.definition.uri_template)


@dataclass(frozen=True)
class PromptPublication:
    name: str
    server: str
    definition: PromptDefinition
    effects: frozenset[Effect]

    def __post_init__(self) -> None:
        if not PUBLIC_NAME.fullmatch(self.name):
            raise ValueError("nombre público de prompt no válido")
        if not SLUG.fullmatch(self.server):
            raise ValueError("identificador de servidor no válido")
        if not self.effects:
            raise ValueError("un prompt sin clasificar no se publica")

    @property
    def needs_approval(self) -> bool:
        return bool(self.effects & NEEDS_APPROVAL)

    def validate_arguments(self, raw: Mapping[str, Any]) -> dict[str, str]:
        """Comprueba argumentos obligatorios y rechaza claves no declaradas o con control."""
        declared = {arg.name: arg for arg in self.definition.arguments}
        unknown = sorted(set(raw.keys()) - set(declared.keys()))
        if unknown:
            raise UnsafeDefinition(f"Argumentos no declarados en el prompt: {', '.join(unknown)}.")
        clean: dict[str, str] = {}
        for name, arg in declared.items():
            if name not in raw or raw[name] is None:
                if arg.required:
                    raise UnsafeDefinition(f"Falta el argumento obligatorio «{name}».")
                continue
            val = raw[name]
            if not isinstance(val, str):
                raise UnsafeDefinition(f"El argumento «{name}» debe ser texto.")
            if len(val) > MAX_TEXT or hidden(val):
                raise UnsafeDefinition(
                    f"El argumento «{name}» supera el límite o contiene caracteres de control."
                )
            clean[name] = val
        return clean


@dataclass(frozen=True)
class ResourceContent:
    uri: str
    mime_type: str | None = None
    text: str | None = None
    blob: str | None = None


@dataclass(frozen=True)
class ResourceReadResult:
    contents: tuple[ResourceContent, ...]


@dataclass(frozen=True)
class PromptMessageData:
    role: str
    content: dict[str, Any]


@dataclass(frozen=True)
class PromptGetResult:
    description: str | None
    messages: tuple[PromptMessageData, ...]

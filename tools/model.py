"""Definición, clasificación y publicación de una herramienta. Vocabulario de todo KronMCP."""

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from core.errors import UnsafeDefinition
from tools.schema import Schema, canonical, nodes

MAX_TEXT = 8 * 1024
# Subconjunto prudente del que recomienda MCP: hay clientes que no admiten puntos ni nombres largos.
PUBLIC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
UPSTREAM_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# Unir palabras y emojis es legítimo en varios idiomas; lo demás invisible, no.
_JOINERS = {"\u200c", "\u200d"}


class Effect(StrEnum):
    """Qué puede hacer. Lo decide quien administra, nunca las anotaciones del servidor (ADR-08)."""

    READ = "read"
    WRITE = "write"
    MODIFY = "modify"
    DELETE = "delete"
    EXECUTE = "execute"
    FINANCIAL = "financial"
    SENSITIVE = "sensitive"
    IRREVERSIBLE = "irreversible"


NEEDS_APPROVAL = frozenset(
    {Effect.DELETE, Effect.EXECUTE, Effect.FINANCIAL, Effect.SENSITIVE, Effect.IRREVERSIBLE}
)


def hidden(text: str) -> bool:
    """Si lleva algo que un modelo lee y una persona no ve al revisarlo."""
    return any(
        unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs"} and char not in {"\n", "\t"}
        for char in text
        if char not in _JOINERS
    )


@dataclass(frozen=True)
class Definition:
    """Una herramienta tal como la describe su servidor, ya comprobada. Inmutable."""

    name: str
    title: str | None
    description: str | None
    input: Schema
    output: Schema | None

    @classmethod
    def accept(
        cls,
        name: str,
        input_schema: object,
        *,
        title: str | None = None,
        description: str | None = None,
        output_schema: object = None,
    ) -> Definition:
        if not UPSTREAM_NAME.fullmatch(name):
            raise UnsafeDefinition("El nombre tiene caracteres que MCP no recomienda.")
        for text in (title, description):
            if text is not None and len(text) > MAX_TEXT:
                raise UnsafeDefinition(f"La descripción supera {MAX_TEXT} caracteres.")
        found = cls(
            name=name,
            title=title,
            description=description,
            input=Schema.accept(input_schema),
            output=None if output_schema is None else Schema.accept(output_schema),
        )
        if found.input.document.get("type") != "object":
            raise UnsafeDefinition("El esquema de entrada debe ser de tipo «object».")
        # También dentro de los esquemas: el modelo lee sus descripciones igual que la principal.
        everything = [title, description, found.input.document, output_schema]
        if any(isinstance(part, str) and hidden(part) for _, part in nodes(everything)):
            raise UnsafeDefinition("Contiene caracteres invisibles o de control.")
        return found

    @property
    def fingerprint(self) -> str:
        """Cambia si cambia cualquier cosa que vea un modelo."""
        parts = [self.name, self.title, self.description, self.input.text]
        parts.append(self.output.text if self.output else None)
        return hashlib.sha256(canonical(parts).encode()).hexdigest()


@dataclass(frozen=True)
class Publication:
    """Lo que una persona revisó y aceptó publicar. Los clientes ven esto, no al servidor."""

    name: str
    server: str
    definition: Definition
    effects: frozenset[Effect]
    # Sin decir nada, lo peligroso pide aprobación. Quitarla es una decisión explícita.
    approval: bool | None = field(default=None)

    def __post_init__(self) -> None:
        if not PUBLIC_NAME.fullmatch(self.name):
            raise ValueError("nombre público no válido")
        if not SLUG.fullmatch(self.server):
            raise ValueError("identificador de servidor no válido")
        if not self.effects:
            raise ValueError("una herramienta sin clasificar no se publica")

    @property
    def needs_approval(self) -> bool:
        return bool(self.effects & NEEDS_APPROVAL) if self.approval is None else self.approval

    @property
    def read_only(self) -> bool:
        return self.effects <= {Effect.READ, Effect.SENSITIVE}


@dataclass(frozen=True)
class Result:
    """Lo que devolvió la herramienta. ``content`` son bloques MCP como JSON, sin interpretar."""

    content: tuple[dict[str, Any], ...]
    structured: Any = None
    is_error: bool = False


def namespaced(server: str, tool: str) -> str:
    """``github`` y ``issues.create`` → ``github__issues_create``.

    El identificador del servidor no admite guion bajo: el primer ``__`` siempre separa.
    """
    name = f"{server}__{tool.replace('.', '_')}"
    if not SLUG.fullmatch(server) or not PUBLIC_NAME.fullmatch(name):
        raise ValueError("el nombre no cabe: ponle un alias")
    return name


@dataclass(frozen=True)
class Drift:
    """Diferencias entre lo publicado y lo que ofrece hoy el servidor."""

    added: frozenset[str]
    changed: frozenset[str]
    removed: frozenset[str]


def compare(published: tuple[Publication, ...], offered: tuple[Definition, ...]) -> Drift:
    """Un cambio de definición no se publica solo: es como se envenena una herramienta aceptada."""
    accepted = {item.definition.name: item.definition.fingerprint for item in published}
    current = {item.name: item.fingerprint for item in offered}
    return Drift(
        added=frozenset(current.keys() - accepted.keys()),
        changed=frozenset(n for n in current.keys() & accepted.keys() if current[n] != accepted[n]),
        removed=frozenset(accepted.keys() - current.keys()),
    )

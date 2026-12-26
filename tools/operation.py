"""La petición HTTP que hay detrás de una herramienta, si es de una API.

La acepta una persona junto con la definición: si la API cambia el método o la ruta, es otra. Los
argumentos rellenan huecos; no eligen servidor, ruta ni cabeceras.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

from core.errors import UnsafeDefinition
from tools.schema import InvalidValue

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MAX_PATH = 1000
_HOLE = re.compile(r"\{([A-Za-z0-9_.-]{1,64})\}")
_LITERAL = re.compile(r"[A-Za-z0-9._~!$&'()*+,=:@-]*")
# «/» y «\» cambian de ruta; «%», si alguien decodifica dos veces; «;», en servidores de Java.
_FORBIDDEN = re.compile(r"[/\\%;?#\x00-\x1f\x7f]")
BODY = "body"


def _dots(segment: str) -> bool:
    return segment in {".", ".."}


def _matches(template: str, segments: list[str]) -> bool:
    parts = template.strip("/").split("/")
    return len(parts) == len(segments) and all(
        _HOLE.search(part) or part.casefold() == segment.casefold()
        for part, segment in zip(parts, segments, strict=True)
    )


@dataclass(frozen=True)
class Operation:
    """``path`` es la ruta del documento, con sus huecos entre llaves."""

    method: str
    path: str
    # Argumentos que van en la dirección, tras «?». Los demás son huecos de la ruta o el cuerpo.
    query: tuple[str, ...] = ()
    body: bool = False
    # Rutas fijas de la misma API que un dato podría alcanzar: «/levels/catalog» desde
    # «/levels/{id}».
    avoid: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """También al leerla de la base, que se puede alterar."""
        if self.method not in METHODS:
            raise UnsafeDefinition("El método HTTP no se admite.")
        if not self.path.startswith("/") or len(self.path) > MAX_PATH:
            raise UnsafeDefinition("La ruta debe empezar por «/» y no ser enorme.")
        segments = self.path[1:].split("/")
        # Una «/» al final es legítima. Dos seguidas o un «..», no.
        if any(not part or _dots(part) for part in segments[:-1]) or _dots(segments[-1]):
            raise UnsafeDefinition("La ruta tiene partes vacías o puntos.")
        if not all(_LITERAL.fullmatch(_HOLE.sub("", part)) for part in segments):
            raise UnsafeDefinition("La ruta tiene caracteres que no se admiten.")
        names = [*self.holes, *self.query, *([BODY] if self.body else [])]
        if len(set(names)) != len(names):
            raise UnsafeDefinition("Dos datos de la operación se llaman igual.")

    @property
    def holes(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_HOLE.findall(self.path)))

    @property
    def parts(self) -> list[Any]:
        """Para guardarla. ``Operation.load`` la recupera."""
        return [self.method, self.path, [*self.query], self.body, [*self.avoid]]

    @classmethod
    def load(cls, parts: Any) -> Operation:
        method, path, query, body, avoid = parts
        return cls(method, path, tuple(query), body, tuple(avoid))

    def __str__(self) -> str:
        return f"{self.method} {self.path}"

    def target(self, arguments: Mapping[str, Any]) -> str:
        """Ruta y consulta, con los argumentos ya comprobados contra el esquema."""

        def fill(match: re.Match[str]) -> str:
            name = match[1]
            value = _text(name, arguments.get(name))
            if not value or _FORBIDDEN.search(value):
                raise InvalidValue((name,), "un dato de la ruta, sin / \\ % ; ? #")
            return value

        segments = [_HOLE.sub(fill, part) for part in self.path[1:].split("/")]
        compared = [part for part in segments if part]
        if any(_dots(part) for part in segments) or any(
            _matches(other, compared) for other in self.avoid
        ):
            raise InvalidValue(self.holes, "un dato que no lleve a otra ruta")
        path = "/" + "/".join(quote(part, safe="!$&'()*+,=:@") for part in segments)
        pairs = [
            (name, _text(name, item))
            for name in self.query
            if arguments.get(name) is not None
            for item in _items(arguments[name])
        ]
        return f"{path}?{urlencode(pairs)}" if pairs else path


def encodable(name: str, text: str) -> str:
    """JSON admite medio carácter suelto («\\ud800»), que no se puede enviar."""
    try:
        text.encode()
    except UnicodeEncodeError:
        raise InvalidValue((name,), "texto que se pueda codificar en UTF-8") from None
    return text


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _text(name: str, value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str | int | float):
        return encodable(name, str(value))
    raise InvalidValue((name,), "un texto, un número o un sí o no")


def overlapping(path: str, others: list[str]) -> tuple[str, ...]:
    """Las rutas de ``others`` a las que podría llegar un dato puesto en ``path``."""
    mine = path.strip("/").split("/")
    found = []
    for other in others:
        parts = other.strip("/").split("/")
        if other == path or len(parts) != len(mine):
            continue
        pairs = list(zip(mine, parts, strict=True))
        reachable = all(
            _HOLE.search(a) or _HOLE.search(b) or a.casefold() == b.casefold() for a, b in pairs
        )
        # Solo si la otra fija algo que esta deja libre: si no, son la misma forma.
        if reachable and any(_HOLE.search(a) and not _HOLE.search(b) for a, b in pairs):
            found.append(other)
    return tuple(sorted(found))

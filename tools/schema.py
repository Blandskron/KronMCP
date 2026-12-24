"""JSON Schema de servidores ajenos. Un esquema es entrada hostil: puede bloquear a quien valida.

``jsonschema-rs`` usa expresiones regulares de tiempo lineal y corta los ciclos. El paquete
``jsonschema`` de Python, no: un ``pattern`` malicioso detiene el proceso (ADR-07).
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, NoReturn

import jsonschema_rs

from core.errors import KronError, UnsafeDefinition

MAX_BYTES = 64 * 1024
MAX_DEPTH = 32
_DIALECTS = {
    "https://json-schema.org/draft/2020-12/schema": jsonschema_rs.Draft202012Validator,
    "http://json-schema.org/draft-07/schema": jsonschema_rs.Draft7Validator,
}
_DEFAULT = "https://json-schema.org/draft/2020-12/schema"


class InvalidValue(KronError):
    """Dice **dónde** y **qué regla** falla, sin repetir el valor: puede ser un secreto."""

    code = "invalid_input"

    def __init__(self, path: tuple[str, ...], rule: str) -> None:
        super().__init__(f"No cumple «{rule}» en {'/'.join(path) or 'la raíz'}.")
        self.path = path
        self.rule = rule


def canonical(document: object) -> str:
    """Una sola forma de escribir cada documento: sirve para guardar, comparar y resumir."""
    try:
        return json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise UnsafeDefinition("No es un documento JSON válido.") from error


def nodes(document: object) -> Iterator[tuple[int, object]]:
    """Cada valor y cada clave, con su profundidad. Sin recursión: la profundidad es ajena."""
    pending: list[tuple[int, object]] = [(0, document)]
    while pending:
        depth, node = pending.pop()
        yield depth, node
        if isinstance(node, dict):
            pending += [(depth + 1, part) for pair in node.items() for part in pair]
        elif isinstance(node, list):
            pending += [(depth + 1, part) for part in node]


def _no_network(uri: str) -> NoReturn:
    raise ValueError("no se descargan esquemas")


@dataclass(frozen=True)
class Schema:
    """Un esquema aceptado. ``text`` es su forma canónica, inmutable."""

    text: str

    @property
    def document(self) -> dict[str, Any]:
        found: dict[str, Any] = json.loads(self.text)
        return found

    @classmethod
    def accept(cls, document: object) -> Schema:
        """Lo rechaza antes de publicarlo, no en la primera llamada."""
        if not isinstance(document, dict):
            raise UnsafeDefinition("El esquema debe ser un objeto.")
        if any(depth > MAX_DEPTH for depth, _ in nodes(document)):
            raise UnsafeDefinition(f"El esquema supera {MAX_DEPTH} niveles.")
        text = canonical(document)
        if len(text.encode()) > MAX_BYTES:
            raise UnsafeDefinition(f"El esquema supera {MAX_BYTES} bytes.")
        schema = cls(text)
        Checker(schema)
        return schema


class Checker:
    """Compila una vez y comprueba muchas."""

    def __init__(self, schema: Schema) -> None:
        document = schema.document
        dialect = document.get("$schema", _DEFAULT)
        validator = _DIALECTS.get(dialect.rstrip("#")) if isinstance(dialect, str) else None
        if validator is None:
            raise UnsafeDefinition("Dialecto no admitido: solo JSON Schema 2020-12 y draft-07.")
        try:
            self._validator = validator(
                document, pattern_options=jsonschema_rs.RegexOptions(), retriever=_no_network
            )
        except (ValueError, jsonschema_rs.ReferencingError) as error:
            # El motivo original cita el esquema entero.
            raise UnsafeDefinition(
                "El esquema no es válido, usa una referencia externa o una expresión regular "
                "que no se puede comprobar en tiempo lineal."
            ) from error

    def check(self, value: object) -> None:
        for error in self._validator.iter_errors(value):
            path = tuple(str(part) for part in error.instance_path)
            rule = str(error.schema_path[-1]) if error.schema_path else "false"
            raise InvalidValue(path, rule)

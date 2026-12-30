"""Descripción de formularios a partir de un esquema JSON de entrada (T2-08).

Puro y sin dependencias de Django ni de red: cualquier texto procedente del esquema ajeno se
trata como dato plano que la plantilla escapa antes de mostrar.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from core.errors import KronError


class InvalidFormValue(KronError):
    code = "invalid_form_value"


@dataclass(frozen=True)
class SchemaField:
    """Un campo de primer nivel deducido del esquema JSON de entrada de una herramienta."""

    name: str
    field_type: str  # "string" | "integer" | "number" | "boolean" | "enum" | "json"
    required: bool
    title: str
    description: str
    enum: tuple[tuple[str, str], ...] = ()
    default_text: str = ""
    minimum: float | None = None
    maximum: float | None = None


def _primary_type(spec: Mapping[str, Any]) -> str:
    raw = spec.get("type")
    if isinstance(raw, list):
        non_null = [item for item in raw if item != "null"]
        raw = non_null[0] if non_null else "string"
    if raw in {"string", "integer", "number", "boolean"}:
        return str(raw)
    if raw in {"array", "object"}:
        return "json"
    return "string"


def _format_default(value: Any, field_type: str) -> str:
    if value is None:
        return ""
    if field_type == "boolean":
        return "true" if value else "false"
    if field_type in {"enum", "json"}:
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def extract_fields(document: Mapping[str, Any]) -> tuple[SchemaField, ...]:
    """Devuelve los campos declarados en ``properties`` de un esquema de tipo ``object``."""
    properties = document.get("properties")
    if not isinstance(properties, Mapping):
        return ()
    raw_required = document.get("required")
    required_set = set(raw_required) if isinstance(raw_required, list) else set()
    fields: list[SchemaField] = []
    for name, raw_spec in properties.items():
        if not isinstance(name, str) or not isinstance(raw_spec, Mapping):
            continue
        enum_raw = raw_spec.get("enum")
        if isinstance(enum_raw, list) and enum_raw:
            field_type = "enum"
            enum_choices = tuple(
                (
                    json.dumps(item, ensure_ascii=False),
                    item if isinstance(item, str) else json.dumps(item, ensure_ascii=False),
                )
                for item in enum_raw
            )
        else:
            field_type = _primary_type(raw_spec)
            enum_choices = ()
        title = str(raw_spec.get("title") or name)
        description = str(raw_spec.get("description") or "")
        default_text = (
            _format_default(raw_spec["default"], field_type) if "default" in raw_spec else ""
        )
        raw_min = raw_spec.get("minimum")
        raw_max = raw_spec.get("maximum")
        minimum = (
            float(raw_min)
            if isinstance(raw_min, (int, float)) and not isinstance(raw_min, bool)
            else None
        )
        maximum = (
            float(raw_max)
            if isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool)
            else None
        )
        fields.append(
            SchemaField(
                name=name,
                field_type=field_type,
                required=name in required_set,
                title=title,
                description=description,
                enum=enum_choices,
                default_text=default_text,
                minimum=minimum,
                maximum=maximum,
            )
        )
    return tuple(fields)


def parse_form_arguments(
    fields: Iterable[SchemaField], values: Mapping[str, str], *, prefix: str = "field__"
) -> dict[str, Any]:
    """Convierte los valores enviados desde el formulario generado al objeto de argumentos."""
    parsed: dict[str, Any] = {}
    for field in fields:
        raw = values.get(f"{prefix}{field.name}", "")
        if raw == "":
            continue
        if field.field_type == "string":
            parsed[field.name] = raw
        elif field.field_type == "integer":
            try:
                parsed[field.name] = int(raw.strip())
            except ValueError:
                raise InvalidFormValue(
                    f"El campo «{field.name}» debe ser un número entero."
                ) from None
        elif field.field_type == "number":
            try:
                parsed[field.name] = float(raw.strip())
            except ValueError:
                raise InvalidFormValue(
                    f"El campo «{field.name}» debe ser un número válido."
                ) from None
        elif field.field_type == "boolean":
            if raw == "true":
                parsed[field.name] = True
            elif raw == "false":
                parsed[field.name] = False
            else:
                raise InvalidFormValue(f"El campo «{field.name}» debe ser verdadero o falso.")
        elif field.field_type in {"enum", "json"}:
            try:
                parsed[field.name] = json.loads(raw)
            except json.JSONDecodeError:
                raise InvalidFormValue(
                    f"El campo «{field.name}» debe contener JSON válido."
                ) from None
    return parsed

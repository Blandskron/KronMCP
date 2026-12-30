"""Definiciones escritas a mano para APIs REST sin OpenAPI y operaciones GraphQL fijadas (T3-03).

Admite JSON o TOML local (nunca descargado de la red). Cada operación queda fijada en
``Definition.text`` y entra en la huella ``fingerprint``: quien publica aprueba exactamente el
método, la ruta o la consulta GraphQL. El cliente MCP solo puede aportar los parámetros o variables
declarados (con ``additionalProperties: false``).
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Mapping
from typing import Any

from core.errors import UnsafeDefinition, UpstreamRejected
from tools.model import UPSTREAM_NAME, Definition
from tools.operation import BODY, METHODS, GraphQLOperation, Operation, overlapping
from tools.schema import canonical, nodes
from tools.server import Discovery, Rejected

PROTOCOL_REST = "rest"
PROTOCOL_GRAPHQL = "graphql"
MAX_TEXT = 8 * 1024 * 1024
MAX_OPERATIONS = 1000
MAX_DEPTH = 100

_ARG_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_PRIMITIVE_TYPES = frozenset({"string", "integer", "number", "boolean"})
_REST_TOP_KEYS = frozenset({"name", "version", "operations"})
_REST_OP_KEYS = frozenset(
    {
        "method",
        "path",
        "title",
        "description",
        "path_params",
        "query",
        "body",
        "body_required",
        "output",
    }
)
_GRAPHQL_TOP_KEYS = frozenset({"name", "version", "path", "operations"})
_GRAPHQL_OP_KEYS = frozenset(
    {"query", "operation_name", "path", "title", "description", "variables", "output"}
)


def _parse_text(text: str, *, label: str) -> dict[str, Any]:
    cleaned = text.removeprefix("\ufeff")
    if len(cleaned.encode("utf-8", errors="surrogatepass")) > MAX_TEXT:
        raise UpstreamRejected(f"El archivo {label} supera el tamaño máximo admitido.")
    stripped = cleaned.lstrip()
    try:
        raw = json.loads(cleaned) if stripped.startswith("{") else tomllib.loads(cleaned)
        canonical(raw)
        deep = any(depth > MAX_DEPTH for depth, _ in nodes(raw))
    except ValueError, tomllib.TOMLDecodeError, RecursionError, UnsafeDefinition:
        raise UpstreamRejected(
            f"El archivo {label} no es JSON ni TOML válido, o contiene valores no admitidos."
        ) from None
    if not isinstance(raw, dict):
        raise UpstreamRejected(f"El archivo {label} debe ser un objeto con «operations».")
    if deep:
        raise UpstreamRejected(f"El archivo {label} supera {MAX_DEPTH} niveles.")
    return raw


def _check_mapping(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise UnsafeDefinition(f"«{what}» debe ser un objeto.")
    return value


def _check_primitive_schema(schema: dict[str, Any], *, allow_array: bool) -> dict[str, Any]:
    """Valida que un parámetro de ruta o consulta sea primitivo (o lista de primitivos)."""
    kind = schema.get("type")
    if kind in _PRIMITIVE_TYPES:
        return schema
    if allow_array and kind == "array":
        items = schema.get("items")
        if isinstance(items, dict) and items.get("type") in _PRIMITIVE_TYPES:
            return schema
        raise UnsafeDefinition("Un parámetro de consulta lista debe llevar elementos primitivos.")
    allowed = "string, integer, number, boolean" + (" o array" if allow_array else "")
    raise UnsafeDefinition(f"El tipo del parámetro debe ser {allowed}.")


def _extract_param_schema(
    raw_spec: Any, *, default_required: bool, allow_array: bool
) -> tuple[dict[str, Any], bool]:
    spec = dict(_check_mapping(raw_spec, "parámetro"))
    needed = spec.pop("required", default_required)
    if not isinstance(needed, bool):
        raise UnsafeDefinition("«required» en un parámetro debe ser true o false.")
    return _check_primitive_schema(spec, allow_array=allow_array), needed


def _extract_variable_schema(raw_spec: Any) -> tuple[dict[str, Any], bool | None]:
    spec = dict(_check_mapping(raw_spec, "variable"))
    needed = spec.pop("required", None)
    if needed is not None and not isinstance(needed, bool):
        raise UnsafeDefinition("«required» en una variable GraphQL debe ser true o false.")
    return spec, needed


def _rest_operation(name: str, data: Any, all_paths: Mapping[str, list[str]]) -> Definition:
    if not UPSTREAM_NAME.fullmatch(name):
        raise UnsafeDefinition("El nombre de la operación no es válido.")
    entry = _check_mapping(data, name)
    unknown = set(entry) - _REST_OP_KEYS
    if unknown:
        if "headers" in unknown or "header" in unknown:
            raise UnsafeDefinition("Las cabeceras van en credential, no en parámetros de cliente.")
        raise UnsafeDefinition(
            f"Campos no admitidos en la operación: {', '.join(sorted(unknown))}."
        )

    raw_method = entry.get("method")
    raw_path = entry.get("path")
    if not isinstance(raw_method, str) or not isinstance(raw_path, str):
        raise UnsafeDefinition("Toda operación REST necesita «method» y «path».")
    method = raw_method.strip().upper()
    if method not in METHODS:
        raise UnsafeDefinition("El método HTTP debe ser GET, POST, PUT, PATCH o DELETE.")

    title = entry.get("title")
    description = entry.get("description")
    if title is not None and not isinstance(title, str):
        raise UnsafeDefinition("«title» debe ser texto.")
    if description is not None and not isinstance(description, str):
        raise UnsafeDefinition("«description» debe ser texto.")

    properties: dict[str, Any] = {}
    required: list[str] = []

    raw_path_params = entry.get("path_params", {})
    path_params = _check_mapping(raw_path_params, "path_params")
    for param_name, param_spec in path_params.items():
        if not _ARG_NAME.fullmatch(param_name):
            raise UnsafeDefinition(f"Nombre de parámetro de ruta no válido: {param_name}.")
        schema, needed = _extract_param_schema(param_spec, default_required=True, allow_array=False)
        if not needed:
            raise UnsafeDefinition("Los parámetros de ruta son siempre obligatorios.")
        properties[param_name] = schema
        required.append(param_name)

    raw_query = entry.get("query", {})
    query_params = _check_mapping(raw_query, "query")
    query_names: list[str] = []
    for param_name, param_spec in query_params.items():
        if not _ARG_NAME.fullmatch(param_name):
            raise UnsafeDefinition(f"Nombre de parámetro de consulta no válido: {param_name}.")
        if param_name in properties:
            raise UnsafeDefinition("Dos parámetros de la operación se llaman igual.")
        schema, needed = _extract_param_schema(param_spec, default_required=False, allow_array=True)
        properties[param_name] = schema
        query_names.append(param_name)
        if needed:
            required.append(param_name)

    has_body = "body" in entry
    if has_body:
        if method == "GET":
            raise UnsafeDefinition("Una operación GET no admite «body».")
        if BODY in properties:
            raise UnsafeDefinition("Un parámetro no puede llamarse «body» si hay cuerpo JSON.")
        body_schema = _check_mapping(entry["body"], "body")
        body_required = entry.get("body_required", True)
        if not isinstance(body_required, bool):
            raise UnsafeDefinition("«body_required» debe ser true o false.")
        properties[BODY] = body_schema
        if body_required:
            required.append(BODY)

    output_schema = entry.get("output")
    if output_schema is not None:
        output_schema = _check_mapping(output_schema, "output")

    operation = Operation(
        method,
        raw_path,
        tuple(query_names),
        has_body,
        overlapping(raw_path, all_paths.get(method, [])),
    )
    if set(operation.holes) != set(path_params):
        raise UnsafeDefinition(
            "Los huecos de «path» y las claves de «path_params» deben coincidir exactamente."
        )

    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": sorted(required),
        "additionalProperties": False,
    }
    return Definition.accept(
        name,
        input_schema,
        title=title,
        description=description,
        output_schema=output_schema,
        operation=operation,
    )


def read_rest(text: str) -> Discovery:
    """Lee una definición REST escrita a mano (JSON o TOML) sin OpenAPI."""
    doc = _parse_text(text, label="REST")
    unknown_top = set(doc) - _REST_TOP_KEYS
    if unknown_top:
        raise UpstreamRejected(
            f"Campos no admitidos en la definición REST: {', '.join(sorted(unknown_top))}."
        )
    raw_ops = doc.get("operations")
    if not isinstance(raw_ops, dict) or not raw_ops:
        raise UpstreamRejected("La definición REST debe declarar al menos una operación.")
    if len(raw_ops) > MAX_OPERATIONS:
        raise UpstreamRejected(f"La definición REST supera {MAX_OPERATIONS} operaciones.")

    # Recolecta rutas válidas por método para proteger frente a solapamientos («avoid»).
    paths_by_method: dict[str, list[str]] = {m: [] for m in METHODS}
    for op_data in raw_ops.values():
        if isinstance(op_data, dict):
            raw_m = op_data.get("method")
            raw_p = op_data.get("path")
            if isinstance(raw_m, str) and isinstance(raw_p, str):
                m = raw_m.strip().upper()
                if m in paths_by_method and raw_p.startswith("/"):
                    paths_by_method[m].append(raw_p)

    tools: list[Definition] = []
    rejected: list[Rejected] = []
    for name, op_data in raw_ops.items():
        try:
            tools.append(_rest_operation(str(name), op_data, paths_by_method))
        except UnsafeDefinition as error:
            rejected.append(Rejected(str(name), str(error)))

    if sum(len(tool.text) for tool in tools) > MAX_TEXT:
        raise UpstreamRejected("Las definiciones REST ocupan demasiado.")
    name_val = doc.get("name")
    version_val = doc.get("version")
    return Discovery(
        protocol=PROTOCOL_REST,
        name=name_val if isinstance(name_val, str) else None,
        version=version_val if isinstance(version_val, str) else None,
        tools=tuple(tools),
        rejected=tuple(rejected),
    )


def _graphql_operation(name: str, data: Any, default_path: str) -> Definition:
    if not UPSTREAM_NAME.fullmatch(name):
        raise UnsafeDefinition("El nombre de la operación no es válido.")
    entry = _check_mapping(data, name)
    unknown = set(entry) - _GRAPHQL_OP_KEYS
    if unknown:
        raise UnsafeDefinition(
            f"Campos no admitidos en la operación GraphQL: {', '.join(sorted(unknown))}."
        )

    raw_query = entry.get("query")
    if not isinstance(raw_query, str) or not raw_query.strip():
        raise UnsafeDefinition("Toda operación GraphQL necesita una consulta «query» fijada.")
    operation_name = entry.get("operation_name")
    if operation_name is not None and not isinstance(operation_name, str):
        raise UnsafeDefinition("«operation_name» debe ser texto.")
    raw_path = entry.get("path", default_path)
    if not isinstance(raw_path, str):
        raise UnsafeDefinition("«path» debe ser una ruta que empiece por «/».")
    title = entry.get("title")
    description = entry.get("description")
    if title is not None and not isinstance(title, str):
        raise UnsafeDefinition("«title» debe ser texto.")
    if description is not None and not isinstance(description, str):
        raise UnsafeDefinition("«description» debe ser texto.")

    raw_vars = entry.get("variables", {})
    var_map = _check_mapping(raw_vars, "variables")
    properties: dict[str, Any] = {}
    explicit_required: dict[str, bool | None] = {}
    var_names: list[str] = []
    for var_name, var_spec in var_map.items():
        schema, needed = _extract_variable_schema(var_spec)
        properties[var_name] = schema
        explicit_required[var_name] = needed
        var_names.append(var_name)

    output_schema = entry.get("output")
    if output_schema is not None:
        output_schema = _check_mapping(output_schema, "output")

    gql = GraphQLOperation(
        query=raw_query,
        operation_name=operation_name,
        variables=tuple(var_names),
    )
    gql_required = gql.required_variables
    required: list[str] = []
    for var_name in var_names:
        flag = explicit_required[var_name]
        if var_name in gql_required:
            if flag is False:
                raise UnsafeDefinition(
                    f"La variable GraphQL «{var_name}» es obligatoria (!) y no puede ser opcional."
                )
            required.append(var_name)
        elif flag is True:
            required.append(var_name)
    operation = Operation("POST", raw_path, graphql=gql)

    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": sorted(required),
        "additionalProperties": False,
    }
    return Definition.accept(
        name,
        input_schema,
        title=title,
        description=description,
        output_schema=output_schema,
        operation=operation,
    )


def read_graphql(text: str) -> Discovery:
    """Lee un catálogo de consultas GraphQL fijadas (JSON o TOML).

    El cliente nunca puede enviar su propia consulta GraphQL: solo valores para ``variables``.
    """
    doc = _parse_text(text, label="GraphQL")
    unknown_top = set(doc) - _GRAPHQL_TOP_KEYS
    if unknown_top:
        raise UpstreamRejected(
            f"Campos no admitidos en la definición GraphQL: {', '.join(sorted(unknown_top))}."
        )
    default_path = doc.get("path", "/graphql")
    if not isinstance(default_path, str) or not default_path.startswith("/"):
        raise UpstreamRejected("«path» en la definición GraphQL debe empezar por «/».")
    raw_ops = doc.get("operations")
    if not isinstance(raw_ops, dict) or not raw_ops:
        raise UpstreamRejected("La definición GraphQL debe declarar al menos una operación.")
    if len(raw_ops) > MAX_OPERATIONS:
        raise UpstreamRejected(f"La definición GraphQL supera {MAX_OPERATIONS} operaciones.")

    tools: list[Definition] = []
    rejected: list[Rejected] = []
    for name, op_data in raw_ops.items():
        try:
            tools.append(_graphql_operation(str(name), op_data, default_path))
        except UnsafeDefinition as error:
            rejected.append(Rejected(str(name), str(error)))

    if sum(len(tool.text) for tool in tools) > MAX_TEXT:
        raise UpstreamRejected("Las definiciones GraphQL ocupan demasiado.")
    name_val = doc.get("name")
    version_val = doc.get("version")
    return Discovery(
        protocol=PROTOCOL_GRAPHQL,
        name=name_val if isinstance(name_val, str) else None,
        version=version_val if isinstance(version_val, str) else None,
        tools=tuple(tools),
        rejected=tuple(rejected),
    )

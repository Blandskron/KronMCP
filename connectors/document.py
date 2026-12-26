"""De un documento OpenAPI 3.0 o 3.1 a definiciones de herramientas. Sin red.

El documento es ajeno, aunque la API sea propia: describe, no decide. Ni su lista de servidores ni
sus cabeceras se usan. Lo que no se puede llamar con garantías se rechaza y se dice por qué.
"""

import json
import re
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from core.errors import UnsafeDefinition, UpstreamRejected
from tools.model import UPSTREAM_NAME, Definition
from tools.operation import BODY, METHODS, Operation, overlapping
from tools.schema import nodes
from tools.server import Discovery, Rejected

PROTOCOL = "openapi"
MAX_OPERATIONS = 1000
MAX_DEPTH = 100
# Más no cabrían en el tamaño que admite un esquema.
MAX_PARTS = 5000
MAX_TEXT = 8 * 1024 * 1024
_VERSION = re.compile(r"3\.([01])\.\d+")
_ARGUMENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_JSON = re.compile(r"(?i)application/(?:[a-z0-9.+-]+\+)?json\s*(?:;.*)?")
# Las gobierna el protocolo: OpenAPI manda ignorarlas si se describen como parámetros.
_PROTOCOL_HEADERS = {"accept", "content-type", "authorization"}

# Dónde hay otro esquema dentro de uno. Lo demás son datos, y se copian tal cual: una propiedad se
# puede llamar «example» o «$ref».
_MAPS = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_LISTS = {"allOf", "anyOf", "oneOf", "prefixItems"}
_SINGLE = {
    "items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
    "unevaluatedItems", "unevaluatedProperties",
}  # fmt: skip
_DROPPED = {"example", "examples", "xml", "externalDocs", "discriminator", "$schema", "$comment"}
_UNSUPPORTED = {"$id", "$anchor", "$dynamicRef", "$dynamicAnchor", "$recursiveRef"}


def _object(node: Any) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise UnsafeDefinition("El documento no describe bien esta operación.")
    return node


def _list(node: Any) -> list[Any]:
    if not isinstance(node, list):
        raise UnsafeDefinition("El documento no describe bien esta operación.")
    return node


class _Reader:
    def __init__(self, document: dict[str, Any], *, old: bool) -> None:
        self.document = document
        # 3.0 usa un dialecto propio; 3.1, JSON Schema.
        self.old = old

    def follow(self, node: Any) -> dict[str, Any]:
        """Parámetros y cuerpos pueden ser una referencia a otra parte del documento."""
        for _ in range(MAX_DEPTH):
            found = _object(node)
            if "$ref" not in found:
                return found
            node = self.at(found["$ref"])
        raise UnsafeDefinition("Una referencia no acaba nunca.")

    def at(self, reference: Any) -> Any:
        if not isinstance(reference, str) or not reference.startswith("#/"):
            raise UnsafeDefinition("Usa una referencia a otro archivo.")
        node: Any = self.document
        for step in reference[2:].split("/"):
            key = step.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or key not in node:
                raise UnsafeDefinition("Usa una referencia que no existe.")
            node = node[key]
        return node


class _Schemas:
    """Los esquemas de una operación, con lo que citan dentro: cada herramienta va completa."""

    def __init__(self, reader: _Reader) -> None:
        self._reader = reader
        self._names: dict[str, str] = {}
        self.shared: dict[str, Any] = {}
        self._parts = 0

    def convert(self, node: Any) -> Any:
        self._parts += 1
        if self._parts > MAX_PARTS:
            raise UnsafeDefinition("Sus esquemas son demasiado grandes.")
        if isinstance(node, bool):
            return node
        node = _object(node)
        if node.keys() & _UNSUPPORTED:
            raise UnsafeDefinition("Usa identificadores de esquema que no se admiten.")
        if "$ref" in node:
            found = {"$ref": self._share(node["$ref"])}
            # En 3.0, lo que acompaña a una referencia no cuenta.
            rest = {} if self._reader.old else {k: v for k, v in node.items() if k != "$ref"}
            return found | (self.convert(rest) if rest else {})
        found = {key: self._part(key, value) for key, value in node.items() if _kept(key)}
        _without_read_only(node, found)
        return _modern(node, found) if self._reader.old else found

    def _part(self, key: str, value: Any) -> Any:
        if key in _MAPS:
            return {name: self.convert(item) for name, item in _object(value).items()}
        if key in _LISTS:
            return [self.convert(item) for item in _list(value)]
        return self.convert(value) if key in _SINGLE else value

    def _share(self, reference: Any) -> str:
        target = self._reader.at(reference)
        if reference not in self._names:
            base = re.sub(r"[^A-Za-z0-9_.-]", "_", reference.rpartition("/")[2]) or "_"
            taken = set(self._names.values())
            name = next(
                name
                for name in (base, *(f"{base}_{n}" for n in range(2, len(taken) + 3)))
                if name not in taken
            )
            # Antes de convertirlo: puede citarse a sí mismo.
            self._names[reference] = name
            self.shared[name] = self.convert(target)
        return f"#/$defs/{self._names[reference]}"


def _kept(key: str) -> bool:
    return key not in _DROPPED and not key.startswith("x-")


def _without_read_only(node: dict[str, Any], found: dict[str, Any]) -> None:
    """Lo que solo pone la API no se envía, aunque el documento lo dé por obligatorio."""
    properties = node.get("properties")
    if not isinstance(properties, dict):
        return
    fixed = {
        name
        for name, item in properties.items()
        if isinstance(item, dict) and item.get("readOnly") is True
    }
    if not fixed:
        return
    found["properties"] = {k: v for k, v in found["properties"].items() if k not in fixed}
    if isinstance(found.get("required"), list):
        found["required"] = [name for name in found["required"] if name not in fixed]


def _modern(node: dict[str, Any], found: dict[str, Any]) -> dict[str, Any]:
    """De OpenAPI 3.0 a JSON Schema."""
    for limit, exclusive in (("minimum", "exclusiveMinimum"), ("maximum", "exclusiveMaximum")):
        if isinstance(node.get(exclusive), bool):
            del found[exclusive]
            if node[exclusive] and limit in found:
                found[exclusive] = found.pop(limit)
    if found.pop("nullable", False) is not True:
        return found
    if isinstance(found.get("type"), str):
        found["type"] = [found["type"], "null"]
        if isinstance(found.get("enum"), list) and None not in found["enum"]:
            found["enum"] = [*found["enum"], None]
        return found
    return {"anyOf": [found, {"type": "null"}]}


def _parameters(reader: _Reader, *levels: Any) -> dict[tuple[str, str], dict[str, Any]]:
    """Los de la ruta y los de la operación, que mandan sobre aquellos."""
    found = {}
    for level in levels:
        for item in _list(level):
            parameter = reader.follow(item)
            name, where = parameter.get("name"), parameter.get("in")
            if not isinstance(name, str) or not isinstance(where, str):
                raise UnsafeDefinition("Un parámetro no tiene nombre o lugar.")
            found[name, where] = parameter
    return found


def _plain(name: str, where: str, parameter: Mapping[str, Any]) -> bool:
    """Si se puede escribir como se espera: «a=1&a=2», o un valor suelto en la ruta."""
    style = "simple" if where == "path" else "form"
    return (
        _ARGUMENT.fullmatch(name) is not None
        and "content" not in parameter
        and parameter.get("style", style) == style
        and (where == "path" or parameter.get("explode", True) is True)
    )


def _define(
    reader: _Reader,
    name: str,
    method: str,
    path: str,
    shared: Any,
    data: dict[str, Any],
    header: str | None,
    others: list[str],
) -> Definition:
    if "servers" in data:
        raise UnsafeDefinition("Se atiende en otro servidor.")
    schemas = _Schemas(reader)
    properties: dict[str, Any] = {}
    required: list[str] = []
    query: list[str] = []
    for (key, where), parameter in _parameters(reader, shared, data.get("parameters", [])).items():
        needed = where == "path" or parameter.get("required") is True
        if where not in {"path", "query"} or not _plain(key, where, parameter):
            # Una cabecera puede ser la identidad de quien llama: no la escribe un modelo.
            known = where == "header" and key.lower() in {*_PROTOCOL_HEADERS, header}
            if needed and not known:
                raise UnsafeDefinition(f"Exige un dato en «{where}» que no se puede enviar.")
            continue
        if key in properties:
            raise UnsafeDefinition("Dos datos de la operación se llaman igual.")
        schema = schemas.convert(parameter.get("schema", {}))
        if isinstance(schema, dict) and isinstance(parameter.get("description"), str):
            schema.setdefault("description", parameter["description"])
        properties[key] = schema
        required += [key] if needed else []
        query += [key] if where == "query" else []
    body = _body(reader, data.get("requestBody"))
    if body is not None:
        schema, needed = body
        if BODY in properties:
            raise UnsafeDefinition("Dos datos de la operación se llaman igual.")
        properties[BODY] = schemas.convert(schema)
        required += [BODY] if needed else []
    operation = Operation(method, path, tuple(query), body is not None, overlapping(path, others))
    if not set(operation.holes) <= properties.keys() - set(query):
        raise UnsafeDefinition("La ruta pide un dato que el documento no describe.")
    document: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": sorted(required),
        "additionalProperties": False,
    }
    if schemas.shared:
        document["$defs"] = schemas.shared
    title, text = data.get("summary"), data.get("description")
    return Definition.accept(
        name,
        document,
        title=title if isinstance(title, str) else None,
        description=text if isinstance(text, str) else None,
        operation=operation,
    )


def _body(reader: _Reader, node: Any) -> tuple[Any, bool] | None:
    if node is None:
        return None
    body = reader.follow(node)
    needed = body.get("required") is True
    for kind, media in _object(body.get("content", {})).items():
        if _JSON.fullmatch(kind):
            return _object(media).get("schema", {}), needed
    if needed:
        raise UnsafeDefinition("Su cuerpo no es JSON.")
    return None


def _operations(document: dict[str, Any]) -> Iterator[tuple[str, str, Any, dict[str, Any]]]:
    for path, item in _object(document.get("paths", {})).items():
        if not isinstance(item, dict):
            continue
        for method in METHODS:
            data = item.get(method.lower())
            if isinstance(data, dict):
                if "servers" in item:
                    data = {**data, "servers": item["servers"]}
                yield method, path, item.get("parameters", []), data


def _name(method: str, path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{method.lower()}{path}").strip("_")[:128]


def read(text: str, header: str | None = None) -> Discovery:
    """``header`` es la cabecera en la que irá la credencial: esa sí se sabe poner."""
    try:
        document = json.loads(text.removeprefix("\ufeff"))
        deep = any(depth > MAX_DEPTH for depth, _ in nodes(document))
    except ValueError, RecursionError:
        raise UpstreamRejected("El documento OpenAPI no es JSON. En YAML no se admite.") from None
    version = document.get("openapi") if isinstance(document, dict) else None
    found = _VERSION.fullmatch(version) if isinstance(version, str) else None
    if found is None:
        raise UpstreamRejected("El documento no es OpenAPI 3.0 ni 3.1.")
    if deep:
        raise UpstreamRejected(f"El documento OpenAPI supera {MAX_DEPTH} niveles.")
    reader = _Reader(document, old=found[1] == "0")
    try:
        operations = list(_operations(document))
    except UnsafeDefinition:
        raise UpstreamRejected("El documento OpenAPI no describe ninguna ruta.") from None
    if len(operations) > MAX_OPERATIONS:
        raise UpstreamRejected(f"La API tiene más de {MAX_OPERATIONS} operaciones.")
    return _discover(reader, operations, header.lower() if header else None)


def _discover(
    reader: _Reader, operations: list[tuple[str, str, Any, dict[str, Any]]], header: str | None
) -> Discovery:
    ids = Counter(str(data.get("operationId")) for *_, data in operations)
    paths: dict[str, list[str]] = {method: [] for method in METHODS}
    for method, path, *_ in operations:
        paths[method].append(path)
    tools: dict[str, Definition] = {}
    rejected = []
    for method, path, shared, data in operations:
        name = str(data.get("operationId"))
        if "operationId" not in data or ids[name] > 1 or not UPSTREAM_NAME.fullmatch(name):
            name = _name(method, path)
        try:
            if name in tools:
                raise UnsafeDefinition("Nombre repetido.")
            tools[name] = _define(reader, name, method, path, shared, data, header, paths[method])
        except RecursionError:
            rejected.append(Rejected(name, "Sus esquemas se citan demasiadas veces."))
        except UnsafeDefinition as error:
            where = f"{method} {path}" if path.isprintable() else method
            rejected.append(Rejected(name, f"{where[:200]}: {error}"))
    if sum(len(tool.text) for tool in tools.values()) > MAX_TEXT:
        raise UpstreamRejected("Las definiciones de la API ocupan demasiado.")
    info = reader.document.get("info")
    about = info if isinstance(info, dict) else {}
    title, version = about.get("title"), about.get("version")
    return Discovery(
        protocol=PROTOCOL,
        name=title if isinstance(title, str) else None,
        version=version if isinstance(version, str) else None,
        tools=tuple(tools.values()),
        rejected=tuple(rejected),
    )

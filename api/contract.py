"""Generación determinista del contrato OpenAPI 3.1 y detección de cambios incompatibles (G5)."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drf_spectacular.generators import SchemaGenerator

BASELINE_PATH = Path(__file__).with_name("openapi.json")
_METHODS = ("get", "post", "put", "patch", "delete")


def generate_schema() -> dict[str, Any]:
    """Genera el documento OpenAPI 3.1.0 actual de la API de administración v1."""
    generator = SchemaGenerator()  # type: ignore[no-untyped-call]
    schema = generator.get_schema(request=None, public=True)  # type: ignore[no-untyped-call]
    # Ida y vuelta por JSON para normalizar tipos (p. ej. objetos lazy de Django) y claves.
    normalized: dict[str, Any] = json.loads(json.dumps(schema, sort_keys=True, ensure_ascii=False))
    return normalized


def _resolve(doc: Mapping[str, Any], node: Any, seen: frozenset[str] = frozenset()) -> Any:
    if not isinstance(node, Mapping):
        return node
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/") and ref not in seen:
        target: Any = doc
        for part in ref[2:].split("/"):
            if not isinstance(target, Mapping) or part not in target:
                return node
            target = target[part]
        merged = {k: v for k, v in node.items() if k != "$ref"}
        resolved = _resolve(doc, target, seen | {ref})
        if isinstance(resolved, Mapping) and merged:
            return {**resolved, **merged}
        return resolved
    return node


def _types_of(schema: Mapping[str, Any]) -> set[str]:
    found: set[str] = set()
    raw = schema.get("type")
    if isinstance(raw, str):
        found.add(raw)
    elif isinstance(raw, list):
        found.update(str(item) for item in raw)
    if schema.get("nullable") is True:
        found.add("null")
    for branch in schema.get("anyOf", ()) or schema.get("oneOf", ()):
        if isinstance(branch, Mapping):
            found.update(_types_of(branch))
    return found


def _json_schema(doc: Mapping[str, Any], container: Mapping[str, Any]) -> Mapping[str, Any] | None:
    content = container.get("content")
    if not isinstance(content, Mapping):
        return None
    media = content.get("application/json")
    if not isinstance(media, Mapping):
        return None
    schema = media.get("schema")
    resolved = _resolve(doc, schema)
    return resolved if isinstance(resolved, Mapping) else None


def _compare_schema(
    where: str,
    old_doc: Mapping[str, Any],
    old_raw: Any,
    new_doc: Mapping[str, Any],
    new_raw: Any,
    *,
    direction: str,
    issues: list[str],
) -> None:
    """Compara esquemas JSON: ``request`` (no exigir más) o ``response`` (no quitar campos)."""
    old = _resolve(old_doc, old_raw)
    new = _resolve(new_doc, new_raw)
    if not isinstance(old, Mapping) or not isinstance(new, Mapping):
        return
    old_types, new_types = _types_of(old), _types_of(new)
    if old_types and new_types:
        if direction == "request" and not old_types <= new_types:
            old_t, new_t = sorted(old_types), sorted(new_types)
            issues.append(f"{where}: tipo de entrada incompatible ({old_t} -> {new_t})")
        elif direction == "response" and not new_types <= old_types:
            old_t, new_t = sorted(old_types), sorted(new_types)
            issues.append(f"{where}: tipo de salida incompatible ({old_t} -> {new_t})")
    if "enum" in old:
        old_enum = set(old["enum"])
        new_enum = set(new.get("enum", ())) if "enum" in new else None
        if direction == "request" and new_enum is not None and not old_enum <= new_enum:
            removed = sorted(str(v) for v in old_enum - new_enum)
            issues.append(f"{where}: valores admitidos eliminados: {', '.join(removed)}")
        elif direction == "response" and (new_enum is None or not new_enum <= old_enum):
            added = sorted(str(v) for v in ((new_enum or set()) - old_enum))
            issues.append(
                f"{where}: valores de salida fuera del contrato: {', '.join(added) or 'abierto'}"
            )
    old_props = old.get("properties")
    new_props = new.get("properties")
    if isinstance(old_props, Mapping) and isinstance(new_props, Mapping):
        old_req = set(old.get("required", ()))
        new_req = set(new.get("required", ()))
        if direction == "request":
            if added_req := sorted(new_req - old_req):
                issues.append(f"{where}: nuevos campos obligatorios: {', '.join(added_req)}")
            for prop in sorted(old_props):
                if prop not in new_props:
                    issues.append(f"{where}.{prop}: campo de entrada eliminado")
                    continue
                _compare_schema(
                    f"{where}.{prop}",
                    old_doc,
                    old_props[prop],
                    new_doc,
                    new_props[prop],
                    direction="request",
                    issues=issues,
                )
        else:
            if dropped_req := sorted(old_req - new_req):
                names = ", ".join(dropped_req)
                issues.append(f"{where}: campos de salida dejaron de ser obligatorios: {names}")
            for prop in sorted(old_props):
                if prop not in new_props:
                    issues.append(f"{where}.{prop}: campo de salida eliminado")
                    continue
                _compare_schema(
                    f"{where}.{prop}",
                    old_doc,
                    old_props[prop],
                    new_doc,
                    new_props[prop],
                    direction="response",
                    issues=issues,
                )
    if "items" in old and "items" in new:
        _compare_schema(
            f"{where}[]",
            old_doc,
            old["items"],
            new_doc,
            new["items"],
            direction=direction,
            issues=issues,
        )


def _params_by_key(
    doc: Mapping[str, Any], op: Mapping[str, Any]
) -> dict[tuple[str, str], Mapping[str, Any]]:
    found: dict[tuple[str, str], Mapping[str, Any]] = {}
    for raw in op.get("parameters", ()):
        param = _resolve(doc, raw)
        if isinstance(param, Mapping) and "name" in param and "in" in param:
            found[(str(param["in"]), str(param["name"]))] = param
    return found


def breaking_changes(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
    """Devuelve la lista de cambios incompatibles entre el contrato ``baseline`` y ``current``."""
    issues: list[str] = []
    old_paths = baseline.get("paths", {})
    new_paths = current.get("paths", {})
    if not isinstance(old_paths, Mapping) or not isinstance(new_paths, Mapping):
        return ["Contrato OpenAPI sin mapa de paths válido."]
    for route, old_item in sorted(old_paths.items()):
        if route not in new_paths:
            issues.append(f"{route}: ruta eliminada")
            continue
        new_item = new_paths[route]
        if not isinstance(old_item, Mapping) or not isinstance(new_item, Mapping):
            continue
        for method in _METHODS:
            if method not in old_item:
                continue
            where = f"{method.upper()} {route}"
            if method not in new_item:
                issues.append(f"{where}: método eliminado")
                continue
            old_op, new_op = old_item[method], new_item[method]
            if not isinstance(old_op, Mapping) or not isinstance(new_op, Mapping):
                continue
            # 1. Parámetros de ruta/consulta/cabecera
            old_params = _params_by_key(baseline, old_op)
            new_params = _params_by_key(current, new_op)
            for key, new_param in sorted(new_params.items()):
                if key not in old_params and new_param.get("required"):
                    issues.append(f"{where}: nuevo parámetro obligatorio {key[0]}:{key[1]}")
            for key, old_param in sorted(old_params.items()):
                if key not in new_params:
                    issues.append(f"{where}: parámetro eliminado {key[0]}:{key[1]}")
                    continue
                new_param = new_params[key]
                if not old_param.get("required") and new_param.get("required"):
                    issues.append(f"{where}: parámetro {key[0]}:{key[1]} pasó a obligatorio")
                _compare_schema(
                    f"{where} param({key[0]}:{key[1]})",
                    baseline,
                    old_param.get("schema"),
                    current,
                    new_param.get("schema"),
                    direction="request",
                    issues=issues,
                )
            # 2. Cuerpo de petición
            old_body = _resolve(baseline, old_op.get("requestBody"))
            new_body = _resolve(current, new_op.get("requestBody"))
            if (
                isinstance(new_body, Mapping)
                and new_body.get("required")
                and (not isinstance(old_body, Mapping) or not old_body.get("required"))
            ):
                issues.append(f"{where}: el cuerpo de petición pasó a ser obligatorio")
            if isinstance(old_body, Mapping):
                if not isinstance(new_body, Mapping):
                    issues.append(f"{where}: cuerpo de petición eliminado")
                else:
                    old_req_schema = _json_schema(baseline, old_body)
                    new_req_schema = _json_schema(current, new_body)
                    if old_req_schema is not None and new_req_schema is None:
                        issues.append(f"{where}: formato JSON de entrada eliminado")
                    elif old_req_schema is not None and new_req_schema is not None:
                        _compare_schema(
                            f"{where} request",
                            baseline,
                            old_req_schema,
                            current,
                            new_req_schema,
                            direction="request",
                            issues=issues,
                        )
            # 3. Respuestas 2xx
            old_res = old_op.get("responses", {})
            new_res = new_op.get("responses", {})
            if isinstance(old_res, Mapping) and isinstance(new_res, Mapping):
                for code, old_r in sorted(old_res.items()):
                    if not str(code).startswith("2"):
                        continue
                    if code not in new_res:
                        issues.append(f"{where}: respuesta {code} eliminada")
                        continue
                    old_resp = _resolve(baseline, old_r)
                    new_resp = _resolve(current, new_res[code])
                    if not isinstance(old_resp, Mapping) or not isinstance(new_resp, Mapping):
                        continue
                    old_out = _json_schema(baseline, old_resp)
                    new_out = _json_schema(current, new_resp)
                    if old_out is not None and new_out is None:
                        issues.append(f"{where} {code}: cuerpo JSON de respuesta eliminado")
                    elif old_out is not None and new_out is not None:
                        _compare_schema(
                            f"{where} response({code})",
                            baseline,
                            old_out,
                            current,
                            new_out,
                            direction="response",
                            issues=issues,
                        )
    return issues

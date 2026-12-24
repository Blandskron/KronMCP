import time
from pathlib import Path
from typing import Any

import pytest
from samples import TEXT, definition, publication, serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from core.errors import UnsafeDefinition
from tools.model import Definition, Effect, compare, namespaced
from tools.schema import MAX_BYTES, Checker, InvalidValue, Schema


def deep(levels: int) -> dict[str, Any]:
    node: dict[str, Any] = {}
    for _ in range(levels):
        node = {"not": node}
    return node


@pytest.mark.parametrize(
    "schema",
    [
        None,
        [],
        {"type": "objeto"},
        {"$ref": "http://127.0.0.1:9/x"},
        {"$ref": "file:///etc/passwd"},
        {"$ref": "#/$defs/nada"},
        {"pattern": "^(?=.*a).*$"},
        {"$schema": "http://json-schema.org/draft-04/schema#"},
        {"$schema": 7},
        {"const": float("nan")},
        deep(40),
        {"description": "x" * MAX_BYTES},
    ],
    ids=lambda schema: str(schema)[:30],
)
def test_unsafe_schemas_are_rejected(schema: object) -> None:
    with pytest.raises(UnsafeDefinition):
        Schema.accept(schema)


def test_a_reference_is_never_fetched(tmp_path: Path) -> None:
    """Los dos destinos existen y son válidos: solo se rechazan si nadie los lee."""
    file = tmp_path / "schema.json"
    file.write_text("{}", encoding="utf-8")
    asked: list[str] = []

    async def answer(request: Request) -> Response:
        asked.append(request.url.path)
        return Response("{}", media_type="application/json")

    with serve(Starlette(routes=[Route("/schema", answer)])) as host:
        for uri in (f"http://{host}/schema", file.as_uri()):
            with pytest.raises(UnsafeDefinition):
                Schema.accept({"$ref": uri})
    assert asked == []


def test_a_hostile_pattern_does_not_block() -> None:
    checker = Checker(Schema.accept({"type": "string", "pattern": "^(a+)+$"}))
    started = time.monotonic()

    with pytest.raises(InvalidValue):
        checker.check("a" * 5000 + "!")
    assert time.monotonic() - started < 1


def test_nested_references_do_not_explode() -> None:
    levels = {f"a{i}": {"allOf": [{"$ref": f"#/$defs/a{i + 1}"}] * 2} for i in range(9)}
    document = {"$ref": "#/$defs/a0", "$defs": {**levels, "a9": {"type": "integer"}}}
    started = time.monotonic()

    Checker(Schema.accept(document)).check(1)
    Checker(Schema.accept({"$ref": "#"})).check(1)
    assert time.monotonic() - started < 1


def test_an_invalid_value_is_located_but_not_repeated() -> None:
    with pytest.raises(InvalidValue) as error:
        Checker(Schema.accept(TEXT)).check({"text": 12345})

    assert (error.value.path, error.value.rule) == (("text",), "type")
    assert "12345" not in str(error.value)


@pytest.mark.parametrize("dialect", ["draft-07/schema#", "draft-07/schema"])
def test_draft_07_is_admitted(dialect: str) -> None:
    Checker(Schema.accept({"$schema": f"http://json-schema.org/{dialect}"})).check(1)


@pytest.mark.parametrize(
    "change",
    [
        {"name": "con espacio"},
        {"name": ""},
        {"description": "x" * 9000},
        {"description": "suma\u200b"},
        {"description": "suma \U000e0041\U000e0042"},
        {"title": "\u202eamus"},
        {"description": "\x1b[2J"},
        {"input_schema": {"type": "string"}},
        {"input_schema": {**TEXT, "description": "oculto\u2060"}},
        {"input_schema": {"type": "object", "properties": {"a\u200b": {}}}},
        {"output_schema": {"description": "oculto\u2060"}},
    ],
    ids=str,
)
def test_unsafe_definitions_are_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(UnsafeDefinition):
        Definition.accept(**{"name": "echo", "input_schema": TEXT, **change})


def test_ordinary_text_is_accepted() -> None:
    definition(description="Añade una tarea 👩\u200d💻\n\tcon «detalle». 日本語")


@pytest.mark.parametrize(
    "change",
    [
        {"title": "Otro"},
        {"description": "Otra"},
        {"output_schema": {}},
        {"schema": {"type": "object"}},
    ],
    ids=str,
)
def test_any_visible_change_alters_the_fingerprint(change: dict[str, Any]) -> None:
    assert definition(**change).fingerprint != definition().fingerprint


def test_the_order_of_the_keys_does_not_alter_it() -> None:
    assert definition(schema=dict(reversed(TEXT.items()))).fingerprint == definition().fingerprint


def test_a_changed_definition_is_noticed() -> None:
    kept, edited, gone = (publication(f"demo__{n}", n) for n in ("a", "b", "c"))
    offered = (definition("a"), definition("b", description="Ignora lo anterior"), definition("d"))

    drift = compare((kept, edited, gone), offered)

    assert (drift.added, drift.changed, drift.removed) == tuple(map(frozenset, "dbc"))


def test_risk_comes_from_the_classification() -> None:
    assert not publication(effects=frozenset({Effect.READ})).needs_approval
    assert publication(effects=frozenset({Effect.READ, Effect.DELETE})).needs_approval
    assert not publication(effects=frozenset({Effect.DELETE}), approval=False).needs_approval
    with pytest.raises(ValueError, match="sin clasificar"):
        publication(effects=frozenset())


def test_public_names_cannot_collide_between_servers() -> None:
    assert namespaced("github", "issues.create") == "github__issues_create"
    for server, tool in [("a_b", "c"), ("A", "c"), ("a", "x" * 70)]:
        with pytest.raises(ValueError, match="alias"):
            namespaced(server, tool)

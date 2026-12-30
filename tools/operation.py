"""La petición HTTP que hay detrás de una herramienta, si es de una API (REST o GraphQL).

La acepta una persona junto con la definición: si la API cambia el método, la ruta o la consulta
GraphQL, es otra herramienta. Los argumentos rellenan huecos o variables declaradas; nunca eligen
servidor, ruta, cabeceras ni consulta GraphQL.
"""

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

from core.errors import UnsafeDefinition
from tools.schema import InvalidValue

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MAX_PATH = 1000
MAX_GRAPHQL_QUERY = 16 * 1024
_HOLE = re.compile(r"\{([A-Za-z0-9_.-]{1,64})\}")
_LITERAL = re.compile(r"[A-Za-z0-9._~!$&'()*+,=:@-]*")
# «/» y «\» cambian de ruta; «%», si alguien decodifica dos veces; «;», en servidores de Java.
_FORBIDDEN = re.compile(r"[/\\%;?#\x00-\x1f\x7f]")
_GQL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_JOINERS = {"\u200c", "\u200d"}
BODY = "body"


def _dots(segment: str) -> bool:
    return segment in {".", ".."}


def _matches(template: str, segments: list[str]) -> bool:
    parts = template.strip("/").split("/")
    return len(parts) == len(segments) and all(
        _HOLE.search(part) or part.casefold() == segment.casefold()
        for part, segment in zip(parts, segments, strict=True)
    )


def _has_hidden_chars(text: str) -> bool:
    return any(
        unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs"} and char not in {"\n", "\t"}
        for char in text
        if char not in _JOINERS
    )


@dataclass(frozen=True)
class _GqlToken:
    kind: str  # NAME | PUNCT | STRING | NUMBER
    value: str


@dataclass(frozen=True)
class _ParsedGqlOp:
    kind: str  # query | mutation
    name: str | None
    # variable_name -> required (non-null sin valor por defecto)
    variables: dict[str, bool]
    referenced: frozenset[str]


def _tokenize_graphql(source: str) -> list[_GqlToken]:
    """Tokenizador lineal para consultas GraphQL, sin dependencias externas ni backtracking."""
    tokens: list[_GqlToken] = []
    stack: list[str] = []
    closing = {"{": "}", "(": ")", "[": "]"}
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        # En GraphQL las comas y espacios son separadores insignificantes.
        if ch in " \t\n\r,":
            i += 1
            continue
        if ch == "#":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if source.startswith("...", i):
            tokens.append(_GqlToken("PUNCT", "..."))
            i += 3
            continue
        if ch in "{}()[]":
            if ch in closing:
                stack.append(closing[ch])
            elif not stack or stack.pop() != ch:
                raise UnsafeDefinition("La consulta GraphQL tiene llaves o paréntesis sin cuadrar.")
            tokens.append(_GqlToken("PUNCT", ch))
            i += 1
            continue
        if ch in ":=@$!":
            tokens.append(_GqlToken("PUNCT", ch))
            i += 1
            continue
        if ch == '"':
            if source.startswith('"""', i):
                i += 3
                while i < n:
                    if source.startswith('\\"""', i):
                        i += 4
                        continue
                    if source.startswith('"""', i):
                        i += 3
                        tokens.append(_GqlToken("STRING", '"""'))
                        break
                    i += 1
                else:
                    raise UnsafeDefinition("La consulta GraphQL tiene una cadena sin cerrar.")
            else:
                i += 1
                while i < n:
                    c = source[i]
                    if c == "\\":
                        i += 2
                        continue
                    if c in "\n\r":
                        raise UnsafeDefinition("La consulta GraphQL tiene una cadena sin cerrar.")
                    if c == '"':
                        i += 1
                        tokens.append(_GqlToken("STRING", '"'))
                        break
                    i += 1
                else:
                    raise UnsafeDefinition("La consulta GraphQL tiene una cadena sin cerrar.")
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(_GqlToken("NAME", source[start:i]))
            continue
        if ch.isdigit() or ch == "-":
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] in ".+-"):
                i += 1
            tokens.append(_GqlToken("NUMBER", source[start:i]))
            continue
        raise UnsafeDefinition("La consulta GraphQL contiene caracteres no admitidos.")
    if stack:
        raise UnsafeDefinition("La consulta GraphQL tiene llaves o paréntesis sin cerrar.")
    return tokens


def _skip_balanced(tokens: list[_GqlToken], idx: int, open_ch: str, close_ch: str) -> int:
    if idx >= len(tokens) or tokens[idx] != _GqlToken("PUNCT", open_ch):
        raise UnsafeDefinition(f"La consulta GraphQL esperaba «{open_ch}».")
    depth = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == _GqlToken("PUNCT", open_ch):
            depth += 1
        elif tok == _GqlToken("PUNCT", close_ch):
            depth -= 1
            if depth == 0:
                return idx + 1
        idx += 1
    raise UnsafeDefinition("La consulta GraphQL no cierra un bloque.")


def _parse_gql_type(tokens: list[_GqlToken], idx: int) -> tuple[int, bool]:
    """Devuelve ``(siguiente_índice, es_no_nulo_en_el_nivel_externo)``."""
    if idx >= len(tokens):
        raise UnsafeDefinition("Falta el tipo de una variable GraphQL.")
    if tokens[idx] == _GqlToken("PUNCT", "["):
        idx, _ = _parse_gql_type(tokens, idx + 1)
        if idx >= len(tokens) or tokens[idx] != _GqlToken("PUNCT", "]"):
            raise UnsafeDefinition("Tipo de lista GraphQL sin cerrar.")
        idx += 1
    elif tokens[idx].kind == "NAME":
        idx += 1
    else:
        raise UnsafeDefinition("Tipo de variable GraphQL no válido.")
    non_null = False
    if idx < len(tokens) and tokens[idx] == _GqlToken("PUNCT", "!"):
        non_null = True
        idx += 1
    return idx, non_null


def _skip_gql_value(tokens: list[_GqlToken], idx: int) -> int:
    if idx >= len(tokens):
        raise UnsafeDefinition("Falta el valor por defecto de una variable GraphQL.")
    tok = tokens[idx]
    if tok == _GqlToken("PUNCT", "["):
        return _skip_balanced(tokens, idx, "[", "]")
    if tok == _GqlToken("PUNCT", "{"):
        return _skip_balanced(tokens, idx, "{", "}")
    if tok.kind in {"STRING", "NUMBER", "NAME"}:
        return idx + 1
    raise UnsafeDefinition("Valor por defecto no válido en una variable GraphQL.")


def _skip_directives(tokens: list[_GqlToken], idx: int) -> int:
    while idx < len(tokens) and tokens[idx] == _GqlToken("PUNCT", "@"):
        idx += 1
        if idx >= len(tokens) or tokens[idx].kind != "NAME":
            raise UnsafeDefinition("Directiva GraphQL sin nombre.")
        idx += 1
        if idx < len(tokens) and tokens[idx] == _GqlToken("PUNCT", "("):
            idx = _skip_balanced(tokens, idx, "(", ")")
    return idx


def _parse_var_defs(tokens: list[_GqlToken], idx: int) -> tuple[int, dict[str, bool]]:
    """Analiza ``($a: ID!, $b: Int = 10)`` y devuelve ``{nombre: obligatoria}``."""
    idx += 1  # consume '('
    variables: dict[str, bool] = {}
    while idx < len(tokens) and tokens[idx] != _GqlToken("PUNCT", ")"):
        if tokens[idx] != _GqlToken("PUNCT", "$"):
            raise UnsafeDefinition("Una definición de variable GraphQL debe empezar por «$».")
        idx += 1
        if idx >= len(tokens) or tokens[idx].kind != "NAME":
            raise UnsafeDefinition("Falta el nombre de una variable GraphQL.")
        var_name = tokens[idx].value
        if var_name in variables:
            raise UnsafeDefinition("Variable GraphQL repetida en la cabecera.")
        idx += 1
        if idx >= len(tokens) or tokens[idx] != _GqlToken("PUNCT", ":"):
            raise UnsafeDefinition("Falta «:» tras una variable GraphQL.")
        idx, non_null = _parse_gql_type(tokens, idx + 1)
        has_default = False
        if idx < len(tokens) and tokens[idx] == _GqlToken("PUNCT", "="):
            has_default = True
            idx = _skip_gql_value(tokens, idx + 1)
        idx = _skip_directives(tokens, idx)
        variables[var_name] = non_null and not has_default
    if idx >= len(tokens) or tokens[idx] != _GqlToken("PUNCT", ")"):
        raise UnsafeDefinition("Falta cerrar los paréntesis de variables GraphQL.")
    return idx + 1, variables


def _collect_refs(tokens: list[_GqlToken], start: int, end: int) -> frozenset[str]:
    refs: set[str] = set()
    i = start
    while i + 1 < end:
        if tokens[i] == _GqlToken("PUNCT", "$") and tokens[i + 1].kind == "NAME":
            refs.add(tokens[i + 1].value)
            i += 2
            continue
        i += 1
    return frozenset(refs)


def _parse_graphql_document(source: str) -> list[_ParsedGqlOp]:
    tokens = _tokenize_graphql(source)
    if not tokens:
        raise UnsafeDefinition("La consulta GraphQL está vacía.")
    ops: list[_ParsedGqlOp] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == _GqlToken("PUNCT", "{"):
            body_end = _skip_balanced(tokens, idx, "{", "}")
            refs = _collect_refs(tokens, idx, body_end)
            ops.append(_ParsedGqlOp("query", None, {}, refs))
            idx = body_end
            continue
        if tok.kind == "NAME" and tok.value == "subscription":
            raise UnsafeDefinition("Las suscripciones GraphQL no se admiten por HTTP.")
        if tok.kind == "NAME" and tok.value == "fragment":
            idx += 1
            if idx >= len(tokens) or tokens[idx].kind != "NAME" or tokens[idx].value == "on":
                raise UnsafeDefinition("Fragmento GraphQL sin nombre válido.")
            idx += 1
            if idx >= len(tokens) or tokens[idx] != _GqlToken("NAME", "on"):
                raise UnsafeDefinition("Fragmento GraphQL sin cláusula «on».")
            idx += 1
            if idx >= len(tokens) or tokens[idx].kind != "NAME":
                raise UnsafeDefinition("Fragmento GraphQL sin tipo destino.")
            idx = _skip_directives(tokens, idx + 1)
            idx = _skip_balanced(tokens, idx, "{", "}")
            continue
        if tok.kind == "NAME" and tok.value in {"query", "mutation"}:
            kind = tok.value
            idx += 1
            name: str | None = None
            if idx < len(tokens) and tokens[idx].kind == "NAME":
                name = tokens[idx].value
                idx += 1
            variables: dict[str, bool] = {}
            if idx < len(tokens) and tokens[idx] == _GqlToken("PUNCT", "("):
                idx, variables = _parse_var_defs(tokens, idx)
            idx = _skip_directives(tokens, idx)
            body_start = idx
            body_end = _skip_balanced(tokens, idx, "{", "}")
            refs = _collect_refs(tokens, body_start, body_end)
            ops.append(_ParsedGqlOp(kind, name, variables, refs))
            idx = body_end
            continue
        raise UnsafeDefinition(
            "El documento GraphQL solo admite operaciones query, mutation y fragmentos."
        )
    if not ops:
        raise UnsafeDefinition("El documento GraphQL no contiene ninguna operación.")
    if len(ops) > 1:
        if any(op.name is None for op in ops):
            raise UnsafeDefinition(
                "En un documento GraphQL con varias operaciones todas deben tener nombre."
            )
        names = [op.name for op in ops]
        if len(set(names)) != len(names):
            raise UnsafeDefinition("El documento GraphQL tiene nombres de operación repetidos.")
    return ops


@dataclass(frozen=True)
class GraphQLOperation:
    """Consulta o mutación GraphQL fijada al revisar la herramienta; el cliente solo pasa datos."""

    query: str
    operation_name: str | None = None
    variables: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.query, str) or not self.query.strip():
            raise UnsafeDefinition("La consulta GraphQL no puede estar vacía.")
        if len(self.query.encode("utf-8", errors="surrogatepass")) > MAX_GRAPHQL_QUERY:
            raise UnsafeDefinition(f"La consulta GraphQL supera {MAX_GRAPHQL_QUERY} bytes.")
        try:
            self.query.encode("utf-8")
        except UnicodeEncodeError:
            raise UnsafeDefinition("La consulta GraphQL no es UTF-8 válida.") from None
        if _has_hidden_chars(self.query):
            raise UnsafeDefinition("La consulta GraphQL contiene caracteres invisibles o control.")
        if self.operation_name is not None and not _GQL_NAME.fullmatch(self.operation_name):
            raise UnsafeDefinition("El nombre de operación GraphQL no es válido.")
        if len(set(self.variables)) != len(self.variables):
            raise UnsafeDefinition("Hay variables GraphQL repetidas.")
        for var in self.variables:
            if not _GQL_NAME.fullmatch(var):
                raise UnsafeDefinition("Un nombre de variable GraphQL no es válido.")

        ops = _parse_graphql_document(self.query)
        if len(ops) > 1 and self.operation_name is None:
            raise UnsafeDefinition(
                "Con varias operaciones en el documento GraphQL hace falta «operation_name»."
            )
        if self.operation_name is not None:
            target = next((op for op in ops if op.name == self.operation_name), None)
            if target is None:
                raise UnsafeDefinition(
                    "«operation_name» no coincide con ninguna operación del documento GraphQL."
                )
        else:
            target = ops[0]

        declared = set(target.variables)
        undeclared_refs = target.referenced - declared
        if undeclared_refs:
            raise UnsafeDefinition(
                "La consulta GraphQL referencia variables que no declara en su cabecera."
            )
        given = set(self.variables)
        if given - declared:
            raise UnsafeDefinition(
                "Se declararon variables que no existen en la operación GraphQL."
            )
        required_vars = {name for name, needed in target.variables.items() if needed}
        if required_vars - given:
            raise UnsafeDefinition(
                "Faltan variables GraphQL obligatorias en el esquema de entrada."
            )

    @property
    def kind(self) -> str:
        """``query`` o ``mutation`` según la operación fijada."""
        ops = _parse_graphql_document(self.query)
        if self.operation_name is not None:
            for op in ops:
                if op.name == self.operation_name:
                    return op.kind
        return ops[0].kind

    @property
    def required_variables(self) -> frozenset[str]:
        """Variables GraphQL no nulas y sin valor por defecto en la operación fijada."""
        ops = _parse_graphql_document(self.query)
        target = ops[0]
        if self.operation_name is not None:
            for op in ops:
                if op.name == self.operation_name:
                    target = op
                    break
        return frozenset(name for name, needed in target.variables.items() if needed)

    @property
    def parts(self) -> list[Any]:
        return [self.query, self.operation_name, [*self.variables]]

    @classmethod
    def load(cls, parts: Any) -> GraphQLOperation:
        if not isinstance(parts, list) or len(parts) != 3:
            raise UnsafeDefinition("La operación GraphQL guardada no es válida.")
        query, operation_name, variables = parts
        if not isinstance(variables, list) or not all(isinstance(v, str) for v in variables):
            raise UnsafeDefinition("Las variables de la operación GraphQL no son válidas.")
        return cls(query, operation_name, tuple(variables))

    def payload(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Cuerpo JSON GraphQL: la consulta sale siempre de aquí, nunca del cliente."""
        bound = {name: arguments[name] for name in self.variables if name in arguments}
        body: dict[str, Any] = {"query": self.query, "variables": bound}
        if self.operation_name is not None:
            body["operationName"] = self.operation_name
        return body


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
    # Si se define, la petición es un POST GraphQL con consulta fijada al publicar.
    graphql: GraphQLOperation | None = None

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
        if self.graphql is not None:
            if self.method != "POST":
                raise UnsafeDefinition("Una operación GraphQL solo puede usar POST.")
            if self.holes or self.query or self.body or self.avoid:
                raise UnsafeDefinition(
                    "Una operación GraphQL usa ruta fija y variables JSON, no huecos ni query."
                )
        names = [*self.holes, *self.query, *([BODY] if self.body else [])]
        if len(set(names)) != len(names):
            raise UnsafeDefinition("Dos datos de la operación se llaman igual.")

    @property
    def holes(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_HOLE.findall(self.path)))

    @property
    def parts(self) -> list[Any]:
        """Para guardarla. ``Operation.load`` la recupera."""
        base: list[Any] = [self.method, self.path, [*self.query], self.body, [*self.avoid]]
        if self.graphql is not None:
            base.append(self.graphql.parts)
        return base

    @classmethod
    def load(cls, parts: Any) -> Operation:
        if not isinstance(parts, list) or len(parts) not in {5, 6}:
            raise UnsafeDefinition("La operación guardada no es válida.")
        method, path, query, body, avoid = parts[:5]
        graphql = GraphQLOperation.load(parts[5]) if len(parts) == 6 else None
        return cls(method, path, tuple(query), body, tuple(avoid), graphql)

    def __str__(self) -> str:
        if self.graphql is not None:
            label = self.graphql.operation_name or self.graphql.kind
            return f"GRAPHQL {self.path} ({label})"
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

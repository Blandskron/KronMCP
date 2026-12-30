"""Conector controlado de bases de datos PostgreSQL y MySQL sobre ``kronmcp-connector`` (T3-07).

Garantías de seguridad:
- Solo ejecuta consultas SQL aprobadas de antemano con parámetros nombrados (``:nombre``); el
  cliente MCP nunca envía SQL ni modifica la consulta.
- Rechaza múltiples sentencias, escrituras/DDL/administración, funciones de ficheros o bloqueo,
  comillas de dólar y cualquier consulta que no sea ``SELECT`` o ``WITH ... SELECT``.
- Exige usuario de solo lectura (rechaza superusuarios en PostgreSQL y cuentas con privilegios de
  escritura en MySQL) y abre sesiones en modo ``TRANSACTION READ ONLY`` con tiempo límite y
  ``rollback()`` garantizado.
- Aplica tope estricto de filas (``fetchmany(max_rows + 1)``, máximo absoluto 1000).
- Toda conexión pasa por ``ConnectorContext.check_destination("tcp", host, port)`` (manifiesto +
  ``core.net.Guard``) con fijación de IP y secretos aislados (``DB_USER`` y ``DB_PASSWORD``).
"""

from __future__ import annotations

import asyncio
import datetime
import decimal
import json
import re
import ssl
import tomllib
import unicodedata
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import psycopg
import pymysql
from kronmcp_connector import (
    ConnectorConfigError,
    ConnectorContext,
    ConnectorInputError,
    ConnectorManifest,
    ConnectorUnavailable,
    DestinationRule,
    EffectHint,
    PermissionDeclaration,
    SecretRequirement,
    ToolOutput,
    ToolSpec,
)

DatabaseEngine = Literal["postgresql", "mysql"]

MAX_SQL_LENGTH = 16 * 1024
MAX_ROWS_LIMIT = 1000
MAX_TIMEOUT_SECONDS = 60
DEFAULT_MAX_ROWS = 100
DEFAULT_TIMEOUT_SECONDS = 10

_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_DB_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_PRIMITIVE_TYPES = frozenset({"string", "integer", "number", "boolean"})
_SSLMODES = frozenset({"require", "verify-ca", "verify-full", "prefer", "disable"})
_JOINERS = {"\u200c", "\u200d"}

_FORBIDDEN_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "REPLACE",
        "UPSERT",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "COPY",
        "CALL",
        "DO",
        "EXECUTE",
        "EXEC",
        "PREPARE",
        "DEALLOCATE",
        "SET",
        "RESET",
        "LOCK",
        "UNLOCK",
        "VACUUM",
        "ANALYZE",
        "CLUSTER",
        "REINDEX",
        "LOAD",
        "OUTFILE",
        "DUMPFILE",
        "INTO",
        "HANDLER",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "DISCARD",
        "LISTEN",
        "NOTIFY",
        "UNLISTEN",
        "IMPORT",
    }
)

_FORBIDDEN_FUNCTIONS = frozenset(
    {
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "PG_SLEEP",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_RELOAD_CONF",
        "LO_IMPORT",
        "LO_EXPORT",
        "LO_GET",
        "LO_PUT",
        "LO_CREAT",
        "LO_CREATE",
        "LO_UNLINK",
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
        "LOAD_FILE",
        "SLEEP",
        "BENCHMARK",
        "SYS_EXEC",
        "SYS_EVAL",
    }
)

_MYSQL_WRITE_PRIVS = (
    "ALL PRIVILEGES",
    "SUPER",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "GRANT OPTION",
    "FILE",
    "SHUTDOWN",
    "PROCESS",
    "RELOAD",
    "REFERENCES",
    "INDEX",
    "TRIGGER",
    "LOCK TABLES",
)


@dataclass(frozen=True)
class QueryExecutionResult:
    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    truncated: bool


type QueryExecutor = Callable[
    [DatabaseConfig, QuerySpec, str, str, str, str, Mapping[str, Any]],
    QueryExecutionResult,
]


def _has_hidden_chars(text: str) -> bool:
    return any(
        unicodedata.category(ch) in {"Cc", "Cf", "Co", "Cs"} and ch not in {"\n", "\t"}
        for ch in text
        if ch not in _JOINERS
    )


def validate_readonly_sql(sql: str) -> tuple[str, tuple[str, ...]]:
    """Valida una consulta SQL de solo lectura y compila ``:param`` a ``%(param)s``.

    Rechaza múltiples sentencias, escrituras/DDL, bloqueos ``FOR UPDATE/SHARE``, comillas de dólar
    y funciones peligrosas de ficheros o sistema.
    """
    if not isinstance(sql, str) or not sql.strip():
        raise ConnectorConfigError("La consulta SQL no puede estar vacía.")
    if len(sql.encode("utf-8", errors="surrogatepass")) > MAX_SQL_LENGTH:
        raise ConnectorConfigError(f"La consulta SQL supera {MAX_SQL_LENGTH} bytes.")
    if _has_hidden_chars(sql):
        raise ConnectorConfigError("La consulta SQL contiene caracteres invisibles o de control.")

    out: list[str] = []
    words: list[str] = []
    params: list[str] = []
    saw_semicolon = False
    i, n = 0, len(sql)

    while i < n:
        ch = sql[i]
        # Comentario de línea -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            start = i
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(sql[start:i].replace("%", "%%"))
            continue
        # Comentario de bloque /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            start = i
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            if i + 1 >= n:
                raise ConnectorConfigError("La consulta SQL tiene un comentario sin cerrar.")
            i += 2
            out.append(sql[start:i].replace("%", "%%"))
            continue
        # Espacios
        if ch in " \t\n\r":
            out.append(ch)
            i += 1
            continue
        if saw_semicolon:
            raise ConnectorConfigError(
                "Solo se admite una única sentencia SQL por herramienta (sin múltiples sentencias)."
            )
        # Punto y coma: solo válido al final (sin nada después).
        if ch == ";":
            saw_semicolon = True
            i += 1
            continue
        # Comilla simple: literal de texto (ignorado para palabras clave y parámetros).
        if ch == "'":
            start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            else:
                raise ConnectorConfigError("La consulta SQL tiene una cadena sin cerrar.")
            out.append(sql[start:i].replace("%", "%%"))
            continue
        # Identificadores entrecomillados ("..." o `...`).
        if ch in {'"', "`"}:
            quote = ch
            start = i
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise ConnectorConfigError("La consulta SQL tiene un identificador sin cerrar.")
            out.append(sql[start:i].replace("%", "%%"))
            continue
        # Dollar-quoting de PostgreSQL ($tag$ o $$): prohibido en consultas aprobadas.
        if ch == "$":
            raise ConnectorConfigError(
                "No se admite dollar-quoting («$») en consultas aprobadas; usa parámetros :nombre."
            )
        # Doble dos puntos (cast de PostgreSQL ::type): conservar tal cual.
        if ch == ":" and i + 1 < n and sql[i + 1] == ":":
            out.append("::")
            i += 2
            continue
        # Parámetro nombrado :param_name -> %(param_name)s.
        if ch == ":" and i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
            start = i + 1
            j = start
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            name = sql[start:j]
            if not _PARAM_NAME.fullmatch(name):
                raise ConnectorConfigError(f"Nombre de parámetro SQL no válido: {name!r}.")
            params.append(name)
            out.append(f"%({name})s")
            i = j
            continue
        # Escapa cualquier «%» literal en SQL para no confundir a psycopg/pymysql (p. ej. LIKE).
        if ch == "%":
            out.append("%%")
            i += 1
            continue
        # Identificador o palabra clave.
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            word = sql[start:i]
            upper = word.upper()
            words.append(upper)
            out.append(word)
            continue
        out.append(ch)
        i += 1

    if not words:
        raise ConnectorConfigError("La consulta SQL no contiene ninguna sentencia.")
    if words[0] not in {"SELECT", "WITH"}:
        raise ConnectorConfigError(
            "Solo se admiten consultas de lectura que empiecen por SELECT o WITH."
        )
    if words[0] == "WITH" and "SELECT" not in words:
        raise ConnectorConfigError("Una consulta WITH debe contener una sentencia SELECT.")
    for idx, word in enumerate(words):
        if word in _FORBIDDEN_KEYWORDS:
            raise ConnectorConfigError(
                f"Palabra clave SQL no permitida en consultas de solo lectura: {word}."
            )
        if word in _FORBIDDEN_FUNCTIONS:
            raise ConnectorConfigError(
                f"Función SQL no permitida en consultas de solo lectura: {word}."
            )
        if word == "FOR" and idx + 1 < len(words):
            nxt = words[idx + 1]
            if nxt in {"UPDATE", "SHARE", "NO", "KEY"}:
                raise ConnectorConfigError("No se admiten bloqueos FOR UPDATE / FOR SHARE.")
    compiled = "".join(out).strip()
    return compiled, tuple(dict.fromkeys(params))


@dataclass(frozen=True)
class QueryParam:
    """Parámetro tipado de una consulta SQL aprobada."""

    name: str
    schema: Mapping[str, Any]
    required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _PARAM_NAME.fullmatch(self.name):
            raise ConnectorConfigError(f"Nombre de parámetro no válido: {self.name!r}.")
        if not isinstance(self.schema, Mapping):
            raise ConnectorConfigError("El esquema de un parámetro debe ser un objeto.")
        if self.schema.get("type") not in _PRIMITIVE_TYPES:
            raise ConnectorConfigError(
                f"El parámetro «{self.name}» debe ser string, integer, number o boolean."
            )
        if not isinstance(self.required, bool):
            raise ConnectorConfigError("«required» debe ser booleano.")


@dataclass(frozen=True)
class QuerySpec:
    """Consulta SQL aprobada de antemano con parámetros declarados y tope estricto de filas."""

    name: str
    sql: str
    description: str
    title: str | None = None
    params: tuple[QueryParam, ...] = ()
    max_rows: int = DEFAULT_MAX_ROWS
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _TOOL_NAME.fullmatch(self.name):
            raise ConnectorConfigError(f"Nombre de consulta no válido: {self.name!r}.")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ConnectorConfigError("Toda consulta aprobada debe llevar descripción.")
        if _has_hidden_chars(self.description):
            raise ConnectorConfigError("La descripción contiene caracteres invisibles.")
        if isinstance(self.max_rows, bool) or not 1 <= self.max_rows <= MAX_ROWS_LIMIT:
            raise ConnectorConfigError(f"«max_rows» debe estar entre 1 y {MAX_ROWS_LIMIT}.")
        if (
            isinstance(self.timeout_seconds, bool)
            or not 1 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS
        ):
            raise ConnectorConfigError(
                f"«timeout_seconds» debe estar entre 1 y {MAX_TIMEOUT_SECONDS}."
            )
        param_names = [p.name for p in self.params]
        if len(set(param_names)) != len(param_names):
            raise ConnectorConfigError("Hay parámetros repetidos en la consulta.")
        _, sql_params = validate_readonly_sql(self.sql)
        if set(sql_params) != set(param_names):
            raise ConnectorConfigError(
                "Los parámetros «:nombre» de la consulta SQL deben coincidir exactamente con "
                "los declarados en «params»."
            )

    @property
    def compiled_sql(self) -> str:
        compiled, _ = validate_readonly_sql(self.sql)
        return compiled

    def to_tool_spec(self) -> ToolSpec:
        properties = {param.name: dict(param.schema) for param in self.params}
        required = sorted(param.name for param in self.params if param.required)
        return ToolSpec(
            name=self.name,
            title=self.title,
            description=self.description,
            input_schema={
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": False,
            },
            suggested_effects=(EffectHint.READ,),
            repeatable=True,
        )


@dataclass(frozen=True)
class DatabaseConfig:
    """Configuración de un conector de base de datos PostgreSQL o MySQL."""

    id: str
    engine: DatabaseEngine
    host: str
    port: int
    database: str
    queries: tuple[QuerySpec, ...]
    name: str = ""
    description: str = "Consultas SQL aprobadas en solo lectura con tope de filas."
    sslmode: str = "require"
    tls: bool = True
    require_readonly_role: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _SLUG.fullmatch(self.id) or len(self.id) > 30:
            raise ConnectorConfigError("El identificador de base de datos no es válido.")
        if self.engine not in {"postgresql", "mysql"}:
            raise ConnectorConfigError("El motor debe ser «postgresql» o «mysql».")
        if not isinstance(self.database, str) or not _DB_NAME.fullmatch(self.database):
            raise ConnectorConfigError("El nombre de la base de datos no es válido.")
        if not self.queries:
            raise ConnectorConfigError("Debe declararse al menos una consulta aprobada.")
        names = [q.name for q in self.queries]
        if len(set(names)) != len(names):
            raise ConnectorConfigError("Hay nombres de consulta repetidos.")
        if self.sslmode not in _SSLMODES:
            raise ConnectorConfigError(f"sslmode no admitido: {self.sslmode!r}.")
        # Valida el destino exacto sin comodines.
        DestinationRule("tcp", self.host, self.port)


def _serialize_cell(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, datetime.datetime | datetime.date | datetime.time):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    return str(value)


def _check_mysql_grants_readonly(grant_lines: Sequence[str]) -> None:
    for raw in grant_lines:
        upper = raw.upper()
        # Ignora GRANT USAGE ON *.* (permiso vacío sin privilegios).
        before_on = upper.partition(" ON ")[0]
        for forbidden in _MYSQL_WRITE_PRIVS:
            if forbidden in before_on:
                raise ConnectorConfigError(
                    "El usuario MySQL tiene privilegios de escritura o administración; "
                    "usa un usuario exclusivo de solo lectura (SELECT)."
                )


def _execute_postgresql(
    config: DatabaseConfig,
    spec: QuerySpec,
    compiled_sql: str,
    pinned_ip: str,
    user: str,
    password: str,
    bound: Mapping[str, Any],
) -> QueryExecutionResult:
    timeout_ms = spec.timeout_seconds * 1000
    options = f"-c default_transaction_read_only=on -c statement_timeout={timeout_ms}"
    conn = psycopg.connect(
        host=config.host,
        hostaddr=pinned_ip,
        port=config.port,
        dbname=config.database,
        user=user,
        password=password,
        sslmode=config.sslmode,
        connect_timeout=5,
        autocommit=False,
        options=options,
    )
    try:
        with conn.cursor() as cur:
            if config.require_readonly_role:
                cur.execute("SELECT current_setting('is_superuser')")
                row = cur.fetchone()
                if row is not None and str(row[0]).lower() == "on":
                    raise ConnectorConfigError(
                        "La conexión PostgreSQL usa un superusuario; "
                        "configura un rol exclusivo de solo lectura."
                    )
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(compiled_sql, dict(bound))
            columns = tuple(desc.name for desc in (cur.description or ()))
            fetched = cur.fetchmany(spec.max_rows + 1)
            truncated = len(fetched) > spec.max_rows
            rows = tuple(tuple(r) for r in fetched[: spec.max_rows])
            return QueryExecutionResult(columns=columns, rows=rows, truncated=truncated)
    finally:
        try:
            conn.rollback()
        finally:
            conn.close()


def _execute_mysql(
    config: DatabaseConfig,
    spec: QuerySpec,
    compiled_sql: str,
    pinned_ip: str,
    user: str,
    password: str,
    bound: Mapping[str, Any],
) -> QueryExecutionResult:
    ssl_ctx: ssl.SSLContext | None = None
    if config.tls:
        ssl_ctx = ssl.create_default_context()
    conn = pymysql.connect(
        host=pinned_ip,
        port=config.port,
        database=config.database,
        user=user,
        password=password,
        autocommit=False,
        connect_timeout=5,
        read_timeout=spec.timeout_seconds,
        write_timeout=spec.timeout_seconds,
        charset="utf8mb4",
        ssl=ssl_ctx,
    )
    try:
        with conn.cursor() as cur:
            if config.require_readonly_role:
                cur.execute("SHOW GRANTS FOR CURRENT_USER()")
                grant_rows = [str(r[0]) for r in cur.fetchmany(100)]
                _check_mysql_grants_readonly(grant_rows)
            cur.execute("SET SESSION TRANSACTION READ ONLY")
            cur.execute("START TRANSACTION READ ONLY")
            cur.execute(compiled_sql, dict(bound))
            columns = tuple(str(desc[0]) for desc in (cur.description or ()))
            fetched = cur.fetchmany(spec.max_rows + 1)
            truncated = len(fetched) > spec.max_rows
            rows = tuple(tuple(r) for r in fetched[: spec.max_rows])
            return QueryExecutionResult(columns=columns, rows=rows, truncated=truncated)
    finally:
        try:
            conn.rollback()
        finally:
            conn.close()


def _validate_bound_value(param: QueryParam, value: Any) -> Any:
    kind = param.schema["type"]
    if kind == "boolean":
        if not isinstance(value, bool):
            raise ConnectorInputError(f"El parámetro «{param.name}» debe ser booleano.")
        return value
    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConnectorInputError(f"El parámetro «{param.name}» debe ser entero.")
        return value
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ConnectorInputError(f"El parámetro «{param.name}» debe ser numérico.")
        return value
    if not isinstance(value, str):
        raise ConnectorInputError(f"El parámetro «{param.name}» debe ser texto.")
    return value


class DatabaseConnector:
    """Conector de solo lectura para PostgreSQL y MySQL conforme a ``kronmcp-connector``."""

    def __init__(
        self,
        config: DatabaseConfig,
        *,
        executor: QueryExecutor | None = None,
    ) -> None:
        self._config = config
        self._queries = {q.name: q for q in config.queries}
        self._executor = executor

    def manifest(self) -> ConnectorManifest:
        return ConnectorManifest(
            id=self._config.id,
            name=self._config.name or f"Base de datos ({self._config.engine})",
            version="0.1.0",
            description=self._config.description,
            destinations=(
                DestinationRule(
                    scheme="tcp",
                    host=self._config.host,
                    port=self._config.port,
                    reason=f"Conexión de solo lectura a {self._config.engine}.",
                ),
            ),
            permissions=(
                PermissionDeclaration(
                    name="db:select",
                    description="Ejecutar consultas SELECT aprobadas en modo solo lectura.",
                    required=True,
                ),
            ),
            secrets=(
                SecretRequirement(
                    name="DB_USER",
                    description="Usuario de solo lectura de la base de datos.",
                    required=True,
                ),
                SecretRequirement(
                    name="DB_PASSWORD",
                    description="Contraseña del usuario de solo lectura.",
                    required=True,
                ),
            ),
            read_only=True,
        )

    async def discover(self, ctx: ConnectorContext) -> tuple[ToolSpec, ...]:
        return tuple(query.to_tool_spec() for query in self._config.queries)

    async def invoke(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        ctx: ConnectorContext,
    ) -> ToolOutput:
        spec = self._queries.get(tool_name)
        if spec is None:
            raise ConnectorInputError(f"Consulta desconocida en «{self._config.id}»: {tool_name}.")

        user = ctx.secret("DB_USER")
        password = ctx.secret("DB_PASSWORD")
        if not user or password is None:
            raise ConnectorConfigError(
                "Faltan los secretos obligatorios DB_USER o DB_PASSWORD para la base de datos."
            )

        allowed_names = {p.name for p in spec.params}
        extra = set(arguments) - allowed_names
        if extra:
            raise ConnectorInputError("Se enviaron parámetros no declarados en la consulta.")
        bound: dict[str, Any] = {}
        for param in spec.params:
            if param.name in arguments:
                bound[param.name] = _validate_bound_value(param, arguments[param.name])
            elif param.required:
                raise ConnectorInputError(f"Falta el parámetro obligatorio «{param.name}».")
            else:
                bound[param.name] = None

        pinned_ip = await ctx.check_destination("tcp", self._config.host, self._config.port)
        compiled_sql = spec.compiled_sql
        runner = self._executor or (
            _execute_postgresql if self._config.engine == "postgresql" else _execute_mysql
        )
        try:
            result = await asyncio.to_thread(
                runner,
                self._config,
                spec,
                compiled_sql,
                pinned_ip,
                user,
                password,
                bound,
            )
        except ConnectorConfigError:
            raise
        except psycopg.Error, pymysql.MySQLError:
            # Nunca exponer detalles internos del motor ni credenciales.
            raise ConnectorUnavailable(
                f"No se pudo ejecutar la consulta en {self._config.engine}."
            ) from None

        rows = [
            {col: _serialize_cell(val) for col, val in zip(result.columns, row, strict=True)}
            for row in result.rows
        ]
        return ToolOutput.json(
            {
                "columns": list(result.columns),
                "rows": rows,
                "row_count": len(rows),
                "max_rows": spec.max_rows,
                "truncated": result.truncated,
            }
        )


def read_database_config(text: str) -> DatabaseConfig:
    """Lee la configuración de consultas aprobadas desde JSON o TOML local."""
    cleaned = text.removeprefix("\ufeff").lstrip()
    try:
        raw = json.loads(cleaned) if cleaned.startswith("{") else tomllib.loads(cleaned)
    except ValueError, tomllib.TOMLDecodeError:
        raise ConnectorConfigError(
            "La definición de base de datos no es JSON ni TOML válido."
        ) from None
    if not isinstance(raw, dict):
        raise ConnectorConfigError("La definición de base de datos debe ser un objeto.")

    engine = raw.get("engine")
    if engine not in {"postgresql", "mysql"}:
        raise ConnectorConfigError("«engine» debe ser «postgresql» o «mysql».")
    default_port = 5432 if engine == "postgresql" else 3306
    raw_queries = raw.get("queries")
    if not isinstance(raw_queries, dict) or not raw_queries:
        raise ConnectorConfigError("Debe declarar al menos una consulta en «queries».")

    queries: list[QuerySpec] = []
    for q_name, q_data in raw_queries.items():
        if not isinstance(q_data, dict):
            raise ConnectorConfigError(f"La consulta «{q_name}» debe ser un objeto.")
        raw_params = q_data.get("params", {})
        if not isinstance(raw_params, dict):
            raise ConnectorConfigError(f"«params» en «{q_name}» debe ser un objeto.")
        params: list[QueryParam] = []
        for p_name, p_spec in raw_params.items():
            if not isinstance(p_spec, dict):
                raise ConnectorConfigError(f"El parámetro «{p_name}» debe ser un objeto.")
            copy_spec = dict(p_spec)
            needed = copy_spec.pop("required", True)
            params.append(QueryParam(str(p_name), copy_spec, required=needed))
        queries.append(
            QuerySpec(
                name=str(q_name),
                sql=str(q_data.get("sql", "")),
                description=str(q_data.get("description", "")),
                title=q_data.get("title"),
                params=tuple(params),
                max_rows=int(q_data.get("max_rows", DEFAULT_MAX_ROWS)),
                timeout_seconds=int(q_data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)),
            )
        )

    return DatabaseConfig(
        id=str(raw.get("id", f"db-{engine}")),
        engine=engine,
        host=str(raw.get("host", "")),
        port=int(raw.get("port", default_port)),
        database=str(raw.get("database", "")),
        queries=tuple(queries),
        name=str(raw.get("name", "")),
        description=str(
            raw.get("description", "Consultas SQL aprobadas en solo lectura con tope de filas.")
        ),
        sslmode=str(raw.get("sslmode", "require")),
        tls=bool(raw.get("tls", True)),
        require_readonly_role=bool(raw.get("require_readonly_role", True)),
    )

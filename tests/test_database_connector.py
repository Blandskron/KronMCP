"""T3-07: Conector controlado de bases de datos PostgreSQL y MySQL sobre kronmcp-connector."""

from __future__ import annotations

import datetime
import decimal
import json
import os
import secrets
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx2
import psycopg
import pymysql
import pytest
from kronmcp_connector import (
    ConnectorConfigError,
    SampleCall,
    assert_conformance,
)
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from psycopg import sql as pg_sql
from samples import serve

from connectors.database import (
    DatabaseConfig,
    DatabaseConnector,
    QueryExecutionResult,
    QueryParam,
    QuerySpec,
    read_database_config,
    validate_readonly_sql,
)
from connectors.host import ConnectorHost
from core.errors import BlockedAddress, UpstreamRejected, UpstreamUnavailable
from core.net import Guard
from core.secret import Secret
from engine.engine import Engine, Identity
from gateway.app import Access, build
from gateway.limits import Limits
from tools.model import Effect, Publication

PG_TEST_URL = os.environ.get("KRONMCP_TEST_DATABASE_URL", "").strip()

PG_CONFIG_TOML = """\
id = "db-ventas"
engine = "postgresql"
name = "Ventas PostgreSQL"
host = "db.example.com"
port = 5432
database = "ventas"

[queries.orders_by_status]
title = "Pedidos por estado"
description = "Lista pedidos filtrados por estado con tope de filas."
max_rows = 2
sql = '''
SELECT id, customer, total::text
FROM orders
WHERE status = :status AND total >= :min_total
ORDER BY id
'''

[queries.orders_by_status.params.status]
type = "string"

[queries.orders_by_status.params.min_total]
type = "number"
"""


# --- Validación estática SQL y configuración


def test_validate_readonly_sql_allows_select_cte_casts_and_literals() -> None:
    compiled, params = validate_readonly_sql(
        """
        -- Comentario con DELETE FROM users que debe ignorarse
        WITH recent AS (
            SELECT id, amount::numeric AS total, 'DROP TABLE x; --' AS note
            FROM orders
            WHERE status = :status AND amount >= :min_amount AND label LIKE '%vip%'
        )
        SELECT id, total, note FROM recent ORDER BY id;
        """
    )
    assert params == ("status", "min_amount")
    assert "%(status)s" in compiled
    assert "%(min_amount)s" in compiled
    assert "::numeric" in compiled
    assert "%%vip%%" in compiled
    assert not compiled.endswith(";")


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "INSERT INTO orders VALUES (1)",
        "UPDATE orders SET status = 'ok'",
        "DELETE FROM orders",
        "DROP TABLE orders",
        "CREATE TABLE evil (id int)",
        "TRUNCATE orders",
        "SELECT 1; SELECT 2",
        "SELECT * INTO evil_table FROM orders",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT * FROM orders FOR SHARE",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_sleep(10)",
        "SELECT load_file('/etc/passwd')",
        "SELECT $$quoted$$",
        "WITH x AS (DELETE FROM orders RETURNING id) SELECT * FROM x",
        "GRANT ALL ON orders TO public",
        "COPY orders TO '/tmp/out'",
        "SET role admin",
        "SELECT * FROM orders\u202e",
    ],
)
def test_validate_readonly_sql_rejects_writes_multi_statement_and_dangerous_funcs(
    bad_sql: str,
) -> None:
    with pytest.raises(ConnectorConfigError):
        validate_readonly_sql(bad_sql)


def test_query_spec_and_config_validation() -> None:
    with pytest.raises(ConnectorConfigError):
        QuerySpec(
            name="bad_rows",
            sql="SELECT 1",
            description="Excede el tope máximo",
            max_rows=5000,
        )
    with pytest.raises(ConnectorConfigError):
        QuerySpec(
            name="mismatch_params",
            sql="SELECT * FROM items WHERE id = :id",
            description="Falta declarar :id",
            params=(),
        )
    cfg = read_database_config(PG_CONFIG_TOML)
    assert cfg.id == "db-ventas"
    assert cfg.engine == "postgresql"
    assert cfg.port == 5432
    assert len(cfg.queries) == 1
    assert cfg.queries[0].max_rows == 2


# --- Conformidad con kronmcp-connector (PostgreSQL y MySQL)


@pytest.mark.parametrize("engine_name", ["postgresql", "mysql"])
def test_database_connector_passes_official_conformance_suite(engine_name: str) -> None:
    port = 5432 if engine_name == "postgresql" else 3306
    cfg = DatabaseConfig(
        id=f"db-{engine_name[:4]}",
        engine=engine_name,  # type: ignore[arg-type]
        host="db.example.com",
        port=port,
        database="demo",
        queries=(
            QuerySpec(
                name="find_items",
                description="Busca artículos aprobados por categoría.",
                sql="SELECT id, name, price FROM items WHERE category = :category",
                params=(QueryParam("category", {"type": "string"}),),
                max_rows=2,
            ),
        ),
    )

    def fake_exec(
        config: DatabaseConfig,
        spec: QuerySpec,
        compiled_sql: str,
        pinned_ip: str,
        user: str,
        password: str,
        bound: Mapping[str, Any],
    ) -> QueryExecutionResult:
        assert "%(category)s" in compiled_sql
        assert bound == {"category": "libros"}
        return QueryExecutionResult(
            columns=("id", "name", "price"),
            rows=(
                (1, "Libro A", decimal.Decimal("19.90")),
                (2, "Libro B", decimal.Decimal("29.50")),
            ),
            truncated=True,
        )

    connector = DatabaseConnector(cfg, executor=fake_exec)
    report = anyio.run(
        lambda: assert_conformance(
            connector,
            secrets={"DB_USER": "ro_user", "DB_PASSWORD": "db-secret-password-999"},
            sample_calls=(SampleCall("find_items", {"category": "libros"}),),
        )
    )
    assert report.ok


# --- Comportamiento de MySQL (usuario de solo lectura, tope de filas, parámetros y red)


class _FakeMySqlCursor:
    def __init__(self, grants: list[str], rows: list[tuple[Any, ...]]) -> None:
        self._grants = grants
        self._rows = rows
        self.executed: list[tuple[str, Any]] = []
        self.description: list[tuple[str]] | None = None
        self._result: list[tuple[Any, ...]] = []

    def __enter__(self) -> _FakeMySqlCursor:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append((sql, params))
        if sql.startswith("SHOW GRANTS"):
            self.description = [("Grants",)]
            self._result = [(g,) for g in self._grants]
        elif sql.startswith("SELECT"):
            self.description = [("id",), ("created_at",), ("amount",)]
            self._result = list(self._rows)
        else:
            self.description = None
            self._result = []

    def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        return self._result[:size]


class _FakeMySqlConn:
    def __init__(self, cursor: _FakeMySqlCursor) -> None:
        self._cursor = cursor
        self.rolled_back = False
        self.closed = False

    def cursor(self) -> _FakeMySqlCursor:
        return self._cursor

    def rollback(self) -> None:
        self.rolled_back = True

    def close(self) -> None:
        self.closed = True


def test_mysql_connector_enforces_readonly_grants_row_cap_and_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = DatabaseConfig(
        id="db-mysql-ro",
        engine="mysql",
        host="127.0.0.1",
        port=3306,
        database="tienda",
        tls=False,
        queries=(
            QuerySpec(
                name="recent_orders",
                description="Pedidos recientes de un cliente.",
                sql="SELECT id, created_at, amount FROM orders WHERE customer = :customer",
                params=(QueryParam("customer", {"type": "string"}),),
                max_rows=2,
            ),
        ),
    )
    connector = DatabaseConnector(cfg)

    # 1. Sin autorización en Guard -> BlockedAddress antes de tocar pymysql.
    host_blocked = ConnectorHost(
        connector,
        Guard(private=frozenset()),
        secrets={"DB_USER": Secret("ro_mysql"), "DB_PASSWORD": Secret("pass-mysql-123")},
    )
    with pytest.raises(BlockedAddress):
        anyio.run(host_blocked.call, "recent_orders", {"customer": "ana"})

    # 2. Usuario MySQL con privilegios de escritura -> rechazado antes de ejecutar SELECT.
    write_cur = _FakeMySqlCursor(
        grants=["GRANT SELECT, INSERT, UPDATE ON `tienda`.* TO `bad_user`@`%`"],
        rows=[],
    )
    write_conn = _FakeMySqlConn(write_cur)
    monkeypatch.setattr(pymysql, "connect", lambda **kwargs: write_conn)
    host_allowed = ConnectorHost(
        connector,
        Guard(private=frozenset({"127.0.0.1:3306"})),
        secrets={"DB_USER": Secret("bad_user"), "DB_PASSWORD": Secret("pass-mysql-123")},
    )
    with pytest.raises(UpstreamRejected) as exc:
        anyio.run(host_allowed.call, "recent_orders", {"customer": "ana"})
    assert "solo lectura" in str(exc.value)
    assert write_conn.rolled_back
    assert write_conn.closed
    assert not any(sql.startswith("SELECT") for sql, _ in write_cur.executed)

    # 3. Usuario MySQL solo lectura -> ejecuta en TRANSACTION READ ONLY con tope de filas.
    ro_rows = [
        (1, datetime.date(2026, 12, 1), decimal.Decimal("10.50")),
        (2, datetime.date(2026, 12, 2), decimal.Decimal("20.00")),
        (3, datetime.date(2026, 12, 3), decimal.Decimal("30.00")),
    ]
    ro_cur = _FakeMySqlCursor(
        grants=[
            "GRANT USAGE ON *.* TO `ro_mysql`@`%`",
            "GRANT SELECT ON `tienda`.* TO `ro_mysql`@`%`",
        ],
        rows=ro_rows,
    )
    ro_conn = _FakeMySqlConn(ro_cur)
    connect_kwargs: dict[str, Any] = {}

    def fake_connect(**kwargs: Any) -> _FakeMySqlConn:
        connect_kwargs.update(kwargs)
        return ro_conn

    monkeypatch.setattr(pymysql, "connect", fake_connect)
    res = anyio.run(
        host_allowed.call,
        "recent_orders",
        {"customer": "ana' OR '1'='1"},
    )
    assert not res.is_error
    assert connect_kwargs["host"] == "127.0.0.1"
    assert connect_kwargs["autocommit"] is False
    assert ro_conn.rolled_back
    assert ro_conn.closed
    assert any("SET SESSION TRANSACTION READ ONLY" in s for s, _ in ro_cur.executed)
    assert any("START TRANSACTION READ ONLY" in s for s, _ in ro_cur.executed)
    select_calls = [(s, p) for s, p in ro_cur.executed if s.startswith("SELECT")]
    assert len(select_calls) == 1
    assert select_calls[0][1] == {"customer": "ana' OR '1'='1"}
    payload = json.loads(res.content[0]["text"])
    assert payload["row_count"] == 2
    assert payload["max_rows"] == 2
    assert payload["truncated"] is True
    assert payload["rows"][0] == {"id": 1, "created_at": "2026-12-01", "amount": "10.50"}

    # 4. Error del motor MySQL -> UpstreamUnavailable sin filtrar la contraseña.
    def broken_connect(**kwargs: Any) -> _FakeMySqlConn:
        raise pymysql.OperationalError(1045, "Access denied using pass-mysql-123")

    monkeypatch.setattr(pymysql, "connect", broken_connect)
    with pytest.raises(UpstreamUnavailable) as err:
        anyio.run(host_allowed.call, "recent_orders", {"customer": "ana"})
    assert "pass-mysql-123" not in str(err.value)


def test_postgresql_connector_enforces_non_superuser_hostaddr_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verifica el flujo PostgreSQL en CI sin servidor (hostaddr fijada, superusuario y fugas)."""

    class _FakePgDesc:
        def __init__(self, name: str) -> None:
            self.name = name

    class _FakePgCursor:
        def __init__(self, *, superuser: str, rows: list[tuple[Any, ...]]) -> None:
            self._superuser = superuser
            self._rows = rows
            self.executed: list[tuple[str, Any]] = []
            self.description: list[_FakePgDesc] | None = None
            self._last: str = ""

        def __enter__(self) -> _FakePgCursor:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def execute(self, sql: str, params: Any = None) -> None:
            self.executed.append((sql, params))
            self._last = sql
            if sql.startswith("SELECT id"):
                self.description = [_FakePgDesc("id"), _FakePgDesc("total")]

        def fetchone(self) -> tuple[Any, ...] | None:
            if "is_superuser" in self._last:
                return (self._superuser,)
            return None

        def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
            return self._rows[:size]

    class _FakePgConn:
        def __init__(self, cur: _FakePgCursor) -> None:
            self._cur = cur
            self.rolled_back = False
            self.closed = False

        def cursor(self) -> _FakePgCursor:
            return self._cur

        def rollback(self) -> None:
            self.rolled_back = True

        def close(self) -> None:
            self.closed = True

    cfg = DatabaseConfig(
        id="db-pg-unit",
        engine="postgresql",
        host="127.0.0.1",
        port=5432,
        database="ventas",
        sslmode="prefer",
        queries=(
            QuerySpec(
                name="list_orders",
                description="Lista pedidos aprobados.",
                sql="SELECT id, total FROM orders WHERE status = :status",
                params=(QueryParam("status", {"type": "string"}),),
                max_rows=2,
            ),
        ),
    )
    connector = DatabaseConnector(cfg)
    guard = Guard(private=frozenset({"127.0.0.1:5432"}))
    host = ConnectorHost(
        connector,
        guard,
        secrets={"DB_USER": Secret("ro_pg"), "DB_PASSWORD": Secret("pg-secret-999")},
    )

    # 1. Superusuario rechazado antes de ejecutar la consulta.
    super_cur = _FakePgCursor(superuser="on", rows=[])
    super_conn = _FakePgConn(super_cur)
    monkeypatch.setattr(psycopg, "connect", lambda **kwargs: super_conn)
    with pytest.raises(UpstreamRejected) as exc:
        anyio.run(host.call, "list_orders", {"status": "paid"})
    assert "superusuario" in str(exc.value)
    assert super_conn.rolled_back
    assert super_conn.closed

    # 2. Usuario de solo lectura: fija hostaddr, ejecuta READ ONLY y corta en max_rows=2.
    ro_cur = _FakePgCursor(superuser="off", rows=[(1, 10), (2, 20), (3, 30)])
    ro_conn = _FakePgConn(ro_cur)
    connect_args: dict[str, Any] = {}

    def fake_pg_connect(**kwargs: Any) -> _FakePgConn:
        connect_args.update(kwargs)
        return ro_conn

    monkeypatch.setattr(psycopg, "connect", fake_pg_connect)
    res = anyio.run(host.call, "list_orders", {"status": "paid"})
    assert not res.is_error
    assert connect_args["hostaddr"] == "127.0.0.1"
    assert "default_transaction_read_only=on" in str(connect_args["options"])
    assert ro_conn.rolled_back
    assert ro_conn.closed
    data = json.loads(res.content[0]["text"])
    assert data["row_count"] == 2
    assert data["truncated"] is True

    # 3. Fallo de psycopg no filtra la contraseña.
    def broken_pg(**kwargs: Any) -> _FakePgConn:
        raise psycopg.OperationalError("auth failed for pg-secret-999")

    monkeypatch.setattr(psycopg, "connect", broken_pg)
    with pytest.raises(UpstreamUnavailable) as err:
        anyio.run(host.call, "list_orders", {"status": "paid"})
    assert "pg-secret-999" not in str(err.value)


# --- Prueba REAL contra PostgreSQL 18 (CI postgresql job y entorno local)


@pytest.mark.skipif(
    not PG_TEST_URL,
    reason="Define KRONMCP_TEST_DATABASE_URL para probar contra PostgreSQL real",
)
def test_real_postgresql_readonly_role_and_row_cap_via_mcp_gateway() -> None:
    """Prueba real contra PostgreSQL 18 con rol exclusivo de solo lectura, parámetros y tope."""
    parsed = urlparse(PG_TEST_URL)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    dbname = (parsed.path or "/postgres").lstrip("/") or "postgres"
    admin_user = parsed.username or "postgres"
    admin_pass = parsed.password or ""

    suffix = secrets.token_hex(4)
    schema = f"kronmcp_ro_{suffix}"
    ro_role = f"kronmcp_ro_user_{suffix}"
    ro_pass = f"ro-pass-{secrets.token_hex(8)}"

    admin_conn = psycopg.connect(PG_TEST_URL, autocommit=True)
    try:
        with admin_conn.cursor() as cur:
            schema_id = pg_sql.Identifier(schema)
            role_id = pg_sql.Identifier(ro_role)
            cur.execute(pg_sql.SQL("CREATE SCHEMA {}").format(schema_id))
            cur.execute(
                pg_sql.SQL(
                    "CREATE TABLE {}.catalog_items ("
                    "id INT PRIMARY KEY, category TEXT NOT NULL, title TEXT NOT NULL, "
                    "price NUMERIC(10, 2) NOT NULL)"
                ).format(schema_id)
            )
            insert_stmt = pg_sql.SQL("INSERT INTO {}.catalog_items VALUES (%s, %s, %s, %s)").format(
                schema_id
            )
            for idx in range(1, 16):
                cat = "books" if idx <= 10 else "hardware"
                cur.execute(insert_stmt, (idx, cat, f"Item {idx}", f"{10 + idx}.00"))
            cur.execute(
                pg_sql.SQL(
                    "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}"
                ).format(role_id, pg_sql.Literal(ro_pass))
            )
            cur.execute(pg_sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema_id, role_id))
            cur.execute(
                pg_sql.SQL("GRANT SELECT ON {}.catalog_items TO {}").format(schema_id, role_id)
            )

        select_sql = (
            pg_sql.SQL(
                "SELECT id, title, price FROM {}.catalog_items "
                "WHERE category = :category AND price >= :min_price ORDER BY id"
            )
            .format(schema_id)
            .as_string(admin_conn)
        )
        cfg = DatabaseConfig(
            id="pg-real",
            engine="postgresql",
            host=host,
            port=port,
            database=dbname,
            sslmode="prefer",
            require_readonly_role=True,
            queries=(
                QuerySpec(
                    name="items_by_category",
                    description="Consulta artículos aprobados por categoría y precio mínimo.",
                    sql=select_sql,
                    params=(
                        QueryParam("category", {"type": "string"}),
                        QueryParam("min_price", {"type": "number"}),
                    ),
                    max_rows=3,
                ),
            ),
        )
        connector = DatabaseConnector(cfg)
        guard = Guard(private=frozenset({f"{host}:{port}"}))

        # 1. Conectar con el superusuario postgres debe ser rechazado por require_readonly_role.
        host_super = ConnectorHost(
            connector,
            guard,
            secrets={
                "DB_USER": Secret(admin_user),
                "DB_PASSWORD": Secret(admin_pass or "trust-auth-placeholder"),
            },
        )
        with pytest.raises(UpstreamRejected) as exc:
            anyio.run(host_super.call, "items_by_category", {"category": "books", "min_price": 10})
        assert "superusuario" in str(exc.value)

        # 2. Con el rol real de solo lectura a través de Engine + Gateway MCP.
        host_ro = ConnectorHost(
            connector,
            guard,
            secrets={"DB_USER": Secret(ro_role), "DB_PASSWORD": Secret(ro_pass)},
        )
        discovery = anyio.run(host_ro.discover)
        [tool_def] = discovery.tools
        pub = Publication("pg__items", "pg-real", tool_def, frozenset({Effect.READ}))
        engine = Engine((pub,), host_ro.as_invoke())

        async def authenticate(key: str) -> Access | None:
            if key != "db-mcp-key":
                return None
            return Access(identity=Identity("cliente-db", frozenset({pub.name})), engine=engine)

        gw = build(authenticate, hosts=["127.0.0.1:*"], limits=Limits(600, 20))
        with serve(gw) as gw_addr:

            async def call_mcp() -> None:
                headers = {"Authorization": "Bearer db-mcp-key"}
                async with (
                    httpx2.AsyncClient(headers=headers) as hc,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hc)) as c,
                ):
                    # 10 libros cumplen, pero max_rows=3 corta exactamente en 3 con truncated=True.
                    res = await c.call_tool("pg__items", {"category": "books", "min_price": 10})
                    assert not res.is_error
                    data = json.loads(res.content[0].text)  # type: ignore[union-attr]
                    assert data["row_count"] == 3
                    assert data["max_rows"] == 3
                    assert data["truncated"] is True
                    assert [r["id"] for r in data["rows"]] == [1, 2, 3]

                    # Intento de inyección SQL en parámetro -> viaja enlazado y devuelve 0 filas.
                    inj = await c.call_tool(
                        "pg__items",
                        {"category": "books' OR '1'='1", "min_price": 0},
                    )
                    assert not inj.is_error
                    inj_data = json.loads(inj.content[0].text)  # type: ignore[union-attr]
                    assert inj_data["row_count"] == 0
                    assert inj_data["truncated"] is False

            anyio.run(call_mcp)
    finally:
        with admin_conn.cursor() as cur:
            cur.execute(
                pg_sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(pg_sql.Identifier(schema))
            )
            cur.execute(pg_sql.SQL("DROP ROLE IF EXISTS {}").format(pg_sql.Identifier(ro_role)))
        admin_conn.close()

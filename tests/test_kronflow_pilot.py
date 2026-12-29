"""Piloto de KronMCP contra el servidor MCP de KronFlow Operational.

La primera suite usa una réplica fiel del protocolo de ``/api/v1/mcp`` de KronFlow (2025-03-26,
cabecera ``X-KronFlow-Key``, idempotencia por ``mcp:<id>`` y las 7 herramientas integradas) para
ejecutarse en CI sin depender de otro repositorio. **No es un KronFlow real.**

La prueba ``test_real_kronflow_pilot`` corre contra un KronFlow Operational real en marcha cuando
se indican ``KRONMCP_TEST_KRONFLOW_URL`` y ``KRONMCP_TEST_KRONFLOW_KEY``.
"""

from __future__ import annotations

import dataclasses
import json
import os
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx2
import pytest
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from config import asgi
from config.cli import main
from config.discovery import discover
from config.doctor import Call, examine
from installation import services as installation
from manifest.model import parse, read_server
from manifest.services import apply, issue_key

REAL_URL = os.environ.get("KRONMCP_TEST_KRONFLOW_URL", "").strip()
REAL_KEY = os.environ.get("KRONMCP_TEST_KRONFLOW_KEY", "").strip()
REAL_EMAIL = os.environ.get("KRONMCP_TEST_KRONFLOW_EMAIL", "sofia.rojas@nortech.example").strip()
REAL_SECOND_ID = int(os.environ.get("KRONMCP_TEST_KRONFLOW_SECOND_ID", "2"))

REPLICA_KEY = "fki_pilot_replica.secreto_no_real_para_pruebas_ci"

# Réplica de BUILTIN_TOOLS y del formato exacto de KronFlow Operational (/api/v1/mcp).
KRONFLOW_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "crm.contact.lookup",
        "description": (
            "Busca información básica de un contacto por ID, teléfono WhatsApp o correo."
        ),
        "inputSchema": {
            "type": "object",
            "required": [],
            "properties": {
                "client_id": {"type": "integer"},
                "whatsapp_id": {"type": "string", "maxLength": 64},
                "email": {"type": "string", "maxLength": 180},
            },
        },
        "_meta": {"effect_mode": "read_only", "schema_version": 1, "max_calls_per_hour": 600},
    },
    {
        "name": "scheduling.check_slot",
        "description": "Verifica si un recurso calendario tiene conflictos en un bloque horario.",
        "inputSchema": {
            "type": "object",
            "required": ["resource_key", "starts_at", "ends_at"],
            "properties": {
                "resource_key": {"type": "string", "maxLength": 80},
                "starts_at": {"type": "string", "maxLength": 64},
                "ends_at": {"type": "string", "maxLength": 64},
            },
        },
        "_meta": {"effect_mode": "read_only", "schema_version": 1, "max_calls_per_hour": 300},
    },
    {
        "name": "crm.contact.rename",
        "description": (
            "Crea una propuesta tipada pendiente de aprobación para renombrar un contacto."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["resource_id", "name"],
            "properties": {
                "resource_id": {"type": "integer"},
                "name": {"type": "string", "maxLength": 160},
                "rationale": {"type": "string", "maxLength": 240},
            },
        },
        "_meta": {
            "effect_mode": "proposal_required",
            "schema_version": 1,
            "max_calls_per_hour": 120,
        },
    },
    {
        "name": "crm.lead.update_stage",
        "description": "Crea una propuesta tipada para actualizar la etapa comercial del lead.",
        "inputSchema": {
            "type": "object",
            "required": ["resource_id", "stage"],
            "properties": {
                "resource_id": {"type": "integer"},
                "stage": {
                    "type": "string",
                    "enum": ["nuevo", "contactado", "en_proceso", "ganado", "perdido"],
                },
                "rationale": {"type": "string", "maxLength": 240},
            },
        },
        "_meta": {
            "effect_mode": "proposal_required",
            "schema_version": 1,
            "max_calls_per_hour": 120,
        },
    },
    {
        "name": "crm.opportunity.add_note",
        "description": "Crea una propuesta tipada para añadir una nota auditada a una oportunidad.",
        "inputSchema": {
            "type": "object",
            "required": ["resource_id", "note"],
            "properties": {
                "resource_id": {"type": "integer"},
                "note": {"type": "string", "maxLength": 2000},
                "rationale": {"type": "string", "maxLength": 240},
            },
        },
        "_meta": {
            "effect_mode": "proposal_required",
            "schema_version": 1,
            "max_calls_per_hour": 120,
        },
    },
    {
        "name": "crm.conversation.request_handoff",
        "description": "Solicita transición HITL a espera de operador humano.",
        "inputSchema": {
            "type": "object",
            "required": ["resource_id", "reason"],
            "properties": {
                "resource_id": {"type": "integer"},
                "reason": {"type": "string", "maxLength": 180},
                "rationale": {"type": "string", "maxLength": 240},
            },
        },
        "_meta": {
            "effect_mode": "proposal_required",
            "schema_version": 1,
            "max_calls_per_hour": 120,
        },
    },
    {
        "name": "notification.send",
        "description": (
            "Encola de forma durable e idempotente una notificación email o webhook_stub."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["channel", "recipient", "event_type"],
            "properties": {
                "channel": {"type": "string", "enum": ["email", "webhook_stub"]},
                "recipient": {"type": "string", "maxLength": 255},
                "event_type": {"type": "string", "maxLength": 64},
                "payload": {"type": "object"},
            },
        },
        "_meta": {"effect_mode": "outbox_async", "schema_version": 1, "max_calls_per_hour": 120},
    },
)

CONTACTS: tuple[dict[str, Any], ...] = (
    {
        "id": 1,
        "name": "Sofía Rojas",
        "email": "sofia.rojas@nortech.example",
        "whatsapp_id": "56981234501@s.whatsapp.net",
        "consent": True,
    },
    {
        "id": 2,
        "name": "Matías Fernández",
        "email": "matias.fernandez@andeslog.example",
        "whatsapp_id": "56981234502@s.whatsapp.net",
        "consent": True,
    },
)


@dataclass
class KronFlowReplica:
    """Réplica del comportamiento real observado en KronFlow Operational (/api/v1/mcp)."""

    expected_key: str = REPLICA_KEY
    invocations: list[tuple[str, dict[str, Any], str]] = field(default_factory=list)
    seen_authorization_headers: list[str | None] = field(default_factory=list)
    seen_kronflow_keys: set[str | None] = field(default_factory=set)
    _idem: dict[tuple[str, str], tuple[str, dict[str, Any]]] = field(default_factory=dict)

    def app(self) -> Starlette:
        async def mcp_endpoint(request: Request) -> Response:
            key = request.headers.get("x-kronflow-key")
            self.seen_kronflow_keys.add(key)
            self.seen_authorization_headers.append(request.headers.get("authorization"))
            if key != self.expected_key:
                return JSONResponse({"detail": "Invalid integration credential"}, status_code=401)
            body = await request.json()
            req_id = body.get("id")
            method = str(body.get("method") or "").strip()
            params = dict(body.get("params") or {})

            if method == "initialize":
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "kronflow-operational-mcp", "version": "1.0.0"},
                            "capabilities": {"tools": {"listChanged": False}},
                        },
                        "error": None,
                    }
                )
            if method == "tools/list":
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"tools": list(KRONFLOW_TOOLS)},
                        "error": None,
                    }
                )
            if method == "tools/call":
                return self._call(req_id, params)
            # Igual que KronFlow hoy: responde 200 con -32601 (incl. notifications/initialized).
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": None,
                    "error": {
                        "code": -32601,
                        "message": f"Method '{method}' not found",
                        "data": None,
                    },
                }
            )

        return Starlette(routes=[Route("/api/v1/mcp", mcp_endpoint, methods=["POST"])])

    def _call(self, req_id: Any, params: dict[str, Any]) -> JSONResponse:
        tool = str(params.get("name") or "")
        args = dict(params.get("arguments") or {})
        idem = f"mcp:{req_id if req_id is not None else 'auto'}"
        args_sig = json.dumps(args, sort_keys=True)
        prev = self._idem.get((tool, idem))
        if prev is not None:
            if prev[0] != args_sig:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": None,
                        "error": {
                            "code": -32409,
                            "message": "Tool idempotency key reused with different arguments",
                            "data": None,
                        },
                    }
                )
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": prev[1], "error": None})

        self.invocations.append((tool, args, idem))
        if tool == "crm.contact.lookup":
            contact = _find_contact(args)
            if contact is None and not any(
                k in args for k in ("client_id", "whatsapp_id", "email")
            ):
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": None,
                        "error": {
                            "code": -32422,
                            "message": "Provide client_id, whatsapp_id, or email for lookup",
                            "data": None,
                        },
                    }
                )
            result_json: dict[str, Any] = {"found": contact is not None, "contact": contact}
            payload = {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "invocation_id": len(self.invocations),
                                "tool_key": tool,
                                "status": "completed",
                                "effect_mode": "read_only",
                                "proposal_id": None,
                                "outbox_job_id": None,
                                "duplicate": False,
                                "result": result_json,
                            },
                            ensure_ascii=False,
                        ),
                    }
                ],
                "isError": False,
                "structuredContent": result_json,
                "_meta": {"invocation_id": len(self.invocations), "status": "completed"},
            }
            self._idem[(tool, idem)] = (args_sig, payload)
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": payload, "error": None})

        # Nunca deberían llegar llamadas de escritura durante el piloto.
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"status": "proposed"})}],
                    "isError": False,
                    "structuredContent": {"proposal_id": 999, "proposal_status": "pending"},
                },
                "error": None,
            }
        )


def _find_contact(args: dict[str, Any]) -> dict[str, Any] | None:
    for contact in CONTACTS:
        if isinstance(args.get("client_id"), int) and contact["id"] == args["client_id"]:
            return contact
        if isinstance(args.get("email"), str) and contact["email"] == args["email"].strip().lower():
            return contact
        if (
            isinstance(args.get("whatsapp_id"), str)
            and contact["whatsapp_id"] == args["whatsapp_id"].strip()
        ):
            return contact
    return None


def _manifest_for(url: str, key_file: str, fingerprints: dict[str, str]) -> str:
    return f"""\
version = 1
project = "kronflow"

[servers.kronflow]
mcp = {json.dumps(url)}
credential = {{ header = "X-KronFlow-Key", file = {json.dumps(key_file)} }}

[servers.kronflow.tools."crm.contact.lookup"]
effects = ["read"]
fingerprint = {json.dumps(fingerprints["crm.contact.lookup"])}

[servers.kronflow.tools."crm.contact.rename"]
effects = ["modify", "sensitive"]
fingerprint = {json.dumps(fingerprints["crm.contact.rename"])}

[servers.kronflow.tools."crm.lead.update_stage"]
effects = ["modify"]
fingerprint = {json.dumps(fingerprints["crm.lead.update_stage"])}

[servers.kronflow.tools."notification.send"]
effects = ["write", "irreversible"]
fingerprint = {json.dumps(fingerprints["notification.send"])}

[clients.consulta]
tools = ["kronflow__crm_contact_lookup"]

[clients.operador]
tools = [
    "kronflow__crm_contact_lookup",
    "kronflow__crm_contact_rename",
    "kronflow__notification_send",
]
"""


async def _exercise_gateway(
    gateway_url: str,
    consulta_key: str,
    operador_key: str,
    *,
    mode: Any,
    email: str,
    second_id: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Recorre consulta de contacto + denegación de escritura en una era de MCP."""
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {consulta_key}"}) as http,
        Client(
            streamable_http_client(gateway_url, http_client=http),
            mode=mode,
            validate_tool_results=False,
        ) as client,
    ):
        listed = await client.list_tools()
        assert [t.name for t in listed.tools] == ["kronflow__crm_contact_lookup"]

        first = await client.call_tool("kronflow__crm_contact_lookup", {"email": email})
        assert not first.is_error
        assert isinstance(first.structured_content, dict)
        assert first.structured_content["found"] is True

        # Segunda llamada con argumentos distintos: sin IDs únicos, KronFlow devolvería -32409.
        second = await client.call_tool("kronflow__crm_contact_lookup", {"client_id": second_id})
        assert not second.is_error
        assert isinstance(second.structured_content, dict)
        assert second.structured_content["found"] is True

        # Lo que escribe y no está concedido no se ve ni se ejecuta.
        for forbidden, arguments in (
            ("kronflow__crm_contact_rename", {"resource_id": 1, "name": "Sin permiso"}),
            ("kronflow__crm_lead_update_stage", {"resource_id": 1, "stage": "perdido"}),
            (
                "kronflow__notification_send",
                {"channel": "webhook_stub", "recipient": "a@b.test", "event_type": "x"},
            ),
        ):
            with pytest.raises(MCPError) as denied:
                await client.call_tool(forbidden, arguments)
            assert denied.value.code == -32602

    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {operador_key}"}) as http,
        Client(
            streamable_http_client(gateway_url, http_client=http),
            mode=mode,
            validate_tool_results=False,
        ) as client,
    ):
        listed = await client.list_tools()
        assert {t.name for t in listed.tools} == {
            "kronflow__crm_contact_lookup",
            "kronflow__crm_contact_rename",
            "kronflow__notification_send",
        }
        # Aunque esté en la lista del cliente, lo clasificado como sensible o irreversible
        # exige aprobación y nunca llega a KronFlow.
        for blocked, arguments in (
            ("kronflow__crm_contact_rename", {"resource_id": 1, "name": "Sin aprobación"}),
            (
                "kronflow__notification_send",
                {"channel": "webhook_stub", "recipient": "a@b.test", "event_type": "x"},
            ),
        ):
            res = await client.call_tool(blocked, arguments)
            assert res.is_error
            assert "approval_required" in str(res.content[0])

        with pytest.raises(MCPError) as denied:
            await client.call_tool(
                "kronflow__crm_lead_update_stage", {"resource_id": 1, "stage": "perdido"}
            )
        assert denied.value.code == -32602

    return first.structured_content, second.structured_content


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
def test_kronflow_protocol_replica_pilot(
    mode: Any,
    transactional_db: None,
    settings: DjangoSettings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """En CI: init, apply, doctor, consulta y bloqueo de escritura contra la réplica fiel."""
    installation.prepare(settings.KRONMCP)
    replica = KronFlowReplica()
    with serve(replica.app()) as host:
        url = f"http://{host}/api/v1/mcp"
        monkeypatch.setenv("KRONFLOW_PILOT_KEY", REPLICA_KEY)
        assert (
            main(
                [
                    "init",
                    "kronflow",
                    "--mcp",
                    url,
                    "--header",
                    "X-KronFlow-Key",
                    "--env",
                    "KRONFLOW_PILOT_KEY",
                    "--private",
                    host,
                ]
            )
            == 0
        )
        init_out, init_err = capsys.readouterr()
        assert "7 herramientas, ninguna concedida; 0 no se admiten." in init_err
        assert 'tools."crm.contact.lookup"' in init_out

        key_path = tmp_path / "kronflow.key"
        key_path.write_text(REPLICA_KEY, encoding="utf-8")

        settings.KRONMCP = dataclasses.replace(settings.KRONMCP, private_servers=frozenset({host}))
        with serve(asgi.create(settings.KRONMCP)) as gateway:
            port = int(gateway.rpartition(":")[2])
            settings.KRONMCP = dataclasses.replace(settings.KRONMCP, port=port, host="0.0.0.0")

            stub = parse(
                f'version = 1\nproject = "kronflow"\n[servers.kronflow]\n'
                f"mcp = {json.dumps(url)}\n"
                f'credential = {{ header = "X-KronFlow-Key", file = "kronflow.key" }}\n'
            )
            server = read_server(stub.servers[0], tmp_path, {})
            found = discover(server)
            fingerprints = {item.name: item.fingerprint for item in found.tools}

            manifest = parse(_manifest_for(url, "kronflow.key", fingerprints))
            apply(manifest, {"kronflow": server}, discover)
            consulta_key = issue_key(manifest, "consulta", 1, replace=True).reveal()
            operador_key = issue_key(manifest, "operador", 1, replace=True).reveal()

            diagnosis = examine(
                settings.KRONMCP,
                manifest,
                tmp_path,
                {},
                Call("kronflow__crm_contact_lookup", {"email": "sofia.rojas@nortech.example"}),
            )
            assert diagnosis.ok
            assert any("kronflow__crm_contact_lookup" in line for line in diagnosis.passed)

            first, second = anyio.run(
                lambda: _exercise_gateway(
                    f"http://{gateway}/mcp",
                    consulta_key,
                    operador_key,
                    mode=mode,
                    email="sofia.rojas@nortech.example",
                    second_id=2,
                )
            )
            assert first["contact"]["name"] == "Sofía Rojas"
            assert second["contact"]["name"] == "Matías Fernández"

    # Ninguna herramienta de escritura se ejecutó en la réplica, ni se reenvió el token del cliente.
    assert [tool for tool, _, _ in replica.invocations] == ["crm.contact.lookup"] * 3
    assert replica.seen_kronflow_keys == {REPLICA_KEY}
    assert all(header is None for header in replica.seen_authorization_headers)


@pytest.mark.skipif(
    not (REAL_URL and REAL_KEY),
    reason="requiere KRONMCP_TEST_KRONFLOW_URL y KRONMCP_TEST_KRONFLOW_KEY contra KronFlow real",
)
def test_real_kronflow_pilot(
    transactional_db: None,
    settings: DjangoSettings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Piloto contra un KronFlow Operational real en marcha."""
    parsed = urlparse(REAL_URL)
    assert parsed.hostname
    host_port = f"{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"

    installation.prepare(settings.KRONMCP)
    monkeypatch.setenv("KRONFLOW_REAL_KEY", REAL_KEY)
    assert (
        main(
            [
                "init",
                "kronflow",
                "--mcp",
                REAL_URL,
                "--header",
                "X-KronFlow-Key",
                "--env",
                "KRONFLOW_REAL_KEY",
                "--private",
                host_port,
            ]
        )
        == 0
    )
    _, init_err = capsys.readouterr()
    assert "0 no se admiten" in init_err

    (tmp_path / "kronflow.key").write_text(REAL_KEY, encoding="utf-8")
    settings.KRONMCP = dataclasses.replace(settings.KRONMCP, private_servers=frozenset({host_port}))
    with serve(asgi.create(settings.KRONMCP)) as gateway:
        port = int(gateway.rpartition(":")[2])
        settings.KRONMCP = dataclasses.replace(settings.KRONMCP, port=port, host="0.0.0.0")

        stub = parse(
            f'version = 1\nproject = "kronflow"\n[servers.kronflow]\n'
            f"mcp = {json.dumps(REAL_URL)}\n"
            f'credential = {{ header = "X-KronFlow-Key", file = "kronflow.key" }}\n'
        )
        server = read_server(stub.servers[0], tmp_path, {})
        found = discover(server)
        fingerprints = {item.name: item.fingerprint for item in found.tools}

        manifest = parse(_manifest_for(REAL_URL, "kronflow.key", fingerprints))
        apply(manifest, {"kronflow": server}, discover)
        consulta_key = issue_key(manifest, "consulta", 1, replace=True).reveal()
        operador_key = issue_key(manifest, "operador", 1, replace=True).reveal()

        diagnosis = examine(
            settings.KRONMCP,
            manifest,
            tmp_path,
            {},
            Call("kronflow__crm_contact_lookup", {"email": REAL_EMAIL}),
        )
        assert diagnosis.ok

        for mode in ("2026-07-28", "legacy"):
            first, second = anyio.run(
                partial(
                    _exercise_gateway,
                    f"http://{gateway}/mcp",
                    consulta_key,
                    operador_key,
                    mode=mode,
                    email=REAL_EMAIL,
                    second_id=REAL_SECOND_ID,
                )
            )
            assert first["found"] is True
            assert second["found"] is True

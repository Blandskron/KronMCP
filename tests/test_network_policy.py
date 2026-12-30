"""T2-13: destinos privados y orígenes admitidos por organización dentro del techo global."""

import dataclasses
import json
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from django.test import Client as DjangoClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pytest_django import Settings as DjangoSettings
from samples import serve
from test_end_to_end import Fake
from test_publishing import accept, key_of
from test_registry import PASSWORD

from access.permissions import assign_role
from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from config import asgi
from config.discovery import discover, discover_for
from core.errors import BlockedAddress
from core.settings import ConfigurationError, load
from registry.gateways import create_gateway, gateway_path, grant_in_gateway, publish_to_gateway
from registry.publishing import grant_tool, publish_tool
from registry.services import check_server, create_server
from tenancy.models import NetworkPolicy
from tenancy.network import (
    InvalidNetworkPolicy,
    OutsideInstallationPolicy,
    effective_network,
    set_network_policy,
)
from tenancy.services import create_organization

JSON = "application/json"


# --- Configuración de instalación KRONMCP_ALLOWED_ORIGINS


def test_allowed_origins_setting_defaults_empty_and_validates_strictly(tmp_path: Path) -> None:
    default = load({"KRONMCP_DATA_DIR": str(tmp_path)})
    assert default.allowed_origins == frozenset()

    configured = load(
        {
            "KRONMCP_DATA_DIR": str(tmp_path),
            "KRONMCP_ALLOWED_ORIGINS": "https://App.Example, http://localhost:3000",
        }
    )
    assert configured.allowed_origins == frozenset({"https://app.example", "http://localhost:3000"})

    for bad in (
        "",
        "https://*.example.com",
        "https://app.example/path",
        "https://app.example?x=1",
        "https://user:secreto@app.example",
        "ftp://app.example",
        "not-an-origin",
    ):
        with pytest.raises(ConfigurationError) as error:
            load({"KRONMCP_DATA_DIR": str(tmp_path), "KRONMCP_ALLOWED_ORIGINS": bad})
        assert "KRONMCP_ALLOWED_ORIGINS" in str(error.value)
        assert "secreto" not in str(error.value)


# --- Política por organización acotada a la instalación


@pytest.mark.django_db
def test_network_policy_respects_installation_ceiling_and_audits_without_hosts() -> None:
    org = create_organization("Acme", SERVER)
    inst_private = frozenset({"a.lan:8000", "b.lan:8000"})
    inst_origins = frozenset({"https://app-a.example", "https://app-b.example"})

    # Sin fila propia: hereda destinos privados de instalación y orígenes cerrados.
    initial = effective_network(
        org, installation_private=inst_private, installation_origins=inst_origins
    )
    assert initial.private_servers == inst_private
    assert initial.allowed_origins == frozenset()

    # No puede autorizar nada fuera de lo que permita la instalación.
    with pytest.raises(OutsideInstallationPolicy):
        set_network_policy(
            org,
            SERVER,
            private_servers=["otro.lan:9000"],
            allowed_origins=[],
            installation_private=inst_private,
            installation_origins=inst_origins,
        )
    with pytest.raises(OutsideInstallationPolicy):
        set_network_policy(
            org,
            SERVER,
            private_servers=None,
            allowed_origins=["https://ajeno.example"],
            installation_private=inst_private,
            installation_origins=inst_origins,
        )

    # Formatos inválidos o comodines se rechazan.
    with pytest.raises(InvalidNetworkPolicy):
        set_network_policy(
            org,
            SERVER,
            private_servers=["*.lan:8000"],
            allowed_origins=[],
            installation_private=inst_private,
            installation_origins=inst_origins,
        )
    with pytest.raises(InvalidNetworkPolicy):
        set_network_policy(
            org,
            SERVER,
            private_servers=None,
            allowed_origins=["https://app-a.example/sub"],
            installation_private=inst_private,
            installation_origins=inst_origins,
        )

    # Guardar subconjunto válido y comprobar auditoría sin nombres de host ni URLs.
    set_network_policy(
        org,
        SERVER,
        private_servers=["a.lan:8000"],
        allowed_origins=["https://App-A.Example"],
        installation_private=inst_private,
        installation_origins=inst_origins,
    )
    eff = effective_network(
        org, installation_private=inst_private, installation_origins=inst_origins
    )
    assert eff.private_servers == frozenset({"a.lan:8000"})
    assert eff.allowed_origins == frozenset({"https://app-a.example"})

    event = Event.objects.get(action="network_policy.updated", organization_id=org.id)
    assert event.details == {"private_count": 1, "origins_count": 1, "inherits_private": False}
    assert "a.lan" not in str(event.details)
    assert "app-a.example" not in str(event.details)

    # Si la instalación reduce sus permisos después (o se altera la BD), la intersección manda.
    NetworkPolicy.objects.in_organization(org).update(
        private_servers=["a.lan:8000", "colado.lan:9999"],
        allowed_origins=["https://app-a.example", "https://colado.example"],
    )
    shrunk = effective_network(
        org,
        installation_private=frozenset({"b.lan:8000"}),
        installation_origins=frozenset({"https://app-b.example"}),
    )
    assert shrunk.private_servers == frozenset()
    assert shrunk.allowed_origins == frozenset()


# --- Cumplimiento real en el gateway HTTP (/mcp y /g/<id>/mcp) y en descubrimiento


def test_per_organization_private_destinations_and_origins_are_enforced_over_http(
    transactional_db: None, settings: DjangoSettings
) -> None:
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    fake_a, fake_b = Fake(), Fake()

    with serve(fake_a.app()) as host_a, serve(fake_b.app()) as host_b:
        origin_a = "https://app-a.example"
        origin_b = "https://app-b.example"
        settings.KRONMCP = dataclasses.replace(
            settings.KRONMCP,
            private_servers=frozenset({host_a, host_b}),
            allowed_origins=frozenset({origin_a, origin_b}),
        )

        org_a = create_organization("Org A", SERVER)
        org_b = create_organization("Org B", SERVER)

        # Cada organización autoriza SOLO su servidor privado y su propio origen.
        set_network_policy(
            org_a,
            SERVER,
            private_servers=[host_a],
            allowed_origins=[origin_a],
            installation_private=settings.KRONMCP.private_servers,
            installation_origins=settings.KRONMCP.allowed_origins,
        )
        set_network_policy(
            org_b,
            SERVER,
            private_servers=[host_b],
            allowed_origins=[origin_b],
            installation_private=settings.KRONMCP.private_servers,
            installation_origins=settings.KRONMCP.allowed_origins,
        )

        # Org A registra los dos servidores (A y B); descubrimiento con discover_for bloquea B.
        srv_a_ok = create_server(org_a, "propio", f"http://{host_a}/mcp", None, admin)
        srv_a_forbidden = create_server(org_a, "ajeno", f"http://{host_b}/mcp", None, admin)
        check_server(srv_a_ok, admin, discover_for(org_a))
        with pytest.raises(BlockedAddress):
            check_server(srv_a_forbidden, admin, discover_for(org_a))
        # Incluso si la herramienta ya estuviera registrada antes de acotar la política, la llamada
        # queda bloqueada por la red efectiva de Org A.
        check_server(srv_a_forbidden, admin, discover)

        t_a_ok = accept(srv_a_ok, "echo", admin)
        t_a_forb = accept(srv_a_forbidden, "echo", admin)
        for tool in (t_a_ok, t_a_forb):
            publish_tool(tool, admin)
        key_a, secret_a = key_of(org_a, admin, "a")
        for tool in (t_a_ok, t_a_forb):
            grant_tool(tool, key_a, admin)

        gw_a = create_gateway(org_a, "web-a", admin)
        publish_to_gateway(gw_a, t_a_ok, admin, alias="eco")
        grant_in_gateway(gw_a, t_a_ok, key_a, admin)

        # Org B sí puede llamar a host_b con origin_b, pero no con origin_a.
        srv_b_ok = create_server(org_b, "propio", f"http://{host_b}/mcp", None, admin)
        check_server(srv_b_ok, admin, discover_for(org_b))
        t_b_ok = accept(srv_b_ok, "echo", admin)
        publish_tool(t_b_ok, admin)
        key_b, secret_b = key_of(org_b, admin, "b")
        grant_tool(t_b_ok, key_b, admin)

        with serve(asgi.create(settings.KRONMCP)) as gw_host:
            mcp_url = f"http://{gw_host}/mcp"
            gw_a_url = f"http://{gw_host}{gateway_path(gw_a)}"

            def call(url: str, token: str, tool_name: str, origin: str | None = None) -> Any:
                headers = {"Authorization": f"Bearer {token}"}
                if origin is not None:
                    headers["Origin"] = origin

                async def go() -> Any:
                    async with (
                        httpx2.AsyncClient(headers=headers, timeout=20) as http,
                        Client(streamable_http_client(url, http_client=http)) as client,
                    ):
                        return await client.call_tool(tool_name, {"text": "hola"})

                return anyio.run(go)

            # 1. Destinos privados: Org A llega a host_a, pero host_b se bloquea (blocked_address).
            ok_a = call(mcp_url, secret_a, "propio__echo", origin=origin_a)
            assert not ok_a.is_error
            assert ok_a.content[0].text == "eco: hola"

            blocked_a = call(mcp_url, secret_a, "ajeno__echo", origin=origin_a)
            assert blocked_a.is_error
            assert blocked_a.content[0].text.startswith("blocked_address:")
            assert fake_b.calls == []

            # Org B sí llega a host_b con su propio origen.
            ok_b = call(mcp_url, secret_b, "propio__echo", origin=origin_b)
            assert not ok_b.is_error
            assert ok_b.content[0].text == "eco: hola"

            # También en gateways dedicados (/g/<id>/mcp) funciona el origen autorizado de Org A.
            ok_gw = call(gw_a_url, secret_a, "propio__eco", origin=origin_a)
            assert not ok_gw.is_error
            assert ok_gw.content[0].text == "eco: hola"

            # 2. Orígenes HTTP: Org A con origin_b -> 403; Org B con origin_a -> 403; ajeno -> 403.
            list_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            for url, token, bad_origin in (
                (mcp_url, secret_a, origin_b),
                (gw_a_url, secret_a, origin_b),
                (mcp_url, secret_b, origin_a),
                (mcp_url, secret_a, "https://malo.example"),
            ):
                resp = httpx2.post(
                    url,
                    json=list_body,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Origin": bad_origin,
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": "2025-11-25",
                    },
                    timeout=10,
                )
                assert resp.status_code == 403


# --- Ruta API v1 /api/v1/organizations/<org_id>/network/ y cruce 404


@pytest.mark.django_db
def test_api_network_policy_enforces_roles_ceiling_and_cross_org_404(
    settings: DjangoSettings,
) -> None:
    settings.KRONMCP = dataclasses.replace(
        settings.KRONMCP,
        private_servers=frozenset({"a.lan:8000", "b.lan:8000"}),
        allowed_origins=frozenset({"https://app-a.example"}),
    )
    admin = create_admin(NewUser("ana@example.com", PASSWORD))
    org_a = create_organization("Org A", SERVER)
    org_b = create_organization("Org B", SERVER)

    owner_a = create_account(NewUser("owner_a@example.com", PASSWORD), org_a, admin)
    assign_role(owner_a, org_a, Role.OWNER, admin)
    op_a = create_account(NewUser("op_a@example.com", PASSWORD), org_a, admin, role=Role.OPERATOR)
    owner_b = create_account(NewUser("owner_b@example.com", PASSWORD), org_b, admin)
    assign_role(owner_b, org_b, Role.OWNER, admin)

    c_owner_a = DjangoClient()
    c_owner_a.force_login(owner_a)
    c_op_a = DjangoClient()
    c_op_a.force_login(op_a)
    c_owner_b = DjangoClient()
    c_owner_b.force_login(owner_b)

    url_a = f"/api/v1/organizations/{org_a.id}/network/"

    # Lectura inicial por OWNER
    r_get = c_owner_a.get(url_a)
    assert r_get.status_code == 200
    assert json.loads(r_get.content) == {
        "private_servers": None,
        "allowed_origins": [],
        "effective_private_servers": ["a.lan:8000", "b.lan:8000"],
        "effective_allowed_origins": [],
    }

    # OPERATOR no puede cambiar la política de red (solo OWNER/admin).
    assert (
        c_op_a.put(
            url_a,
            json.dumps({"private_servers": ["a.lan:8000"], "allowed_origins": []}),
            content_type=JSON,
        ).status_code
        == 403
    )

    # OWNER actualiza dentro del techo de instalación.
    r_put = c_owner_a.put(
        url_a,
        json.dumps(
            {"private_servers": ["a.lan:8000"], "allowed_origins": ["https://app-a.example"]}
        ),
        content_type=JSON,
    )
    assert r_put.status_code == 200
    assert json.loads(r_put.content)["effective_private_servers"] == ["a.lan:8000"]
    assert json.loads(r_put.content)["effective_allowed_origins"] == ["https://app-a.example"]

    # OWNER intenta salirse del techo de la instalación -> 400 outside_installation_policy.
    r_bad = c_owner_a.put(
        url_a,
        json.dumps({"private_servers": ["prohibido.lan:9999"], "allowed_origins": []}),
        content_type=JSON,
    )
    assert r_bad.status_code == 400
    assert json.loads(r_bad.content)["code"] == "outside_installation_policy"

    # Cruce entre organizaciones: Org B pide /network/ de Org A -> 404.
    assert c_owner_b.get(url_a).status_code == 404
    assert (
        c_owner_b.put(
            url_a,
            json.dumps({"private_servers": [], "allowed_origins": []}),
            content_type=JSON,
        ).status_code
        == 404
    )

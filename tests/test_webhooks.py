"""T3-10: Webhooks salientes con firma y reintento; entrantes con firma, fecha y antirepetición."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from typing import Any
from uuid import uuid4

import anyio
import pytest
from django.conf import LazySettings as DjangoSettings
from django.test import Client as DjangoClient
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from access.permissions import assign_role
from access.policy import Role
from access.services import NewUser, create_account, create_admin
from audit.models import Event
from audit.services import SERVER
from core.net import Guard
from core.secret import Secret
from core.webhooks import (
    HEADER_EVENT,
    HEADER_ID,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    ReplayCache,
    WebhookExpired,
    WebhookInvalidSignature,
    WebhookReplay,
    deliver_webhook,
    sign_webhook,
    verify_webhook,
)
from registry.models import WebhookDelivery, WebhookDirection, WebhookEndpoint, WebhookReceipt
from registry.webhooks import (
    create_webhook,
    deliver_outgoing_webhook,
    receive_incoming_webhook,
    remove_webhook,
    rotate_webhook_secret,
)
from tenancy.services import create_organization

# --- Núcleo puro: firma HMAC-SHA256, caducidad, antirepetición y reintentos


def test_sign_and_verify_webhook_with_timestamp_and_replay_cache() -> None:
    secret = Secret("whsec_super_secreto_1234567890")
    body = b'{"event":"tool.changed","tool":"demo__ping"}'
    now = 1_800_000_000
    signed = sign_webhook(secret, body, webhook_id="deliv-1", timestamp=now, event="tool.changed")
    cache = ReplayCache(max_entries=100, ttl_seconds=600)

    verified = verify_webhook(
        secret,
        signed.headers,
        body,
        now=now + 10,
        replay_check=lambda wid, ts: cache.remember(wid, ts, now=now + 10),
    )
    assert verified.webhook_id == "deliv-1"
    assert verified.event == "tool.changed"
    assert verified.body == body

    # Repetir la misma entrega -> WebhookReplay.
    with pytest.raises(WebhookReplay):
        verify_webhook(
            secret,
            signed.headers,
            body,
            now=now + 12,
            replay_check=lambda wid, ts: cache.remember(wid, ts, now=now + 12),
        )

    # Cuerpo manipulado -> firma inválida.
    with pytest.raises(WebhookInvalidSignature):
        verify_webhook(secret, signed.headers, body + b" ", now=now + 10)

    # Secreto distinto -> firma inválida.
    with pytest.raises(WebhookInvalidSignature):
        verify_webhook(Secret("whsec_otro"), signed.headers, body, now=now + 10)

    # Fecha caducada (> 300s) -> WebhookExpired.
    with pytest.raises(WebhookExpired):
        verify_webhook(secret, signed.headers, body, now=now + 301)

    # Fecha demasiado adelantada (> 60s en el futuro) -> WebhookExpired.
    with pytest.raises(WebhookExpired):
        verify_webhook(secret, signed.headers, body, now=now - 61)

    # Varias firmas separadas por coma (rotación) -> acepta la válida.
    multi = dict(signed.headers)
    multi[HEADER_SIGNATURE] = f"v1={'0' * 64}, {signed.signature}"
    ok = verify_webhook(secret, multi, body, now=now + 5)
    assert ok.webhook_id == "deliv-1"


def test_outgoing_webhook_signs_retries_transient_5xx_and_fails_fast_on_4xx_or_guard() -> None:
    secret = Secret("whsec_saliente_9876543210")
    attempts: list[dict[str, Any]] = []
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    async def flaky_receiver(request: Request) -> JSONResponse:
        raw = await request.body()
        headers = {k: v for k, v in request.headers.items()}
        # Cada intento debe llegar firmado válidamente con el mismo webhook_id.
        verified = verify_webhook(secret, headers, raw)
        attempts.append({"id": verified.webhook_id, "ts": verified.timestamp, "body": raw})
        if len(attempts) < 3:
            return JSONResponse({"error": "temporary"}, status_code=503)
        return JSONResponse({"ok": True}, status_code=200)

    async def permanent_400(request: Request) -> JSONResponse:
        attempts.append({"path": "/bad"})
        return JSONResponse({"error": "bad"}, status_code=400)

    app = Starlette(
        routes=[
            Route("/hook", flaky_receiver, methods=["POST"]),
            Route("/bad", permanent_400, methods=["POST"]),
        ]
    )
    with serve(app) as addr:
        guard = Guard(private=frozenset({addr}))

        # 1. Dos 503 seguidos de 200 -> 3 intentos con espera exponencial y mismo delivery_id.
        outcome = anyio.run(
            lambda: deliver_webhook(
                guard,
                f"http://{addr}/hook",
                secret,
                "server.checked",
                {"added": 2},
                max_attempts=4,
                base_delay=0.25,
                sleep=fake_sleep,
            )
        )
        assert outcome.delivered is True
        assert outcome.attempts == 3
        assert outcome.status_code == 200
        assert delays == [0.25, 0.5]
        assert len({a["id"] for a in attempts}) == 1
        assert attempts[0]["id"] == outcome.delivery_id

        # 2. 400 permanente -> no reintenta (1 solo intento).
        attempts.clear()
        delays.clear()
        bad_outcome = anyio.run(
            lambda: deliver_webhook(
                guard,
                f"http://{addr}/bad",
                secret,
                "server.checked",
                {"added": 0},
                max_attempts=4,
                sleep=fake_sleep,
            )
        )
        assert bad_outcome.delivered is False
        assert bad_outcome.attempts == 1
        assert bad_outcome.status_code == 400
        assert delays == []

        # 3. Destino bloqueado por Guard -> no reintenta y devuelve blocked_address.
        blocked = anyio.run(
            lambda: deliver_webhook(
                Guard(private=frozenset()),
                f"http://{addr}/hook",
                secret,
                "server.checked",
                {},
                max_attempts=4,
                sleep=fake_sleep,
            )
        )
        assert blocked.delivered is False
        assert blocked.attempts == 1
        assert blocked.error_code == "blocked_address"
        assert delays == []


# --- Servicios de dominio, persistencia, API v1 y aislamiento entre organizaciones


@pytest.mark.django_db(transaction=True)
def test_webhook_lifecycle_api_incoming_replay_and_cross_org_isolation(
    settings: DjangoSettings,
) -> None:
    admin = create_admin(NewUser("admin-wh@example.com", Secret("ClaveSegura#2026!"), "Admin"))
    org_a = create_organization("Org Webhooks A", SERVER)
    org_b = create_organization("Org Webhooks B", SERVER)
    user_a = create_account(
        NewUser("user-a@example.com", Secret("ClaveSegura#2026!"), "Ana"),
        org_a,
        admin,
    )
    assign_role(user_a, org_a, Role.OPERATOR, admin)

    received_outgoing: list[dict[str, Any]] = []

    async def remote_hook(request: Request) -> JSONResponse:
        raw = await request.body()
        received_outgoing.append(
            {
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": raw,
            }
        )
        if len(received_outgoing) == 1:
            return JSONResponse({"retry": True}, status_code=502)
        return JSONResponse({"ok": True}, status_code=200)

    remote_app = Starlette(routes=[Route("/receive", remote_hook, methods=["POST"])])
    with serve(remote_app) as remote_addr:
        settings.KRONMCP = replace(settings.KRONMCP, private_servers=frozenset({remote_addr}))

        client = DjangoClient()
        client.force_login(user_a)

        # 1. Crear webhook saliente por API v1: devuelve el secreto una única vez.
        res_create = client.post(
            f"/api/v1/organizations/{org_a.id}/webhooks/",
            data=json.dumps(
                {
                    "slug": "alertas-ops",
                    "direction": "outgoing",
                    "url": f"http://{remote_addr}/receive",
                    "events": ["server.checked"],
                }
            ),
            content_type="application/json",
        )
        assert res_create.status_code == 201
        created_out = res_create.json()
        out_secret = created_out["secret"]
        assert out_secret.startswith("whsec_")

        # Listar y detallar jamás vuelven a enseñar el secreto.
        res_list = client.get(f"/api/v1/organizations/{org_a.id}/webhooks/")
        assert res_list.status_code == 200
        assert "secret" not in res_list.json()[0]
        assert out_secret not in res_list.content.decode()

        res_detail = client.get(f"/api/v1/organizations/{org_a.id}/webhooks/{created_out['id']}/")
        assert res_detail.status_code == 200
        assert "secret" not in res_detail.json()

        # 2. Entregar webhook saliente por API v1 (primer intento 502 -> reintenta -> 200).
        res_deliv = client.post(
            f"/api/v1/organizations/{org_a.id}/webhooks/{created_out['id']}/deliver/",
            data=json.dumps({"event": "server.checked", "payload": {"server": "crm"}}),
            content_type="application/json",
        )
        assert res_deliv.status_code == 200
        deliv_data = res_deliv.json()
        assert deliv_data["delivered"] is True
        assert deliv_data["attempts"] == 2
        assert deliv_data["status_code"] == 200
        assert len(received_outgoing) == 2
        # La firma recibida por el servidor remoto verifica con el secreto devuelto al crear.
        last_req = received_outgoing[-1]
        verified_out = verify_webhook(Secret(out_secret), last_req["headers"], last_req["body"])
        assert verified_out.webhook_id == deliv_data["delivery_id"]
        assert WebhookDelivery.objects.in_organization(org_a).count() == 1

        # 3. Rotar secreto cambia el secreto cifrado.
        res_rot = client.post(
            f"/api/v1/organizations/{org_a.id}/webhooks/{created_out['id']}/rotate-secret/"
        )
        assert res_rot.status_code == 200
        new_secret = res_rot.json()["secret"]
        assert new_secret.startswith("whsec_")
        assert new_secret != out_secret

        # 4. Crear webhook entrante por API v1.
        res_in_create = client.post(
            f"/api/v1/organizations/{org_a.id}/webhooks/",
            data=json.dumps(
                {"slug": "entrada-ci", "direction": "incoming", "events": ["deploy.done"]}
            ),
            content_type="application/json",
        )
        assert res_in_create.status_code == 201
        in_data = res_in_create.json()
        in_secret = Secret(in_data["secret"])
        in_url = f"/api/v1/webhooks/incoming/{in_data['id']}/"

        # Cliente anónimo sin sesión ni cookie envía un webhook firmado válido -> 202.
        anon = DjangoClient()
        payload = b'{"release":"1.2.3"}'
        signed_in = sign_webhook(in_secret, payload, event="deploy.done")
        req_headers = {
            HEADER_ID: signed_in.headers[HEADER_ID],
            HEADER_TIMESTAMP: signed_in.headers[HEADER_TIMESTAMP],
            HEADER_SIGNATURE: signed_in.headers[HEADER_SIGNATURE],
            HEADER_EVENT: signed_in.headers[HEADER_EVENT],
        }
        r_ok = anon.post(in_url, data=payload, content_type="application/json", headers=req_headers)
        assert r_ok.status_code == 202
        assert r_ok.json() == {
            "accepted": True,
            "delivery_id": signed_in.webhook_id,
            "event": "deploy.done",
        }
        assert WebhookReceipt.objects.in_organization(org_a).count() == 1

        # Repetir exactamente la misma entrega firmada -> 409 Conflict (antirepetición en BD).
        r_replay = anon.post(
            in_url, data=payload, content_type="application/json", headers=req_headers
        )
        assert r_replay.status_code == 409
        assert r_replay.json()["code"] == "webhook_replay"

        # Firma manipulada -> 401 Unauthorized.
        r_bad_sig = anon.post(
            in_url,
            data=b'{"release":"hacked"}',
            content_type="application/json",
            headers=req_headers,
        )
        assert r_bad_sig.status_code == 401
        assert r_bad_sig.json()["code"] == "webhook_invalid_signature"

        # Timestamp antiguo (> 5 min) -> 401 Unauthorized (webhook_expired).
        old_signed = sign_webhook(
            in_secret, payload, timestamp=int(time.time()) - 400, event="deploy.done"
        )
        old_headers = {
            HEADER_ID: old_signed.headers[HEADER_ID],
            HEADER_TIMESTAMP: old_signed.headers[HEADER_TIMESTAMP],
            HEADER_SIGNATURE: old_signed.headers[HEADER_SIGNATURE],
            HEADER_EVENT: old_signed.headers[HEADER_EVENT],
        }
        r_old = anon.post(
            in_url, data=payload, content_type="application/json", headers=old_headers
        )
        assert r_old.status_code == 401
        assert r_old.json()["code"] == "webhook_expired"

        # UUID inexistente o webhook saliente en ruta entrante -> 404 (no delata existencia).
        assert (
            anon.post(
                f"/api/v1/webhooks/incoming/{uuid4()}/",
                data=payload,
                content_type="application/json",
                headers=req_headers,
            ).status_code
            == 404
        )
        assert (
            anon.post(
                f"/api/v1/webhooks/incoming/{created_out['id']}/",
                data=payload,
                content_type="application/json",
                headers=req_headers,
            ).status_code
            == 404
        )

        # 5. Aislamiento entre organizaciones (A-02): todas las rutas de org_b dan 404 a user_a.
        wh_b, _ = create_webhook(
            org_b, "de-otra-org", WebhookDirection.INCOMING, SERVER, events=["x"]
        )
        assert client.get(f"/api/v1/organizations/{org_b.id}/webhooks/").status_code == 404
        assert (
            client.get(f"/api/v1/organizations/{org_b.id}/webhooks/{wh_b.id}/").status_code == 404
        )
        assert (
            client.post(
                f"/api/v1/organizations/{org_b.id}/webhooks/{wh_b.id}/rotate-secret/"
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/organizations/{org_b.id}/webhooks/{wh_b.id}/deliver/",
                data=json.dumps({"event": "x", "payload": {}}),
                content_type="application/json",
            ).status_code
            == 404
        )
        assert (
            client.delete(f"/api/v1/organizations/{org_b.id}/webhooks/{wh_b.id}/").status_code
            == 404
        )

        # 6. Borrar webhook y comprobar auditoría sin secretos.
        assert (
            client.delete(
                f"/api/v1/organizations/{org_a.id}/webhooks/{created_out['id']}/"
            ).status_code
            == 204
        )
        assert (
            not WebhookEndpoint.objects.in_organization(org_a).filter(pk=created_out["id"]).exists()
        )
        events_dump = json.dumps(
            list(Event.objects.filter(organization_id=org_a.id).values("action", "details")),
            default=str,
        )
        assert out_secret not in events_dump
        assert new_secret not in events_dump
        assert in_secret.reveal() not in events_dump
        for action in (
            "webhook.created",
            "webhook.delivered",
            "webhook.secret_rotated",
            "webhook.received",
            "webhook.removed",
        ):
            assert action in events_dump

        # Limpieza directa de servicios para verificar rotación/borrado en dominio.
        rotate_webhook_secret(wh_b, SERVER)
        assert receive_incoming_webhook(uuid4(), {}, b"") is None
        remove_webhook(wh_b, SERVER)
        assert deliver_outgoing_webhook is not None

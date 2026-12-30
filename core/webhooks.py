"""Webhooks salientes firmados con reintento y verificación de entrantes sin repetición (T3-10).

Formato de firma (HMAC-SHA256 sobre ``{id}.{timestamp}.{cuerpo}``):
- ``X-KronMCP-Webhook-Id``: identificador único de la entrega (para evitar repeticiones).
- ``X-KronMCP-Timestamp``: segundos Unix enteros (ventana acotada de validez).
- ``X-KronMCP-Signature``: ``v1=<hmac_sha256_hex>`` (admite varias firmas separadas por coma).
- ``X-KronMCP-Event``: nombre del evento.

Toda salida HTTP pasa exclusivamente por ``core.net.Guard``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import time
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx2

from core import net
from core.errors import BlockedAddress, KronError, UnsafeResponse
from core.secret import Secret

HEADER_ID = "X-KronMCP-Webhook-Id"
HEADER_TIMESTAMP = "X-KronMCP-Timestamp"
HEADER_SIGNATURE = "X-KronMCP-Signature"
HEADER_EVENT = "X-KronMCP-Event"
SIGNATURE_VERSION = "v1"

MAX_WEBHOOK_BODY = 1024 * 1024
DEFAULT_MAX_AGE_SECONDS = 300
DEFAULT_FUTURE_SKEW_SECONDS = 60
RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})

_WEBHOOK_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
_EVENT_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")


class WebhookError(KronError):
    code = "webhook_error"


class WebhookInvalidSignature(WebhookError):
    code = "webhook_invalid_signature"


class WebhookExpired(WebhookError):
    code = "webhook_expired"


class WebhookReplay(WebhookError):
    code = "webhook_replay"


@dataclass(frozen=True)
class SignedWebhook:
    webhook_id: str
    timestamp: int
    event: str
    signature: str
    body: bytes
    headers: Mapping[str, str]


@dataclass(frozen=True)
class VerifiedWebhook:
    webhook_id: str
    timestamp: int
    event: str
    body: bytes


@dataclass(frozen=True)
class DeliveryOutcome:
    delivery_id: str
    event: str
    delivered: bool
    attempts: int
    status_code: int | None
    error_code: str = ""


class ReplayCache:
    """Memoria acotada de entregas ya vistas para impedir repeticiones en modo puro."""

    def __init__(self, *, max_entries: int = 10_000, ttl_seconds: int = 600) -> None:
        self._max_entries = max_entries
        self._ttl = ttl_seconds
        self._seen: OrderedDict[str, int] = OrderedDict()

    def remember(self, webhook_id: str, timestamp: int, *, now: int | None = None) -> bool:
        """Devuelve ``True`` si es nueva y la guarda; ``False`` si ya se procesó."""
        current = int(time.time()) if now is None else now
        cutoff = current - self._ttl
        while self._seen:
            _oldest_key, oldest_ts = next(iter(self._seen.items()))
            if oldest_ts >= cutoff:
                break
            self._seen.popitem(last=False)
        if webhook_id in self._seen:
            return False
        while len(self._seen) >= self._max_entries:
            self._seen.popitem(last=False)
        self._seen[webhook_id] = timestamp
        return True


def _compute_hmac(secret: Secret[str], webhook_id: str, timestamp: int, body: bytes) -> str:
    key = secret.reveal().encode("utf-8")
    message = f"{webhook_id}.{timestamp}.".encode() + body
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sign_webhook(
    secret: Secret[str],
    body: bytes,
    *,
    webhook_id: str | None = None,
    timestamp: int | None = None,
    event: str = "event",
) -> SignedWebhook:
    """Firma un cuerpo de webhook con HMAC-SHA256, fecha e identificador único."""
    if len(body) > MAX_WEBHOOK_BODY:
        raise WebhookError("El cuerpo del webhook supera el tamaño máximo admitido.")
    wid = webhook_id or str(uuid.uuid7())
    if not _WEBHOOK_ID.fullmatch(wid):
        raise WebhookError("El identificador del webhook no es válido.")
    if not _EVENT_NAME.fullmatch(event):
        raise WebhookError("El nombre del evento de webhook no es válido.")
    ts = int(time.time()) if timestamp is None else timestamp
    if isinstance(ts, bool) or not isinstance(ts, int) or ts <= 0:
        raise WebhookError("La marca temporal del webhook debe ser un entero positivo.")
    digest = _compute_hmac(secret, wid, ts, body)
    signature = f"{SIGNATURE_VERSION}={digest}"
    headers = {
        HEADER_ID: wid,
        HEADER_TIMESTAMP: str(ts),
        HEADER_SIGNATURE: signature,
        HEADER_EVENT: event,
        "Content-Type": "application/json",
    }
    return SignedWebhook(
        webhook_id=wid,
        timestamp=ts,
        event=event,
        signature=signature,
        body=body,
        headers=headers,
    )


def verify_webhook(
    secret: Secret[str],
    headers: Mapping[str, str],
    body: bytes,
    *,
    now: int | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    max_future_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
    replay_check: Callable[[str, int], bool] | None = None,
) -> VerifiedWebhook:
    """Verifica firma HMAC-SHA256, vigencia temporal y ausencia de repetición."""
    if len(body) > MAX_WEBHOOK_BODY:
        raise WebhookError("El cuerpo del webhook supera el tamaño máximo admitido.")
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    wid = lower.get(HEADER_ID.lower(), "")
    raw_ts = lower.get(HEADER_TIMESTAMP.lower(), "")
    raw_sig = lower.get(HEADER_SIGNATURE.lower(), "")
    event = lower.get(HEADER_EVENT.lower(), "event") or "event"

    if not _WEBHOOK_ID.fullmatch(wid) or not raw_ts or not raw_sig:
        raise WebhookInvalidSignature("Faltan cabeceras obligatorias de firma del webhook.")
    if not _EVENT_NAME.fullmatch(event):
        raise WebhookInvalidSignature("La cabecera de evento del webhook no es válida.")
    try:
        ts = int(raw_ts)
    except ValueError:
        raise WebhookInvalidSignature("La marca temporal del webhook no es un entero.") from None
    if ts <= 0:
        raise WebhookInvalidSignature("La marca temporal del webhook no es válida.")

    current = int(time.time()) if now is None else now
    if current - ts > max_age_seconds:
        raise WebhookExpired("El webhook ha caducado fuera de la ventana temporal admitida.")
    if ts - current > max_future_skew_seconds:
        raise WebhookExpired("La fecha del webhook está demasiado adelantada.")

    expected = _compute_hmac(secret, wid, ts, body)
    matched = False
    for token in raw_sig.split(","):
        part = token.strip()
        prefix, sep, candidate = part.partition("=")
        if (
            sep == "="
            and prefix == SIGNATURE_VERSION
            and _HEX_64.fullmatch(candidate)
            and hmac.compare_digest(candidate, expected)
        ):
            matched = True
            break
    if not matched:
        raise WebhookInvalidSignature("La firma HMAC del webhook no es válida.")

    if replay_check is not None and not replay_check(wid, ts):
        raise WebhookReplay("Esta entrega de webhook ya fue procesada anteriormente.")

    return VerifiedWebhook(webhook_id=wid, timestamp=ts, event=event, body=body)


async def deliver_webhook(
    guard: net.Guard,
    url: str,
    secret: Secret[str],
    event: str,
    payload: Mapping[str, Any],
    *,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    max_delay: float = 30.0,
    seconds: float = 10.0,
    webhook_id: str | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> DeliveryOutcome:
    """Envía un webhook saliente firmado por ``core.net.Guard`` con reintento exponencial.

    No reintenta destinos bloqueados por ``Guard`` ni errores 4xx permanentes (400/401/403/404).
    """
    if max_attempts < 1 or max_attempts > 10:
        raise WebhookError("«max_attempts» debe estar entre 1 y 10.")
    target = net.address(url)
    wid = webhook_id or str(uuid.uuid7())
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    last_status: int | None = None
    last_error = ""
    for attempt in range(1, max_attempts + 1):
        signed = sign_webhook(secret, body, webhook_id=wid, event=event)
        try:
            async with net.client(guard, headers=dict(signed.headers), seconds=seconds) as http:
                response = await http.post(target, content=signed.body)
        except BlockedAddress as error:
            return DeliveryOutcome(
                delivery_id=wid,
                event=event,
                delivered=False,
                attempts=attempt,
                status_code=None,
                error_code=error.code,
            )
        except UnsafeResponse as error:
            last_status = None
            last_error = error.code
        except httpx2.HTTPError:
            last_status = None
            last_error = "upstream_unavailable"
        else:
            last_status = response.status_code
            if 200 <= last_status < 300:
                return DeliveryOutcome(
                    delivery_id=wid,
                    event=event,
                    delivered=True,
                    attempts=attempt,
                    status_code=last_status,
                    error_code="",
                )
            last_error = f"http_{last_status}"
            if last_status not in RETRYABLE_STATUSES:
                return DeliveryOutcome(
                    delivery_id=wid,
                    event=event,
                    delivered=False,
                    attempts=attempt,
                    status_code=last_status,
                    error_code=last_error,
                )

        if attempt < max_attempts:
            delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
            await sleep(delay)

    return DeliveryOutcome(
        delivery_id=wid,
        event=event,
        delivered=False,
        attempts=max_attempts,
        status_code=last_status,
        error_code=last_error,
    )

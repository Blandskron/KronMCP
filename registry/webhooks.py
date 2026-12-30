"""Servicios de dominio para webhooks salientes y entrantes firmados (T3-10).

El secreto HMAC se guarda cifrado en ``SealedField`` (``Purpose.WEBHOOK_SIGNING``), se enseña una
sola vez al crear o rotar y nunca sale en auditoría, entregas ni errores. Las repeticiones de
webhooks entrantes se bloquean de forma persistente en la base de datos (``WebhookReceipt``).
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import timedelta
from typing import Any
from uuid import UUID

from django.db import IntegrityError, transaction
from django.utils import timezone

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import SERVER, record
from core.cipher import CannotOpen
from core.errors import KronError
from core.net import Guard, address
from core.secret import Secret
from core.webhooks import (
    DEFAULT_FUTURE_SKEW_SECONDS,
    DEFAULT_MAX_AGE_SECONDS,
    DeliveryOutcome,
    VerifiedWebhook,
    WebhookReplay,
    deliver_webhook,
    verify_webhook,
)
from registry.models import (
    SLUG_LENGTH,
    URL_LENGTH,
    WebhookDelivery,
    WebhookDirection,
    WebhookEndpoint,
    WebhookReceipt,
)
from tenancy.models import Organization
from tools.model import SLUG
from vault.services import open_, seal

_EVENT_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,100}")


class InvalidWebhook(KronError):
    code = "invalid_webhook"


class WebhookTaken(KronError):
    code = "webhook_taken"


class UnknownWebhook(KronError):
    code = "unknown_webhook"


def _normalize_events(events: Iterable[str]) -> list[str]:
    clean: list[str] = []
    for item in events:
        val = str(item).strip()
        if not val or not _EVENT_PATTERN.fullmatch(val):
            raise InvalidWebhook("Los nombres de evento solo admiten letras, números, ., _ y -.")
        if val not in clean:
            clean.append(val)
    if len(clean) > 50:
        raise InvalidWebhook("Un webhook admite como máximo 50 tipos de evento.")
    return clean


def _open_secret(endpoint: WebhookEndpoint) -> Secret[str]:
    try:
        return open_(endpoint, "secret")
    except CannotOpen:
        raise InvalidWebhook(
            "El secreto del webhook no se puede abrir; rótalo antes de usarlo."
        ) from None


def _locked(endpoint: WebhookEndpoint) -> WebhookEndpoint:
    rows = WebhookEndpoint.objects.in_organization(endpoint.organization)
    found = rows.select_for_update().filter(pk=endpoint.pk).first()
    if found is None:
        raise UnknownWebhook("Ese webhook ya no existe.")
    return found


def create_webhook(
    organization: Organization,
    slug: str,
    direction: str | WebhookDirection,
    by: Author,
    *,
    url: str = "",
    events: Iterable[str] = (),
    enabled: bool = True,
) -> tuple[WebhookEndpoint, Secret[str]]:
    """Crea un webhook saliente o entrante y devuelve su secreto HMAC una única vez."""
    actor = authorize(by, Permission.SERVER_MANAGE, organization)
    if len(slug) > SLUG_LENGTH or not SLUG.fullmatch(slug):
        raise InvalidWebhook(
            f"El identificador lleva minúsculas, números y guiones; {SLUG_LENGTH} como mucho."
        )
    try:
        dir_val = WebhookDirection(direction).value
    except ValueError:
        raise InvalidWebhook("La dirección debe ser «outgoing» o «incoming».") from None

    clean_url = ""
    if dir_val == WebhookDirection.OUTGOING.value:
        if not url.strip():
            raise InvalidWebhook("Un webhook saliente necesita una URL de destino.")
        clean_url = address(url)
        if len(clean_url) > URL_LENGTH or "?" in clean_url or "#" in clean_url:
            raise InvalidWebhook("La URL del webhook no admite «?» ni «#» ni superar 2000 chars.")
    elif url.strip():
        raise InvalidWebhook("Un webhook entrante no lleva URL saliente.")

    clean_events = _normalize_events(events)
    raw_secret = Secret(f"whsec_{secrets.token_hex(32)}")
    endpoint = WebhookEndpoint(
        organization=organization,
        slug=slug,
        direction=dir_val,
        url=clean_url,
        events=clean_events,
        enabled=bool(enabled),
    )
    try:
        with transaction.atomic():
            seal(endpoint, "secret", raw_secret)
            endpoint.save()
            record(
                "webhook.created",
                actor,
                target=str(endpoint.id),
                organization=organization.id,
                direction=dir_val,
            )
    except IntegrityError:
        raise WebhookTaken("Ya existe un webhook con ese identificador.") from None
    return endpoint, raw_secret


@transaction.atomic
def rotate_webhook_secret(endpoint: WebhookEndpoint, by: Author) -> Secret[str]:
    """Sustituye el secreto HMAC cifrado del webhook y devuelve el nuevo una sola vez."""
    actor = authorize(by, Permission.SERVER_MANAGE, endpoint.organization)
    current = _locked(endpoint)
    raw_secret = Secret(f"whsec_{secrets.token_hex(32)}")
    seal(current, "secret", raw_secret)
    current.save(update_fields=["secret"])
    record(
        "webhook.secret_rotated",
        actor,
        target=str(current.id),
        organization=endpoint.organization_id,
    )
    return raw_secret


@transaction.atomic
def remove_webhook(endpoint: WebhookEndpoint, by: Author) -> None:
    """Elimina un webhook junto con sus entregas y recibos antirepetición."""
    actor = authorize(by, Permission.SERVER_MANAGE, endpoint.organization)
    current = _locked(endpoint)
    WebhookDelivery.objects.in_organization(endpoint.organization).filter(endpoint=current).delete()
    WebhookReceipt.objects.in_organization(endpoint.organization).filter(endpoint=current).delete()
    current.delete()
    record(
        "webhook.removed",
        actor,
        target=str(endpoint.pk),
        organization=endpoint.organization_id,
    )


def deliver_outgoing_webhook(
    endpoint: WebhookEndpoint,
    event: str,
    payload: Mapping[str, Any],
    guard: Guard,
    by: Author,
    *,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    max_delay: float = 30.0,
    seconds: float = 10.0,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> DeliveryOutcome:
    """Firma y envía un webhook saliente con reintentos, registrando entrega y auditoría."""
    actor = authorize(by, Permission.SERVER_MANAGE, endpoint.organization)
    if endpoint.direction != WebhookDirection.OUTGOING.value:
        raise InvalidWebhook("Solo los webhooks salientes pueden entregar eventos.")
    if not endpoint.enabled:
        raise InvalidWebhook("Ese webhook está desactivado.")
    secret = _open_secret(endpoint)
    outcome = asyncio.run(
        deliver_webhook(
            guard,
            endpoint.url,
            secret,
            event,
            payload,
            max_attempts=max_attempts,
            base_delay=base_delay,
            max_delay=max_delay,
            seconds=seconds,
            sleep=sleep,
        )
    )
    with transaction.atomic():
        WebhookDelivery.objects.create(
            organization_id=endpoint.organization_id,
            endpoint=endpoint,
            delivery_id=outcome.delivery_id,
            event=outcome.event,
            attempts=outcome.attempts,
            status_code=outcome.status_code,
            delivered=outcome.delivered,
            error_code=outcome.error_code,
        )
        record(
            "webhook.delivered",
            actor,
            target=str(endpoint.id),
            organization=endpoint.organization_id,
            delivered=outcome.delivered,
            attempts=outcome.attempts,
            status_code=outcome.status_code if outcome.status_code is not None else 0,
        )
    return outcome


def receive_incoming_webhook(
    webhook_id: UUID,
    headers: Mapping[str, str],
    body: bytes,
    *,
    now: int | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    max_future_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
) -> VerifiedWebhook | None:
    """Verifica un webhook entrante (firma, fecha y antirepetición persistente en BD).

    Devuelve ``None`` si el webhook no existe, no es entrante o está desactivado (el llamador
    responde 404 sin revelar existencia).
    """
    endpoint = (
        WebhookEndpoint.objects.across_organizations()
        .filter(pk=webhook_id, direction=WebhookDirection.INCOMING.value, enabled=True)
        .first()
    )
    if endpoint is None:
        return None
    secret = _open_secret(endpoint)
    verified = verify_webhook(
        secret,
        headers,
        body,
        now=now,
        max_age_seconds=max_age_seconds,
        max_future_skew_seconds=max_future_skew_seconds,
    )
    cutoff = timezone.now() - timedelta(seconds=max_age_seconds * 2)
    try:
        with transaction.atomic():
            WebhookReceipt.objects.in_organization(endpoint.organization).filter(
                endpoint=endpoint, received_at__lt=cutoff
            ).delete()
            WebhookReceipt.objects.create(
                organization_id=endpoint.organization_id,
                endpoint=endpoint,
                delivery_id=verified.webhook_id,
                event=verified.event,
            )
            record(
                "webhook.received",
                SERVER,
                target=str(endpoint.id),
                organization=endpoint.organization_id,
                delivery=verified.webhook_id,
            )
    except IntegrityError:
        raise WebhookReplay("Esta entrega de webhook ya fue procesada anteriormente.") from None
    return verified

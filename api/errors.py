"""Traducción de errores de dominio a respuestas JSON canónicas en la API v1."""

from typing import Any

from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import exception_handler

from access.services import NotAllowed
from core.errors import KronError
from core.webhooks import WebhookExpired, WebhookInvalidSignature, WebhookReplay
from registry.gateways import GatewaySlugTaken, UnknownGateway
from registry.publishing import NameInUse
from registry.services import SlugTaken, UnknownServer
from registry.webhooks import UnknownWebhook, WebhookTaken
from tenancy.services import NameTaken

_CONFLICT = (NameTaken, SlugTaken, NameInUse, GatewaySlugTaken, WebhookTaken, WebhookReplay)
_NOT_FOUND = (UnknownServer, UnknownGateway, UnknownWebhook)
_UNAUTHORIZED = (WebhookInvalidSignature, WebhookExpired)


def handle(exc: Exception, context: dict[str, Any]) -> Response | None:
    """Convierte ``KronError`` y errores de validación de Django sin filtrar detalles internos."""
    if isinstance(exc, NotAllowed):
        return Response({"code": exc.code, "detail": str(exc)}, status=status.HTTP_403_FORBIDDEN)
    if isinstance(exc, _UNAUTHORIZED):
        return Response({"code": exc.code, "detail": str(exc)}, status=status.HTTP_401_UNAUTHORIZED)
    if isinstance(exc, _NOT_FOUND):
        return Response({"code": exc.code, "detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
    if isinstance(exc, _CONFLICT):
        return Response({"code": exc.code, "detail": str(exc)}, status=status.HTTP_409_CONFLICT)
    if isinstance(exc, KronError):
        return Response({"code": exc.code, "detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    if isinstance(exc, DjangoValidationError):
        messages = exc.messages if hasattr(exc, "messages") else [str(exc)]
        return Response(
            {"code": "validation_error", "detail": " ".join(messages)},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return exception_handler(exc, context)

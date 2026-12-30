"""Reenvío acotado de notificaciones de progreso por petición (T2-04).

Cada llamada de un cliente que envía ``_meta.progressToken`` activa un emisor en ``ContextVar``
aislado a su propia tarea asíncrona. Un servidor remoto hostil no puede inundar la memoria ni
inyectar caracteres de control o invisibles, y ningún otro cliente ve ese progreso.
"""

import math
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Protocol

MAX_PROGRESS_EVENTS = 100
MAX_PROGRESS_MESSAGE = 200


class ProgressReporter(Protocol):
    async def __call__(self, progress: float, total: float | None, message: str | None) -> None: ...


_CURRENT: ContextVar[ProgressReporter | None] = ContextVar(
    "kronmcp_progress_reporter", default=None
)


@dataclass(frozen=True)
class ProgressUpdate:
    """Aviso de progreso saneado y acotado."""

    progress: float
    total: float | None = None
    message: str | None = None


def _clean_message(message: str | None, *, max_length: int = MAX_PROGRESS_MESSAGE) -> str | None:
    if message is None:
        return None
    parts: list[str] = []
    for ch in message:
        if ch in "\r\n\t":
            parts.append(" ")
            continue
        category = unicodedata.category(ch)
        if category in {"Cc", "Cf", "Cs"}:
            continue
        parts.append(ch)
    cleaned = "".join(parts).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def sanitize_progress(
    progress: float,
    total: float | None = None,
    message: str | None = None,
    *,
    max_message: int = MAX_PROGRESS_MESSAGE,
) -> ProgressUpdate | None:
    """Valida números finitos y limpia caracteres invisibles o de control del mensaje."""
    if isinstance(progress, bool) or not math.isfinite(progress):
        return None
    clean_total: float | None = None
    if total is not None and not isinstance(total, bool) and math.isfinite(total) and total > 0:
        clean_total = float(total)
    return ProgressUpdate(
        progress=float(progress),
        total=clean_total,
        message=_clean_message(message, max_length=max_message),
    )


class BoundedProgress:
    """Limita cuántos avisos de progreso puede emitir una sola llamada al cliente."""

    def __init__(
        self,
        sink: ProgressReporter,
        *,
        max_events: int = MAX_PROGRESS_EVENTS,
        max_message: int = MAX_PROGRESS_MESSAGE,
    ) -> None:
        self._sink = sink
        self._max_events = max(0, max_events)
        self._max_message = max(1, max_message)
        self._sent = 0
        self._dropped = 0

    @property
    def sent(self) -> int:
        return self._sent

    @property
    def dropped(self) -> int:
        return self._dropped

    async def __call__(
        self, progress: float, total: float | None = None, message: str | None = None
    ) -> None:
        if self._sent >= self._max_events:
            self._dropped += 1
            return
        clean = sanitize_progress(progress, total, message, max_message=self._max_message)
        if clean is None:
            self._dropped += 1
            return
        self._sent += 1
        await self._sink(clean.progress, clean.total, clean.message)


def current_reporter() -> ProgressReporter | None:
    """Emisor de progreso de la petición actual, o ``None`` si el cliente no pidió progreso."""
    return _CURRENT.get()


@contextmanager
def progress_scope(reporter: ProgressReporter | None) -> Iterator[None]:
    """Aísla el emisor de progreso a la petición en curso."""
    token = _CURRENT.set(reporter)
    try:
        yield
    finally:
        _CURRENT.reset(token)

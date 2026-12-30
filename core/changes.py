"""Difusión acotada en memoria de avisos de cambios MCP (T2-04).

Cada suscripción ``subscriptions/listen`` pertenece a una sola identidad dentro de una
organización y un gateway, con cola de tamaño fijo y topes globales y por identidad:
- Un aviso destinado a una clave, organización o gateway jamás llega a ningún otro cliente.
- Las colas acotadas (``deque(maxlen=...)``) y la limpieza garantizada en ``finally`` impiden
  que la memoria crezca sin límite aunque un cliente no lea o publique cambios en ráfaga.
"""

import asyncio
import threading
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum

from core.errors import KronError

DEFAULT_MAX_SUBSCRIBERS = 256
DEFAULT_MAX_PER_IDENTITY = 4
DEFAULT_MAX_QUEUE = 32
DEFAULT_MAX_URIS = 64
DEFAULT_MAX_SECONDS = 300.0


class ChangeKind(StrEnum):
    TOOLS_LIST_CHANGED = "tools_list_changed"
    RESOURCES_LIST_CHANGED = "resources_list_changed"
    PROMPTS_LIST_CHANGED = "prompts_list_changed"
    RESOURCE_UPDATED = "resource_updated"


class SubscriptionLimitExceeded(KronError):
    code = "subscription_limit"


@dataclass(frozen=True)
class ChangeEvent:
    """Aviso interno de cambio. Nunca lleva secretos, argumentos ni URIs internas."""

    kind: ChangeKind
    organization_id: str
    # ``""`` = gateway general (/mcp); ``"<uuid>"`` = gateway dedicado; ``None`` = todos en la org.
    gateway_id: str | None = ""
    identity_id: str | None = None
    uri: str | None = None


@dataclass(frozen=True)
class SubscriptionSpec:
    """Qué pide escuchar una conexión concreta tras filtrar permisos."""

    organization_id: str
    identity_id: str
    gateway_id: str = ""
    tools_list_changed: bool = False
    resources_list_changed: bool = False
    prompts_list_changed: bool = False
    resource_subscriptions: frozenset[str] = frozenset()

    def matches(self, event: ChangeEvent) -> bool:
        if event.organization_id != self.organization_id:
            return False
        if event.gateway_id is not None and event.gateway_id != self.gateway_id:
            return False
        if event.identity_id is not None and event.identity_id != self.identity_id:
            return False
        if event.kind is ChangeKind.TOOLS_LIST_CHANGED:
            return self.tools_list_changed
        if event.kind is ChangeKind.RESOURCES_LIST_CHANGED:
            return self.resources_list_changed
        if event.kind is ChangeKind.PROMPTS_LIST_CHANGED:
            return self.prompts_list_changed
        if event.kind is ChangeKind.RESOURCE_UPDATED:
            return event.uri is not None and event.uri in self.resource_subscriptions
        return False


class SubscriptionHandle:
    """Cola acotada de una suscripción activa."""

    def __init__(
        self,
        spec: SubscriptionSpec,
        loop: asyncio.AbstractEventLoop,
        *,
        max_queue: int,
    ) -> None:
        self.spec = spec
        self._loop = loop
        self._max_queue = max(1, max_queue)
        self._queue: deque[ChangeEvent] = deque(maxlen=self._max_queue)
        self._ready = asyncio.Event()
        self._closed = False
        self._dropped = 0

    @property
    def dropped(self) -> int:
        return self._dropped

    @property
    def pending(self) -> int:
        return len(self._queue)

    def enqueue(self, event: ChangeEvent) -> None:
        """Encola un aviso en el bucle del suscriptor, fusionando duplicados y respetando tope."""
        if self._closed:
            return
        # Fusionar avisos idénticos ya en cola evita ráfagas redundantes sin perder señal.
        if event in self._queue:
            return
        if len(self._queue) >= self._max_queue:
            self._dropped += 1
        self._queue.append(event)
        self._ready.set()

    def push_threadsafe(self, event: ChangeEvent) -> None:
        if self._closed or self._loop.is_closed():
            return
        try:
            self._loop.call_soon_threadsafe(self.enqueue, event)
        except RuntimeError:
            # El bucle se cerró mientras se publicaba.
            return

    def close(self) -> None:
        self._closed = True
        self._queue.clear()
        if not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._ready.set)
            except RuntimeError:
                return

    async def next_event(self) -> ChangeEvent | None:
        """Espera el siguiente aviso o devuelve ``None`` si la suscripción se cerró."""
        if self._queue:
            event = self._queue.popleft()
            if not self._queue:
                self._ready.clear()
            return event
        if self._closed:
            return None
        await self._ready.wait()
        self._ready.clear()
        if self._closed or not self._queue:
            return None
        event = self._queue.popleft()
        if self._queue:
            self._ready.set()
        return event


class ChangeHub:
    """Registro en memoria estrictamente acotado de suscriptores activos."""

    def __init__(
        self,
        *,
        max_subscribers: int = DEFAULT_MAX_SUBSCRIBERS,
        max_per_identity: int = DEFAULT_MAX_PER_IDENTITY,
        max_queue: int = DEFAULT_MAX_QUEUE,
        max_uris: int = DEFAULT_MAX_URIS,
        max_seconds: float = DEFAULT_MAX_SECONDS,
    ) -> None:
        self._max_subscribers = max(1, max_subscribers)
        self._max_per_identity = max(1, max_per_identity)
        self._max_queue = max(1, max_queue)
        self._max_uris = max(1, max_uris)
        self._max_seconds = max(0.05, max_seconds)
        self._lock = threading.Lock()
        self._subscribers: set[SubscriptionHandle] = set()
        self._by_identity: dict[str, int] = {}

    @property
    def max_uris(self) -> int:
        return self._max_uris

    @property
    def max_seconds(self) -> float:
        return self._max_seconds

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def identity_count(self, identity_id: str) -> int:
        with self._lock:
            return self._by_identity.get(identity_id, 0)

    @contextmanager
    def subscribe(self, spec: SubscriptionSpec) -> Iterator[SubscriptionHandle]:
        """Registra una suscripción acotada y garantiza su baja al salir."""
        loop = asyncio.get_running_loop()
        handle = SubscriptionHandle(spec, loop, max_queue=self._max_queue)
        with self._lock:
            if len(self._subscribers) >= self._max_subscribers:
                raise SubscriptionLimitExceeded(
                    "Se alcanzó el límite máximo de suscripciones activas."
                )
            current = self._by_identity.get(spec.identity_id, 0)
            if current >= self._max_per_identity:
                raise SubscriptionLimitExceeded(
                    "Esta identidad ya alcanzó su límite de suscripciones activas."
                )
            self._subscribers.add(handle)
            self._by_identity[spec.identity_id] = current + 1
        try:
            yield handle
        finally:
            handle.close()
            with self._lock:
                self._subscribers.discard(handle)
                remaining = self._by_identity.get(spec.identity_id, 0) - 1
                if remaining > 0:
                    self._by_identity[spec.identity_id] = remaining
                else:
                    self._by_identity.pop(spec.identity_id, None)

    def publish(self, event: ChangeEvent) -> int:
        """Entrega el aviso solo a suscriptores con misma organización, gateway e identidad."""
        with self._lock:
            targets = [sub for sub in self._subscribers if sub.spec.matches(event)]
        for sub in targets:
            sub.push_threadsafe(event)
        return len(targets)


_DEFAULT_HUB = ChangeHub()


def default_hub() -> ChangeHub:
    """Buzón acotado compartido por el proceso."""
    return _DEFAULT_HUB


def emit_change(event: ChangeEvent) -> int:
    """Publica un aviso de cambio en el buzón del proceso."""
    return _DEFAULT_HUB.publish(event)

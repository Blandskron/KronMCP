"""Resiliencia por servidor: salud, corte (circuit breaker), aislamiento y reintento seguro.

Cada servidor tiene su propio estado y su propio tope de llamadas en curso: un servidor lento o
caído nunca bloquea ni corta a los demás. Las llamadas se envían una sola vez por defecto; solo se
reintentan ante fallos de disponibilidad cuando una persona declaró explícitamente la herramienta
como repetible (ADR-11).
"""

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from core import telemetry
from core.errors import (
    CircuitOpen,
    KronError,
    ServerBusy,
    UpstreamTimeout,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from core.telemetry import Metrics
from tools.model import Publication, Result

type Caller = Callable[[Publication, dict[str, Any]], Awaitable[Result]]
type Clock = Callable[[], float]
type Sleep = Callable[[float], Awaitable[None]]

# Solo estos errores son fallos de disponibilidad/transporte del servidor.
_TRANSIENT = (UpstreamUnavailable, UpstreamUncertain, UpstreamTimeout)


class HealthStatus(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class Policy:
    """Reglas de resiliencia aplicadas de forma independiente a cada servidor."""

    # Fallos consecutivos de disponibilidad antes de abrir el corte del servidor.
    failure_threshold: int = 5
    # Segundos que el corte permanece abierto antes de admitir una llamada de prueba.
    recovery_seconds: float = 30.0
    # Llamadas simultáneas máximas a un mismo servidor (aislamiento entre servidores).
    max_concurrent: int = 20
    # Plazo por intento hacia un servidor (``None`` deja el plazo global del motor).
    attempt_timeout: float | None = 15.0
    # Reintentos adicionales SOLO cuando ``publication.repeatable`` es ``True``.
    max_retries: int = 2
    # Espera inicial entre reintentos (crece exponencialmente hasta ``max_backoff_seconds``).
    backoff_seconds: float = 0.1
    max_backoff_seconds: float = 2.0

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold debe ser al menos 1")
        if self.recovery_seconds <= 0:
            raise ValueError("recovery_seconds debe ser mayor que 0")
        if self.max_concurrent < 1:
            raise ValueError("max_concurrent debe ser al menos 1")
        if self.attempt_timeout is not None and self.attempt_timeout <= 0:
            raise ValueError("attempt_timeout debe ser mayor que 0")
        if self.max_retries < 0:
            raise ValueError("max_retries no puede ser negativo")
        if self.backoff_seconds < 0:
            raise ValueError("backoff_seconds no puede ser negativo")
        if self.max_backoff_seconds < self.backoff_seconds:
            raise ValueError("max_backoff_seconds debe ser mayor o igual que backoff_seconds")


@dataclass(frozen=True)
class ServerHealth:
    """Instantánea sin secretos del estado de salud y corte de un servidor."""

    server: str
    status: HealthStatus
    circuit: CircuitState
    consecutive_failures: int
    in_flight: int
    total_calls: int
    total_failures: int
    total_retries: int
    total_rejected: int
    last_failure_code: str | None = None
    last_checked_at: float | None = None
    open_until: float | None = None


@dataclass
class _Slot:
    circuit: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    open_until: float | None = None
    probe_in_flight: bool = False
    in_flight: int = 0
    total_calls: int = 0
    total_failures: int = 0
    total_retries: int = 0
    total_rejected: int = 0
    last_failure_code: str | None = None
    last_checked_at: float | None = None


class Resilience:
    """Coordina salud, circuit breaker, concurrencia por servidor y reintentos repetibles."""

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
        metrics: Metrics | None = None,
    ) -> None:
        self._policy = policy or Policy()
        self._clock = clock
        self._sleep = sleep
        self._metrics = metrics
        self._lock = threading.Lock()
        self._slots: dict[str, _Slot] = {}

    @property
    def policy(self) -> Policy:
        return self._policy

    def _slot(self, server: str) -> _Slot:
        slot = self._slots.get(server)
        if slot is None:
            slot = self._slots[server] = _Slot()
        return slot

    def _reject(self, slot: _Slot, reason: str, error: KronError) -> None:
        slot.total_rejected += 1
        if self._metrics is not None:
            self._metrics.observe_rejection(reason)
        raise error

    def _acquire(self, server: str) -> bool:
        """Reserva paso para una llamada. Devuelve ``True`` si actúa como prueba en HALF_OPEN."""
        now = self._clock()
        with self._lock:
            slot = self._slot(server)
            if slot.circuit is CircuitState.OPEN:
                if slot.open_until is not None and now < slot.open_until:
                    self._reject(
                        slot,
                        "circuit_open",
                        CircuitOpen(
                            "El servidor está temporalmente cortado tras fallos repetidos. "
                            "No se envió nada."
                        ),
                    )
                slot.circuit = CircuitState.HALF_OPEN
                slot.open_until = None
            if slot.circuit is CircuitState.HALF_OPEN:
                if slot.probe_in_flight:
                    self._reject(
                        slot,
                        "circuit_open",
                        CircuitOpen(
                            "El servidor está comprobando su recuperación. No se envió nada."
                        ),
                    )
                if slot.in_flight >= self._policy.max_concurrent:
                    self._reject(
                        slot,
                        "server_busy",
                        ServerBusy(
                            "El servidor tiene demasiadas llamadas en curso. No se envió nada."
                        ),
                    )
                slot.probe_in_flight = True
                slot.in_flight += 1
                slot.total_calls += 1
                return True
            if slot.in_flight >= self._policy.max_concurrent:
                self._reject(
                    slot,
                    "server_busy",
                    ServerBusy("El servidor tiene demasiadas llamadas en curso. No se envió nada."),
                )
            slot.in_flight += 1
            slot.total_calls += 1
            return False

    def _release(self, server: str, *, is_probe: bool) -> None:
        with self._lock:
            slot = self._slots.get(server)
            if slot is None:
                return
            slot.in_flight = max(0, slot.in_flight - 1)
            if is_probe:
                slot.probe_in_flight = False

    def _is_open(self, server: str) -> bool:
        now = self._clock()
        with self._lock:
            slot = self._slots.get(server)
            return bool(
                slot is not None
                and slot.circuit is CircuitState.OPEN
                and slot.open_until is not None
                and now < slot.open_until
            )

    def _record_retry(self, server: str) -> None:
        with self._lock:
            self._slot(server).total_retries += 1
        if self._metrics is not None:
            self._metrics.observe_retry()

    def _record_success(self, server: str) -> None:
        now = self._clock()
        with self._lock:
            slot = self._slot(server)
            slot.consecutive_failures = 0
            slot.circuit = CircuitState.CLOSED
            slot.open_until = None
            slot.last_checked_at = now

    def _record_failure(self, server: str, code: str, *, is_probe: bool) -> None:
        now = self._clock()
        with self._lock:
            slot = self._slot(server)
            slot.total_failures += 1
            slot.consecutive_failures += 1
            slot.last_failure_code = code
            slot.last_checked_at = now
            if is_probe or slot.consecutive_failures >= self._policy.failure_threshold:
                slot.circuit = CircuitState.OPEN
                slot.open_until = now + self._policy.recovery_seconds

    async def call(
        self,
        server: str,
        publication: Publication,
        invoke: Caller,
        arguments: dict[str, Any],
    ) -> Result:
        """Ejecuta una llamada protegida por corte, aislamiento y reintento solo si es repetible."""
        with telemetry.span(
            "kronmcp.resilience.call",
            attributes={"kronmcp.repeatable": publication.repeatable},
        ) as current_span:
            try:
                is_probe = self._acquire(server)
            except KronError as error:
                current_span.set_attribute("kronmcp.outcome", error.code)
                telemetry.mark_error(current_span, error.code)
                raise
            retries = 0
            try:
                # En recuperación (HALF_OPEN) se envía un único intento para decidir rápido.
                attempts = (
                    (1 + self._policy.max_retries)
                    if (publication.repeatable and not is_probe)
                    else 1
                )
                last_error: KronError | None = None
                for attempt in range(attempts):
                    if attempt > 0:
                        if self._is_open(server):
                            break
                        delay = min(
                            self._policy.backoff_seconds * (2 ** (attempt - 1)),
                            self._policy.max_backoff_seconds,
                        )
                        if delay > 0:
                            await self._sleep(delay)
                        if self._is_open(server):
                            break
                        retries += 1
                        self._record_retry(server)
                    try:
                        if self._policy.attempt_timeout is not None:
                            async with asyncio.timeout(self._policy.attempt_timeout):
                                result = await invoke(publication, arguments)
                        else:
                            result = await invoke(publication, arguments)
                    except TimeoutError:
                        last_error = UpstreamTimeout(
                            "Se agotó el tiempo. La operación pudo ejecutarse: "
                            "compruébalo antes de repetirla."
                        )
                    except _TRANSIENT as error:
                        last_error = error
                    except KronError as error:
                        current_span.set_attribute("kronmcp.retries", retries)
                        current_span.set_attribute("kronmcp.outcome", error.code)
                        telemetry.mark_error(current_span, error.code)
                        raise
                    else:
                        self._record_success(server)
                        current_span.set_attribute("kronmcp.retries", retries)
                        current_span.set_attribute("kronmcp.outcome", "ok")
                        return result
                if last_error is not None:
                    self._record_failure(server, last_error.code, is_probe=is_probe)
                    current_span.set_attribute("kronmcp.retries", retries)
                    current_span.set_attribute("kronmcp.outcome", last_error.code)
                    telemetry.mark_error(current_span, last_error.code)
                    raise last_error
                cut = CircuitOpen(
                    "El servidor está temporalmente cortado tras fallos repetidos. "
                    "No se envió nada."
                )
                current_span.set_attribute("kronmcp.retries", retries)
                current_span.set_attribute("kronmcp.outcome", cut.code)
                telemetry.mark_error(current_span, cut.code)
                raise cut
            finally:
                self._release(server, is_probe=is_probe)

    def health(self, server: str) -> ServerHealth:
        """Estado actual de salud de un servidor."""
        now = self._clock()
        with self._lock:
            slot = self._slots.get(server)
            if slot is None:
                return ServerHealth(
                    server=server,
                    status=HealthStatus.HEALTHY,
                    circuit=CircuitState.CLOSED,
                    consecutive_failures=0,
                    in_flight=0,
                    total_calls=0,
                    total_failures=0,
                    total_retries=0,
                    total_rejected=0,
                )
            return self._snapshot(server, slot, now)

    def all_health(self) -> dict[str, ServerHealth]:
        """Instantánea de salud de todos los servidores observados."""
        now = self._clock()
        with self._lock:
            return {name: self._snapshot(name, slot, now) for name, slot in self._slots.items()}

    def _snapshot(self, server: str, slot: _Slot, now: float) -> ServerHealth:
        circuit = slot.circuit
        open_until = slot.open_until
        if circuit is CircuitState.OPEN and open_until is not None and now >= open_until:
            circuit = CircuitState.HALF_OPEN
            open_until = None
        if circuit is CircuitState.OPEN:
            status = HealthStatus.UNHEALTHY
        elif circuit is CircuitState.HALF_OPEN or slot.consecutive_failures > 0:
            status = HealthStatus.DEGRADED
        else:
            status = HealthStatus.HEALTHY
        return ServerHealth(
            server=server,
            status=status,
            circuit=circuit,
            consecutive_failures=slot.consecutive_failures,
            in_flight=slot.in_flight,
            total_calls=slot.total_calls,
            total_failures=slot.total_failures,
            total_retries=slot.total_retries,
            total_rejected=slot.total_rejected,
            last_failure_code=slot.last_failure_code,
            last_checked_at=slot.last_checked_at,
            open_until=open_until,
        )

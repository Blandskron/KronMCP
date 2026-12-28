"""Cuánto puede pedir cada clave. MCP exige limitar las llamadas; cómo, lo decide quien instala.

En memoria y por proceso: con varias réplicas, cada una cuenta lo suyo (T6-01 las junta). Reiniciar
las pone a cero, y no importa: no protegen un secreto, sino el servicio.
"""

import json
import logging
import math
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

LOGGER = logging.getLogger("kronmcp.limits")
_MINUTE = 60.0


class Limited(Exception):
    """No se ha ejecutado nada. ``wait``, en segundos enteros, es cuándo merece la pena repetir."""

    def __init__(self, code: str, message: str, wait: float) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.wait = max(1, math.ceil(wait))


class Limits:
    """``per_minute`` seguidas como mucho, que se recuperan a ese ritmo; ``at_once``, a la vez."""

    def __init__(
        self, per_minute: int, at_once: int, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.per_minute = per_minute
        self.at_once = at_once
        self._clock = clock
        # Se pregunta desde varios hilos.
        self._lock = threading.Lock()
        # Cuándo habrá recuperado cada clave todo lo gastado. Una hora pasada es no deber nada.
        self._owed: dict[str, float] = {}
        self._running: dict[str, int] = {}
        self._told: dict[tuple[str, str], float] = {}
        self._swept = clock()

    def spend(self, key: str) -> None:
        """Cuenta una petición, o lanza ``Limited``. Las rechazadas no alargan la espera."""
        with self._lock:
            now = self._clock()
            self._sweep(now)
            owed = max(self._owed.get(key, now), now) + _MINUTE / self.per_minute
            if (wait := owed - now - _MINUTE) <= 1e-9:
                self._owed[key] = owed
                return
        self._tell(key, "rate_limited")
        raise Limited(
            "rate_limited",
            f"Esta clave admite {self.per_minute} peticiones por minuto. No se ha ejecutado.",
            wait,
        )

    @contextmanager
    def one(self, key: str) -> Iterator[None]:
        """Ocupa un sitio mientras dure, o lanza ``Limited``."""
        with self._lock:
            running = self._running.get(key, 0)
            free = running < self.at_once
            if free:
                self._running[key] = running + 1
        if not free:
            self._tell(key, "too_many_at_once")
            raise Limited(
                "too_many_at_once",
                f"Esta clave admite {self.at_once} peticiones a la vez. No se ha ejecutado.",
                1,
            )
        try:
            yield
        finally:
            with self._lock:
                left = self._running[key] - 1
                if left:
                    self._running[key] = left
                else:
                    del self._running[key]

    def _sweep(self, now: float) -> None:
        """Una clave que ya no debe nada no ocupa memoria."""
        if now - self._swept < _MINUTE:
            return
        self._swept = now
        self._owed = {key: owed for key, owed in self._owed.items() if owed > now}
        self._told = {what: when for what, when in self._told.items() if now - when < _MINUTE}

    def _tell(self, key: str, code: str) -> None:
        """Una vez por minuto: quien insiste no puede llenar el registro."""
        with self._lock:
            now = self._clock()
            if now - self._told.get((key, code), -math.inf) < _MINUTE:
                return
            self._told[key, code] = now
        LOGGER.warning(json.dumps({"event": "limit.reached", "identity": key, "limit": code}))

"""Interacción con la persona (elicitation) con atribución y estado firmado que caduca (T2-05).

En MCP 2026-07-28 la interacción es sin sesiones: el servidor remoto devuelve
``InputRequiredResult`` y el cliente reenvía ``inputResponses`` junto con ``requestState``.
Aquí:
- El estado viaja cifrado y autenticado (AES-256-GCM con ``Purpose.ELICITATION_STATE``), atado a
  la identidad, la organización, la herramienta y el servidor que preguntó, y caduca siempre.
- Todo mensaje de solicitud se prefija con el servidor real que pregunta (``[servidor <slug>]``),
  saneado para que ningún servidor remoto pueda suplantar a otro ni inyectar caracteres invisibles.
- Solo se propaga la continuación en curso mediante ``ContextVar``, sin alterar ``Invoke``.
"""

import json
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from core.cipher import CannotOpen, Cipher, Place
from core.errors import KronError
from core.secret import Secret

DEFAULT_ELICITATION_TTL = 300.0
MAX_ELICITATION_REQUESTS = 4
MAX_ELICITATION_ROUNDS = 5
MAX_ELICITATION_MESSAGE = 500
MAX_UPSTREAM_STATE_BYTES = 8 * 1024
MAX_RESPONSE_BYTES = 32 * 1024


class InvalidElicitationState(KronError):
    code = "invalid_elicitation_state"


class ElicitationExpired(InvalidElicitationState):
    code = "elicitation_expired"


@dataclass(frozen=True)
class ElicitationForm:
    message: str
    requested_schema: dict[str, Any]


@dataclass(frozen=True)
class ElicitationUrl:
    message: str
    url: str
    elicitation_id: str | None = None


@dataclass(frozen=True)
class ElicitationItem:
    key: str
    form: ElicitationForm | None = None
    url: ElicitationUrl | None = None


@dataclass(frozen=True)
class ElicitationChallenge:
    """Solicitud de datos ya saneada devuelta por un servidor remoto."""

    server: str
    items: tuple[ElicitationItem, ...]
    upstream_state: str | None = None


@dataclass(frozen=True)
class ElicitationReply:
    action: str
    content: dict[str, Any] | None = None


@dataclass(frozen=True)
class ElicitationContinuation:
    """Respuestas de la persona y estado del servidor remoto ya verificados para esta ronda."""

    responses: dict[str, ElicitationReply]
    upstream_state: str | None
    round_num: int


@dataclass(frozen=True)
class OpenedState:
    upstream_state: str | None
    server: str
    keys: frozenset[str]
    round_num: int
    expires_at: int


_CURRENT: ContextVar[ElicitationContinuation | None] = ContextVar(
    "kronmcp_elicitation_continuation", default=None
)


def current_elicitation() -> ElicitationContinuation | None:
    """Continuación verificada de la petición actual, o ``None`` en la primera ronda."""
    return _CURRENT.get()


@contextmanager
def elicitation_scope(continuation: ElicitationContinuation | None) -> Iterator[None]:
    """Aísla la continuación de elicitation a la petición actual."""
    token = _CURRENT.set(continuation)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def attribute_message(server_slug: str, message: str) -> str:
    """Prefija claramente qué servidor pregunta y elimina caracteres invisibles o de control."""
    parts: list[str] = []
    for ch in message:
        if ch in "\r\n\t":
            parts.append(" ")
            continue
        if unicodedata.category(ch) in {"Cc", "Cf", "Co", "Cs"}:
            continue
        parts.append(ch)
    cleaned = " ".join("".join(parts).split())
    if not cleaned:
        cleaned = "Se necesitan datos adicionales para continuar."
    prefix = f"[servidor {server_slug}] "
    budget = max(1, MAX_ELICITATION_MESSAGE - len(prefix))
    return f"{prefix}{cleaned[:budget]}"


class ElicitationStateCodec:
    """Firma, cifra y verifica caducidad del ``requestState`` sin guardar sesiones."""

    def __init__(
        self,
        cipher: Cipher | Callable[[], Cipher],
        *,
        ttl_seconds: float = DEFAULT_ELICITATION_TTL,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("La caducidad del estado debe ser positiva.")
        self._cipher = cipher
        self._ttl = ttl_seconds
        self._clock = clock

    def _active_cipher(self) -> Cipher:
        return self._cipher() if callable(self._cipher) else self._cipher

    def seal(
        self,
        *,
        identity_id: str,
        organization_id: str,
        target: str,
        server: str,
        upstream_state: str | None,
        keys: Iterable[str],
        round_num: int = 1,
    ) -> str:
        if round_num < 1 or round_num > MAX_ELICITATION_ROUNDS:
            raise InvalidElicitationState("Se superó el límite de rondas de interacción.")
        if (
            upstream_state is not None
            and len(upstream_state.encode("utf-8")) > MAX_UPSTREAM_STATE_BYTES
        ):
            raise InvalidElicitationState("El estado del servidor remoto supera el tamaño máximo.")
        key_list = sorted(set(keys))
        if not key_list or len(key_list) > MAX_ELICITATION_REQUESTS:
            raise InvalidElicitationState("La solicitud de datos no es válida.")
        now = self._clock()
        payload = json.dumps(
            {
                "u": upstream_state,
                "s": server,
                "k": key_list,
                "r": round_num,
                "exp": int(now + self._ttl),
            },
            separators=(",", ":"),
            ensure_ascii=True,
        )
        place = Place("elicitation", identity_id, target, organization_id)
        return self._active_cipher().seal(Secret(payload), place)

    def open(
        self,
        token: str,
        *,
        identity_id: str,
        organization_id: str,
        target: str,
        server: str,
    ) -> OpenedState:
        place = Place("elicitation", identity_id, target, organization_id)
        try:
            raw = self._active_cipher().open(token, place).reveal()
        except CannotOpen:
            raise InvalidElicitationState(
                "El estado de la interacción no es válido o pertenece a otra petición."
            ) from None
        try:
            data = json.loads(raw)
        except ValueError:
            raise InvalidElicitationState("El estado de la interacción está dañado.") from None
        if not isinstance(data, dict):
            raise InvalidElicitationState("El estado de la interacción no es válido.")
        stored_server = data.get("s")
        stored_keys = data.get("k")
        stored_round = data.get("r")
        expires_at = data.get("exp")
        upstream_state = data.get("u")
        if (
            stored_server != server
            or not isinstance(stored_keys, list)
            or not stored_keys
            or not all(isinstance(k, str) for k in stored_keys)
            or not isinstance(stored_round, int)
            or not isinstance(expires_at, int)
            or (upstream_state is not None and not isinstance(upstream_state, str))
        ):
            raise InvalidElicitationState(
                "El estado de la interacción no corresponde a este flujo."
            )
        if self._clock() > expires_at:
            raise ElicitationExpired("El estado de la interacción ha caducado.")
        if stored_round >= MAX_ELICITATION_ROUNDS:
            raise InvalidElicitationState("Se superó el límite de rondas de interacción.")
        return OpenedState(
            upstream_state=upstream_state,
            server=stored_server,
            keys=frozenset(stored_keys),
            round_num=stored_round,
            expires_at=expires_at,
        )

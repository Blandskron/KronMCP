"""Cifrar lo que se guarda en la base: AES-256-GCM con una clave por propósito (ADR-18).

Cada dato queda atado a su sitio (tabla, fila, campo y organización). Copiado a otro, no se abre.
El nonce es aleatorio: vale para miles de millones de cifrados por propósito y clave, muy por
encima de lo que guarda una instalación (NIST SP 800-38D limita a 2^32).
"""

import base64
import binascii
import re
import secrets
from dataclasses import dataclass
from enum import StrEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.master_key import Keyring, MasterKey
from core.secret import Secret

VERSION = "k1"
NONCE = 12
TAG = 16
# Sale en un mensaje de error: que no pueda llevar cualquier cosa.
KEY_ID = re.compile(r"[0-9a-f]{12}")


class Purpose(StrEnum):
    """Lista cerrada: cada uso nuevo tiene su clave."""

    SERVER_CREDENTIAL = "server-credential"
    UPSTREAM_OAUTH = "upstream-oauth"
    ELICITATION_STATE = "elicitation-state"
    WEBHOOK_SIGNING = "webhook-signing"
    DJANGO = "django"  # firma las sesiones de la consola; no cifra nada


class CannotOpen(Exception):
    """El dato está alterado, es de otro sitio o se cifró para otra cosa. No dice cuál."""

    def __init__(self) -> None:
        super().__init__("el dato cifrado no se puede abrir")


class UnknownKey(CannotOpen):
    """Lo cifró una clave maestra que ya no está. Tiene arreglo: recuperarla de una copia."""

    def __init__(self, key_id: str) -> None:
        Exception.__init__(self, f"falta la clave maestra {key_id}, con la que se cifró el dato")
        self.key_id = key_id


@dataclass(frozen=True)
class Place:
    """Dónde vive el dato. La fila necesita identificador **antes** de cifrar."""

    table: str
    row: str
    field: str
    organization: str


def _bound(key: MasterKey, purpose: Purpose, place: Place) -> bytes:
    """Contexto autenticado. Con longitudes, para que («ab», «c») no sea igual que («a», «bc»)."""
    parts = (VERSION, key.id, purpose, place.table, place.row, place.field, place.organization)
    encoded = [part.encode() for part in parts]
    return b"".join(len(part).to_bytes(4) + part for part in encoded)


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def _split(token: str) -> tuple[str, bytes]:
    match token.split("."):
        case [version, key_id, body] if version == VERSION and KEY_ID.fullmatch(key_id):
            pass
        case _:
            raise CannotOpen
    try:
        data = base64.b64decode(body, altchars=b"-_", validate=True)
    except ValueError, binascii.Error:
        raise CannotOpen from None
    # Base64 admite varias escrituras del mismo dato; aquí solo vale la que produce ``seal``.
    if len(data) < NONCE + TAG or _encode(data) != body:
        raise CannotOpen
    return key_id, data


def is_sealed(token: str) -> bool:
    """Si tiene la forma de un dato cifrado. No dice si se puede abrir."""
    try:
        _split(token)
    except CannotOpen:
        return False
    return True


def key_of(token: str) -> str | None:
    """Con qué clave maestra se cifró, o ``None`` si no es un dato cifrado."""
    try:
        return _split(token)[0]
    except CannotOpen:
        return None


class Cipher:
    """Cifra y abre para un propósito. El texto cifrado es ``k1.<clave>.<base64>``."""

    def __init__(self, keyring: Keyring, purpose: Purpose) -> None:
        self._keyring = keyring
        self._purpose = purpose
        self._keys = {key.id: AESGCM(key.derive(purpose)) for key in keyring.keys}

    def seal(self, value: Secret[str], place: Place) -> str:
        key, nonce = self._keyring.current, secrets.token_bytes(NONCE)
        bound = _bound(key, self._purpose, place)
        sealed = self._keys[key.id].encrypt(nonce, value.reveal().encode(), bound)
        return f"{VERSION}.{key.id}.{_encode(nonce + sealed)}"

    def open(self, token: str, place: Place) -> Secret[str]:
        key_id, data = _split(token)
        if (key := self._keyring.find(key_id)) is None:
            raise UnknownKey(key_id)
        bound = _bound(key, self._purpose, place)
        try:
            value = self._keys[key.id].decrypt(data[:NONCE], data[NONCE:], bound)
        except InvalidTag:
            raise CannotOpen from None
        return Secret(value.decode())

    def renew(self, token: str, place: Place) -> str | None:
        """El mismo valor con la clave actual, o ``None`` si ya la usaba."""
        if _split(token)[0] == self._keyring.current.id:
            return None
        return self.seal(self.open(token, place), place)

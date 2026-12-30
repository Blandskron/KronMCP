"""Contrato estable de conectores para KronMCP (T3-06).

Un conector de terceros solo depende de este paquete (sin Django, sin Agnara, sin internos de
KronMCP). Declara por adelantado sus destinos de red, los permisos externos que necesita y los
secretos que espera recibir. KronMCP aplica esas declaraciones y su propia guardia de red antes
de permitir ninguna salida o lectura de secreto.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

CONTRACT_VERSION = "1"

_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SECRET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_PERM_NAME = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[[0-9a-fA-F:]+\]$")
_SCHEMES = frozenset({"https", "http", "tcp"})
_JOINERS = {"\u200c", "\u200d"}
MAX_TEXT = 8 * 1024


def _has_hidden_chars(text: str) -> bool:
    return any(
        unicodedata.category(ch) in {"Cc", "Cf", "Co", "Cs"} and ch not in {"\n", "\t"}
        for ch in text
        if ch not in _JOINERS
    )


def _check_text(value: str, field_name: str, *, allow_empty: bool = False) -> None:
    if not isinstance(value, str):
        raise ConnectorConfigError(f"«{field_name}» debe ser texto.")
    if not allow_empty and not value.strip():
        raise ConnectorConfigError(f"«{field_name}» no puede estar vacío.")
    if len(value) > MAX_TEXT:
        raise ConnectorConfigError(f"«{field_name}» supera {MAX_TEXT} caracteres.")
    if _has_hidden_chars(value):
        raise ConnectorConfigError(f"«{field_name}» contiene caracteres invisibles o de control.")


def _scan_strings(node: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ConnectorConfigError("El esquema supera la profundidad máxima permitida.")
    if isinstance(node, str):
        if _has_hidden_chars(node):
            raise ConnectorConfigError("El esquema contiene caracteres invisibles o de control.")
        return
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str):
                raise ConnectorConfigError("Todas las claves del esquema deben ser texto.")
            _scan_strings(k, depth + 1)
            _scan_strings(v, depth + 1)
        return
    if isinstance(node, list | tuple):
        for item in node:
            _scan_strings(item, depth + 1)


class ConnectorError(Exception):
    """Error base del contrato de conectores. Nunca debe incluir valores de secretos."""

    code: str = "connector_error"


class ConnectorConfigError(ConnectorError):
    code = "connector_config_error"


class ConnectorDestinationDenied(ConnectorError):
    code = "connector_destination_denied"


class ConnectorSecretDenied(ConnectorError):
    code = "connector_secret_denied"


class ConnectorInputError(ConnectorError):
    code = "connector_input_error"


class ConnectorUnavailable(ConnectorError):
    code = "connector_unavailable"


class ConnectorUncertain(ConnectorError):
    code = "connector_uncertain"


class EffectHint(StrEnum):
    """Sugerencia orientativa del conector. La clasificación real la decide siempre una persona."""

    READ = "read"
    WRITE = "write"
    MODIFY = "modify"
    DELETE = "delete"
    EXECUTE = "execute"
    FINANCIAL = "financial"
    SENSITIVE = "sensitive"
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True)
class DestinationRule:
    """Destino de red concreto que el conector declara necesitar. Sin comodines."""

    scheme: str
    host: str
    port: int | None = None
    reason: str = ""

    def __post_init__(self) -> None:
        if self.scheme not in _SCHEMES:
            raise ConnectorConfigError(
                f"Esquema de destino no admitido: {self.scheme!r}. Usa https, http o tcp."
            )
        if not isinstance(self.host, str) or not self.host or "*" in self.host:
            raise ConnectorConfigError("El host de destino debe ser concreto y sin comodines.")
        if not _HOST.fullmatch(self.host):
            raise ConnectorConfigError(f"Host de destino no válido: {self.host!r}.")
        if self.port is not None:
            if isinstance(self.port, bool) or not isinstance(self.port, int):
                raise ConnectorConfigError("El puerto de destino debe ser un entero.")
            if not 1 <= self.port <= 65535:
                raise ConnectorConfigError("El puerto de destino debe estar entre 1 y 65535.")
        elif self.scheme == "tcp":
            raise ConnectorConfigError("Un destino «tcp» debe declarar un puerto explícito.")
        _check_text(self.reason, "reason", allow_empty=True)

    @property
    def effective_port(self) -> int:
        if self.port is not None:
            return self.port
        return 443 if self.scheme == "https" else 80

    @property
    def normalized_host(self) -> str:
        return self.host.strip("[]").lower().rstrip(".")

    def matches(self, scheme: str, host: str, port: int) -> bool:
        clean_host = host.strip("[]").lower().rstrip(".")
        return (
            self.scheme == scheme
            and self.normalized_host == clean_host
            and self.effective_port == port
        )


@dataclass(frozen=True)
class SecretRequirement:
    """Secreto nombrado que el conector espera recibir de KronMCP (nunca por variables globales)."""

    name: str
    description: str
    required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _SECRET_NAME.fullmatch(self.name):
            raise ConnectorConfigError(f"Nombre de secreto no válido: {self.name!r}.")
        _check_text(self.description, "description")
        if not isinstance(self.required, bool):
            raise ConnectorConfigError("«required» en un secreto debe ser booleano.")


@dataclass(frozen=True)
class PermissionDeclaration:
    """Permiso o alcance externo que el conector solicita en el servicio destino."""

    name: str
    description: str
    required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _PERM_NAME.fullmatch(self.name):
            raise ConnectorConfigError(f"Nombre de permiso no válido: {self.name!r}.")
        _check_text(self.description, "description")
        if not isinstance(self.required, bool):
            raise ConnectorConfigError("«required» en un permiso debe ser booleano.")


@dataclass(frozen=True)
class ConnectorManifest:
    """Declaración obligatoria de identidad, destinos, permisos y secretos de un conector."""

    id: str
    name: str
    version: str
    description: str
    destinations: tuple[DestinationRule, ...] = ()
    permissions: tuple[PermissionDeclaration, ...] = ()
    secrets: tuple[SecretRequirement, ...] = ()
    read_only: bool = False
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if self.contract_version != CONTRACT_VERSION:
            raise ConnectorConfigError(
                f"Versión de contrato incompatible: {self.contract_version!r} "
                f"(se esperaba {CONTRACT_VERSION!r})."
            )
        if not isinstance(self.id, str) or not _SLUG.fullmatch(self.id) or len(self.id) > 30:
            raise ConnectorConfigError(
                "El identificador del conector debe usar minúsculas, números y guiones (<=30)."
            )
        _check_text(self.name, "name")
        _check_text(self.version, "version")
        _check_text(self.description, "description")
        if not isinstance(self.read_only, bool):
            raise ConnectorConfigError("«read_only» debe ser booleano.")
        secret_names = [s.name for s in self.secrets]
        if len(set(secret_names)) != len(secret_names):
            raise ConnectorConfigError("El manifiesto declara nombres de secreto repetidos.")
        perm_names = [p.name for p in self.permissions]
        if len(set(perm_names)) != len(perm_names):
            raise ConnectorConfigError("El manifiesto declara nombres de permiso repetidos.")

    def allows_destination(self, scheme: str, host: str, port: int) -> bool:
        return any(rule.matches(scheme, host, port) for rule in self.destinations)

    def allows_url(self, url: str) -> tuple[str, str, int]:
        """Comprueba que ``url`` sea HTTP(S) sin credenciales y coincida con ``destinations``."""
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ConnectorDestinationDenied("La URL debe ser http:// o https:// con host válido.")
        if parsed.username or parsed.password:
            raise ConnectorDestinationDenied("La URL no puede contener usuario ni contraseña.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not self.allows_destination(parsed.scheme, parsed.hostname, port):
            raise ConnectorDestinationDenied(
                f"El conector «{self.id}» intentó salir a un destino no declarado: "
                f"{parsed.scheme}://{parsed.hostname}:{port}."
            )
        return parsed.scheme, parsed.hostname, port

    def secret_names(self) -> frozenset[str]:
        return frozenset(s.name for s in self.secrets)

    def required_secrets(self) -> frozenset[str]:
        return frozenset(s.name for s in self.secrets if s.required)


@dataclass(frozen=True)
class ToolSpec:
    """Definición de herramienta ofrecida por un conector."""

    name: str
    description: str
    input_schema: Mapping[str, Any]
    title: str | None = None
    output_schema: Mapping[str, Any] | None = None
    suggested_effects: tuple[EffectHint, ...] = ()
    repeatable: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _TOOL_NAME.fullmatch(self.name):
            raise ConnectorConfigError(f"Nombre de herramienta no válido: {self.name!r}.")
        _check_text(self.description, "description")
        if self.title is not None:
            _check_text(self.title, "title")
        if not isinstance(self.input_schema, Mapping):
            raise ConnectorConfigError("«input_schema» debe ser un objeto JSON Schema.")
        if self.input_schema.get("type") != "object":
            raise ConnectorConfigError("«input_schema» debe tener type = 'object'.")
        if self.input_schema.get("additionalProperties") is not False:
            raise ConnectorConfigError("«input_schema» debe fijar additionalProperties = false.")
        _scan_strings(self.input_schema)
        if self.output_schema is not None:
            if not isinstance(self.output_schema, Mapping):
                raise ConnectorConfigError("«output_schema» debe ser un objeto JSON Schema.")
            _scan_strings(self.output_schema)
        for hint in self.suggested_effects:
            if not isinstance(hint, EffectHint):
                raise ConnectorConfigError("Cada efecto sugerido debe ser un EffectHint.")
        if self.repeatable and EffectHint.IRREVERSIBLE in self.suggested_effects:
            raise ConnectorConfigError("Una herramienta irreversible no puede ser repetible.")


@dataclass(frozen=True)
class ToolOutput:
    """Resultado devuelto por un conector tras invocar una herramienta."""

    content: tuple[Mapping[str, Any], ...]
    structured: Any = None
    is_error: bool = False

    def __post_init__(self) -> None:
        if not self.content:
            raise ConnectorConfigError("ToolOutput debe incluir al menos un bloque de contenido.")
        for block in self.content:
            if not isinstance(block, Mapping) or not isinstance(block.get("type"), str):
                raise ConnectorConfigError("Cada bloque de ToolOutput debe tener clave «type».")

    @classmethod
    def text(cls, text: str, *, is_error: bool = False) -> ToolOutput:
        return cls(content=({"type": "text", "text": text},), structured=None, is_error=is_error)

    @classmethod
    def json(cls, data: Any, *, is_error: bool = False) -> ToolOutput:
        return cls(
            content=({"type": "text", "text": json.dumps(data, ensure_ascii=False)},),
            structured=data,
            is_error=is_error,
        )

    @classmethod
    def error(cls, message: str) -> ToolOutput:
        return cls.text(message, is_error=True)


@dataclass(frozen=True)
class HttpResponse:
    """Respuesta HTTP entregada al conector por el entorno hospedador."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding)

    def json(self) -> Any:
        return json.loads(self.text())


@runtime_checkable
class ConnectorContext(Protocol):
    """Única interfaz con el exterior disponible para un conector durante discover e invoke."""

    @property
    def caller_identity(self) -> str | None: ...

    def secret(self, name: str) -> str | None: ...

    async def check_destination(self, scheme: str, host: str, port: int) -> str: ...

    async def http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        seconds: float = 30.0,
    ) -> HttpResponse: ...


@runtime_checkable
class Connector(Protocol):
    """Contrato que debe cumplir todo conector externo o integrado de KronMCP."""

    def manifest(self) -> ConnectorManifest: ...

    async def discover(self, ctx: ConnectorContext) -> tuple[ToolSpec, ...]: ...

    async def invoke(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        ctx: ConnectorContext,
    ) -> ToolOutput: ...

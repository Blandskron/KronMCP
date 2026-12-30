"""Configuración desde el entorno. Un nombre mal escrito es un error, no un valor por defecto.

Los mensajes nombran la variable, nunca su valor: alguien pudo pegar ahí un secreto.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from core.secret import Secret

PREFIX = "KRONMCP_"
DATA_DIR = "KRONMCP_DATA_DIR"
MASTER_KEY_FILE = "KRONMCP_MASTER_KEY_FILE"
DATABASE_URL = "KRONMCP_DATABASE_URL"
PUBLIC_URL = "KRONMCP_PUBLIC_URL"
ROLE = "KRONMCP_ROLE"
LISTEN_HOST = "KRONMCP_HOST"
LISTEN_PORT = "KRONMCP_PORT"
PRIVATE_SERVERS = "KRONMCP_PRIVATE_SERVERS"
ALLOWED_ORIGINS = "KRONMCP_ALLOWED_ORIGINS"
CALLS_PER_MINUTE = "KRONMCP_CALLS_PER_MINUTE"
CALLS_AT_ONCE = "KRONMCP_CALLS_AT_ONCE"
METRICS = "KRONMCP_METRICS"
OTEL_ENDPOINT = "KRONMCP_OTEL_ENDPOINT"
OAUTH_ISSUER = "KRONMCP_OAUTH_ISSUER"
OAUTH_AUDIENCE = "KRONMCP_OAUTH_AUDIENCE"
OAUTH_CLIENT_ID = "KRONMCP_OAUTH_CLIENT_ID"
OAUTH_CLIENT_SECRET = "KRONMCP_OAUTH_CLIENT_SECRET"  # noqa: S105
OAUTH_SCOPES = "KRONMCP_OAUTH_SCOPES"
REGISTRY_URL = "KRONMCP_REGISTRY_URL"
KRONRAG_URL = "KRONMCP_KRONRAG_URL"
KRONRAG_API_KEY = "KRONMCP_KRONRAG_API_KEY"
KRONRAG_KNOWLEDGE_BASES = "KRONMCP_KRONRAG_KNOWLEDGE_BASES"
KNOWN = {
    DATA_DIR,
    MASTER_KEY_FILE,
    DATABASE_URL,
    PUBLIC_URL,
    ROLE,
    LISTEN_HOST,
    LISTEN_PORT,
    PRIVATE_SERVERS,
    ALLOWED_ORIGINS,
    CALLS_PER_MINUTE,
    CALLS_AT_ONCE,
    METRICS,
    OTEL_ENDPOINT,
    OAUTH_ISSUER,
    OAUTH_AUDIENCE,
    OAUTH_CLIENT_ID,
    OAUTH_CLIENT_SECRET,
    OAUTH_SCOPES,
    REGISTRY_URL,
    KRONRAG_URL,
    KRONRAG_API_KEY,
    KRONRAG_KNOWLEDGE_BASES,
}
HOST = re.compile(r"[0-9a-z_-][0-9a-z._-]*|[0-9a-f:.]*:[0-9a-f:.]*")
POSTGRES_OPTIONS = {"sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout"}


class ConfigurationError(Exception):
    """Algo que debe corregir quien instala. Impide arrancar."""


class Role(StrEnum):
    """Qué atiende este proceso (ADR-05). «worker» y «runner» se añadirán cuando existan."""

    ALL = "all"
    CONSOLE = "console"
    GATEWAY = "gateway"

    @property
    def has_console(self) -> bool:
        return self is not Role.GATEWAY

    @property
    def has_gateway(self) -> bool:
        return self is not Role.CONSOLE


@dataclass(frozen=True)
class PostgreSQL:
    host: str
    port: int
    name: str
    user: str
    password: Secret[str]
    options: Mapping[str, str]


@dataclass(frozen=True)
class OAuthSettings:
    """Configuración opcional de OAuth 2.1 / OIDC / KronIAM para clientes MCP (T2-06)."""

    issuer: str
    audience: str
    client_id: str | None = None
    client_secret: Secret[str] | None = None
    scopes: tuple[str, ...] = ("openid", "roles")


@dataclass(frozen=True)
class KronRagSettings:
    """Integración opcional de KronRAG (T4-07). Nace apagada si no se configura."""

    url: str
    api_key: Secret[str]
    knowledge_base_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    master_key_file: Path
    # Montada desde fuera, como secreto: KronMCP la lee, pero ni la crea ni la rota.
    master_key_is_external: bool
    # Sin ella, SQLite en la carpeta de datos (ADR-06).
    postgresql: PostgreSQL | None
    # Con la que se abre la consola, sin barra final. Sin ella, solo desde el propio equipo.
    public_url: str | None
    role: Role
    # Dónde escucha. Fuera del propio equipo, solo si se pide.
    host: str
    port: int
    # Destinos de la red propia a los que se puede conectar, como ``servidor:puerto``.
    private_servers: frozenset[str]
    # Lo que puede pedir cada clave. No se pueden quitar: MCP exige limitar las llamadas.
    calls_per_minute: int
    calls_at_once: int
    # Lo opcional nace apagado: /metrics, OTLP, orígenes y OAuth solo si se activan.
    metrics_enabled: bool = False
    otel_endpoint: str | None = None
    allowed_origins: frozenset[str] = frozenset()
    oauth: OAuthSettings | None = None
    registry_url: str | None = None
    kronrag: KronRagSettings | None = None

    @property
    def local_host(self) -> str:
        """A dónde llamar desde aquí mismo. «0.0.0.0» es dónde escucha, no a dónde se va."""
        host = ip_address(self.host)
        if host.is_unspecified:
            return "127.0.0.1" if host.version == 4 else "::1"
        return self.host


def _is_port(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9]{1,5}", value)) and 0 < int(value) < 65536


def private_server(value: str) -> str:
    """Un solo destino. Sin comodines: cada uno se autoriza a propósito."""
    name, _, port = value.strip().lower().rpartition(":")
    if not re.fullmatch(r"[0-9a-z_-][0-9a-z._-]*", name) or not _is_port(port):
        raise ValueError("debe tener la forma servidor:puerto")
    return f"{name}:{int(port)}"


def private_servers(value: str | None) -> frozenset[str]:
    if value is None:
        return frozenset()
    try:
        return frozenset(map(private_server, value.split(",")))
    except ValueError:
        raise ConfigurationError(
            f"{PRIVATE_SERVERS}: debe ser una lista como servidor:puerto,servidor:puerto"
        ) from None


def allowed_origin(value: str) -> str:
    """Un solo origen HTTP (``https://app.example`` o ``http://localhost:3000``). Sin comodines."""
    raw = value.strip()
    if not raw or len(raw) > 500 or "*" in raw or "@" in raw or "?" in raw or "#" in raw:
        raise ValueError("debe tener la forma https://servidor o https://servidor:puerto")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("debe tener la forma https://servidor o https://servidor:puerto") from None
    if parts.scheme not in {"http", "https"} or not host or not HOST.fullmatch(host.lower()):
        raise ValueError("debe tener la forma https://servidor o https://servidor:puerto")
    if parts.path not in {""} or (port is not None and not 0 < port < 65536):
        raise ValueError("debe tener la forma https://servidor o https://servidor:puerto")
    lowered = host.lower()
    host_text = f"[{lowered}]" if ":" in lowered else lowered
    return f"{parts.scheme.lower()}://{host_text}{f':{port}' if port else ''}"


def allowed_origins(value: str | None) -> frozenset[str]:
    if value is None:
        return frozenset()
    try:
        return frozenset(map(allowed_origin, value.split(",")))
    except ValueError:
        raise ConfigurationError(
            f"{ALLOWED_ORIGINS}: debe ser una lista de orígenes como https://app.example"
        ) from None


def _path(name: str, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ConfigurationError(f"{name}: debe ser una ruta absoluta")
    return path


def _postgresql(value: str | None) -> PostgreSQL | None:
    if value is None:
        return None
    wrong = ConfigurationError(
        f"{DATABASE_URL}: debe tener la forma postgresql://usuario:clave@servidor:puerto/base"
    )
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
        options = dict(parse_qsl(parts.query, strict_parsing=bool(parts.query)))
    except ValueError:
        raise wrong from None
    name = unquote(parts.path.removeprefix("/"))
    if parts.scheme not in {"postgresql", "postgres"} or not host or not name or parts.fragment:
        raise wrong
    if not options.keys() <= POSTGRES_OPTIONS:
        allowed = ", ".join(sorted(POSTGRES_OPTIONS))
        raise ConfigurationError(f"{DATABASE_URL}: solo admite las opciones {allowed}")
    password = Secret(unquote(parts.password or ""))
    return PostgreSQL(host, port or 5432, name, unquote(parts.username or ""), password, options)


def _public_url(value: str | None) -> str | None:
    if value is None:
        return None
    wrong = ConfigurationError(f"{PUBLIC_URL}: debe tener la forma https://servidor:puerto")
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise wrong from None
    # Un comodín o un espacio acabaría en la lista de servidores admitidos.
    if parts.scheme not in {"https", "http"} or not host or not HOST.fullmatch(host):
        raise wrong
    if parts.path not in {"", "/"} or parts.query or parts.fragment or "@" in parts.netloc:
        raise wrong
    name = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{name}{f':{port}' if port else ''}"


def _role(value: str) -> Role:
    try:
        return Role(value)
    except ValueError:
        raise ConfigurationError(f"{ROLE}: debe ser {', '.join(Role)}") from None


def _host(value: str) -> str:
    try:
        return str(ip_address(value))
    except ValueError:
        raise ConfigurationError(f"{LISTEN_HOST}: debe ser una dirección IP") from None


def _port(value: str) -> int:
    if not _is_port(value):
        raise ConfigurationError(f"{LISTEN_PORT}: debe ser un número entre 1 y 65535")
    return int(value)


def _amount(name: str, value: str, most: int) -> int:
    if not re.fullmatch(r"[0-9]{1,6}", value) or not 0 < int(value) <= most:
        raise ConfigurationError(f"{name}: debe ser un número entre 1 y {most}")
    return int(value)


def _flag(name: str, value: str) -> bool:
    normal = value.strip().lower()
    if normal in {"1", "true"}:
        return True
    if normal in {"0", "false"}:
        return False
    raise ConfigurationError(f"{name}: debe ser true o false")


def _otel_endpoint(value: str | None) -> str | None:
    if value is None:
        return None
    wrong = ConfigurationError(
        f"{OTEL_ENDPOINT}: debe ser una dirección http o https sin credenciales ni parámetros"
    )
    if len(value) > 2000 or "?" in value or "#" in value or "@" in value:
        raise wrong
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise wrong from None
    if parts.scheme not in {"http", "https"} or not host or not HOST.fullmatch(host):
        raise wrong
    if port is not None and not 0 < port < 65536:
        raise wrong
    return value


def _oauth_issuer(value: str) -> str:
    wrong = ConfigurationError(
        f"{OAUTH_ISSUER}: debe ser una URL http o https sin credenciales, parámetros ni fragmento"
    )
    raw = value.strip().rstrip("/")
    if not raw or len(raw) > 500 or "?" in raw or "#" in raw or "@" in raw:
        raise wrong
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise wrong from None
    if parts.scheme not in {"http", "https"} or not host or not HOST.fullmatch(host.lower()):
        raise wrong
    if port is not None and not 0 < port < 65536:
        raise wrong
    return raw


def _oauth_audience(value: str) -> str:
    raw = value.strip()
    if not raw or len(raw) > 500 or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ConfigurationError(
            f"{OAUTH_AUDIENCE}: debe ser un identificador de audiencia válido sin espacios"
        )
    return raw


def _oauth_scopes(value: str | None) -> tuple[str, ...]:
    if value is None:
        return ("openid", "roles")
    scopes: list[str] = []
    for raw in value.split(","):
        item = raw.strip()
        if not item:
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}", item):
            raise ConfigurationError(f"{OAUTH_SCOPES}: alcance no válido")
        if item not in scopes:
            scopes.append(item)
    return tuple(scopes)


def _oauth(environment: Mapping[str, str]) -> OAuthSettings | None:
    raw_issuer = environment.get(OAUTH_ISSUER)
    raw_audience = environment.get(OAUTH_AUDIENCE)
    raw_client_id = environment.get(OAUTH_CLIENT_ID)
    raw_client_secret = environment.get(OAUTH_CLIENT_SECRET)
    raw_scopes = environment.get(OAUTH_SCOPES)
    any_set = any(
        val is not None
        for val in (raw_issuer, raw_audience, raw_client_id, raw_client_secret, raw_scopes)
    )
    if not any_set:
        return None
    if not raw_issuer:
        raise ConfigurationError(f"{OAUTH_ISSUER}: obligatorio cuando se configura OAuth")
    if not raw_audience:
        raise ConfigurationError(f"{OAUTH_AUDIENCE}: obligatorio cuando se activa {OAUTH_ISSUER}")
    if (raw_client_id is None) != (raw_client_secret is None):
        raise ConfigurationError(
            f"{OAUTH_CLIENT_ID} y {OAUTH_CLIENT_SECRET}: deben declararse juntos"
        )
    client_id: str | None = None
    client_secret: Secret[str] | None = None
    if raw_client_id is not None and raw_client_secret is not None:
        client_id = raw_client_id.strip()
        if not client_id or len(client_id) > 200 or any(ch.isspace() for ch in client_id):
            raise ConfigurationError(f"{OAUTH_CLIENT_ID}: identificador no válido")
        if not raw_client_secret or len(raw_client_secret) > 2000:
            raise ConfigurationError(f"{OAUTH_CLIENT_SECRET}: secreto vacío o demasiado largo")
        client_secret = Secret(raw_client_secret)
    return OAuthSettings(
        issuer=_oauth_issuer(raw_issuer),
        audience=_oauth_audience(raw_audience),
        client_id=client_id,
        client_secret=client_secret,
        scopes=_oauth_scopes(raw_scopes),
    )


def _registry_url(value: str | None) -> str | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        raise ConfigurationError(f"{REGISTRY_URL}: no puede estar vacía si se define")
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ConfigurationError(f"{REGISTRY_URL}: debe ser una dirección http:// o https://")
    if parts.username or parts.password or parts.fragment:
        raise ConfigurationError(f"{REGISTRY_URL}: no admite credenciales ni fragmentos")
    return raw.rstrip("/")


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _kronrag(environment: Mapping[str, str]) -> KronRagSettings | None:
    raw_url = environment.get(KRONRAG_URL)
    raw_key = environment.get(KRONRAG_API_KEY)
    raw_kbs = environment.get(KRONRAG_KNOWLEDGE_BASES)
    if raw_url is None and raw_key is None and raw_kbs is None:
        return None
    if not raw_url or not raw_url.strip():
        raise ConfigurationError(f"{KRONRAG_URL}: obligatorio cuando se configura KronRAG")
    parts = urlsplit(raw_url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ConfigurationError(f"{KRONRAG_URL}: debe ser una dirección http:// o https://")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigurationError(f"{KRONRAG_URL}: no admite credenciales, consulta ni fragmentos")
    if not raw_key or not raw_key.strip():
        raise ConfigurationError(f"{KRONRAG_API_KEY}: obligatorio cuando se activa {KRONRAG_URL}")
    if len(raw_key) > 4000 or any(ord(ch) < 32 for ch in raw_key):
        raise ConfigurationError(f"{KRONRAG_API_KEY}: formato de clave no válido")
    kbs: list[str] = []
    if raw_kbs is not None:
        for item in raw_kbs.split(","):
            cleaned = item.strip()
            if not cleaned:
                continue
            if not _UUID_RE.fullmatch(cleaned):
                raise ConfigurationError(
                    f"{KRONRAG_KNOWLEDGE_BASES}: cada base debe ser un UUID válido"
                )
            if cleaned not in kbs:
                kbs.append(cleaned)
    return KronRagSettings(
        url=raw_url.strip().rstrip("/"),
        api_key=Secret(raw_key.strip()),
        knowledge_base_ids=tuple(kbs),
    )


def load(environment: Mapping[str, str]) -> Settings:
    unknown = sorted(name for name in environment if name.startswith(PREFIX) and name not in KNOWN)
    if unknown:
        raise ConfigurationError(f"variables desconocidas: {', '.join(unknown)}")
    if not environment.get(DATA_DIR):
        raise ConfigurationError(f"{DATA_DIR}: falta la carpeta de datos")
    data_dir = _path(DATA_DIR, environment[DATA_DIR])
    if not data_dir.is_dir():
        raise ConfigurationError(f"{DATA_DIR}: la carpeta no existe")
    # Definida y vacía es un despliegue roto, no «usa la de siempre».
    external = environment.get(MASTER_KEY_FILE)
    key = data_dir / "master.key" if external is None else _path(MASTER_KEY_FILE, external)
    return Settings(
        data_dir=data_dir,
        master_key_file=key,
        master_key_is_external=external is not None,
        postgresql=_postgresql(environment.get(DATABASE_URL)),
        public_url=_public_url(environment.get(PUBLIC_URL)),
        role=_role(environment.get(ROLE, Role.ALL)),
        host=_host(environment.get(LISTEN_HOST, "127.0.0.1")),
        port=_port(environment.get(LISTEN_PORT, "8090")),
        private_servers=private_servers(environment.get(PRIVATE_SERVERS)),
        calls_per_minute=_amount(
            CALLS_PER_MINUTE, environment.get(CALLS_PER_MINUTE, "600"), 100_000
        ),
        calls_at_once=_amount(CALLS_AT_ONCE, environment.get(CALLS_AT_ONCE, "20"), 1000),
        metrics_enabled=_flag(METRICS, environment.get(METRICS, "false")),
        otel_endpoint=_otel_endpoint(environment.get(OTEL_ENDPOINT)),
        allowed_origins=allowed_origins(environment.get(ALLOWED_ORIGINS)),
        oauth=_oauth(environment),
        registry_url=_registry_url(environment.get(REGISTRY_URL)),
        kronrag=_kronrag(environment),
    )

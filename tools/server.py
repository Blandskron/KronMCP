"""Un servidor ajeno, MCP o una API: cómo se llega a él y qué contestó al preguntarle."""

import re
from dataclasses import dataclass

from core.errors import InvalidCredential, UnsafeDefinition
from core.secret import Secret
from tools.capabilities import PromptDefinition, ResourceDefinition, TemplateDefinition
from tools.model import Definition

_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
# Las pone el protocolo o el transporte. Una credencial no puede suplantarlas.
_RESERVED = re.compile(r"(?i)host|content-.*|accept.*|connection|transfer-encoding|mcp-.*")
DOCUMENT_FORMATS = frozenset({"openapi", "rest", "graphql"})


@dataclass(frozen=True)
class Credential:
    header: str
    value: Secret[str]

    def __post_init__(self) -> None:
        if not _HEADER.fullmatch(self.header) or _RESERVED.fullmatch(self.header):
            raise InvalidCredential("Esa cabecera no se admite para una credencial.")
        value = self.value.reveal()
        if not value or not value.isascii() or not value.isprintable():
            raise InvalidCredential("La credencial está vacía o tiene caracteres no admitidos.")

    @classmethod
    def bearer(cls, token: Secret[str]) -> Credential:
        return cls("Authorization", Secret(f"Bearer {token.reveal()}"))


@dataclass(frozen=True)
class Document:
    """Descripción de una API: OpenAPI (archivo o URL), REST escrito a mano o GraphQL fijado."""

    url: str = ""
    text: str = ""
    format: str = "openapi"

    def __post_init__(self) -> None:
        if self.format not in DOCUMENT_FORMATS:
            raise UnsafeDefinition("Formato de definición de API no admitido.")
        if self.format != "openapi" and self.url:
            raise UnsafeDefinition(
                "Las definiciones REST manuales y GraphQL se leen de un archivo local, no de URL."
            )


@dataclass(frozen=True)
class Server:
    slug: str
    url: str
    credential: Credential | None = None
    # La versión que se acordó al descubrirlo. Sin ella se pregunta en cada conexión.
    protocol: str | None = None
    # Solo en una API, y solo para preguntarle qué ofrece.
    openapi: Document | None = None


@dataclass(frozen=True)
class Rejected:
    """``name`` es texto ajeno sin comprobar: se enseña, pero no se guarda."""

    name: str
    reason: str


@dataclass(frozen=True)
class Discovery:
    protocol: str
    name: str | None
    version: str | None
    tools: tuple[Definition, ...]
    rejected: tuple[Rejected, ...]
    resources: tuple[ResourceDefinition, ...] = ()
    resource_templates: tuple[TemplateDefinition, ...] = ()
    prompts: tuple[PromptDefinition, ...] = ()

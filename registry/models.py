import uuid
from enum import StrEnum
from typing import Any

from django.db import models

from access.models import ApiKey
from core.cipher import Purpose
from tenancy.models import NAME_LENGTH, OrganizationOwned, Project
from tools.capabilities import CapabilityDefinition, CapabilityKind, load_capability
from tools.catalog import CatalogProvenance, CatalogStatus
from tools.model import Definition, fingerprint
from vault.fields import SealedField

SLUG_LENGTH = 30
PUBLIC_LENGTH = 64
URL_LENGTH = 2000


class McpServer(OrganizationOwned):
    """Un servidor ajeno. Su dirección no cambia: otra dirección es otro servidor."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Prefijo de sus herramientas.
    slug = models.CharField(max_length=SLUG_LENGTH)
    url = models.CharField(max_length=URL_LENGTH)
    # Vacía si no pide ninguna. La cierra y la abre ``registry.services``.
    credential = SealedField(purpose=Purpose.SERVER_CREDENTIAL, blank=True)
    # La versión de MCP que se acordó la última vez.
    protocol = models.CharField(max_length=20, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    checked_at = models.DateTimeField(null=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "slug"), name="server_unique_slug"),
        )

    def __str__(self) -> str:
        return self.slug


class State(StrEnum):
    NEW = "new"
    ACCEPTED = "accepted"
    CHANGED = "changed"
    MISSING = "missing"


class ServerTool(OrganizationOwned):
    """Lo que el servidor ofrece hoy, junto a lo que una persona aceptó. Nunca se mezclan."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    server = models.ForeignKey(McpServer, on_delete=models.PROTECT, related_name="tools")
    name = models.CharField(max_length=128)
    # ``Definition.text``. Vacía si ya no la ofrece o ya no es admisible.
    offered = models.TextField(blank=True)
    accepted = models.ForeignKey("Revision", null=True, on_delete=models.PROTECT, related_name="+")
    # Con el que la ven los clientes. Nulo si no está publicada.
    public_name = models.CharField(max_length=PUBLIC_LENGTH, null=True)  # noqa: DJ001

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("server", "name"), name="tool_unique_name"),
            models.UniqueConstraint(
                fields=("organization", "public_name"), name="tool_unique_public_name"
            ),
        )

    def __str__(self) -> str:
        return self.name

    @property
    def state(self) -> State:
        if not self.offered:
            return State.MISSING
        if self.accepted is None:
            return State.NEW
        return State.ACCEPTED if self.accepted.definition == self.offered else State.CHANGED

    @property
    def fingerprint(self) -> str:
        """De lo que ofrece hoy. Quien acepta la devuelve, para aceptar lo que leyó."""
        return fingerprint(self.offered)


class Revision(OrganizationOwned):
    """Una definición tal como se aceptó, con su clasificación. Cambiar algo es otra fila."""

    # UUIDv7: ordena por fecha.
    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="revisions")
    definition = models.TextField()
    # Valores de ``Effect``, ordenados.
    effects = models.JSONField()
    # Solo se reintenta si una persona declara explícitamente que es repetible (ADR-11).
    repeatable = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return str(self.id)

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise RuntimeError("una revisión no se cambia: se crea otra")
        super().save(*args, **kwargs)

    @property
    def content(self) -> Definition:
        return Definition.load(self.definition)


class Grant(OrganizationOwned):
    """Una clave puede usar una herramienta. Sin esta fila, para ella no existe."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="grants")
    key = models.ForeignKey(ApiKey, on_delete=models.PROTECT, related_name="grants")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (models.UniqueConstraint(fields=("tool", "key"), name="grant_unique"),)

    def __str__(self) -> str:
        return str(self.id)


class Gateway(OrganizationOwned):
    """Un extremo MCP propio de una organización, un proyecto o una aplicación."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Si se indica, solo las claves de ese proyecto pueden entrar en este gateway.
    project = models.ForeignKey(
        Project, on_delete=models.PROTECT, null=True, related_name="gateways"
    )
    slug = models.CharField(max_length=SLUG_LENGTH)
    name = models.CharField(max_length=NAME_LENGTH, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "slug"), name="gateway_unique_slug"),
        )

    def __str__(self) -> str:
        return self.slug


class GatewayTool(OrganizationOwned):
    """Una herramienta aceptada publicada en un gateway concreto, con su propio alias."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    gateway = models.ForeignKey(Gateway, on_delete=models.PROTECT, related_name="tools")
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="gateway_tools")
    public_name = models.CharField(max_length=PUBLIC_LENGTH)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("gateway", "tool"), name="gateway_tool_unique"),
            models.UniqueConstraint(
                fields=("gateway", "public_name"), name="gateway_tool_unique_public_name"
            ),
        )

    def __str__(self) -> str:
        return self.public_name


class GatewayGrant(OrganizationOwned):
    """Una clave puede usar una herramienta en un gateway concreto. Sin ella, allí no existe."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    gateway_tool = models.ForeignKey(GatewayTool, on_delete=models.PROTECT, related_name="grants")
    key = models.ForeignKey(ApiKey, on_delete=models.PROTECT, related_name="gateway_grants")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("gateway_tool", "key"), name="gateway_grant_unique"),
        )

    def __str__(self) -> str:
        return str(self.id)


class PlaygroundMode(StrEnum):
    SIMULATE = "simulate"
    REAL = "real"


class PlaygroundRun(OrganizationOwned):
    """Historial sin secretos de simulaciones y pruebas reales en el Playground (T2-08).

    Nunca guarda argumentos, resultados, credenciales ni mensajes de error ajenos (A-11).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="playground_runs")
    actor_type = models.CharField(max_length=20)
    actor_id = models.UUIDField(null=True)
    mode = models.CharField(max_length=16)
    execution_id = models.CharField(max_length=64)
    tool_name = models.CharField(max_length=PUBLIC_LENGTH)
    outcome = models.CharField(max_length=64)
    argument_count = models.PositiveIntegerField(default=0)
    milliseconds = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.CheckConstraint(
                condition=models.Q(mode__in=sorted(item.value for item in PlaygroundMode)),
                name="playground_run_valid_mode",
            ),
        )

    def __str__(self) -> str:
        return f"{self.mode}:{self.tool_name}:{self.outcome}"


class OAuthMatchType(StrEnum):
    SUB = "sub"
    ROLE = "role"
    SCOPE = "scope"


class OAuthGrant(OrganizationOwned):
    """Concesión explícita de una herramienta publicada a un principal OAuth verificado (T2-06).

    Una concesión por rol exige ``external_org`` para cumplir el contrato de KronIAM: un rol vale
    únicamente dentro de la organización que lo acompaña.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tool = models.ForeignKey(ServerTool, on_delete=models.PROTECT, related_name="oauth_grants")
    gateway = models.ForeignKey(
        Gateway, on_delete=models.PROTECT, null=True, related_name="oauth_grants"
    )
    # «» para /mcp o str(gateway.id) para un gateway dedicado; garantiza unicidad en SQLite y PG.
    gateway_key = models.CharField(max_length=36, default="")
    issuer = models.CharField(max_length=500)
    external_org = models.CharField(max_length=128, blank=True)
    match_type = models.CharField(max_length=16)
    match_value = models.CharField(max_length=200)
    subject_type = models.CharField(max_length=20, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.CheckConstraint(
                condition=models.Q(match_type__in=sorted(item.value for item in OAuthMatchType)),
                name="oauth_grant_valid_match_type",
            ),
            models.CheckConstraint(
                condition=models.Q(subject_type__in=("", "agent", "person", "service")),
                name="oauth_grant_valid_subject_type",
            ),
            models.CheckConstraint(
                condition=~models.Q(match_type=OAuthMatchType.ROLE.value)
                | ~models.Q(external_org=""),
                name="oauth_grant_role_needs_external_org",
            ),
            models.UniqueConstraint(
                fields=(
                    "organization",
                    "tool",
                    "gateway_key",
                    "issuer",
                    "external_org",
                    "match_type",
                    "match_value",
                    "subject_type",
                ),
                name="oauth_grant_unique",
            ),
        )

    def __str__(self) -> str:
        return f"{self.match_type}:{self.match_value}"


class CredentialScope(StrEnum):
    SERVER = "server"
    PROJECT = "project"
    PERSON = "person"


class OAuthGrantKind(StrEnum):
    CLIENT_CREDENTIALS = "client_credentials"
    REFRESH_TOKEN = "refresh_token"  # noqa: S105


class UpstreamOAuthCredential(OrganizationOwned):
    """Credencial OAuth hacia un servidor remoto por servidor, proyecto o persona (T2-07).

    Todos los secretos (``client_secret``, ``access_token`` y ``refresh_token``) se guardan en
    ``SealedField`` (A-12). La credencial del cliente MCP nunca se reenvía (A-03).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    server = models.ForeignKey(
        McpServer, on_delete=models.PROTECT, related_name="oauth_credentials"
    )
    scope = models.CharField(max_length=16)
    project = models.ForeignKey(
        Project, on_delete=models.PROTECT, null=True, related_name="oauth_credentials"
    )
    principal_subject = models.CharField(max_length=200, blank=True)
    scope_key = models.CharField(max_length=240)
    grant_type = models.CharField(max_length=32)
    token_endpoint = models.CharField(max_length=URL_LENGTH)
    revocation_endpoint = models.CharField(max_length=URL_LENGTH, blank=True)
    client_id = models.CharField(max_length=200)
    client_secret = SealedField(purpose=Purpose.UPSTREAM_OAUTH, blank=True)
    access_token = SealedField(purpose=Purpose.UPSTREAM_OAUTH, blank=True)
    refresh_token = SealedField(purpose=Purpose.UPSTREAM_OAUTH, blank=True)
    oauth_scope = models.CharField(max_length=500, blank=True)
    resource = models.CharField(max_length=500, blank=True)
    expires_at = models.DateTimeField(null=True)
    revoked_at = models.DateTimeField(null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = (
            models.CheckConstraint(
                condition=models.Q(scope__in=sorted(item.value for item in CredentialScope)),
                name="upstream_oauth_valid_scope",
            ),
            models.CheckConstraint(
                condition=models.Q(grant_type__in=sorted(item.value for item in OAuthGrantKind)),
                name="upstream_oauth_valid_grant_type",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(
                        scope=CredentialScope.SERVER.value,
                        project__isnull=True,
                        principal_subject="",
                    )
                    | models.Q(
                        scope=CredentialScope.PROJECT.value,
                        project__isnull=False,
                        principal_subject="",
                    )
                    | (
                        models.Q(scope=CredentialScope.PERSON.value, project__isnull=True)
                        & ~models.Q(principal_subject="")
                    )
                ),
                name="upstream_oauth_scope_target_matches",
            ),
            models.UniqueConstraint(
                fields=("organization", "server", "scope_key"),
                name="upstream_oauth_unique_scope",
            ),
        )

    def __str__(self) -> str:
        return f"{self.server_id}:{self.scope_key}"


class ServerCapability(OrganizationOwned):
    """Recurso, plantilla o prompt ofrecido por un servidor, separado de lo aceptado (T2-03)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    server = models.ForeignKey(McpServer, on_delete=models.PROTECT, related_name="capabilities")
    kind = models.CharField(max_length=24)
    # Clave única en el servidor: URI (recurso), uri_template (plantilla) o name (prompt).
    key = models.CharField(max_length=URL_LENGTH)
    name = models.CharField(max_length=200)
    offered = models.TextField(blank=True)
    accepted = models.ForeignKey(
        "CapabilityRevision", null=True, on_delete=models.PROTECT, related_name="+"
    )
    # URI pública, plantilla pública o nombre público en /mcp. Nulo si no está publicada.
    public_id = models.CharField(max_length=500, null=True)  # noqa: DJ001

    class Meta:
        constraints = (
            models.CheckConstraint(
                condition=models.Q(kind__in=sorted(item.value for item in CapabilityKind)),
                name="capability_valid_kind",
            ),
            models.UniqueConstraint(
                fields=("server", "kind", "key"), name="capability_unique_server_key"
            ),
            models.UniqueConstraint(
                fields=("organization", "kind", "public_id"),
                name="capability_unique_public_id",
            ),
        )

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}"

    @property
    def state(self) -> State:
        if not self.offered:
            return State.MISSING
        if self.accepted is None:
            return State.NEW
        return State.ACCEPTED if self.accepted.definition == self.offered else State.CHANGED

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.offered)


class CapabilityRevision(OrganizationOwned):
    """Definición aceptada e inmutable de un recurso, plantilla o prompt, con su clasificación."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    capability = models.ForeignKey(
        ServerCapability, on_delete=models.PROTECT, related_name="revisions"
    )
    definition = models.TextField()
    effects = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return str(self.id)

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise RuntimeError("una revisión no se cambia: se crea otra")
        super().save(*args, **kwargs)

    @property
    def content(self) -> CapabilityDefinition:
        return load_capability(CapabilityKind(self.capability.kind), self.definition)


class CapabilityGrant(OrganizationOwned):
    """Una clave puede listar y usar un recurso, plantilla o prompt. Sin ella, no existe."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    capability = models.ForeignKey(
        ServerCapability, on_delete=models.PROTECT, related_name="grants"
    )
    key = models.ForeignKey(ApiKey, on_delete=models.PROTECT, related_name="capability_grants")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("capability", "key"), name="capability_grant_unique"),
        )

    def __str__(self) -> str:
        return str(self.id)


class CatalogEntry(OrganizationOwned):
    """Entrada del registro privado de servidores MCP por organización (T2-12, ADR-15).

    Lo importado del registro oficial entra siempre en estado ``disabled`` hasta revisión humana.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug = models.CharField(max_length=SLUG_LENGTH)
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    provenance = models.CharField(max_length=32, default=CatalogProvenance.MANUAL.value)
    source_url = models.CharField(max_length=URL_LENGTH, blank=True)
    upstream_name = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=24, default=CatalogStatus.DISABLED.value)
    deprecation_notice = models.TextField(blank=True)
    replacement_slug = models.CharField(max_length=SLUG_LENGTH, blank=True)
    current_version = models.ForeignKey(
        "CatalogVersion", null=True, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(
                fields=("organization", "slug"), name="catalog_entry_unique_slug"
            ),
            models.CheckConstraint(
                condition=models.Q(provenance__in=sorted(p.value for p in CatalogProvenance)),
                name="catalog_entry_valid_provenance",
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=sorted(s.value for s in CatalogStatus)),
                name="catalog_entry_valid_status",
            ),
        )

    def __str__(self) -> str:
        return self.slug


class CatalogVersion(OrganizationOwned):
    """Versión inmutable de una entrada del catálogo privado con su procedencia y huella."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    entry = models.ForeignKey(CatalogEntry, on_delete=models.PROTECT, related_name="versions")
    version = models.CharField(max_length=64)
    url = models.CharField(max_length=URL_LENGTH)
    digest = models.CharField(max_length=64)
    provenance_note = models.CharField(max_length=500, blank=True)
    changelog = models.TextField(blank=True)
    imported_from = models.CharField(max_length=URL_LENGTH, blank=True)
    status = models.CharField(max_length=24, default=CatalogStatus.DISABLED.value)
    deprecation_notice = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        constraints = (
            models.UniqueConstraint(
                fields=("entry", "version"), name="catalog_version_unique_per_entry"
            ),
            models.CheckConstraint(
                condition=models.Q(status__in=sorted(s.value for s in CatalogStatus)),
                name="catalog_version_valid_status",
            ),
        )

    def __str__(self) -> str:
        return f"{self.entry_id}@{self.version}"


class CatalogHistory(OrganizationOwned):
    """Historial de ciclo de vida de cada entrada del catálogo privado (sin secretos)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    entry = models.ForeignKey(CatalogEntry, on_delete=models.PROTECT, related_name="history")
    action = models.CharField(max_length=40)
    version = models.CharField(max_length=64, blank=True)
    status = models.CharField(max_length=24, blank=True)
    notice = models.TextField(blank=True)
    actor = models.CharField(max_length=160)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)

    def __str__(self) -> str:
        return f"{self.action}:{self.entry_id}"


class WebhookDirection(StrEnum):
    OUTGOING = "outgoing"
    INCOMING = "incoming"


class WebhookEndpoint(OrganizationOwned):
    """Webhook saliente (firmado y con reintento) o entrante (firma, fecha y antirepetición)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug = models.CharField(max_length=SLUG_LENGTH)
    direction = models.CharField(max_length=16)
    # Obligatoria en salientes; vacía en entrantes.
    url = models.CharField(max_length=URL_LENGTH, blank=True)
    # Secreto HMAC cifrado; se enseña una sola vez al crear o rotar.
    secret = SealedField(purpose=Purpose.WEBHOOK_SIGNING)
    events = models.JSONField(default=list)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(fields=("organization", "slug"), name="webhook_unique_slug"),
            models.CheckConstraint(
                condition=models.Q(direction__in=sorted(d.value for d in WebhookDirection)),
                name="webhook_valid_direction",
            ),
        )

    def __str__(self) -> str:
        return f"{self.slug} ({self.direction})"


class WebhookDelivery(OrganizationOwned):
    """Registro de entregas de webhooks salientes (sin cuerpo ni secretos)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    endpoint = models.ForeignKey(
        WebhookEndpoint, on_delete=models.PROTECT, related_name="deliveries"
    )
    delivery_id = models.CharField(max_length=128)
    event = models.CharField(max_length=100)
    attempts = models.PositiveSmallIntegerField()
    status_code = models.PositiveSmallIntegerField(null=True)
    delivered = models.BooleanField(default=False)
    error_code = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)

    def __str__(self) -> str:
        return f"{self.delivery_id}:{self.delivered}"


class WebhookReceipt(OrganizationOwned):
    """Entregas entrantes ya aceptadas para impedir repeticiones incluso tras reinicios."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid7, editable=False)
    endpoint = models.ForeignKey(WebhookEndpoint, on_delete=models.PROTECT, related_name="receipts")
    delivery_id = models.CharField(max_length=128)
    event = models.CharField(max_length=100)
    received_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = (
            models.UniqueConstraint(
                fields=("endpoint", "delivery_id"), name="webhook_unique_receipt"
            ),
        )

    def __str__(self) -> str:
        return f"{self.endpoint_id}:{self.delivery_id}"

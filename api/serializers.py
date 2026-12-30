"""Esquemas explícitos de entrada y salida de la API de administración v1.

Ningún serializador escribe modelos: solo valida el cuerpo JSON y formatea la salida sin exponer
secretos (salvo la clave de API una única vez al crearla).
"""

from typing import Any

from rest_framework import serializers

from access.api_keys import MAX_DAYS
from access.policy import Permission, Role, RuleEffect
from registry.models import PUBLIC_LENGTH, SLUG_LENGTH, URL_LENGTH
from tenancy.models import NAME_LENGTH
from tools.model import Effect


class ErrorSerializer(serializers.Serializer[Any]):
    code = serializers.CharField()
    detail = serializers.CharField()


# --- Organizaciones y proyectos


class OrganizationCreateSerializer(serializers.Serializer[Any]):
    name = serializers.CharField(max_length=NAME_LENGTH)


class OrganizationSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    name = serializers.CharField()
    created_at = serializers.DateTimeField()


class ProjectCreateSerializer(serializers.Serializer[Any]):
    name = serializers.CharField(max_length=NAME_LENGTH)


class ProjectSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    name = serializers.CharField()
    created_at = serializers.DateTimeField()


# --- Servidores y herramientas


class CredentialInputSerializer(serializers.Serializer[Any]):
    header = serializers.CharField(max_length=64, required=False, default="Authorization")
    value = serializers.CharField(write_only=True)
    bearer = serializers.BooleanField(required=False, default=False)


class ServerCreateSerializer(serializers.Serializer[Any]):
    slug = serializers.CharField(max_length=SLUG_LENGTH)
    url = serializers.CharField(max_length=URL_LENGTH)
    credential = CredentialInputSerializer(required=False, allow_null=True, default=None)


class ServerCredentialUpdateSerializer(serializers.Serializer[Any]):
    credential = CredentialInputSerializer(allow_null=True)


class ServerSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    slug = serializers.CharField()
    url = serializers.CharField()
    has_credential = serializers.BooleanField()
    protocol = serializers.CharField()
    created_at = serializers.DateTimeField()
    checked_at = serializers.DateTimeField(allow_null=True)


class RevisionSummarySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    effects = serializers.ListField(
        child=serializers.ChoiceField(choices=[e.value for e in Effect])
    )
    repeatable = serializers.BooleanField()
    created_at = serializers.DateTimeField()


class DifferenceSerializer(serializers.Serializer[Any]):
    path = serializers.CharField()
    before = serializers.CharField(allow_null=True)
    after = serializers.CharField(allow_null=True)


class ToolSummarySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    server_id = serializers.UUIDField()
    name = serializers.CharField()
    state = serializers.CharField()
    fingerprint = serializers.CharField()
    public_name = serializers.CharField(allow_null=True)
    accepted = RevisionSummarySerializer(allow_null=True)


class ToolDetailSerializer(ToolSummarySerializer):
    pending_differences = DifferenceSerializer(many=True)


class ToolAcceptSerializer(serializers.Serializer[Any]):
    fingerprint = serializers.CharField(max_length=64)
    effects = serializers.ListField(
        child=serializers.ChoiceField(choices=[e.value for e in Effect]),
        min_length=1,
    )
    repeatable = serializers.BooleanField(required=False, default=False)


class ToolPublishSerializer(serializers.Serializer[Any]):
    alias = serializers.CharField(
        max_length=PUBLIC_LENGTH, required=False, allow_blank=True, default=""
    )


class ToolPublishedSerializer(serializers.Serializer[Any]):
    public_name = serializers.CharField()


class GrantCreateSerializer(serializers.Serializer[Any]):
    key_id = serializers.UUIDField()


class GrantListSerializer(serializers.Serializer[Any]):
    key_ids = serializers.ListField(child=serializers.UUIDField())


# --- Gateways


class GatewayCreateSerializer(serializers.Serializer[Any]):
    slug = serializers.CharField(max_length=SLUG_LENGTH)
    name = serializers.CharField(
        max_length=NAME_LENGTH, required=False, allow_blank=True, default=""
    )
    project_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class GatewayToolEntrySerializer(serializers.Serializer[Any]):
    tool_id = serializers.UUIDField()
    public_name = serializers.CharField()


class GatewaySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    project_id = serializers.UUIDField(allow_null=True)
    slug = serializers.CharField()
    name = serializers.CharField()
    path = serializers.CharField()
    created_at = serializers.DateTimeField()


class GatewayDetailSerializer(GatewaySerializer):
    tools = GatewayToolEntrySerializer(many=True)


class GatewayToolPublishSerializer(serializers.Serializer[Any]):
    tool_id = serializers.UUIDField()
    alias = serializers.CharField(
        max_length=PUBLIC_LENGTH, required=False, allow_blank=True, default=""
    )


# --- Claves de API


class ApiKeyCreateSerializer(serializers.Serializer[Any]):
    project_id = serializers.UUIDField()
    name = serializers.CharField(max_length=NAME_LENGTH)
    days = serializers.IntegerField(min_value=1, max_value=MAX_DAYS)


class ApiKeySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    project_id = serializers.UUIDField()
    name = serializers.CharField()
    hint = serializers.CharField()
    created_at = serializers.DateTimeField()
    expires_at = serializers.DateTimeField()
    revoked_at = serializers.DateTimeField(allow_null=True)


class ApiKeyCreatedSerializer(ApiKeySerializer):
    secret = serializers.CharField(help_text="Se muestra una única vez al crear la clave.")


# --- Miembros, roles y permisos finos


class MemberCreateSerializer(serializers.Serializer[Any]):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)
    name = serializers.CharField(
        max_length=NAME_LENGTH, required=False, allow_blank=True, default=""
    )
    role = serializers.ChoiceField(
        choices=[r.value for r in Role], required=False, allow_null=True, default=None
    )


class MemberSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    email = serializers.EmailField()
    name = serializers.CharField()
    is_active = serializers.BooleanField()
    role = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()


class RoleAssignSerializer(serializers.Serializer[Any]):
    role = serializers.ChoiceField(choices=[r.value for r in Role])


class ScopedPermissionInputSerializer(serializers.Serializer[Any]):
    permission = serializers.ChoiceField(choices=[p.value for p in Permission])
    effect = serializers.ChoiceField(
        choices=[e.value for e in RuleEffect], required=False, default=RuleEffect.ALLOW.value
    )
    server_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    tool_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class ScopedPermissionRemoveSerializer(serializers.Serializer[Any]):
    permission = serializers.ChoiceField(choices=[p.value for p in Permission])
    server_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    tool_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class ScopedPermissionSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    permission = serializers.CharField()
    effect = serializers.CharField()
    server_id = serializers.UUIDField(allow_null=True)
    tool_id = serializers.UUIDField(allow_null=True)
    created_at = serializers.DateTimeField()


# --- Auditoría


class AuditEventSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    action = serializers.CharField()
    actor_type = serializers.CharField()
    actor_id = serializers.UUIDField(allow_null=True)
    target_id = serializers.CharField()
    details = serializers.DictField(child=serializers.JSONField())
    created_at = serializers.DateTimeField()


# --- Red por organización


class NetworkPolicyInputSerializer(serializers.Serializer[Any]):
    private_servers = serializers.ListField(
        child=serializers.CharField(max_length=260),
        allow_null=True,
        required=False,
        default=None,
    )
    allowed_origins = serializers.ListField(
        child=serializers.CharField(max_length=500),
        required=False,
        default=list,
    )


class NetworkPolicySerializer(serializers.Serializer[Any]):
    private_servers = serializers.ListField(child=serializers.CharField(), allow_null=True)
    allowed_origins = serializers.ListField(child=serializers.CharField())
    effective_private_servers = serializers.ListField(child=serializers.CharField())
    effective_allowed_origins = serializers.ListField(child=serializers.CharField())


# --- Prueba real de herramienta (T1-11)


class ToolTestRequestSerializer(serializers.Serializer[Any]):
    arguments = serializers.DictField(child=serializers.JSONField(), required=False, default=dict)
    confirm_real = serializers.BooleanField(required=False, default=False)


class ToolTestOutcomeSerializer(serializers.Serializer[Any]):
    execution = serializers.CharField()
    tool_name = serializers.CharField()
    ok = serializers.BooleanField()
    milliseconds = serializers.IntegerField()
    code = serializers.CharField(allow_null=True)
    message = serializers.CharField()
    is_error = serializers.BooleanField()
    content = serializers.ListField(child=serializers.DictField(child=serializers.JSONField()))
    structured = serializers.JSONField(allow_null=True)


class ToolSimulateRequestSerializer(serializers.Serializer[Any]):
    arguments = serializers.DictField(child=serializers.JSONField(), required=False, default=dict)


class ToolSimulationOutcomeSerializer(serializers.Serializer[Any]):
    execution = serializers.CharField()
    tool_name = serializers.CharField()
    would_execute = serializers.BooleanField()
    valid_input = serializers.BooleanField()
    needs_approval = serializers.BooleanField()
    effects = serializers.ListField(child=serializers.CharField())
    repeatable = serializers.BooleanField()
    milliseconds = serializers.IntegerField()
    code = serializers.CharField(allow_null=True)
    message = serializers.CharField()
    operation_preview = serializers.CharField(allow_null=True)


class PlaygroundRunSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    tool_id = serializers.UUIDField()
    tool_name = serializers.CharField()
    mode = serializers.CharField()
    execution_id = serializers.CharField()
    outcome = serializers.CharField()
    argument_count = serializers.IntegerField()
    milliseconds = serializers.IntegerField()
    actor_type = serializers.CharField()
    actor_id = serializers.UUIDField(allow_null=True)
    created_at = serializers.DateTimeField()


# --- Concesiones OAuth / KronIAM (T2-06)


class OAuthGrantCreateSerializer(serializers.Serializer[Any]):
    issuer = serializers.CharField(max_length=500)
    match_type = serializers.ChoiceField(choices=["sub", "role", "scope"])
    match_value = serializers.CharField(max_length=200)
    external_org = serializers.CharField(
        max_length=128, required=False, default="", allow_blank=True
    )
    subject_type = serializers.ChoiceField(
        choices=["", "person", "service", "agent"],
        required=False,
        default="",
        allow_blank=True,
    )
    gateway_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class OAuthGrantSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    tool_id = serializers.UUIDField()
    gateway_id = serializers.UUIDField(allow_null=True)
    issuer = serializers.CharField()
    external_org = serializers.CharField()
    match_type = serializers.CharField()
    match_value = serializers.CharField()
    subject_type = serializers.CharField()
    created_at = serializers.DateTimeField()


# --- Credenciales OAuth hacia servidores remotos (T2-07)


class UpstreamOAuthSaveSerializer(serializers.Serializer[Any]):
    scope = serializers.ChoiceField(choices=["server", "project", "person"])
    grant_type = serializers.ChoiceField(choices=["client_credentials", "refresh_token"])
    token_endpoint = serializers.CharField(max_length=2000)
    revocation_endpoint = serializers.CharField(
        max_length=2000, required=False, default="", allow_blank=True
    )
    client_id = serializers.CharField(max_length=200)
    client_secret = serializers.CharField(
        max_length=4000, required=False, default="", allow_blank=True, trim_whitespace=False
    )
    access_token = serializers.CharField(
        max_length=8000, required=False, default="", allow_blank=True, trim_whitespace=False
    )
    refresh_token = serializers.CharField(
        max_length=8000, required=False, default="", allow_blank=True, trim_whitespace=False
    )
    expires_at = serializers.DateTimeField(required=False, allow_null=True, default=None)
    oauth_scope = serializers.CharField(
        max_length=500, required=False, default="", allow_blank=True
    )
    resource = serializers.CharField(max_length=500, required=False, default="", allow_blank=True)
    project_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    principal_subject = serializers.CharField(
        max_length=200, required=False, default="", allow_blank=True
    )


class UpstreamOAuthSerializer(serializers.Serializer[Any]):
    """Nunca incluye client_secret, access_token ni refresh_token (A-12)."""

    id = serializers.UUIDField()
    server_id = serializers.UUIDField()
    scope = serializers.CharField()
    project_id = serializers.UUIDField(allow_null=True)
    principal_subject = serializers.CharField()
    grant_type = serializers.CharField()
    token_endpoint = serializers.CharField()
    revocation_endpoint = serializers.CharField()
    client_id = serializers.CharField()
    oauth_scope = serializers.CharField()
    resource = serializers.CharField()
    has_client_secret = serializers.BooleanField()
    has_access_token = serializers.BooleanField()
    has_refresh_token = serializers.BooleanField()
    active = serializers.BooleanField()
    expires_at = serializers.DateTimeField(allow_null=True)
    revoked_at = serializers.DateTimeField(allow_null=True)
    updated_at = serializers.DateTimeField()


# --- Recursos, plantillas y prompts (T2-03)


class CapabilitySummarySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    server_id = serializers.UUIDField()
    kind = serializers.CharField()
    key = serializers.CharField()
    name = serializers.CharField()
    state = serializers.CharField()
    fingerprint = serializers.CharField()
    public_id = serializers.CharField(allow_null=True)
    accepted_effects = serializers.ListField(child=serializers.CharField())
    differences = DifferenceSerializer(many=True)


class CapabilityAcceptSerializer(serializers.Serializer[Any]):
    fingerprint = serializers.CharField(max_length=64)
    effects = serializers.ListField(
        child=serializers.ChoiceField(choices=[e.value for e in Effect]),
        min_length=1,
    )


class CapabilityPublishSerializer(serializers.Serializer[Any]):
    alias = serializers.CharField(max_length=64, required=False, default="", allow_blank=True)


class CapabilityPublishedSerializer(serializers.Serializer[Any]):
    public_id = serializers.CharField()


class CapabilityGrantSerializer(serializers.Serializer[Any]):
    key_id = serializers.UUIDField()
    key_name = serializers.CharField()
    key_hint = serializers.CharField()
    created_at = serializers.DateTimeField()


# --- Registro privado (T2-12)


class CatalogVersionSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    version = serializers.CharField()
    url = serializers.CharField()
    digest = serializers.CharField()
    provenance_note = serializers.CharField()
    changelog = serializers.CharField()
    imported_from = serializers.CharField()
    status = serializers.CharField()
    deprecation_notice = serializers.CharField()
    created_at = serializers.DateTimeField()


class CatalogHistorySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    action = serializers.CharField()
    version = serializers.CharField()
    status = serializers.CharField()
    notice = serializers.CharField()
    actor = serializers.CharField()
    created_at = serializers.DateTimeField()


class CatalogEntrySerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    slug = serializers.CharField()
    name = serializers.CharField()
    description = serializers.CharField()
    provenance = serializers.CharField()
    source_url = serializers.CharField()
    upstream_name = serializers.CharField()
    status = serializers.CharField()
    deprecation_notice = serializers.CharField()
    replacement_slug = serializers.CharField()
    current_version = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class CatalogEntryDetailSerializer(CatalogEntrySerializer):
    versions = CatalogVersionSerializer(many=True)
    history = CatalogHistorySerializer(many=True)


class CatalogEntryCreateSerializer(serializers.Serializer[Any]):
    slug = serializers.CharField(max_length=30)
    name = serializers.CharField(max_length=120)
    description = serializers.CharField(
        max_length=1000, required=False, default="", allow_blank=True
    )
    provenance = serializers.ChoiceField(
        choices=["manual", "internal", "official_registry"],
        required=False,
        default="manual",
    )
    source_url = serializers.CharField(
        max_length=2000, required=False, default="", allow_blank=True
    )
    upstream_name = serializers.CharField(
        max_length=200, required=False, default="", allow_blank=True
    )


class CatalogVersionCreateSerializer(serializers.Serializer[Any]):
    version = serializers.CharField(max_length=64)
    url = serializers.CharField(max_length=2000)
    provenance_note = serializers.CharField(
        max_length=500, required=False, default="", allow_blank=True
    )
    changelog = serializers.CharField(max_length=1000, required=False, default="", allow_blank=True)


class CatalogStatusUpdateSerializer(serializers.Serializer[Any]):
    action = serializers.ChoiceField(choices=["activate", "deprecate", "retire"])
    version = serializers.CharField(max_length=64, required=False, default="", allow_blank=True)
    notice = serializers.CharField(max_length=1000, required=False, default="", allow_blank=True)
    replacement_slug = serializers.CharField(
        max_length=30, required=False, default="", allow_blank=True
    )


class CatalogAdoptSerializer(serializers.Serializer[Any]):
    server_slug = serializers.CharField(max_length=30)
    version = serializers.CharField(max_length=64, required=False, default="", allow_blank=True)


class CatalogAdoptResponseSerializer(serializers.Serializer[Any]):
    server_id = serializers.UUIDField()
    server_slug = serializers.CharField()
    version = serializers.CharField()
    warning = serializers.CharField()


class CatalogImportRequestSerializer(serializers.Serializer[Any]):
    query = serializers.CharField(max_length=100, required=False, default="", allow_blank=True)
    limit = serializers.IntegerField(min_value=1, max_value=100, required=False, default=25)


class CatalogImportResponseSerializer(serializers.Serializer[Any]):
    imported = serializers.IntegerField()
    skipped = serializers.ListField(child=serializers.CharField())
    entries = CatalogEntrySerializer(many=True)


# --- Plantillas de servicios con servidor MCP oficial (T3-08)


class PresetSuggestionSerializer(serializers.Serializer[Any]):
    pattern = serializers.CharField()
    effects = serializers.ListField(child=serializers.CharField())
    reason = serializers.CharField()


class ServicePresetSerializer(serializers.Serializer[Any]):
    slug = serializers.CharField()
    name = serializers.CharField()
    url = serializers.CharField()
    docs_url = serializers.CharField()
    auth_mode = serializers.CharField()
    env_var = serializers.CharField()
    minimal_scopes = serializers.ListField(child=serializers.CharField())
    write_scopes = serializers.ListField(child=serializers.CharField())
    suggestions = PresetSuggestionSerializer(many=True)
    notes = serializers.CharField()
    self_hosted_hint = serializers.CharField()


# --- Webhooks firmados (T3-10)


class WebhookEndpointSerializer(serializers.Serializer[Any]):
    id = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    slug = serializers.CharField()
    direction = serializers.CharField()
    url = serializers.CharField()
    events = serializers.ListField(child=serializers.CharField())
    enabled = serializers.BooleanField()
    created_at = serializers.DateTimeField()


class WebhookCreateSerializer(serializers.Serializer[Any]):
    slug = serializers.CharField(max_length=30)
    direction = serializers.ChoiceField(choices=["outgoing", "incoming"])
    url = serializers.CharField(max_length=2000, required=False, default="", allow_blank=True)
    events = serializers.ListField(
        child=serializers.CharField(max_length=100), required=False, default=list
    )
    enabled = serializers.BooleanField(required=False, default=True)


class WebhookCreatedSerializer(WebhookEndpointSerializer):
    # Se enseña una única vez al crear.
    secret = serializers.CharField()


class WebhookSecretSerializer(serializers.Serializer[Any]):
    secret = serializers.CharField()


class WebhookDeliverSerializer(serializers.Serializer[Any]):
    event = serializers.CharField(max_length=100)
    payload = serializers.DictField(required=False, default=dict)


class WebhookDeliverySerializer(serializers.Serializer[Any]):
    delivery_id = serializers.CharField()
    event = serializers.CharField()
    delivered = serializers.BooleanField()
    attempts = serializers.IntegerField()
    status_code = serializers.IntegerField(allow_null=True)
    error_code = serializers.CharField()


class WebhookIncomingResponseSerializer(serializers.Serializer[Any]):
    accepted = serializers.BooleanField()
    delivery_id = serializers.CharField()
    event = serializers.CharField()

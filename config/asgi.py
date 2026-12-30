"""Une los dos planos en un proceso, según su papel. Requiere ``django.setup()``."""

from collections.abc import Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

import anyio
from django.core.asgi import get_asgi_application
from django.db import Error, connection
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import BaseRoute, Mount, Route

from access.api_keys import identify, key_context
from connectors.api import Api
from connectors.kronrag import KronRagConnector
from core import master_key
from core.changes import ChangeHub, default_hub
from core.cipher import Cipher, Purpose
from core.elicitation import ElicitationStateCodec
from core.net import Guard
from core.oauth import OAuthClaims, OAuthUnavailable, OAuthVerifier, protected_resource_metadata
from core.secret import Secret
from core.settings import KronRagSettings, Settings
from core.telemetry import Metrics, configure_tracing, shutdown_tracing
from engine.engine import Engine, GetPrompt, Identity, Invoke, ReadResource, Record, log
from engine.resilience import Policy, Resilience
from gateway.app import (
    GATEWAY_PATH,
    WELL_KNOWN_GATEWAY,
    WELL_KNOWN_MCP,
    WELL_KNOWN_ROOT,
    Access,
    Authenticate,
    AuthenticateGateway,
    Exhausted,
    ProtectedResource,
    Unavailable,
    WatchResources,
    build,
)
from gateway.limits import Limited, Limits
from registry.capabilities import GrantedCapabilities, granted_capabilities_to
from registry.gateways import granted_in_gateway
from registry.models import Gateway, McpServer
from registry.oauth import granted_to_oauth
from registry.publishing import Granted, granted_to
from registry.services import reach
from registry.upstream_auth import resolve_person_oauth_token, resolve_server_for_caller
from tenancy.models import Organization
from tenancy.network import EffectiveNetwork, effective_network
from tools.capabilities import PromptGetResult, ResourceReadResult
from tools.model import Publication, Result
from tools.server import Server
from upstream.client import Upstream


def _database_answers() -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except Error:
        return False
    finally:
        connection.close()
    return True


async def _live(request: Request) -> Response:
    """El proceso responde. No mira la base: reiniciarlo no la arreglaría."""
    return PlainTextResponse("ok")


def _readiness() -> Any:
    # Cualquiera puede llamarla: nunca ocupa más de una conexión.
    one = anyio.CapacityLimiter(1)

    async def ready(request: Request) -> Response:
        if await anyio.to_thread.run_sync(_database_answers, limiter=one):
            return PlainTextResponse("ok")
        return PlainTextResponse("la base de datos no responde", status_code=503)

    return ready


def _invoke(
    servers: dict[str, McpServer],
    upstream: Upstream,
    api: Api,
    guard: Guard,
    *,
    installation_private: frozenset[str],
    project_id: UUID | None = None,
    principal_subject: str | None = None,
    principal_roles: frozenset[str] = frozenset(),
    kronrag: KronRagSettings | None = None,
) -> Invoke:
    async def call(publication: Publication, arguments: dict[str, Any]) -> Result:
        model = servers[publication.server]
        if kronrag is not None and model.url.rstrip("/") == kronrag.url.rstrip("/"):
            # KronRAG opcional: clave de servicio + permiso personal (X-KronRAG-User-Token o OAuth).
            def _resolve_kronrag() -> tuple[Secret[str], Secret[str] | None]:
                try:
                    static_server = reach(model)
                    if static_server.credential is not None:
                        raw_val = static_server.credential.value.reveal()
                        if raw_val.lower().startswith("bearer "):
                            raw_val = raw_val[7:]
                        service_key = Secret(raw_val)
                    else:
                        service_key = kronrag.api_key
                    person_tok = resolve_person_oauth_token(
                        model,
                        principal_subject=principal_subject,
                        installation_private=installation_private,
                    )
                    return service_key, person_tok
                finally:
                    connection.close()

            service_key, person_tok = await anyio.to_thread.run_sync(_resolve_kronrag)
            principals: tuple[str, ...] = ()
            if person_tok is None and principal_subject:
                principals = (
                    f"user:{principal_subject}",
                    *(f"role:{role}" for role in sorted(principal_roles)),
                )
            connector = KronRagConnector(
                guard,
                url=kronrag.url,
                api_key=service_key,
                allowed_knowledge_bases=frozenset(kronrag.knowledge_base_ids),
            )
            return await connector.call(
                publication.definition.name,
                arguments,
                person_token=person_tok,
                principals=principals,
            )

        # La credencial se abre o renueva aquí, solo si se va a usar, sin reenviar la del cliente.
        def _resolve() -> Server:
            try:
                return resolve_server_for_caller(
                    model,
                    project_id=project_id,
                    principal_subject=principal_subject,
                    installation_private=installation_private,
                )
            finally:
                connection.close()

        server = await anyio.to_thread.run_sync(_resolve)
        definition = publication.definition
        if definition.operation:
            return await api.call(server, definition.operation, arguments)
        return await upstream.call(server, definition.name, arguments)

    return call


def _metrics_endpoint(settings: Settings, metrics: Metrics, resilience: Resilience | None) -> Any:
    async def endpoint(request: Request) -> Response:
        if not settings.metrics_enabled:
            return PlainTextResponse("Not Found", status_code=404)
        snapshot = resilience.all_health().values() if resilience is not None else ()
        body, content_type = metrics.render(snapshot)
        return Response(content=body, media_type=content_type)

    return endpoint


def _org_network(organization_id: UUID, settings: Settings) -> EffectiveNetwork:
    organization = Organization.objects.filter(pk=organization_id).first()
    if organization is None:
        return EffectiveNetwork(private_servers=frozenset(), allowed_origins=frozenset())
    return effective_network(
        organization,
        installation_private=settings.private_servers,
        installation_origins=settings.allowed_origins,
    )


def _read_resource(
    servers: dict[str, McpServer],
    upstream: Upstream,
    *,
    installation_private: frozenset[str],
    project_id: UUID | None = None,
    principal_subject: str | None = None,
) -> ReadResource:
    async def read(server: str, uri: str) -> ResourceReadResult:
        def _resolve() -> Server:
            try:
                return resolve_server_for_caller(
                    servers[server],
                    project_id=project_id,
                    principal_subject=principal_subject,
                    installation_private=installation_private,
                )
            finally:
                connection.close()

        resolved = await anyio.to_thread.run_sync(_resolve)
        return await upstream.read_resource(resolved, uri)

    return read


def _get_prompt(
    servers: dict[str, McpServer],
    upstream: Upstream,
    *,
    installation_private: frozenset[str],
    project_id: UUID | None = None,
    principal_subject: str | None = None,
) -> GetPrompt:
    async def fetch(server: str, name: str, arguments: dict[str, str]) -> PromptGetResult:
        def _resolve() -> Server:
            try:
                return resolve_server_for_caller(
                    servers[server],
                    project_id=project_id,
                    principal_subject=principal_subject,
                    installation_private=installation_private,
                )
            finally:
                connection.close()

        resolved = await anyio.to_thread.run_sync(_resolve)
        return await upstream.get_prompt(resolved, name, arguments)

    return fetch


def _watch_resources(
    servers: dict[str, McpServer],
    upstream: Upstream,
    *,
    installation_private: frozenset[str],
    project_id: UUID | None = None,
    principal_subject: str | None = None,
) -> WatchResources:
    async def watch(
        targets: Mapping[str, Mapping[str, str]],
        on_update: Callable[[str], Awaitable[None]],
    ) -> None:
        async def _watch_one(server_slug: str, uri_map: Mapping[str, str]) -> None:
            model = servers.get(server_slug)
            if model is None:
                return

            def _resolve() -> Server:
                try:
                    return resolve_server_for_caller(
                        model,
                        project_id=project_id,
                        principal_subject=principal_subject,
                        installation_private=installation_private,
                    )
                finally:
                    connection.close()

            resolved = await anyio.to_thread.run_sync(_resolve)

            async def _forward(upstream_uri: str) -> None:
                public_uri = uri_map.get(upstream_uri)
                if public_uri is not None:
                    await on_update(public_uri)

            await upstream.listen_resources(resolved, list(uri_map), _forward)

        async with anyio.create_task_group() as tg:
            for slug, mapping in targets.items():
                tg.start_soon(_watch_one, slug, mapping)

    return watch


def _access_for(
    identity_id: str,
    granted: tuple[Granted, ...],
    network: EffectiveNetwork,
    resilience: Resilience,
    metrics: Metrics,
    *,
    installation_private: frozenset[str],
    organization_id: UUID | None = None,
    gateway_id: UUID | None = None,
    project_id: UUID | None = None,
    principal_subject: str | None = None,
    principal_roles: frozenset[str] = frozenset(),
    capabilities: GrantedCapabilities | None = None,
    kronrag: KronRagSettings | None = None,
) -> Access:
    caps = capabilities or GrantedCapabilities()
    publications = [item.publication for item in granted]
    servers = {item.server.slug: item.server for item in granted}
    for srv in caps.servers:
        servers.setdefault(srv.slug, srv)
    identity = Identity(
        identity_id,
        frozenset(item.name for item in publications),
        resources=frozenset(r.uri for r in caps.resources),
        templates=frozenset(t.uri_template for t in caps.templates),
        prompts=frozenset(p.name for p in caps.prompts),
    )
    guard = Guard(private=network.private_servers)
    upstream, api = Upstream(guard), Api(guard)

    def observe(record: Record) -> None:
        log(record)
        metrics.observe_tool(record.outcome, record.milliseconds / 1000.0)

    return Access(
        identity,
        Engine(
            publications,
            _invoke(
                servers,
                upstream,
                api,
                guard,
                installation_private=installation_private,
                project_id=project_id,
                principal_subject=principal_subject,
                principal_roles=principal_roles,
                kronrag=kronrag,
            ),
            observe=observe,
            resilience=resilience,
            # Por identificador único: dos organizaciones con el mismo slug no se cortan entre sí.
            server_key=lambda publication: str(servers[publication.server].id),
            resources=caps.resources,
            templates=caps.templates,
            prompts=caps.prompts,
            read_resource=_read_resource(
                servers,
                upstream,
                installation_private=installation_private,
                project_id=project_id,
                principal_subject=principal_subject,
            ),
            get_prompt=_get_prompt(
                servers,
                upstream,
                installation_private=installation_private,
                project_id=project_id,
                principal_subject=principal_subject,
            ),
        ),
        origins=network.allowed_origins,
        organization_id=str(organization_id) if organization_id is not None else "",
        gateway_id=str(gateway_id) if gateway_id is not None else "",
        watch_resources=_watch_resources(
            servers,
            upstream,
            installation_private=installation_private,
            project_id=project_id,
            principal_subject=principal_subject,
        ),
    )


def _authenticate(
    settings: Settings,
    limits: Limits,
    resilience: Resilience,
    metrics: Metrics,
    oauth_verifier: OAuthVerifier | None,
) -> Authenticate:
    def read_api_key(key: str) -> Access | None:
        try:
            found = identify(key)
            if found is None:
                return None
            limits.spend(str(found))
            granted = granted_to(found)
            caps = granted_capabilities_to(found)
            ctx = key_context(found)
            org_id, project_id = ctx if ctx is not None else (None, None)
            network = (
                _org_network(org_id, settings)
                if org_id is not None
                else EffectiveNetwork(frozenset(), frozenset())
            )
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        return _access_for(
            str(found),
            granted,
            network,
            resilience,
            metrics,
            installation_private=settings.private_servers,
            organization_id=org_id,
            project_id=project_id,
            capabilities=caps,
            kronrag=settings.kronrag,
        )

    def read_oauth(claims: OAuthClaims) -> Access | None:
        identity_id = f"oauth:{claims.subject_type}:{claims.subject}"
        try:
            limits.spend(identity_id)
            resolved = granted_to_oauth(claims)
            if resolved is None:
                return None
            org_id, granted = resolved
            network = (
                _org_network(org_id, settings)
                if org_id is not None
                else EffectiveNetwork(frozenset(), frozenset())
            )
        except Error:
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        return _access_for(
            identity_id,
            granted,
            network,
            resilience,
            metrics,
            installation_private=settings.private_servers,
            organization_id=org_id,
            principal_subject=claims.subject,
            principal_roles=claims.roles,
            kronrag=settings.kronrag,
        )

    async def authenticate(key: str) -> Access | None:
        by_key = await anyio.to_thread.run_sync(read_api_key, key)
        if by_key is not None or oauth_verifier is None:
            return by_key
        try:
            claims = await oauth_verifier.verify(key)
        except OAuthUnavailable:
            raise Unavailable from None
        if claims is None:
            return None
        return await anyio.to_thread.run_sync(read_oauth, claims)

    return authenticate


def _authenticate_gateway(
    settings: Settings,
    limits: Limits,
    resilience: Resilience,
    metrics: Metrics,
    oauth_verifier: OAuthVerifier | None,
) -> AuthenticateGateway:
    def read_api_key(key: str, gateway_id: UUID) -> Access | None:
        try:
            found = identify(key)
            if found is None:
                return None
            limits.spend(str(found))
            granted = granted_in_gateway(found, gateway_id)
            if granted is None:
                return None
            ctx = key_context(found)
            org_id, project_id = ctx if ctx is not None else (None, None)
            network = (
                _org_network(org_id, settings)
                if org_id is not None
                else EffectiveNetwork(frozenset(), frozenset())
            )
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        return _access_for(
            str(found),
            granted,
            network,
            resilience,
            metrics,
            installation_private=settings.private_servers,
            organization_id=org_id,
            gateway_id=gateway_id,
            project_id=project_id,
            kronrag=settings.kronrag,
        )

    def read_oauth(claims: OAuthClaims, gateway_id: UUID) -> Access | None:
        identity_id = f"oauth:{claims.subject_type}:{claims.subject}"
        try:
            limits.spend(identity_id)
            resolved = granted_to_oauth(claims, gateway_id=gateway_id)
            if resolved is None:
                return None
            org_id, granted = resolved
            project_id: UUID | None = None
            if org_id is not None:
                org_obj = Organization.objects.filter(pk=org_id).first()
                if org_obj is not None:
                    project_id = (
                        Gateway.objects.in_organization(org_obj)
                        .filter(pk=gateway_id)
                        .values_list("project_id", flat=True)
                        .first()
                    )
            network = (
                _org_network(org_id, settings)
                if org_id is not None
                else EffectiveNetwork(frozenset(), frozenset())
            )
        except Error:
            raise Unavailable from None
        except Limited as limited:
            raise Exhausted(limited) from None
        finally:
            connection.close()
        return _access_for(
            identity_id,
            granted,
            network,
            resilience,
            metrics,
            installation_private=settings.private_servers,
            organization_id=org_id,
            gateway_id=gateway_id,
            project_id=project_id,
            principal_subject=claims.subject,
            principal_roles=claims.roles,
            kronrag=settings.kronrag,
        )

    async def authenticate(key: str, gateway: str) -> Access | None:
        try:
            gateway_id = UUID(gateway)
        except ValueError:
            return None
        if str(gateway_id) != gateway:
            return None
        by_key = await anyio.to_thread.run_sync(read_api_key, key, gateway_id)
        if by_key is not None or oauth_verifier is None:
            return by_key
        try:
            claims = await oauth_verifier.verify(key)
        except OAuthUnavailable:
            raise Unavailable from None
        if claims is None:
            return None
        return await anyio.to_thread.run_sync(read_oauth, claims, gateway_id)

    return authenticate


def _oauth_metadata_endpoint(settings: Settings) -> Any:
    async def endpoint(request: Request) -> Response:
        if settings.oauth is None:
            return PlainTextResponse("Not Found", status_code=404)
        doc = protected_resource_metadata(
            settings.oauth.audience,
            settings.oauth.issuer,
            settings.oauth.scopes,
        )
        return JSONResponse(doc, headers={"Cache-Control": "no-store"})

    return endpoint


def _base_url(settings: Settings) -> str:
    if settings.public_url:
        return settings.public_url
    host = settings.local_host
    host_part = f"[{host}]" if ":" in host else host
    return f"http://{host_part}:{settings.port}"


def _gateway(
    settings: Settings,
    resilience: Resilience,
    metrics: Metrics,
    changes: ChangeHub,
    elicitation: ElicitationStateCodec,
) -> Starlette:
    local = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
    hosts = [settings.public_url.partition("://")[2]] if settings.public_url else local
    limits = Limits(settings.calls_per_minute, settings.calls_at_once)
    verifier = (
        OAuthVerifier(settings.oauth, Guard(private=settings.private_servers))
        if settings.oauth is not None
        else None
    )
    oauth_meta = (
        ProtectedResource(_base_url(settings), settings.oauth.scopes)
        if settings.oauth is not None
        else None
    )
    return build(
        _authenticate(settings, limits, resilience, metrics, verifier),
        hosts=hosts,
        limits=limits,
        origins=sorted(settings.allowed_origins),
        gateway_authenticate=_authenticate_gateway(settings, limits, resilience, metrics, verifier),
        metrics=metrics,
        oauth=oauth_meta,
        changes=changes,
        elicitation=elicitation,
    )


def create(
    settings: Settings,
    *,
    resilience: Resilience | None = None,
    metrics: Metrics | None = None,
    changes: ChangeHub | None = None,
    elicitation: ElicitationStateCodec | None = None,
) -> Starlette:
    active_metrics = metrics or Metrics()
    active_changes = changes or default_hub()
    active_elicitation = elicitation or ElicitationStateCodec(
        lambda: Cipher(master_key.load(settings), Purpose.ELICITATION_STATE)
    )
    gateway_lifespan = None
    active_resilience: Resilience | None = None
    routes: list[BaseRoute] = [Route("/livez", _live), Route("/readyz", _readiness())]
    if settings.role.has_gateway:
        active_resilience = resilience or Resilience(
            Policy(max_concurrent=settings.calls_at_once), metrics=active_metrics
        )
        gateway = _gateway(
            settings, active_resilience, active_metrics, active_changes, active_elicitation
        )
        routes.append(Route("/mcp", gateway))
        routes.append(Route(GATEWAY_PATH, gateway))
        # Starlette no arranca por su cuenta las aplicaciones que contiene.
        gateway_lifespan = gateway.router.lifespan_context
    routes.append(Route("/metrics", _metrics_endpoint(settings, active_metrics, active_resilience)))
    oauth_meta_handler = _oauth_metadata_endpoint(settings)
    routes.append(Route(WELL_KNOWN_ROOT, oauth_meta_handler))
    routes.append(Route(WELL_KNOWN_MCP, oauth_meta_handler))
    routes.append(Route(WELL_KNOWN_GATEWAY, oauth_meta_handler))
    if settings.role.has_console:
        console: Any = get_asgi_application()
        routes.append(Mount("", console))

    @asynccontextmanager
    async def lifespan(app: Starlette) -> Any:
        provider = configure_tracing(settings.otel_endpoint) if settings.otel_endpoint else None
        try:
            if gateway_lifespan is not None:
                async with gateway_lifespan(app):
                    yield
            else:
                yield
        finally:
            if provider is not None:
                shutdown_tracing(provider)

    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.metrics = active_metrics
    if active_resilience is not None:
        app.state.resilience = active_resilience
    return app

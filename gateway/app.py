"""El extremo MCP, por Streamable HTTP. Sin sesiones: cada petición se autentica y se decide sola.

Lo lista y lo ejecuta el motor; aquí solo se habla el protocolo. Atiende la versión 2026-07-28 y,
por el SDK oficial, a los clientes anteriores que abren con ``initialize``.
"""

import re
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Protocol, cast

from mcp import MCPError
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, get_access_token
from mcp.server.auth.middleware.bearer_auth import (
    AuthenticatedUser,
    RequireAuthMiddleware,
)
from mcp.server.auth.provider import AccessToken
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    BlobResourceContents,
    CallToolRequestParams,
    CallToolResult,
    GetPromptRequestParams,
    GetPromptResult,
    ListPromptsResult,
    ListResourcesResult,
    ListResourceTemplatesResult,
    ListToolsResult,
    PaginatedRequestParams,
    Prompt,
    PromptArgument,
    PromptMessage,
    ReadResourceRequestParams,
    ReadResourceResult,
    Resource,
    ResourceTemplate,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
from starlette.applications import Starlette
from starlette.authentication import AuthCredentials, AuthenticationBackend, AuthenticationError
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Match, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from core import telemetry
from core.errors import UnknownTool
from core.telemetry import Metrics
from engine.engine import Engine, Identity, Outcome
from gateway.limits import Limited, Limits
from tools.capabilities import PromptPublication, ResourcePublication, TemplatePublication
from tools.model import Effect, Publication

MAX_BODY = 1024 * 1024
PAGE = 100
GATEWAY_PATH = "/g/{gateway}/mcp"
WELL_KNOWN_ROOT = "/.well-known/oauth-protected-resource"
WELL_KNOWN_MCP = "/.well-known/oauth-protected-resource/mcp"
WELL_KNOWN_GATEWAY = "/.well-known/oauth-protected-resource/g/{gateway}/mcp"
# De los que JSON-RPC deja a cada servidor. MCP no define uno para esto.
_LIMITED = -32000
_REQUEST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,127}")


@dataclass(frozen=True)
class ProtectedResource:
    """Datos para el encabezado WWW-Authenticate de RFC 9728 cuando OAuth está activo."""

    base_url: str
    scopes: tuple[str, ...] = ()


class Unavailable(AuthenticationError):
    """Ahora no se puede comprobar la clave. No entra nadie."""


class Exhausted(AuthenticationError):
    """La clave vale, pero ya ha pedido demasiado. Corta antes de leer sus permisos."""

    def __init__(self, limited: Limited) -> None:
        super().__init__(limited.message)
        self.limited = limited


def _refuse(conn: HTTPConnection, error: AuthenticationError) -> Response:
    if isinstance(error, Exhausted):
        return _wait(error.limited)
    return PlainTextResponse("no disponible", status_code=503)


def _wait(limited: Limited) -> Response:
    """Un error del protocolo en el cuerpo: así los clientes enseñan el motivo, no solo «429»."""
    message = f"{limited.code}: {limited.message} Repite en {limited.wait} s."
    return JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": _LIMITED, "message": message}},
        status_code=429,
        headers={"Retry-After": str(limited.wait)},
    )


class _Observe:
    """Abre el span HTTP raíz con el contexto W3C entrante y registra métricas por ruta."""

    def __init__(
        self,
        app: ASGIApp,
        default_route: Route,
        gateway_route: Route | None,
        metrics: Metrics | None,
    ) -> None:
        self._app = app
        self._default_route = default_route
        self._gateway_route = gateway_route
        self._metrics = metrics

    def _route_label(self, scope: Scope) -> str:
        if self._gateway_route is not None and self._gateway_route.matches(scope)[0] is Match.FULL:
            return self._gateway_route.path
        if self._default_route.matches(scope)[0] is Match.FULL:
            return self._default_route.path
        return "other"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", ())
        }
        parent = telemetry.extract_trace_headers(headers)
        method = str(scope.get("method", "POST"))
        route = self._route_label(scope)
        status_code = 500
        started = time.monotonic()

        async def watch(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        with telemetry.span(
            "kronmcp.gateway",
            kind=telemetry.SpanKind.SERVER,
            context=parent,
            attributes={"http.request.method": method, "http.route": route},
        ) as current_span:
            try:
                await self._app(scope, receive, watch)
            finally:
                current_span.set_attribute("http.response.status_code", status_code)
                if status_code >= 500:
                    telemetry.mark_error(current_span, f"http_{status_code}")
                if self._metrics is not None:
                    self._metrics.observe_http(
                        route, method, status_code, time.monotonic() - started
                    )


class _OriginGuard:
    """Comprueba el ``Origin`` por organización cuando el acceso declara sus orígenes admitidos."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        user = scope.get("user")
        if isinstance(user, AuthenticatedUser):
            access = (user.access_token.claims or {}).get("access")
            if isinstance(access, Access) and access.origins is not None:
                origin = next(
                    (
                        v.decode("latin-1").strip().lower()
                        for k, v in scope.get("headers", ())
                        if k.lower() == b"origin"
                    ),
                    None,
                )
                if origin is not None and origin not in access.origins:
                    await PlainTextResponse("Invalid Origin header", status_code=403)(
                        scope, receive, send
                    )
                    return
        await self._app(scope, receive, send)


class _AtOnce:
    """Un sitio por petición hasta que termina su respuesta, también si el cliente se va."""

    def __init__(self, app: ASGIApp, limits: Limits) -> None:
        self._app = app
        self._limits = limits

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        user = scope.get("user")
        if scope["type"] != "http" or not isinstance(user, AuthenticatedUser):
            # Sin clave válida no hay a quién contar, y más adelante no entra.
            await self._app(scope, receive, send)
            return
        try:
            with self._limits.one(user.access_token.client_id):
                await self._app(scope, receive, send)
        except Limited as limited:
            await _wait(limited)(scope, receive, send)


@dataclass(frozen=True)
class Access:
    """Quién llama y el motor con lo suyo. Se leen a la vez: no pueden contradecirse."""

    identity: Identity
    engine: Engine
    # ``None`` delega en ``TransportSecuritySettings``; un conjunto aplica los orígenes de esa org.
    origins: frozenset[str] | None = None


class Authenticate(Protocol):
    """De una clave a lo que puede usar ahora. ``None`` si no vale, sin decir por qué.

    Se consulta en cada petición: revocar o despublicar surte efecto en la siguiente.

    Si no puede saberlo, lanza ``Unavailable``: el cliente no debe descartar una clave buena. Si ya
    pidió demasiado, ``Exhausted``.
    """

    async def __call__(self, key: str) -> Access | None: ...


class AuthenticateGateway(Protocol):
    """Como ``Authenticate``, pero para la dirección propia de un gateway."""

    async def __call__(self, key: str, gateway: str) -> Access | None: ...


def _bearer(conn: HTTPConnection) -> str | None:
    header = conn.headers.get("authorization")
    if not header or not header.lower().startswith("bearer "):
        return None
    return header[7:]


def _credentials(access: Access | None) -> tuple[AuthCredentials, AuthenticatedUser] | None:
    if access is None:
        return None
    # La clave no sale de aquí: viaja solo el identificador de su dueño.
    info = AccessToken(token="", client_id=access.identity.id, scopes=[], claims={"access": access})
    return AuthCredentials([]), AuthenticatedUser(info)


class _BearerAuth(AuthenticationBackend):
    """Puente con el SDK que distingue el extremo general y los gateways dedicados."""

    def __init__(
        self,
        authenticate: Authenticate,
        default_route: Route,
        authenticate_gateway: AuthenticateGateway | None = None,
        gateway_route: Route | None = None,
    ) -> None:
        self._authenticate = authenticate
        self._default_route = default_route
        self._authenticate_gateway = authenticate_gateway
        self._gateway_route = gateway_route

    async def authenticate(
        self, conn: HTTPConnection
    ) -> tuple[AuthCredentials, AuthenticatedUser] | None:
        token = _bearer(conn)
        if token is None:
            return None
        if self._gateway_route is not None and self._authenticate_gateway is not None:
            match, child = self._gateway_route.matches(conn.scope)
            if match is Match.FULL:
                gateway_id = str(child["path_params"]["gateway"])
                return _credentials(await self._authenticate_gateway(token, gateway_id))
        if self._default_route.matches(conn.scope)[0] is Match.FULL:
            return _credentials(await self._authenticate(token))
        return None


def _access() -> Access:
    token = get_access_token()
    access = (token.claims or {}).get("access") if token else None
    if not isinstance(access, Access):
        # Sin el control de acceso delante no se atiende nada.
        raise MCPError(code=INTERNAL_ERROR, message="Sin identidad")
    return access


def _without_headers(node: Any) -> Any:
    """Quita ``x-mcp-header``: haría que el cliente copiara argumentos en cabeceras HTTP."""
    if isinstance(node, dict):
        return {k: _without_headers(v) for k, v in node.items() if k != "x-mcp-header"}
    return [_without_headers(item) for item in node] if isinstance(node, list) else node


def _describe(item: Publication) -> Tool:
    """Las anotaciones salen de la clasificación de quien administra, no del servidor."""
    output = item.definition.output
    return Tool(
        name=item.name,
        title=item.definition.title,
        description=item.definition.description,
        input_schema=_without_headers(item.definition.input.document),
        output_schema=_without_headers(output.document) if output else None,
        annotations=ToolAnnotations(
            read_only_hint=item.read_only,
            destructive_hint=not item.read_only and item.effects != {Effect.WRITE},
        ),
    )


def _describe_resource(item: ResourcePublication) -> Resource:
    return Resource(
        name=item.definition.name,
        title=item.definition.title,
        uri=item.uri,
        description=item.definition.description,
        mime_type=item.definition.mime_type,
    )


def _describe_template(item: TemplatePublication) -> ResourceTemplate:
    return ResourceTemplate(
        name=item.definition.name,
        title=item.definition.title,
        uri_template=item.uri_template,
        description=item.definition.description,
        mime_type=item.definition.mime_type,
    )


def _describe_prompt(item: PromptPublication) -> Prompt:
    args = [
        PromptArgument(
            name=arg.name,
            title=arg.title,
            description=arg.description,
            required=arg.required,
        )
        for arg in item.definition.arguments
    ]
    return Prompt(
        name=item.name,
        title=item.definition.title,
        description=item.definition.description,
        arguments=args or None,
    )


def _answer(outcome: Outcome) -> CallToolResult:
    if outcome.result is None:
        # Como resultado y no como error del protocolo: así el modelo lo lee y puede corregirse.
        text = f"{outcome.code}: {outcome.message}"
        return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
    return CallToolResult.model_validate(
        {
            "content": list(outcome.result.content),
            "structuredContent": outcome.result.structured,
            "isError": outcome.result.is_error,
        }
    )


def build(
    authenticate: Authenticate,
    *,
    hosts: list[str],
    limits: Limits,
    origins: list[str] | None = None,
    path: str = "/mcp",
    gateway_authenticate: AuthenticateGateway | None = None,
    gateway_path: str = GATEWAY_PATH,
    metrics: Metrics | None = None,
    oauth: ProtectedResource | None = None,
) -> Starlette:
    """``hosts`` y ``origins`` son los valores admitidos de ``Host`` y ``Origin``. Sin orígenes, un
    navegador no puede usar el extremo desde otra página.
    """

    async def list_tools(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        access = _access()
        visible = access.engine.visible(access.identity)
        cursor = params.cursor if params else None
        # El cursor es el último nombre visto: sigue valiendo aunque lo publicado cambie.
        rest = [item for item in visible if cursor is None or item.name > cursor]
        page = rest[:PAGE]
        return ListToolsResult(
            tools=[_describe(item) for item in page],
            next_cursor=page[-1].name if len(rest) > PAGE else None,
            # Depende de quién pregunta: ningún intermediario puede guardarla.
            ttl_ms=0,
            cache_scope="private",
        )

    async def call_tool(
        ctx: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        if params.task or params.input_responses is not None or params.request_state is not None:
            raise MCPError(code=INVALID_PARAMS, message="Ni tareas ni reanudaciones se admiten")
        access = _access()
        request = str(ctx.request_id)
        try:
            outcome = await access.engine.call(
                access.identity,
                params.name,
                params.arguments or {},
                request=request if _REQUEST.fullmatch(request) else None,
            )
        except UnknownTool:
            raise MCPError(code=INVALID_PARAMS, message="Unknown tool") from None
        return _answer(outcome)

    async def list_resources(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListResourcesResult:
        access = _access()
        visible = access.engine.visible_resources(access.identity)
        cursor = params.cursor if params else None
        rest = [item for item in visible if cursor is None or item.uri > cursor]
        page = rest[:PAGE]
        return ListResourcesResult(
            resources=[_describe_resource(item) for item in page],
            next_cursor=page[-1].uri if len(rest) > PAGE else None,
            ttl_ms=0,
            cache_scope="private",
        )

    async def list_resource_templates(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListResourceTemplatesResult:
        access = _access()
        visible = access.engine.visible_templates(access.identity)
        cursor = params.cursor if params else None
        rest = [item for item in visible if cursor is None or item.uri_template > cursor]
        page = rest[:PAGE]
        return ListResourceTemplatesResult(
            resource_templates=[_describe_template(item) for item in page],
            next_cursor=page[-1].uri_template if len(rest) > PAGE else None,
            ttl_ms=0,
            cache_scope="private",
        )

    async def read_resource(
        ctx: ServerRequestContext[Any], params: ReadResourceRequestParams
    ) -> ReadResourceResult:
        access = _access()
        request = str(ctx.request_id)
        requested_uri = str(params.uri)
        try:
            outcome = await access.engine.read(
                access.identity,
                requested_uri,
                request=request if _REQUEST.fullmatch(request) else None,
            )
        except UnknownTool:
            raise MCPError(code=INVALID_PARAMS, message="Unknown resource") from None
        if outcome.result is None:
            raise MCPError(code=INVALID_PARAMS, message=f"{outcome.code}: {outcome.message}")
        contents: list[TextResourceContents | BlobResourceContents] = []
        for item in outcome.result.contents:
            # Devuelve siempre la URI pública solicitada para no filtrar direcciones internas.
            if item.text is not None:
                contents.append(
                    TextResourceContents(
                        uri=requested_uri, mime_type=item.mime_type, text=item.text
                    )
                )
            elif item.blob is not None:
                contents.append(
                    BlobResourceContents(
                        uri=requested_uri, mime_type=item.mime_type, blob=item.blob
                    )
                )
        return ReadResourceResult(contents=contents, ttl_ms=0, cache_scope="private")

    async def list_prompts(
        ctx: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListPromptsResult:
        access = _access()
        visible = access.engine.visible_prompts(access.identity)
        cursor = params.cursor if params else None
        rest = [item for item in visible if cursor is None or item.name > cursor]
        page = rest[:PAGE]
        return ListPromptsResult(
            prompts=[_describe_prompt(item) for item in page],
            next_cursor=page[-1].name if len(rest) > PAGE else None,
            ttl_ms=0,
            cache_scope="private",
        )

    async def get_prompt(
        ctx: ServerRequestContext[Any], params: GetPromptRequestParams
    ) -> GetPromptResult:
        access = _access()
        request = str(ctx.request_id)
        try:
            outcome = await access.engine.prompt(
                access.identity,
                params.name,
                params.arguments or {},
                request=request if _REQUEST.fullmatch(request) else None,
            )
        except UnknownTool:
            raise MCPError(code=INVALID_PARAMS, message="Unknown prompt") from None
        if outcome.result is None:
            raise MCPError(code=INVALID_PARAMS, message=f"{outcome.code}: {outcome.message}")
        messages = [
            PromptMessage.model_validate({"role": msg.role, "content": msg.content})
            for msg in outcome.result.messages
        ]
        return GetPromptResult(description=outcome.result.description, messages=messages)

    server: Server[Any] = Server(
        "kronmcp",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        on_list_resources=list_resources,
        on_list_resource_templates=list_resource_templates,
        on_read_resource=read_resource,
        on_list_prompts=list_prompts,
        on_get_prompt=get_prompt,
    )
    manager = StreamableHTTPSessionManager(
        server,
        stateless=True,
        max_request_body_size=MAX_BODY,
        security_settings=TransportSecuritySettings(
            allowed_hosts=hosts, allowed_origins=origins or []
        ),
    )

    @asynccontextmanager
    async def lifespan(app: Starlette) -> Any:
        async with manager.run():
            yield

    stream_app = StreamableHTTPASGIApp(manager)
    scopes_hint = list(oauth.scopes) if oauth and oauth.scopes else None
    default_meta_url: Any = (
        cast(Any, f"{oauth.base_url}{WELL_KNOWN_ROOT}{path}") if oauth is not None else None
    )
    endpoint = RequireAuthMiddleware(
        stream_app, [], resource_metadata_url=default_meta_url, scopes_supported=scopes_hint
    )

    class _GatewayEndpoint:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            gw_meta_url: Any = None
            if oauth is not None:
                gw_id = str(scope.get("path_params", {}).get("gateway", ""))
                gw_meta_url = cast(Any, f"{oauth.base_url}{WELL_KNOWN_ROOT}/g/{gw_id}/mcp")
            guard_app = RequireAuthMiddleware(
                stream_app, [], resource_metadata_url=gw_meta_url, scopes_supported=scopes_hint
            )
            await guard_app(scope, receive, send)

    default_route = Route(path, endpoint=endpoint)
    gateway_route = (
        Route(gateway_path, endpoint=_GatewayEndpoint())
        if gateway_authenticate is not None
        else None
    )
    routes = [default_route, *([gateway_route] if gateway_route is not None else [])]

    return Starlette(
        routes=routes,
        middleware=[
            Middleware(
                _Observe,
                default_route=default_route,
                gateway_route=gateway_route,
                metrics=metrics,
            ),
            Middleware(
                AuthenticationMiddleware,
                backend=_BearerAuth(
                    authenticate, default_route, gateway_authenticate, gateway_route
                ),
                on_error=_refuse,
            ),
            Middleware(_OriginGuard),
            Middleware(_AtOnce, limits=limits),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=lifespan,
    )

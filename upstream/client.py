"""Descubrir y llamar a un servidor MCP por Streamable HTTP, en cualquier versión del protocolo.

Una conexión por operación: ninguna sesión se comparte entre personas. La credencial es la del
servidor; la de quien llama a KronMCP **nunca** se reenvía, como exige la especificación.
"""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from contextlib import asynccontextmanager
from typing import Any, cast

import httpx2
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.subscriptions import ResourceUpdated
from mcp_types import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    BlobResourceContents,
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitRequestURLParams,
    ElicitResult,
    Implementation,
    InputRequiredResult,
    InputResponses,
    Prompt,
    Resource,
    ResourceTemplate,
    TextResourceContents,
    Tool,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from core import net, telemetry
from core.elicitation import (
    ElicitationForm,
    ElicitationItem,
    ElicitationUrl,
    current_elicitation,
)
from core.errors import (
    BlockedAddress,
    KronError,
    UnsafeDefinition,
    UnsafeResponse,
    UpstreamRejected,
    UpstreamUnavailable,
    UpstreamUncertain,
)
from core.progress import current_reporter
from tools.capabilities import (
    PromptArg,
    PromptDefinition,
    PromptGetResult,
    PromptMessageData,
    ResourceContent,
    ResourceDefinition,
    ResourceReadResult,
    TemplateDefinition,
)
from tools.elicitation import validate_elicitation_challenge
from tools.model import Definition, Result
from tools.server import Discovery, Rejected, Server
from upstream.ids import unique_ids

# Ante una respuesta que no entiende, el SDK la cita en el registro: puede llevar datos personales
# o texto hecho para engañar a quien lo lea. Lo que falla se cuenta con ``_translate``.
for _name in ("mcp.client", "client"):
    logging.getLogger(_name).setLevel(logging.CRITICAL + 1)
MAX_TOOLS = 1000
MAX_PAGES = 50
MAX_TEXT = 8 * 1024 * 1024
# Lo que un servidor responde sin haber ejecutado nada. Un error interno (-32603) no lo asegura.
_REFUSALS = {PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS}
_NOT_SENT = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)


def _leaves(error: BaseException) -> Iterator[BaseException]:
    """El SDK agrupa los errores de sus tareas y encadena sus causas."""
    if isinstance(error, BaseExceptionGroup):
        for inner in error.exceptions:
            yield from _leaves(inner)
    else:
        yield error
        if error.__cause__ is not None:
            yield from _leaves(error.__cause__)


def _translate(error: Exception, *, sent: bool) -> KronError:
    """Sin el texto original: lo escribe el servidor y puede llevar datos o instrucciones."""
    leaves = list(_leaves(error))
    for leaf in leaves:
        if isinstance(leaf, BlockedAddress) or (isinstance(leaf, UnsafeResponse) and not sent):
            return leaf
    if not sent or any(isinstance(leaf, _NOT_SENT) for leaf in leaves):
        return UpstreamUnavailable("No se pudo conectar con el servidor de la herramienta.")
    for leaf in leaves:
        if isinstance(leaf, MCPError) and leaf.code in _REFUSALS:
            return UpstreamRejected(f"El servidor rechazó la llamada (código {leaf.code}).")
    return UpstreamUncertain(
        "El servidor no dio una respuesta válida. La operación pudo ejecutarse: compruébalo "
        "antes de repetirla."
    )


def _accept(tool: Tool) -> Definition | Rejected:
    try:
        return Definition.accept(
            tool.name,
            tool.input_schema,
            title=tool.title,
            description=tool.description,
            output_schema=tool.output_schema,
        )
    except UnsafeDefinition as error:
        return Rejected(tool.name, str(error))


def _accept_resource(resource: Resource) -> ResourceDefinition | Rejected:
    try:
        return ResourceDefinition.accept(
            resource.name,
            str(resource.uri),
            title=resource.title,
            description=resource.description,
            mime_type=resource.mime_type,
        )
    except UnsafeDefinition as error:
        return Rejected(resource.name, str(error))


def _accept_template(template: ResourceTemplate) -> TemplateDefinition | Rejected:
    try:
        return TemplateDefinition.accept(
            template.name,
            template.uri_template,
            title=template.title,
            description=template.description,
            mime_type=template.mime_type,
        )
    except UnsafeDefinition as error:
        return Rejected(template.name, str(error))


def _accept_prompt(prompt: Prompt) -> PromptDefinition | Rejected:
    try:
        args = tuple(
            PromptArg(
                name=arg.name,
                title=arg.title,
                description=arg.description,
                required=bool(arg.required),
            )
            for arg in (prompt.arguments or ())
        )
        return PromptDefinition.accept(
            prompt.name,
            title=prompt.title,
            description=prompt.description,
            arguments=args,
        )
    except UnsafeDefinition as error:
        return Rejected(prompt.name, str(error))


def _unsupported(error: Exception) -> bool:
    return any(
        isinstance(leaf, MCPError) and leaf.code in {METHOD_NOT_FOUND, INVALID_REQUEST}
        for leaf in _leaves(error)
    )


class Upstream:
    def __init__(self, guard: net.Guard, *, timeout: float = 30) -> None:
        self._guard = guard
        self._timeout = timeout

    @asynccontextmanager
    async def _connect(self, server: Server) -> AsyncIterator[Client]:
        if server.protocol is None:
            mode = "auto"
        else:
            mode = server.protocol if server.protocol in MODERN_PROTOCOL_VERSIONS else "legacy"
        headers: dict[str, str] = {}
        if server.credential:
            headers[server.credential.header] = server.credential.value.reveal()
        telemetry.inject_trace_headers(headers)
        async with (
            net.client(self._guard, headers=headers, seconds=self._timeout) as http,
            Client(
                unique_ids(streamable_http_client(server.url, http_client=http)),
                mode=mode,
                client_info=Implementation(name="kronmcp", version="0"),
                read_timeout_seconds=self._timeout,
                # Valida con «jsonschema», que un esquema hostil puede bloquear. Lo hace el motor.
                validate_tool_results=False,
                cache=None,
            ) as client,
        ):
            yield client

    async def discover(self, server: Server) -> Discovery:
        """Lee herramientas, recursos, plantillas y prompts. Lo rechazado vuelve con motivo."""
        found: list[Tool] = []
        raw_resources: list[Resource] = []
        raw_templates: list[ResourceTemplate] = []
        raw_prompts: list[Prompt] = []
        overflow: str | None = None
        try:
            async with self._connect(server) as client:
                cursor = None
                for _ in range(MAX_PAGES):
                    page = await client.list_tools(cursor=cursor)
                    found += page.tools
                    cursor = page.next_cursor
                    if cursor is None or len(found) > MAX_TOOLS:
                        break
                if cursor is not None or len(found) > MAX_TOOLS:
                    overflow = f"El servidor ofrece más de {MAX_TOOLS} herramientas o páginas."

                # Recursos, plantillas y prompts: opcionales si el servidor solo sirve herramientas.
                if overflow is None:
                    res_cursor: str | None = None
                    try:
                        for _ in range(MAX_PAGES):
                            res_page = await client.list_resources(cursor=res_cursor)
                            raw_resources += res_page.resources
                            res_cursor = res_page.next_cursor
                            if res_cursor is None or len(raw_resources) > MAX_TOOLS:
                                break
                    except Exception as exc:
                        if not _unsupported(exc):
                            raise
                        raw_resources = []
                        res_cursor = None
                    if res_cursor is not None or len(raw_resources) > MAX_TOOLS:
                        overflow = f"El servidor ofrece más de {MAX_TOOLS} recursos o páginas."

                if overflow is None:
                    tpl_cursor: str | None = None
                    try:
                        for _ in range(MAX_PAGES):
                            tpl_page = await client.list_resource_templates(cursor=tpl_cursor)
                            raw_templates += tpl_page.resource_templates
                            tpl_cursor = tpl_page.next_cursor
                            if tpl_cursor is None or len(raw_templates) > MAX_TOOLS:
                                break
                    except Exception as exc:
                        if not _unsupported(exc):
                            raise
                        raw_templates = []
                        tpl_cursor = None
                    if tpl_cursor is not None or len(raw_templates) > MAX_TOOLS:
                        overflow = f"El servidor ofrece más de {MAX_TOOLS} plantillas o páginas."

                if overflow is None:
                    prm_cursor: str | None = None
                    try:
                        for _ in range(MAX_PAGES):
                            prm_page = await client.list_prompts(cursor=prm_cursor)
                            raw_prompts += prm_page.prompts
                            prm_cursor = prm_page.next_cursor
                            if prm_cursor is None or len(raw_prompts) > MAX_TOOLS:
                                break
                    except Exception as exc:
                        if not _unsupported(exc):
                            raise
                        raw_prompts = []
                        prm_cursor = None
                    if prm_cursor is not None or len(raw_prompts) > MAX_TOOLS:
                        overflow = f"El servidor ofrece más de {MAX_TOOLS} prompts o páginas."

                protocol, info = client.protocol_version, client.server_info
        except KronError:
            raise
        except Exception as error:
            raise _translate(error, sent=False) from error

        if overflow is not None:
            raise UpstreamRejected(overflow)

        judged = [_accept(tool) for tool in found]
        accepted = [item for item in judged if isinstance(item, Definition)]
        rejected = [item for item in judged if isinstance(item, Rejected)]

        j_res = [_accept_resource(item) for item in raw_resources]
        acc_res = [item for item in j_res if isinstance(item, ResourceDefinition)]
        rejected += [item for item in j_res if isinstance(item, Rejected)]

        j_tpl = [_accept_template(item) for item in raw_templates]
        acc_tpl = [item for item in j_tpl if isinstance(item, TemplateDefinition)]
        rejected += [item for item in j_tpl if isinstance(item, Rejected)]

        j_prm = [_accept_prompt(item) for item in raw_prompts]
        acc_prm = [item for item in j_prm if isinstance(item, PromptDefinition)]
        rejected += [item for item in j_prm if isinstance(item, Rejected)]

        total_size = (
            sum(len(item.text) for item in accepted)
            + sum(len(item.text) for item in acc_res)
            + sum(len(item.text) for item in acc_tpl)
            + sum(len(item.text) for item in acc_prm)
        )
        if total_size > MAX_TEXT:
            raise UpstreamRejected("Las definiciones del servidor ocupan demasiado.")

        names = [item.name for item in accepted]
        repeated = {name for name in names if names.count(name) > 1}
        res_uris = [item.uri for item in acc_res]
        rep_res = {u for u in res_uris if res_uris.count(u) > 1}
        tpl_uris = [item.uri_template for item in acc_tpl]
        rep_tpl = {u for u in tpl_uris if tpl_uris.count(u) > 1}
        prm_names = [item.name for item in acc_prm]
        rep_prm = {n for n in prm_names if prm_names.count(n) > 1}

        return Discovery(
            protocol=protocol,
            name=info.name if info else None,
            version=info.version if info else None,
            tools=tuple(item for item in accepted if item.name not in repeated),
            rejected=(
                *rejected,
                *(Rejected(n, "Nombre repetido.") for n in sorted(repeated)),
                *(Rejected(u, "URI de recurso repetida.") for u in sorted(rep_res)),
                *(Rejected(u, "Plantilla de URI repetida.") for u in sorted(rep_tpl)),
                *(Rejected(n, "Nombre de prompt repetido.") for n in sorted(rep_prm)),
            ),
            resources=tuple(item for item in acc_res if item.uri not in rep_res),
            resource_templates=tuple(item for item in acc_tpl if item.uri_template not in rep_tpl),
            prompts=tuple(item for item in acc_prm if item.name not in rep_prm),
        )

    async def call(self, server: Server, tool: str, arguments: dict[str, Any]) -> Result:
        """Una llamada, un envío. Nunca se repite: el servidor pudo haberla ejecutado."""
        sent = False
        with telemetry.span(
            "kronmcp.upstream.call",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "mcp.method.name": "tools/call",
                "kronmcp.server": server.slug,
                "kronmcp.upstream.tool": tool,
                "kronmcp.upstream.protocol": server.protocol or "auto",
            },
        ) as current_span:
            try:
                reporter = current_reporter()
                continuation = current_elicitation()
                input_responses: InputResponses | None = None
                upstream_state: str | None = None
                if continuation is not None:
                    input_responses = {
                        key: ElicitResult(action=cast(Any, reply.action), content=reply.content)
                        for key, reply in continuation.responses.items()
                    }
                    upstream_state = continuation.upstream_state
                async with self._connect(server) as client:
                    sent = True
                    answer = await client.session.call_tool(
                        tool,
                        arguments,
                        progress_callback=reporter,
                        input_responses=input_responses,
                        request_state=upstream_state,
                        allow_input_required=True,
                    )
            except Exception as error:
                translated = _translate(error, sent=sent)
                telemetry.mark_error(current_span, translated.code)
                raise translated from error
            if isinstance(answer, InputRequiredResult):
                raw_requests = answer.input_requests or {}
                if not raw_requests:
                    refused = UpstreamRejected("El servidor pidió una interacción vacía.")
                    telemetry.mark_error(current_span, refused.code)
                    raise refused
                items: list[ElicitationItem] = []
                for req_key, req in raw_requests.items():
                    if not isinstance(req, ElicitRequest):
                        # Sampling y roots están obsoletos en MCP y nunca se reenvían.
                        refused = UpstreamRejected("El servidor pidió una interacción no admitida.")
                        telemetry.mark_error(current_span, refused.code)
                        raise refused
                    if isinstance(req.params, ElicitRequestFormParams):
                        items.append(
                            ElicitationItem(
                                key=req_key,
                                form=ElicitationForm(
                                    message=req.params.message,
                                    requested_schema=dict(req.params.requested_schema),
                                ),
                            )
                        )
                    elif isinstance(req.params, ElicitRequestURLParams):
                        items.append(
                            ElicitationItem(
                                key=req_key,
                                url=ElicitationUrl(
                                    message=req.params.message,
                                    url=req.params.url,
                                    elicitation_id=req.params.elicitation_id,
                                ),
                            )
                        )
                    else:
                        refused = UpstreamRejected(
                            "El servidor pidió un modo de interacción no admitido."
                        )
                        telemetry.mark_error(current_span, refused.code)
                        raise refused
                try:
                    challenge = validate_elicitation_challenge(
                        server.slug, items, answer.request_state
                    )
                except UnsafeDefinition:
                    refused = UpstreamRejected("La solicitud de datos del servidor no es segura.")
                    telemetry.mark_error(current_span, refused.code)
                    raise refused from None
                return Result((), None, False, elicitation=challenge)
            if answer.is_error:
                telemetry.mark_error(current_span, "tool_error")
            blocks = [
                block.model_dump(mode="json", by_alias=True, exclude_none=True)
                for block in answer.content
            ]
            for block in blocks:
                block.pop("_meta", None)
            return Result(tuple(blocks), answer.structured_content, answer.is_error)

    async def read_resource(self, server: Server, uri: str) -> ResourceReadResult:
        """Lee un recurso del servidor remoto sin reenviar credenciales de cliente ni _meta."""
        sent = False
        with telemetry.span(
            "kronmcp.upstream.read_resource",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "mcp.method.name": "resources/read",
                "kronmcp.server": server.slug,
                "kronmcp.upstream.protocol": server.protocol or "auto",
            },
        ) as current_span:
            try:
                async with self._connect(server) as client:
                    sent = True
                    answer = await client.read_resource(uri)
            except Exception as error:
                translated = _translate(error, sent=sent)
                telemetry.mark_error(current_span, translated.code)
                raise translated from error
            contents: list[ResourceContent] = []
            size = 0
            for item in answer.contents:
                if isinstance(item, TextResourceContents):
                    size += len(item.text)
                    contents.append(
                        ResourceContent(uri=str(item.uri), mime_type=item.mime_type, text=item.text)
                    )
                elif isinstance(item, BlobResourceContents):
                    size += len(item.blob)
                    contents.append(
                        ResourceContent(uri=str(item.uri), mime_type=item.mime_type, blob=item.blob)
                    )
            if size > MAX_TEXT:
                raise UnsafeResponse("El contenido del recurso supera el tamaño máximo permitido.")
            return ResourceReadResult(tuple(contents))

    async def get_prompt(
        self, server: Server, name: str, arguments: dict[str, str]
    ) -> PromptGetResult:
        """Obtiene un prompt del servidor remoto sin incluir argumentos en trazas ni _meta."""
        sent = False
        with telemetry.span(
            "kronmcp.upstream.get_prompt",
            kind=telemetry.SpanKind.CLIENT,
            attributes={
                "mcp.method.name": "prompts/get",
                "kronmcp.server": server.slug,
                "kronmcp.upstream.prompt": name,
                "kronmcp.upstream.protocol": server.protocol or "auto",
            },
        ) as current_span:
            try:
                async with self._connect(server) as client:
                    sent = True
                    answer = await client.get_prompt(name, arguments or None)
            except Exception as error:
                translated = _translate(error, sent=sent)
                telemetry.mark_error(current_span, translated.code)
                raise translated from error
            messages: list[PromptMessageData] = []
            for msg in answer.messages:
                dumped = msg.content.model_dump(mode="json", by_alias=True, exclude_none=True)
                dumped.pop("_meta", None)
                messages.append(PromptMessageData(role=msg.role, content=dumped))
            return PromptGetResult(description=answer.description, messages=tuple(messages))

    async def listen_resources(
        self,
        server: Server,
        uris: Sequence[str],
        on_update: Callable[[str], Awaitable[None]],
    ) -> None:
        """Escucha avisos de recursos actualizados en servidores MCP 2026-07-28."""
        allowed = frozenset(uris)
        if not allowed:
            return
        try:
            async with (
                self._connect(server) as client,
                client.listen(resource_subscriptions=list(allowed)) as sub,
            ):
                async for event in sub:
                    if isinstance(event, ResourceUpdated) and event.uri in allowed:
                        await on_update(event.uri)
        except Exception:
            # Si el servidor remoto no soporta subscriptions/listen o corta el flujo,
            # la suscripción local de cambios en KronMCP continúa sin romperse.
            return

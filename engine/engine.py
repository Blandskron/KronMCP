"""Cada herramienta publicada es una capacidad de Agnara. Su plan se compila al llamarla.

Agnara aporta el orden (permiso, aprobación, entrada, ejecución), el plazo, la cancelación y los
errores sin detalles internos. Aquí solo se traducen herramientas dinámicas a sus contratos
públicos: el esquema llega en JSON, no como una función con tipos (ADR-02).
"""

import asyncio
import hashlib
import json
import logging
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Protocol

from agnara import (
    CapabilityDefinition,
    CapabilityId,
    Confirmation,
    ConfirmationEvidence,
    ConfirmationVerdict,
    JsonSchema,
    Principal,
    Risk,
    SchemaError,
    TypeSchema,
    ValidationError,
)
from agnara.di import DIContainer, DIRegistry
from agnara.execution import (
    ExecutionContext,
    ExecutionPlan,
    Failure,
    FailureCode,
    Invocation,
    Success,
)
from agnara.execution import invoke_result as run

from core import telemetry
from core.errors import InvalidResult, KronError, UnknownTool, UnsafeDefinition
from engine.resilience import Resilience
from tools.capabilities import (
    PromptGetResult,
    PromptPublication,
    ResourcePublication,
    ResourceReadResult,
    TemplatePublication,
)
from tools.model import NEEDS_APPROVAL, Publication, Result
from tools.schema import Checker, InvalidValue

LOGGER = logging.getLogger("kronmcp.calls")


class Arguments(dict[str, Any]):
    """Los argumentos de una llamada, ya validados. Marca qué parámetro lleva el esquema."""


class Invoke(Protocol):
    """Ejecuta de verdad: un servidor MCP hoy; una API o un agente, después."""

    async def __call__(self, publication: Publication, arguments: dict[str, Any]) -> Result: ...


class ReadResource(Protocol):
    """Lee un recurso del servidor remoto por su URI upstream ya validada."""

    async def __call__(self, server: str, uri: str) -> ResourceReadResult: ...


class GetPrompt(Protocol):
    """Obtiene un prompt del servidor remoto con argumentos ya validados."""

    async def __call__(
        self, server: str, name: str, arguments: dict[str, str]
    ) -> PromptGetResult: ...


@dataclass(frozen=True)
class Identity:
    """Quién llama y qué herramientas, recursos, plantillas y prompts tiene concedidos."""

    id: str
    tools: frozenset[str]
    resources: frozenset[str] = frozenset()
    templates: frozenset[str] = frozenset()
    prompts: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Outcome:
    """Con ``code``, la llamada no dio un resultado utilizable."""

    execution: str
    result: Result | None = None
    code: str | None = None
    message: str = ""


@dataclass(frozen=True)
class ResourceOutcome:
    execution: str
    result: ResourceReadResult | None = None
    code: str | None = None
    message: str = ""


@dataclass(frozen=True)
class PromptOutcome:
    execution: str
    result: PromptGetResult | None = None
    code: str | None = None
    message: str = ""


@dataclass(frozen=True)
class Record:
    """Rastro de una llamada. Sin argumentos ni resultado: pueden llevar datos personales."""

    execution: str
    request: str | None
    identity: str
    tool: str
    server: str
    outcome: str
    milliseconds: int


def log(record: Record) -> None:
    entry: dict[str, Any] = {"event": "tool.call", **vars(record)}
    if ids := telemetry.current_trace_ids():
        entry["trace_id"], entry["span_id"] = ids
    LOGGER.info(json.dumps(entry, ensure_ascii=False))


class _Schema:
    """El esquema de una herramienta, con la forma que Agnara espera de un tipo."""

    def __init__(self, publication: Publication) -> None:
        self._document = publication.definition.input.document
        self._checker = Checker(publication.definition.input)

    def validate(self, value: object) -> Any:
        try:
            self._checker.check(value)
        except InvalidValue as error:
            raise ValidationError(str(error), path=error.path) from None
        return value

    def json_schema(self) -> JsonSchema:
        return self._document


class _Adapter:
    def __init__(self, schema: _Schema) -> None:
        self._schema = schema

    def supports(self, annotation: Any) -> bool:
        return annotation is Arguments

    def compile(self, annotation: Any) -> TypeSchema:
        if not self.supports(annotation):
            raise SchemaError("solo describe los argumentos de una herramienta")
        return self._schema


class _NoApprovals:
    """Aún no hay aprobaciones (E5): nada las concede, así que lo que las pide no se ejecuta."""

    async def verify(
        self,
        evidence: ConfirmationEvidence,
        *,
        capability_id: CapabilityId,
        invocation: Invocation,
        principal: Principal,
    ) -> ConfirmationVerdict:
        return ConfirmationVerdict.INVALID


def _capability(name: str) -> CapabilityId:
    """Agnara exige identificadores de Python; la huella evita que «a-b» y «a_b» coincidan."""
    digest = hashlib.sha256(name.encode()).hexdigest()[:8]
    return CapabilityId("tools", f"t_{name.replace('-', '_')}_{digest}")


def _compile(
    publication: Publication,
    invoke: Invoke,
    resilience: Resilience | None = None,
    server_key: Callable[[Publication], str] | None = None,
) -> ExecutionPlan:
    output = publication.definition.output
    checker = Checker(output) if output else None

    async def handler(arguments: Arguments) -> Result | Failure:
        try:
            payload = dict(arguments)
            if resilience is not None:
                key = server_key(publication) if server_key else publication.server
                result = await resilience.call(key, publication, invoke, payload)
            else:
                result = await invoke(publication, payload)
            if checker and not result.is_error and result.elicitation is None:
                try:
                    checker.check(result.structured)
                except InvalidValue:
                    raise InvalidResult(
                        "La herramienta se ejecutó, pero su resultado no cumple lo que declara."
                    ) from None
            return result
        except KronError as error:
            return Failure(FailureCode.UNAVAILABLE, str(error), details={"reason": error.code})

    definition = CapabilityDefinition.declare(
        id=_capability(publication.name),
        handler=handler,
        description=publication.definition.description,
        scopes={publication.name},
        effects=publication.effects,
        risk=Risk.HIGH if publication.effects & NEEDS_APPROVAL else Risk.LOW,
        confirmation=Confirmation.REQUIRED if publication.needs_approval else Confirmation.NEVER,
    )
    return ExecutionPlan.compile(
        definition,
        DIRegistry(),
        confirmation_verifier=_NoApprovals(),
        schema_adapter=_Adapter(_Schema(publication)),
    )


# Lo que se dice por cada fallo de Agnara. Los demás conservan un texto genérico.
_FAILURES = {
    FailureCode.FORBIDDEN: ("forbidden", "No tienes permiso para usar esta herramienta."),
    FailureCode.INTERACTION_REQUIRED: (
        "approval_required",
        "Esta herramienta necesita la aprobación de una persona y no se ha ejecutado.",
    ),
    FailureCode.TIMEOUT: (
        "timeout",
        "Se agotó el tiempo. La operación pudo ejecutarse: compruébalo antes de repetirla.",
    ),
}


def _outcome(value: Success[object] | Failure, execution: str) -> Outcome:
    if isinstance(value, Failure):
        if value.code in _FAILURES:
            code, message = _FAILURES[value.code]
        elif value.code is FailureCode.INVALID_INPUT:
            code, message = "invalid_input", value.message
        elif reason := value.details.get("reason"):
            code, message = str(reason), value.message
        else:
            code, message = "internal_failure", "La herramienta no se pudo ejecutar."
        return Outcome(execution, code=code, message=message)
    if not isinstance(value.value, Result):  # pragma: no cover
        raise TypeError("el plan devolvió algo que no es un resultado")
    return Outcome(execution, result=value.value)


class Engine:
    """Lo publicado no cambia dentro de un motor: para cambiarlo se construye otro."""

    def __init__(
        self,
        publications: Iterable[Publication],
        invoke: Invoke,
        *,
        timeout: float = 30,
        observe: Callable[[Record], None] = log,
        resilience: Resilience | None = None,
        server_key: Callable[[Publication], str] | None = None,
        resources: Iterable[ResourcePublication] = (),
        templates: Iterable[TemplatePublication] = (),
        prompts: Iterable[PromptPublication] = (),
        read_resource: ReadResource | None = None,
        get_prompt: GetPrompt | None = None,
    ) -> None:
        # Orden estable: los clientes guardan la lista y los modelos reutilizan su contexto.
        ordered = sorted(publications, key=lambda item: item.name)
        published = {item.name: item for item in ordered}
        if len(published) != len(ordered):
            raise ValueError("dos herramientas publicadas comparten nombre")
        self._published: Mapping[str, Publication] = MappingProxyType(published)
        self._resources: Mapping[str, ResourcePublication] = MappingProxyType(
            {item.uri: item for item in sorted(resources, key=lambda r: r.uri)}
        )
        self._templates: Mapping[str, TemplatePublication] = MappingProxyType(
            {item.uri_template: item for item in sorted(templates, key=lambda t: t.uri_template)}
        )
        self._prompts: Mapping[str, PromptPublication] = MappingProxyType(
            {item.name: item for item in sorted(prompts, key=lambda p: p.name)}
        )
        self._invoke = invoke
        self._read_resource = read_resource
        self._get_prompt = get_prompt
        # Solo de lo que se llama: hay un motor por petición, y listar no necesita ninguno.
        self._plans: dict[str, ExecutionPlan] = {}
        self._timeout = timeout
        self._observe = observe
        self._resilience = resilience
        self._server_key = server_key
        self._container = DIContainer(DIRegistry())

    def visible(self, identity: Identity) -> tuple[Publication, ...]:
        """Se lista exactamente lo que se puede usar."""
        return tuple(item for name, item in self._published.items() if name in identity.tools)

    def visible_resources(self, identity: Identity) -> tuple[ResourcePublication, ...]:
        return tuple(item for uri, item in self._resources.items() if uri in identity.resources)

    def visible_templates(self, identity: Identity) -> tuple[TemplatePublication, ...]:
        return tuple(item for tpl, item in self._templates.items() if tpl in identity.templates)

    def visible_prompts(self, identity: Identity) -> tuple[PromptPublication, ...]:
        return tuple(item for name, item in self._prompts.items() if name in identity.prompts)

    def server_for_tool(self, identity: Identity, name: str) -> str | None:
        """Slug del servidor que atiende una herramienta concedida a ``identity``."""
        publication = self._published.get(name)
        if publication is None or name not in identity.tools:
            return None
        return publication.server

    async def call(
        self,
        identity: Identity,
        name: str,
        arguments: Mapping[str, Any],
        *,
        request: str | None = None,
    ) -> Outcome:
        publication = self._published.get(name)
        if publication is None or name not in identity.tools:
            raise UnknownTool("No existe esa herramienta.")
        plan = self._plans.get(name)
        if plan is None:
            plan = self._plans[name] = _compile(
                publication, self._invoke, self._resilience, self._server_key
            )
        invocation = Invocation(
            capability_id=plan.definition.id,
            payload={"arguments": dict(arguments)},
            metadata={},
            deadline=asyncio.get_running_loop().time() + self._timeout,
        )
        context = ExecutionContext(
            invocation,
            self._container,
            tracking_id=request,
            # Agnara vuelve a comprobar el permiso: este módulo no es la única barrera.
            principal=Principal(identity.id, scopes=identity.tools),
        )
        started = time.monotonic()
        outcome = "cancelled"
        attrs: dict[str, Any] = {
            "kronmcp.execution_id": context.execution_id,
            "kronmcp.tool": name,
            "kronmcp.server": publication.server,
            "kronmcp.repeatable": publication.repeatable,
        }
        if request is not None:
            attrs["kronmcp.request_id"] = request
        with telemetry.span("kronmcp.engine.call", attributes=attrs) as current_span:
            try:
                value: Success[object] | Failure = await run(plan, context)
                answer = _outcome(value, context.execution_id)
                if answer.result is not None and answer.result.elicitation is not None:
                    outcome = "input_required"
                else:
                    tool_failed = answer.result is not None and answer.result.is_error
                    outcome = answer.code or ("tool_error" if tool_failed else "ok")
                return answer
            finally:
                duration_ms = round((time.monotonic() - started) * 1000)
                current_span.set_attribute("kronmcp.outcome", outcome)
                current_span.set_attribute("kronmcp.duration_ms", duration_ms)
                if outcome != "ok":
                    telemetry.mark_error(current_span, outcome)
                self._observe(
                    Record(
                        execution=context.execution_id,
                        request=request,
                        identity=identity.id,
                        tool=name,
                        server=publication.server,
                        outcome=outcome,
                        milliseconds=duration_ms,
                    )
                )

    async def read(
        self, identity: Identity, public_uri: str, *, request: str | None = None
    ) -> ResourceOutcome:
        """Lee un recurso fijo o por plantilla concedido a ``identity`` con plazo y registro."""
        server_slug = ""
        upstream_uri = ""
        needs_approval = False
        log_name = ""

        res_pub = self._resources.get(public_uri)
        if res_pub is not None and public_uri in identity.resources:
            server_slug = res_pub.server
            upstream_uri = res_pub.definition.uri
            needs_approval = res_pub.needs_approval
            log_name = f"resource:{res_pub.uri}"
        else:
            for tpl_uri, tpl_pub in self._templates.items():
                if tpl_uri not in identity.templates:
                    continue
                expanded = tpl_pub.match_and_expand(public_uri)
                if expanded is not None:
                    server_slug = tpl_pub.server
                    upstream_uri = expanded
                    needs_approval = tpl_pub.needs_approval
                    # Solo la plantilla, nunca los parámetros del cliente (A-11).
                    log_name = f"template:{tpl_pub.uri_template}"
                    break
        if not server_slug:
            raise UnknownTool("No existe ese recurso.")

        execution = uuid.uuid4().hex
        started = time.monotonic()
        outcome = "cancelled"
        with telemetry.span(
            "kronmcp.engine.read_resource",
            attributes={
                "kronmcp.execution_id": execution,
                "kronmcp.server": server_slug,
                "kronmcp.resource": log_name,
            },
        ) as current_span:
            try:
                if needs_approval:
                    outcome = "approval_required"
                    return ResourceOutcome(
                        execution,
                        code="approval_required",
                        message=(
                            "Este recurso necesita la aprobación de una persona y no se ha leído."
                        ),
                    )
                if self._read_resource is None:
                    outcome = "internal_failure"
                    return ResourceOutcome(
                        execution,
                        code="internal_failure",
                        message="No hay lector de recursos configurado.",
                    )
                try:
                    data = await asyncio.wait_for(
                        self._read_resource(server_slug, upstream_uri), timeout=self._timeout
                    )
                except TimeoutError:
                    outcome = "timeout"
                    return ResourceOutcome(
                        execution, code="timeout", message="Se agotó el tiempo al leer el recurso."
                    )
                except KronError as error:
                    outcome = error.code
                    return ResourceOutcome(execution, code=error.code, message=str(error))
                outcome = "ok"
                return ResourceOutcome(execution, result=data)
            finally:
                duration_ms = round((time.monotonic() - started) * 1000)
                current_span.set_attribute("kronmcp.outcome", outcome)
                current_span.set_attribute("kronmcp.duration_ms", duration_ms)
                if outcome != "ok":
                    telemetry.mark_error(current_span, outcome)
                self._observe(
                    Record(
                        execution=execution,
                        request=request,
                        identity=identity.id,
                        tool=log_name,
                        server=server_slug,
                        outcome=outcome,
                        milliseconds=duration_ms,
                    )
                )

    async def prompt(
        self,
        identity: Identity,
        name: str,
        arguments: Mapping[str, Any],
        *,
        request: str | None = None,
    ) -> PromptOutcome:
        """Obtiene un prompt concedido a ``identity`` validando argumentos, plazo y registro."""
        pub = self._prompts.get(name)
        if pub is None or name not in identity.prompts:
            raise UnknownTool("No existe ese prompt.")

        execution = uuid.uuid4().hex
        started = time.monotonic()
        outcome = "cancelled"
        log_name = f"prompt:{pub.name}"
        with telemetry.span(
            "kronmcp.engine.get_prompt",
            attributes={
                "kronmcp.execution_id": execution,
                "kronmcp.server": pub.server,
                "kronmcp.prompt": pub.name,
            },
        ) as current_span:
            try:
                if pub.needs_approval:
                    outcome = "approval_required"
                    return PromptOutcome(
                        execution,
                        code="approval_required",
                        message="Este prompt necesita la aprobación de una persona.",
                    )
                try:
                    clean_args = pub.validate_arguments(arguments)
                except UnsafeDefinition as error:
                    outcome = "invalid_input"
                    return PromptOutcome(execution, code="invalid_input", message=str(error))
                if self._get_prompt is None:
                    outcome = "internal_failure"
                    return PromptOutcome(
                        execution,
                        code="internal_failure",
                        message="No hay lector de prompts configurado.",
                    )
                try:
                    data = await asyncio.wait_for(
                        self._get_prompt(pub.server, pub.definition.name, clean_args),
                        timeout=self._timeout,
                    )
                except TimeoutError:
                    outcome = "timeout"
                    return PromptOutcome(
                        execution, code="timeout", message="Se agotó el tiempo al pedir el prompt."
                    )
                except KronError as error:
                    outcome = error.code
                    return PromptOutcome(execution, code=error.code, message=str(error))
                outcome = "ok"
                return PromptOutcome(execution, result=data)
            finally:
                duration_ms = round((time.monotonic() - started) * 1000)
                current_span.set_attribute("kronmcp.outcome", outcome)
                current_span.set_attribute("kronmcp.duration_ms", duration_ms)
                if outcome != "ok":
                    telemetry.mark_error(current_span, outcome)
                self._observe(
                    Record(
                        execution=execution,
                        request=request,
                        identity=identity.id,
                        tool=log_name,
                        server=pub.server,
                        outcome=outcome,
                        milliseconds=duration_ms,
                    )
                )

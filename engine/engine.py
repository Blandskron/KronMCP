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
from core.errors import InvalidResult, KronError, UnknownTool
from engine.resilience import Resilience
from tools.model import NEEDS_APPROVAL, Publication, Result
from tools.schema import Checker, InvalidValue

LOGGER = logging.getLogger("kronmcp.calls")


class Arguments(dict[str, Any]):
    """Los argumentos de una llamada, ya validados. Marca qué parámetro lleva el esquema."""


class Invoke(Protocol):
    """Ejecuta de verdad: un servidor MCP hoy; una API o un agente, después."""

    async def __call__(self, publication: Publication, arguments: dict[str, Any]) -> Result: ...


@dataclass(frozen=True)
class Identity:
    """Quién llama y qué herramientas tiene concedidas, por su nombre público."""

    id: str
    tools: frozenset[str]


@dataclass(frozen=True)
class Outcome:
    """Con ``code``, la llamada no dio un resultado utilizable."""

    execution: str
    result: Result | None = None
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
            if checker and not result.is_error:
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
    ) -> None:
        # Orden estable: los clientes guardan la lista y los modelos reutilizan su contexto.
        ordered = sorted(publications, key=lambda item: item.name)
        published = {item.name: item for item in ordered}
        if len(published) != len(ordered):
            raise ValueError("dos herramientas publicadas comparten nombre")
        self._published: Mapping[str, Publication] = MappingProxyType(published)
        self._invoke = invoke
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

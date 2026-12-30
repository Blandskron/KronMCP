"""Observabilidad sin secretos: trazas OpenTelemetry (W3C Trace Context) y métricas Prometheus.

Lo opcional nace apagado: sin configurar exportador, OpenTelemetry no abre conexiones ni crea
hilos; el extremo ``/metrics`` responde 404 salvo activación explícita (``KRONMCP_METRICS=true``).

Regla de seguridad: ningún secreto (``Secret``), credencial, argumento ni resultado de herramienta
entra en atributos de span, eventos, etiquetas de métricas ni exportaciones OTLP.
"""

from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

import httpx2
from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Span, StatusCode
from opentelemetry.trace import SpanKind as SpanKind
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram
from prometheus_client.exposition import generate_latest

from core.secret import Secret

TRACER_NAME = "kronmcp"
_PROPAGATOR = TraceContextTextMapPropagator()
_MAX_ATTR = 128
_ACTIVE_PROVIDER: TracerProvider | None = None

_OTLP_KINDS = {
    SpanKind.INTERNAL: 1,
    SpanKind.SERVER: 2,
    SpanKind.CLIENT: 3,
    SpanKind.PRODUCER: 4,
    SpanKind.CONSUMER: 5,
}
_HEALTH_STATES = ("healthy", "degraded", "unhealthy")
_CIRCUIT_STATES = ("closed", "open", "half_open")
_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0, 30.0)


def _safe_value(value: Any) -> str | int | float | bool | None:
    """Acepta solo escalares técnicos acotados. Nunca ``Secret`` ni textos con control."""
    if isinstance(value, Secret):
        raise TypeError("un secreto nunca puede entrar en una traza")
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if len(value) > _MAX_ATTR or not value.isprintable():
            return None
        return value
    return None


def _safe_attributes(attributes: Mapping[str, Any] | None) -> dict[str, str | int | float | bool]:
    if not attributes:
        return {}
    clean: dict[str, str | int | float | bool] = {}
    for key, value in attributes.items():
        checked = _safe_value(value)
        if checked is not None:
            clean[key] = checked
    return clean


def tracer() -> trace.Tracer:
    if _ACTIVE_PROVIDER is not None:
        return _ACTIVE_PROVIDER.get_tracer(TRACER_NAME)
    return trace.get_tracer(TRACER_NAME)


def current_trace_ids() -> tuple[str, str] | None:
    """``(trace_id, span_id)`` en hexadecimal si hay una traza válida activa."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def extract_trace_headers(headers: Mapping[str, str]) -> Context | None:
    """Extrae el contexto W3C ``traceparent``/``tracestate`` de cabeceras HTTP entrantes."""
    lowered = {
        k.lower(): v for k, v in headers.items() if k.lower() in {"traceparent", "tracestate"}
    }
    if not lowered:
        return None
    ctx = _PROPAGATOR.extract(lowered)
    if not trace.get_current_span(ctx).get_span_context().is_valid:
        return None
    return ctx


def inject_trace_headers(headers: dict[str, str]) -> None:
    """Propaga ``traceparent``/``tracestate`` hacia un servidor saliente sin pisar credenciales."""
    carrier: dict[str, str] = {}
    _PROPAGATOR.inject(carrier)
    existing = {k.lower() for k in headers}
    for key, value in carrier.items():
        if key.lower() not in existing:
            headers[key] = value


@contextmanager
def span(
    name: str,
    *,
    kind: SpanKind = SpanKind.INTERNAL,
    attributes: Mapping[str, Any] | None = None,
    context: Context | None = None,
) -> Iterator[Span]:
    """Abre un span sin registrar excepciones crudas (pueden llevar datos ajenos o secretos)."""
    with tracer().start_as_current_span(
        name,
        context=context,
        kind=kind,
        attributes=_safe_attributes(attributes),
        record_exception=False,
        set_status_on_exception=False,
    ) as current:
        yield current


def mark_error(current: Span, code: str) -> None:
    """Marca un span como fallido solo con un código canónico, nunca con texto libre."""
    safe = _safe_value(code)
    label = safe if isinstance(safe, str) else "error"
    current.set_attribute("error.type", label)
    current.set_status(StatusCode.ERROR, label)


def _otlp_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def _otlp_attributes(attributes: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not attributes:
        return []
    return [{"key": key, "value": _otlp_value(value)} for key, value in attributes.items()]


_SAFE_THIRD_PARTY_ATTRS = frozenset(
    {
        "mcp.method.name",
        "mcp.protocol.version",
        "jsonrpc.request.id",
        "gen_ai.operation.name",
        "gen_ai.tool.name",
        "error.type",
        "rpc.response.status_code",
    }
)


def encode_otlp_json(spans: Sequence[ReadableSpan]) -> dict[str, Any]:
    """Codifica spans en formato estándar OTLP/HTTP JSON (``resourceSpans``), sin texto ajeno."""
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    resource_attrs: list[dict[str, Any]] = []
    for item in spans:
        ctx = item.get_span_context()
        if ctx is None or not ctx.is_valid:
            continue
        if not resource_attrs and item.resource is not None:
            resource_attrs = _otlp_attributes(item.resource.attributes)
        scope = item.instrumentation_scope
        scope_name = scope.name if scope else TRACER_NAME
        scope_key = (scope_name, (scope.version or "") if scope else "")
        own = scope_name == TRACER_NAME
        raw_attrs = item.attributes or {}
        attrs = (
            raw_attrs
            if own
            else {k: v for k, v in raw_attrs.items() if k in _SAFE_THIRD_PARTY_ATTRS}
        )
        status: dict[str, Any] = {"code": item.status.status_code.value}
        # Solo los spans propios llevan código canónico en description; los de terceros pueden
        # citar texto de error de un servidor remoto.
        if own and item.status.description:
            status["message"] = item.status.description
        encoded: dict[str, Any] = {
            "traceId": f"{ctx.trace_id:032x}",
            "spanId": f"{ctx.span_id:016x}",
            "name": item.name,
            "kind": _OTLP_KINDS.get(item.kind, 1),
            "startTimeUnixNano": str(item.start_time or 0),
            "endTimeUnixNano": str(item.end_time or 0),
            "attributes": _otlp_attributes(attrs),
            "status": status,
        }
        if item.parent is not None and item.parent.is_valid:
            encoded["parentSpanId"] = f"{item.parent.span_id:016x}"
        grouped.setdefault(scope_key, []).append(encoded)
    scope_spans = [
        {"scope": {"name": name, "version": version}, "spans": items}
        for (name, version), items in grouped.items()
    ]
    return {
        "resourceSpans": [{"resource": {"attributes": resource_attrs}, "scopeSpans": scope_spans}]
        if scope_spans
        else []
    }


class OtlpHttpExporter(SpanExporter):
    """Exportador OTLP/HTTP JSON sobre ``httpx2``; un colector caído nunca para el gateway."""

    def __init__(self, endpoint: str, *, timeout: float = 5.0) -> None:
        self._endpoint = endpoint
        self._client = httpx2.Client(timeout=timeout)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        payload = encode_otlp_json(spans)
        if not payload["resourceSpans"]:
            return SpanExportResult.SUCCESS
        try:
            response = self._client.post(
                self._endpoint,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
            if 200 <= response.status_code < 300:
                return SpanExportResult.SUCCESS
            return SpanExportResult.FAILURE
        except httpx2.HTTPError:
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        self._client.close()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


def configure_tracing(
    endpoint: str, *, service_name: str = "kronmcp", service_version: str = "0.0.0"
) -> TracerProvider:
    """Instala un ``TracerProvider`` con exportación OTLP/HTTP JSON hacia ``endpoint``."""
    global _ACTIVE_PROVIDER
    resource = Resource.create({"service.name": service_name, "service.version": service_version})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OtlpHttpExporter(endpoint)))
    _ACTIVE_PROVIDER = provider
    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        trace.set_tracer_provider(provider)
    return provider


def shutdown_tracing(provider: TracerProvider) -> None:
    """Vuelca los spans pendientes, cierra el exportador y libera el proveedor activo."""
    global _ACTIVE_PROVIDER
    try:
        provider.shutdown()
    finally:
        if _ACTIVE_PROVIDER is provider:
            _ACTIVE_PROVIDER = None


def _status_class(status_code: int) -> str:
    if 100 <= status_code < 600:
        return f"{status_code // 100}xx"
    return "other"


class Metrics:
    """Métricas de Prometheus con etiquetas acotadas y sin datos de organizaciones ni secretos."""

    def __init__(self) -> None:
        self._registry = CollectorRegistry()
        self._http_requests = Counter(
            "kronmcp_http_requests_total",
            "Peticiones HTTP atendidas por el gateway MCP.",
            labelnames=("route", "method", "status_class"),
            registry=self._registry,
        )
        self._http_duration = Histogram(
            "kronmcp_http_request_duration_seconds",
            "Duración de las peticiones HTTP en el gateway MCP.",
            labelnames=("route", "method"),
            buckets=_DURATION_BUCKETS,
            registry=self._registry,
        )
        self._tool_calls = Counter(
            "kronmcp_tool_calls_total",
            "Llamadas a herramientas ejecutadas por resultado canónico.",
            labelnames=("outcome",),
            registry=self._registry,
        )
        self._tool_duration = Histogram(
            "kronmcp_tool_call_duration_seconds",
            "Duración de las llamadas a herramientas por resultado canónico.",
            labelnames=("outcome",),
            buckets=_DURATION_BUCKETS,
            registry=self._registry,
        )
        self._retries = Counter(
            "kronmcp_resilience_retries_total",
            "Reintentos realizados en herramientas declaradas repetibles.",
            registry=self._registry,
        )
        self._rejected = Counter(
            "kronmcp_resilience_rejected_total",
            "Llamadas cortadas al instante por resiliencia (circuit_open o server_busy).",
            labelnames=("reason",),
            registry=self._registry,
        )
        self._servers_health = Gauge(
            "kronmcp_servers_health",
            "Servidores observados en cada estado de salud.",
            labelnames=("status",),
            registry=self._registry,
        )
        self._servers_circuit = Gauge(
            "kronmcp_servers_circuit",
            "Servidores observados en cada estado del cortocircuito.",
            labelnames=("state",),
            registry=self._registry,
        )
        self._servers_in_flight = Gauge(
            "kronmcp_servers_in_flight",
            "Llamadas actualmente en curso hacia servidores remotos.",
            registry=self._registry,
        )
        for status in _HEALTH_STATES:
            self._servers_health.labels(status=status).set(0)
        for state in _CIRCUIT_STATES:
            self._servers_circuit.labels(state=state).set(0)
        self._servers_in_flight.set(0)

    def observe_http(self, route: str, method: str, status_code: int, seconds: float) -> None:
        self._http_requests.labels(
            route=route, method=method.upper(), status_class=_status_class(status_code)
        ).inc()
        self._http_duration.labels(route=route, method=method.upper()).observe(max(0.0, seconds))

    def observe_tool(self, outcome: str, seconds: float) -> None:
        self._tool_calls.labels(outcome=outcome).inc()
        self._tool_duration.labels(outcome=outcome).observe(max(0.0, seconds))

    def observe_retry(self) -> None:
        self._retries.inc()

    def observe_rejection(self, reason: str) -> None:
        self._rejected.labels(reason=reason).inc()

    def render(self, server_health: Iterable[Any] = ()) -> tuple[bytes, str]:
        """Actualiza los indicadores de salud y devuelve el texto de exposición Prometheus."""
        by_health = dict.fromkeys(_HEALTH_STATES, 0)
        by_circuit = dict.fromkeys(_CIRCUIT_STATES, 0)
        in_flight = 0
        for item in server_health:
            status = str(item.status)
            circuit = str(item.circuit)
            if status in by_health:
                by_health[status] += 1
            if circuit in by_circuit:
                by_circuit[circuit] += 1
            in_flight += int(item.in_flight)
        for status, count in by_health.items():
            self._servers_health.labels(status=status).set(count)
        for state, count in by_circuit.items():
            self._servers_circuit.labels(state=state).set(count)
        self._servers_in_flight.set(in_flight)
        return generate_latest(self._registry), CONTENT_TYPE_LATEST

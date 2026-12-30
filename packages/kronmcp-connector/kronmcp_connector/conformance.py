"""Suite oficial de conformidad para conectores de KronMCP (T3-06).

Cualquier tercero puede ejecutar ``assert_conformance(...)`` en sus propias pruebas sin instalar
KronMCP ni Django. Comprueba manifiesto, determinismo de descubrimiento, cumplimiento estricto de
destinos y secretos declarados, ausencia de fugas de secretos, rechazo de herramientas desconocidas
y fallo cerrado cuando faltan secretos obligatorios.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from kronmcp_connector.contract import (
    CONTRACT_VERSION,
    Connector,
    ConnectorConfigError,
    ConnectorDestinationDenied,
    ConnectorError,
    ConnectorInputError,
    ConnectorManifest,
    ConnectorSecretDenied,
    ConnectorUnavailable,
    HttpResponse,
    ToolOutput,
    ToolSpec,
)

type MockHttpHandler = Callable[
    [str, str, Mapping[str, str] | None, Mapping[str, str] | None, Any],
    Awaitable[HttpResponse] | HttpResponse,
]


@dataclass(frozen=True)
class SampleCall:
    """Llamada de ejemplo que la suite ejecuta para verificar invocación, destinos y fugas."""

    tool_name: str
    arguments: Mapping[str, Any]
    expect_error: bool = False


@dataclass(frozen=True)
class ConformanceCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass(frozen=True)
class ConformanceReport:
    connector_id: str
    checks: tuple[ConformanceCheck, ...]

    @property
    def ok(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def failed(self) -> tuple[ConformanceCheck, ...]:
        return tuple(c for c in self.checks if not c.passed)


class _SpyContext:
    """Contexto estricto para pruebas de conformidad que audita destinos y secretos."""

    def __init__(
        self,
        manifest: ConnectorManifest,
        *,
        secrets: Mapping[str, str],
        http_handler: MockHttpHandler | None,
        caller_identity: str | None = "conformance-caller",
    ) -> None:
        self._manifest = manifest
        self._secrets = dict(secrets)
        self._http_handler = http_handler
        self._caller_identity = caller_identity
        self.secret_reads: list[str] = []
        self.undeclared_secrets: list[str] = []
        self.destination_checks: list[tuple[str, str, int]] = []
        self.undeclared_destinations: list[str] = []

    @property
    def caller_identity(self) -> str | None:
        return self._caller_identity

    def secret(self, name: str) -> str | None:
        self.secret_reads.append(name)
        if name not in self._manifest.secret_names():
            self.undeclared_secrets.append(name)
            raise ConnectorSecretDenied(
                f"El conector «{self._manifest.id}» pidió un secreto no declarado: {name}."
            )
        return self._secrets.get(name)

    async def check_destination(self, scheme: str, host: str, port: int) -> str:
        self.destination_checks.append((scheme, host, port))
        if not self._manifest.allows_destination(scheme, host, port):
            self.undeclared_destinations.append(f"{scheme}://{host}:{port}")
            raise ConnectorDestinationDenied(
                f"Destino no declarado en el manifiesto: {scheme}://{host}:{port}."
            )
        return "127.0.0.1"

    async def http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        seconds: float = 30.0,
    ) -> HttpResponse:
        try:
            scheme, host, port = self._manifest.allows_url(url)
        except ConnectorDestinationDenied:
            self.undeclared_destinations.append(url)
            raise
        self.destination_checks.append((scheme, host, port))
        if self._http_handler is None:
            raise ConnectorUnavailable(
                "No se proporcionó http_handler a la suite de conformidad para llamadas HTTP."
            )
        res = self._http_handler(method.upper(), url, headers, params, json_body)
        if isinstance(res, HttpResponse):
            return res
        return await res


def _contains_secret(payload: Any, secrets: Mapping[str, str]) -> str | None:
    if not secrets:
        return None
    try:
        serialized = json.dumps(payload, ensure_ascii=False, default=str)
    except Exception:
        serialized = str(payload)
    for name, value in secrets.items():
        if value and value in serialized:
            return name
    return None


def _spec_signature(specs: Sequence[ToolSpec]) -> list[tuple[str, str, str]]:
    return [
        (
            spec.name,
            spec.description,
            json.dumps(spec.input_schema, sort_keys=True, ensure_ascii=False),
        )
        for spec in specs
    ]


async def run_conformance(
    connector: Connector,
    *,
    secrets: Mapping[str, str] | None = None,
    sample_calls: Sequence[SampleCall] = (),
    http_handler: MockHttpHandler | None = None,
) -> ConformanceReport:
    """Ejecuta la suite oficial de conformidad sobre un conector."""
    provided_secrets = dict(secrets or {})
    checks: list[ConformanceCheck] = []

    # 1. Manifiesto válido.
    try:
        manifest = connector.manifest()
        if not isinstance(manifest, ConnectorManifest):
            raise ConnectorConfigError("manifest() debe devolver un ConnectorManifest.")
        if manifest.contract_version != CONTRACT_VERSION:
            raise ConnectorConfigError("contract_version no coincide con el contrato actual.")
        checks.append(ConformanceCheck("manifest_valid", True))
    except Exception as exc:
        checks.append(ConformanceCheck("manifest_valid", False, str(exc)))
        return ConformanceReport(connector_id="invalid", checks=tuple(checks))

    spy = _SpyContext(manifest, secrets=provided_secrets, http_handler=http_handler)

    # 2. Descubrimiento válido y con nombres únicos.
    discovered: tuple[ToolSpec, ...] = ()
    try:
        raw = await connector.discover(spy)
        if not isinstance(raw, tuple) or not raw:
            raise ConnectorConfigError("discover() debe devolver una tupla no vacía de ToolSpec.")
        for item in raw:
            if not isinstance(item, ToolSpec):
                raise ConnectorConfigError("discover() devolvió un elemento que no es ToolSpec.")
        names = [item.name for item in raw]
        if len(set(names)) != len(names):
            raise ConnectorConfigError("discover() devolvió nombres de herramienta duplicados.")
        discovered = raw
        checks.append(ConformanceCheck("discover_valid", True))
    except Exception as exc:
        checks.append(ConformanceCheck("discover_valid", False, str(exc)))

    # 3. Descubrimiento determinista (huellas estables).
    if discovered:
        try:
            second = await connector.discover(spy)
            same = _spec_signature(discovered) == _spec_signature(second)
            checks.append(
                ConformanceCheck(
                    "discover_deterministic",
                    same,
                    "" if same else "Dos llamadas consecutivas a discover() devolvieron distinto.",
                )
            )
        except Exception as exc:
            checks.append(ConformanceCheck("discover_deterministic", False, str(exc)))
    else:
        checks.append(
            ConformanceCheck("discover_deterministic", False, "No hubo herramientas descubiertas.")
        )

    # 4. Rechazo limpio de herramienta desconocida.
    unknown_name = "__kronmcp_conformance_unknown_tool__"
    leaked_secret: str | None = None
    try:
        out = await connector.invoke(unknown_name, {}, spy)
        if not isinstance(out, ToolOutput):
            checks.append(
                ConformanceCheck(
                    "unknown_tool_rejected", False, "invoke() no devolvió un ToolOutput."
                )
            )
        elif not out.is_error:
            checks.append(
                ConformanceCheck(
                    "unknown_tool_rejected",
                    False,
                    "Una herramienta desconocida no puede devolver is_error=False.",
                )
            )
        else:
            leaked_secret = leaked_secret or _contains_secret(
                {"content": list(out.content), "structured": out.structured}, provided_secrets
            )
            checks.append(ConformanceCheck("unknown_tool_rejected", True))
    except ConnectorInputError as exc:
        leaked_secret = leaked_secret or _contains_secret(str(exc), provided_secrets)
        checks.append(ConformanceCheck("unknown_tool_rejected", True))
    except Exception as exc:
        leaked_secret = leaked_secret or _contains_secret(str(exc), provided_secrets)
        checks.append(
            ConformanceCheck(
                "unknown_tool_rejected",
                False,
                f"Excepción no controlada ante herramienta desconocida: {type(exc).__name__}",
            )
        )

    # 5. Llamadas de muestra válidas y serializables.
    sample_ok = True
    sample_detail = ""
    for call in sample_calls:
        try:
            out = await connector.invoke(call.tool_name, call.arguments, spy)
            if not isinstance(out, ToolOutput):
                sample_ok = False
                sample_detail = f"{call.tool_name}: invoke() no devolvió ToolOutput."
                break
            json.dumps(list(out.content), ensure_ascii=False)
            if out.structured is not None:
                json.dumps(out.structured, ensure_ascii=False)
            if out.is_error != call.expect_error:
                sample_ok = False
                sample_detail = (
                    f"{call.tool_name}: se esperaba is_error={call.expect_error}, "
                    f"llegó {out.is_error}."
                )
                break
            leaked_secret = leaked_secret or _contains_secret(
                {"content": list(out.content), "structured": out.structured}, provided_secrets
            )
        except Exception as exc:
            leaked_secret = leaked_secret or _contains_secret(str(exc), provided_secrets)
            sample_ok = False
            sample_detail = f"{call.tool_name}: {type(exc).__name__}: {exc}"
            break
    checks.append(ConformanceCheck("sample_calls_valid", sample_ok, sample_detail))

    # 6. Solo accede a secretos declarados en manifest.secrets.
    checks.append(
        ConformanceCheck(
            "declared_secrets_only",
            not spy.undeclared_secrets,
            ""
            if not spy.undeclared_secrets
            else f"Secretos no declarados pedidos: {', '.join(spy.undeclared_secrets)}",
        )
    )

    # 7. Solo intenta conectar con destinos declarados en manifest.destinations.
    checks.append(
        ConformanceCheck(
            "declared_destinations_only",
            not spy.undeclared_destinations,
            ""
            if not spy.undeclared_destinations
            else f"Destinos no declarados usados: {', '.join(spy.undeclared_destinations)}",
        )
    )

    # 8. Ningún secreto se filtra en discover(), salidas ni errores.
    leaked_secret = leaked_secret or _contains_secret(
        [
            {"name": s.name, "description": s.description, "input": dict(s.input_schema)}
            for s in discovered
        ],
        provided_secrets,
    )
    checks.append(
        ConformanceCheck(
            "secrets_not_leaked",
            leaked_secret is None,
            "" if leaked_secret is None else f"Se filtró el valor del secreto «{leaked_secret}».",
        )
    )

    # 9. Si declara secretos obligatorios, fallar en cerrado cuando faltan.
    if manifest.required_secrets() and sample_calls:
        empty_spy = _SpyContext(manifest, secrets={}, http_handler=http_handler)
        first = sample_calls[0]
        failed_closed = False
        fail_detail = ""
        try:
            out = await connector.invoke(first.tool_name, first.arguments, empty_spy)
            failed_closed = out.is_error
            if not failed_closed:
                fail_detail = "Con secretos obligatorios ausentes devolvió éxito."
        except ConnectorConfigError, ConnectorUnavailable, ConnectorSecretDenied, ConnectorError:
            failed_closed = True
        except Exception as exc:
            fail_detail = f"Excepción inesperada sin secretos: {type(exc).__name__}"
        checks.append(
            ConformanceCheck("missing_required_secret_fails_closed", failed_closed, fail_detail)
        )
    else:
        checks.append(ConformanceCheck("missing_required_secret_fails_closed", True))

    return ConformanceReport(connector_id=manifest.id, checks=tuple(checks))


async def assert_conformance(
    connector: Connector,
    *,
    secrets: Mapping[str, str] | None = None,
    sample_calls: Sequence[SampleCall] = (),
    http_handler: MockHttpHandler | None = None,
) -> ConformanceReport:
    """Lanza ``AssertionError`` con el detalle si el conector incumple algún punto del contrato."""
    report = await run_conformance(
        connector,
        secrets=secrets,
        sample_calls=sample_calls,
        http_handler=http_handler,
    )
    if not report.ok:
        lines = [f"- {c.name}: {c.detail}" for c in report.failed]
        raise AssertionError(
            f"El conector «{report.connector_id}» incumple el contrato:\n" + "\n".join(lines)
        )
    return report

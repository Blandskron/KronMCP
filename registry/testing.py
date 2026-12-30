"""Prueba real, simulación e historial sin secretos de herramientas aceptadas (T1-11 y T2-08).

Reglas invariables:
- La ejecución real exige confirmación explícita y pasa por el mismo motor que los clientes MCP.
- La simulación valida entrada, política, aprobación y reglas de destino sin abrir credenciales
  ni hacer peticiones de red.
- El historial persistido (``PlaygroundRun``) registra solo metadatos y tiempos: jamás guarda
  argumentos, resultados, credenciales ni texto libre ajeno (SECURITY.md, A-11).
"""

import ipaddress
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from django.db import transaction

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.errors import KronError
from registry.models import PlaygroundMode, PlaygroundRun, ServerTool, State
from registry.upstream_auth import resolve_server_for_caller
from tenancy.models import Organization
from tenancy.network import effective_private_servers
from tools.model import Effect, Publication, Result, namespaced
from tools.schema import Checker, InvalidValue
from tools.server import Server


class CannotTest(KronError):
    code = "cannot_test"


class RealExecutionNotConfirmed(KronError):
    code = "real_execution_not_confirmed"


@dataclass(frozen=True)
class ToolTestOutcome:
    """Resultado de una ejecución real controlada desde el plano de control."""

    execution: str
    tool_name: str
    milliseconds: int
    result: Result | None = None
    code: str | None = None
    message: str = ""

    @property
    def ok(self) -> bool:
        return self.code is None and (self.result is None or not self.result.is_error)

    @property
    def outcome_label(self) -> str:
        if self.code:
            return self.code
        if self.result is not None and self.result.is_error:
            return "tool_error"
        return "ok"


@dataclass(frozen=True)
class ToolSimulationOutcome:
    """Resultado de una simulación sin red ni efectos secundarios."""

    execution: str
    tool_name: str
    would_execute: bool
    valid_input: bool
    needs_approval: bool
    effects: tuple[str, ...]
    repeatable: bool
    milliseconds: int
    code: str | None = None
    message: str = ""
    operation_preview: str | None = None

    @property
    def outcome_label(self) -> str:
        if self.code:
            return self.code
        return "would_execute" if self.would_execute else "blocked"


class ToolRunner(Protocol):
    """Contrato para ejecutar una publicación a través del motor real."""

    def __call__(
        self,
        publication: Publication,
        server: Server,
        arguments: Mapping[str, Any],
        *,
        actor_id: str,
        server_id: str,
        private_servers: frozenset[str],
        timeout: float = 30.0,
    ) -> ToolTestOutcome: ...


def publication_for_test(tool: ServerTool) -> Publication:
    """Construye la publicación desde la revisión aceptada del mismo modo que el gateway."""
    if tool.accepted is None:
        raise CannotTest("Antes de probarla hay que revisarla y aceptarla.")
    if tool.state is State.MISSING:
        raise CannotTest("El servidor ya no ofrece esa herramienta.")
    try:
        name = tool.public_name or namespaced(tool.server.slug, tool.name)
    except ValueError:
        name = f"{tool.server.slug}__tool_{tool.id.hex[:8]}"
    return Publication(
        name=name,
        server=tool.server.slug,
        definition=tool.accepted.content,
        effects=frozenset(Effect(item) for item in tool.accepted.effects),
        repeatable=tool.accepted.repeatable,
    )


def _static_destination_check(url: str, private_servers: frozenset[str]) -> str | None:
    """Comprueba reglas estáticas de destino (HTTPS y destinos privados) sin resolver DNS."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        return "La dirección del servidor no es válida."
    default_port = 443 if scheme == "https" else 80
    port = parts.port or default_port
    host_port = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    in_private_allowlist = host_port in private_servers
    if scheme == "http" and not in_private_allowlist:
        return (
            "La salida protegida exige HTTPS para direcciones fuera de los destinos privados "
            "permitidos para esta organización."
        )
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host in {"localhost", "localhost.localdomain"} and not in_private_allowlist:
            return "El destino local no está autorizado en la política de red de esta organización."
        return None
    if not ip.is_global and not in_private_allowlist:
        return (
            "La IP privada o local no está autorizada en la política de red de esta organización."
        )
    return None


def simulate_tool_test(
    tool: ServerTool,
    arguments: Mapping[str, Any],
    by: Author,
    *,
    installation_private: frozenset[str],
) -> ToolSimulationOutcome:
    """Simula validación, aprobación y política de red sin abrir credenciales ni salir a la red."""
    actor = authorize(
        by, Permission.SERVER_VIEW, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    if not isinstance(arguments, Mapping):
        raise CannotTest("Los argumentos deben formar un objeto JSON.")
    current = (
        ServerTool.objects.in_organization(tool.organization)
        .select_related("server", "accepted", "organization")
        .filter(pk=tool.pk)
        .first()
    )
    if current is None:
        raise CannotTest("Esa herramienta no existe en esta organización.")
    publication = publication_for_test(current)
    private_servers = effective_private_servers(current.organization, installation_private)

    started = time.monotonic()
    execution = f"sim-{uuid.uuid4().hex[:12]}"
    valid_input = True
    would_execute = True
    code: str | None = None
    message = "Simulación correcta: la llamada cumple esquema, política y red (no se ha ejecutado)."
    operation_preview: str | None = None

    try:
        Checker(publication.definition.input).check(dict(arguments))
    except InvalidValue as exc:
        valid_input = False
        would_execute = False
        code = "invalid_input"
        message = str(exc)

    if valid_input and publication.definition.operation is not None:
        op = publication.definition.operation
        # Solo la plantilla declarada: nunca interpola valores que puedan ser secretos.
        operation_preview = str(op)
        try:
            op.target(dict(arguments))
        except InvalidValue as exc:
            valid_input = False
            would_execute = False
            code = "invalid_input"
            message = str(exc)

    if valid_input and publication.needs_approval:
        would_execute = False
        code = "approval_required"
        message = "Esta herramienta necesita la aprobación de una persona y no se ejecutaría."

    if would_execute:
        net_error = _static_destination_check(current.server.url, private_servers)
        if net_error is not None:
            would_execute = False
            code = "unsafe_destination"
            message = net_error

    elapsed = round((time.monotonic() - started) * 1000)
    outcome = ToolSimulationOutcome(
        execution=execution,
        tool_name=publication.name,
        would_execute=would_execute,
        valid_input=valid_input,
        needs_approval=publication.needs_approval,
        effects=tuple(sorted(e.value for e in publication.effects)),
        repeatable=publication.repeatable,
        milliseconds=elapsed,
        code=code,
        message=message,
        operation_preview=operation_preview,
    )
    with transaction.atomic():
        PlaygroundRun.objects.create(
            organization=current.organization,
            tool=current,
            actor_type=str(actor.type),
            actor_id=actor.id,
            mode=PlaygroundMode.SIMULATE.value,
            execution_id=outcome.execution,
            tool_name=outcome.tool_name,
            outcome=outcome.outcome_label,
            argument_count=len(arguments),
            milliseconds=outcome.milliseconds,
        )
        record(
            "tool.simulated",
            actor,
            target=str(current.id),
            organization=current.organization_id,
            execution=outcome.execution,
            outcome=outcome.outcome_label,
        )
    return outcome


def run_tool_test(
    tool: ServerTool,
    arguments: Mapping[str, Any],
    by: Author,
    *,
    confirmed_real: bool,
    runner: ToolRunner,
    installation_private: frozenset[str],
    timeout: float = 30.0,
) -> ToolTestOutcome:
    """Ejecuta una herramienta aceptada de verdad, respetando permisos, red y aprobaciones."""
    actor = authorize(
        by, Permission.TOOL_PUBLISH, tool.organization, server_id=tool.server_id, tool_id=tool.pk
    )
    if not confirmed_real:
        raise RealExecutionNotConfirmed(
            "Debes confirmar explícitamente que esta prueba realiza una ejecución real."
        )
    if not isinstance(arguments, Mapping):
        raise CannotTest("Los argumentos deben formar un objeto JSON.")
    current = (
        ServerTool.objects.in_organization(tool.organization)
        .select_related("server", "accepted", "organization")
        .filter(pk=tool.pk)
        .first()
    )
    if current is None:
        raise CannotTest("Esa herramienta no existe en esta organización.")
    publication = publication_for_test(current)
    server = resolve_server_for_caller(current.server, installation_private=installation_private)
    private_servers = effective_private_servers(current.organization, installation_private)
    actor_label = f"user:{actor.id}" if actor.id is not None else "server"

    # Fuera de la transacción: un servidor lento no retiene conexiones ni bloqueos de base.
    outcome = runner(
        publication,
        server,
        dict(arguments),
        actor_id=actor_label,
        server_id=str(current.server_id),
        private_servers=private_servers,
        timeout=timeout,
    )
    with transaction.atomic():
        PlaygroundRun.objects.create(
            organization=current.organization,
            tool=current,
            actor_type=str(actor.type),
            actor_id=actor.id,
            mode=PlaygroundMode.REAL.value,
            execution_id=outcome.execution,
            tool_name=outcome.tool_name,
            outcome=outcome.outcome_label,
            argument_count=len(arguments),
            milliseconds=outcome.milliseconds,
        )
        record(
            "tool.tested",
            actor,
            target=str(current.id),
            organization=current.organization_id,
            execution=outcome.execution,
            outcome=outcome.outcome_label,
        )
    return outcome


def list_playground_history(
    organization: Organization,
    by: Author,
    *,
    tool: ServerTool | None = None,
    limit: int = 50,
) -> list[PlaygroundRun]:
    """Devuelve el historial sin secretos de simulaciones y pruebas reales de una organización."""
    if tool is not None:
        authorize(
            by, Permission.SERVER_VIEW, organization, server_id=tool.server_id, tool_id=tool.pk
        )
    else:
        authorize(by, Permission.SERVER_VIEW, organization)
    qs = (
        PlaygroundRun.objects.in_organization(organization)
        .select_related("tool", "tool__server")
        .order_by("-id")
    )
    if tool is not None:
        qs = qs.filter(tool=tool)
    return list(qs[: max(1, min(limit, 100))])

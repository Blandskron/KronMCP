"""Prueba real de una herramienta aceptada con las mismas reglas que un cliente MCP (T1-11).

Reglas invariables:
- Requiere confirmación explícita de que es una ejecución real.
- Solo ejecuta la última revisión aceptada y ofrecida, nunca una definición sin revisar.
- Pasa por el mismo motor (validación de entrada/salida, bloqueo de aprobación, red de la
  organización, resiliencia y registro sin argumentos ni resultados).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from django.db import transaction

from access.permissions import authorize
from access.policy import Permission
from access.services import Author
from audit.services import record
from core.errors import KronError
from registry.models import ServerTool, State
from registry.services import reach
from tenancy.network import effective_private_servers
from tools.model import Effect, Publication, Result, namespaced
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
    server = reach(current.server)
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
        record(
            "tool.tested",
            actor,
            target=str(current.id),
            organization=current.organization_id,
            execution=outcome.execution,
            outcome=outcome.outcome_label,
        )
    return outcome

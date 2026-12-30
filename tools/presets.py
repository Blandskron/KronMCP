"""Plantillas verificadas para servicios que ya ofrecen servidor MCP oficial por HTTP (T3-08).

Regla de arquitectura (AGENTS.md / ADR-17): si un servicio ya tiene servidor MCP oficial, se
registra en vez de escribir un conector propio. Cada plantilla declara:
- Dirección oficial Streamable HTTP (o pista para despliegues propios como GitLab).
- Permisos mínimos recomendados en el proveedor (empezando por solo lectura).
- Clasificación sugerida por patrón de herramienta; la decisión final y la huella siempre son
  de la persona que revisa (ADR-08, ADR-22).
"""

import fnmatch
import json
from dataclasses import dataclass

from core.net import address
from tools.model import SLUG, Effect

_READ = (Effect.READ,)
_WRITE = (Effect.WRITE,)
_MODIFY = (Effect.MODIFY,)
_DELETE = (Effect.DELETE,)
_FINANCIAL_IRREV = (Effect.FINANCIAL, Effect.IRREVERSIBLE)
_DELETE_IRREV = (Effect.DELETE, Effect.IRREVERSIBLE)


@dataclass(frozen=True)
class ToolSuggestion:
    """Clasificación sugerida para nombres de herramienta que encajan con ``pattern``."""

    pattern: str
    effects: tuple[Effect, ...]
    reason: str


@dataclass(frozen=True)
class ServicePreset:
    """Plantilla de registro para un servicio externo con servidor MCP oficial por HTTP."""

    slug: str
    name: str
    url: str
    docs_url: str
    auth_mode: str
    env_var: str
    minimal_scopes: tuple[str, ...]
    write_scopes: tuple[str, ...]
    suggestions: tuple[ToolSuggestion, ...]
    notes: str
    self_hosted_hint: str = ""


PRESETS: tuple[ServicePreset, ...] = (
    ServicePreset(
        slug="github",
        name="GitHub",
        url="https://api.githubcopilot.com/mcp/",
        docs_url="https://github.com/github/github-mcp-server",
        auth_mode="oauth_or_pat",
        env_var="GITHUB_MCP_TOKEN",
        minimal_scopes=("metadata:read", "contents:read", "issues:read", "pull_requests:read"),
        write_scopes=("issues:write", "pull_requests:write"),
        suggestions=(
            ToolSuggestion("get_*", _READ, "Lectura de repositorios, incidencias o PRs."),
            ToolSuggestion("list_*", _READ, "Listado sin efectos secundarios."),
            ToolSuggestion("search_*", _READ, "Búsqueda en código, incidencias o usuarios."),
            ToolSuggestion("create_*", _WRITE, "Crea incidencias, comentarios o ramas."),
            ToolSuggestion("add_*", _WRITE, "Añade comentarios o etiquetas."),
            ToolSuggestion("update_*", _MODIFY, "Modifica incidencias, PRs o archivos."),
            ToolSuggestion("merge_*", _DELETE_IRREV, "Fusionar un PR altera la rama destino."),
            ToolSuggestion("delete_*", _DELETE_IRREV, "Borrado permanente en el repositorio."),
        ),
        notes=(
            "Usa un token de grano fino limitado a los repositorios necesarios o credenciales "
            "OAuth por persona en KronMCP."
        ),
    ),
    ServicePreset(
        slug="gitlab",
        name="GitLab",
        url="https://gitlab.com/api/v4/mcp",
        docs_url="https://docs.gitlab.com/user/gitlab_duo/model_context_protocol/mcp_server/",
        auth_mode="oauth_or_pat",
        env_var="GITLAB_MCP_TOKEN",
        minimal_scopes=("read_api",),
        write_scopes=("api",),
        suggestions=(
            ToolSuggestion("get_*", _READ, "Consulta proyectos, issues y merge requests."),
            ToolSuggestion("list_*", _READ, "Listado de recursos de solo lectura."),
            ToolSuggestion("search_*", _READ, "Búsqueda dentro del proyecto o grupo."),
            ToolSuggestion("create_*", _WRITE, "Crea notas, issues o merge requests."),
            ToolSuggestion("update_*", _MODIFY, "Edita issues o merge requests."),
            ToolSuggestion("merge_*", _DELETE_IRREV, "Fusionar cambios requiere aprobación."),
            ToolSuggestion("delete_*", _DELETE_IRREV, "Elimina recursos en GitLab."),
        ),
        notes="Admite instancias propias sustituyendo el host por https://<tu-gitlab>/api/v4/mcp.",
        self_hosted_hint="https://<tu-gitlab>/api/v4/mcp",
    ),
    ServicePreset(
        slug="slack",
        name="Slack",
        url="https://mcp.slack.com/mcp",
        docs_url="https://docs.slack.dev/ai/mcp-server/",
        auth_mode="oauth",
        env_var="SLACK_MCP_TOKEN",
        minimal_scopes=("channels:read", "channels:history", "users:read", "search:read"),
        write_scopes=("chat:write",),
        suggestions=(
            ToolSuggestion("search_*", _READ, "Busca mensajes o archivos visibles al usuario."),
            ToolSuggestion("list_*", _READ, "Lista canales o miembros."),
            ToolSuggestion("read_*", _READ, "Lee hilos o historial de un canal."),
            ToolSuggestion("get_*", _READ, "Consulta perfiles o detalles de canal."),
            ToolSuggestion("post_*", _WRITE, "Publica mensajes visibles a otras personas."),
            ToolSuggestion("send_*", _WRITE, "Envía mensajes a canales o usuarios."),
            ToolSuggestion("update_*", _MODIFY, "Edita mensajes existentes."),
            ToolSuggestion("delete_*", _DELETE, "Elimina mensajes publicados."),
        ),
        notes="Conviene usar credenciales OAuth por persona para respetar canales privados.",
    ),
    ServicePreset(
        slug="notion",
        name="Notion",
        url="https://mcp.notion.com/mcp",
        docs_url="https://developers.notion.com/docs/mcp",
        auth_mode="oauth",
        env_var="NOTION_MCP_TOKEN",
        minimal_scopes=("read_content", "read_comments"),
        write_scopes=("insert_content", "update_content"),
        suggestions=(
            ToolSuggestion("search*", _READ, "Busca páginas y bases de datos compartidas."),
            ToolSuggestion("fetch*", _READ, "Lee el contenido de una página o bloque."),
            ToolSuggestion("get_*", _READ, "Lee propiedades, bloques o comentarios."),
            ToolSuggestion("list_*", _READ, "Lista bases de datos o comentarios."),
            ToolSuggestion("create_*", _WRITE, "Crea páginas o comentarios nuevos."),
            ToolSuggestion("append_*", _WRITE, "Añade bloques al final de una página."),
            ToolSuggestion("update_*", _MODIFY, "Modifica propiedades o contenido."),
            ToolSuggestion("archive_*", _DELETE, "Archiva páginas o bases de datos."),
            ToolSuggestion("delete_*", _DELETE, "Elimina bloques o páginas."),
        ),
        notes="Comparte con la integración solo las páginas estrictamente necesarias.",
    ),
    ServicePreset(
        slug="atlassian",
        name="Atlassian (Jira y Confluence)",
        url="https://mcp.atlassian.com/v2/mcp",
        docs_url=(
            "https://support.atlassian.com/atlassian-ai-gateway/docs/"
            "get-started-with-the-atlassian-remote-mcp-server/"
        ),
        auth_mode="oauth",
        env_var="ATLASSIAN_MCP_TOKEN",
        minimal_scopes=("read:jira-work", "read:confluence-content.summary"),
        write_scopes=("write:jira-work", "write:confluence-content"),
        suggestions=(
            ToolSuggestion("get*", _READ, "Consulta incidencias de Jira o páginas de Confluence."),
            ToolSuggestion("search*", _READ, "Búsqueda JQL o CQL de solo lectura."),
            ToolSuggestion("list*", _READ, "Listado de proyectos, espacios o estados."),
            ToolSuggestion("create*", _WRITE, "Crea incidencias, comentarios o páginas."),
            ToolSuggestion("add*", _WRITE, "Añade comentarios o enlaces."),
            ToolSuggestion("edit*", _MODIFY, "Edita campos, estados o contenido."),
            ToolSuggestion("update*", _MODIFY, "Actualiza incidencias o páginas."),
            ToolSuggestion("transition*", _MODIFY, "Cambia el estado en el flujo de trabajo."),
            ToolSuggestion("delete*", _DELETE_IRREV, "Elimina incidencias o páginas."),
        ),
        notes=(
            "Requiere habilitar Rovo MCP Server en la administración de Atlassian y usar OAuth "
            "por persona para respetar los permisos por proyecto y espacio."
        ),
    ),
    ServicePreset(
        slug="linear",
        name="Linear",
        url="https://mcp.linear.app/mcp",
        docs_url="https://linear.app/docs/mcp",
        auth_mode="oauth_or_api_key",
        env_var="LINEAR_MCP_TOKEN",
        minimal_scopes=("read",),
        write_scopes=("write",),
        suggestions=(
            ToolSuggestion("list_*", _READ, "Lista incidencias, ciclos, equipos y proyectos."),
            ToolSuggestion("get_*", _READ, "Consulta detalles de una incidencia o proyecto."),
            ToolSuggestion("search_*", _READ, "Busca incidencias y documentos."),
            ToolSuggestion("create_*", _WRITE, "Crea incidencias o comentarios."),
            ToolSuggestion("update_*", _MODIFY, "Modifica estado, prioridad o asignación."),
            ToolSuggestion("delete_*", _DELETE, "Elimina incidencias o comentarios."),
        ),
        notes="Empieza con alcance «read»; añade «write» solo en flujos que creen o actualicen.",
    ),
    ServicePreset(
        slug="stripe",
        name="Stripe",
        url="https://mcp.stripe.com",
        docs_url="https://docs.stripe.com/mcp",
        auth_mode="oauth_or_restricted_key",
        env_var="STRIPE_MCP_TOKEN",
        minimal_scopes=("rak_customer_read", "rak_invoice_read", "rak_subscription_read"),
        write_scopes=("rak_payment_link_write", "rak_invoice_write"),
        suggestions=(
            ToolSuggestion("list_*", _READ, "Lista clientes, facturas o suscripciones."),
            ToolSuggestion("retrieve_*", _READ, "Consulta un objeto concreto sin modificarlo."),
            ToolSuggestion("get_*", _READ, "Lectura de saldo o documentación."),
            ToolSuggestion("search_*", _READ, "Búsqueda de clientes o facturas."),
            ToolSuggestion("create_refund*", _FINANCIAL_IRREV, "Devuelve dinero real: aprobar."),
            ToolSuggestion("create_payment*", _FINANCIAL_IRREV, "Genera cobros o enlaces de pago."),
            ToolSuggestion(
                "create_invoice*", _FINANCIAL_IRREV, "Emite facturas con efecto fiscal."
            ),
            ToolSuggestion(
                "finalize_*", _FINANCIAL_IRREV, "Finaliza facturas de forma irreversible."
            ),
            ToolSuggestion("cancel_*", _FINANCIAL_IRREV, "Cancela suscripciones o cobros."),
            ToolSuggestion("delete_*", _DELETE_IRREV, "Borrado de recursos en Stripe."),
        ),
        notes=(
            "Usa siempre una Restricted API Key de solo lectura primero. Cualquier operación con "
            "cobros o devoluciones debe clasificarse como «financial» / «irreversible»."
        ),
    ),
    ServicePreset(
        slug="sentry",
        name="Sentry",
        url="https://mcp.sentry.dev/mcp",
        docs_url="https://docs.sentry.io/product/sentry-mcp/",
        auth_mode="oauth",
        env_var="SENTRY_MCP_TOKEN",
        minimal_scopes=("org:read", "project:read", "event:read"),
        write_scopes=("event:write",),
        suggestions=(
            ToolSuggestion("find_*", _READ, "Busca organizaciones, proyectos o incidencias."),
            ToolSuggestion("get_*", _READ, "Lee eventos, trazas o detalles de un error."),
            ToolSuggestion("list_*", _READ, "Lista proyectos, versiones o alertas."),
            ToolSuggestion("search_*", _READ, "Consulta eventos y métricas."),
            ToolSuggestion("update_*", _MODIFY, "Asigna o cambia el estado de una incidencia."),
            ToolSuggestion("resolve_*", _MODIFY, "Marca una incidencia como resuelta."),
            ToolSuggestion("delete_*", _DELETE, "Elimina eventos o proyectos."),
        ),
        notes="Mantén el token en solo lectura salvo que quieras resolver o asignar issues.",
    ),
)

_BY_SLUG: dict[str, ServicePreset] = {item.slug: item for item in PRESETS}


def list_presets() -> tuple[ServicePreset, ...]:
    """Devuelve todas las plantillas oficiales de servidores MCP por HTTP."""
    return PRESETS


def get_preset(slug: str) -> ServicePreset | None:
    """Busca una plantilla por identificador (minúsculas)."""
    return _BY_SLUG.get(slug.strip().lower())


def suggest_effects(preset: ServicePreset, tool_name: str) -> tuple[Effect, ...]:
    """Sugiere efectos para un nombre de herramienta; devuelve vacío si no coincide ninguno.

    Nunca adivina «read» por defecto: ante la duda, quien revisa debe clasificar manualmente.
    """
    normalized = tool_name.strip().lower()
    for rule in preset.suggestions:
        if fnmatch.fnmatchcase(normalized, rule.pattern.lower()):
            return rule.effects
    return ()


def render_manifest_template(
    preset: ServicePreset,
    *,
    project: str = "mi-proyecto",
    url_override: str | None = None,
) -> str:
    """Genera un ``kronmcp.toml`` base sin conceder nada ni escribir secretos literales.

    La persona completa la inspección (``kronmcp inspect`` / ``kronmcp init``), revisa cada
    huella y decide explícitamente qué herramientas activar y a qué clientes concederlas.
    """
    clean_project = project.strip()
    if not SLUG.fullmatch(clean_project):
        raise ValueError("El nombre de proyecto debe usar solo minúsculas, cifras y guiones.")
    target_url = address(url_override) if url_override else preset.url
    if not target_url.startswith("https://"):
        raise ValueError("Las plantillas oficiales exigen una dirección HTTPS.")

    lines = [
        f"# Plantilla oficial de KronMCP para {preset.name} (T3-08).",
        f"# Documentación oficial: {preset.docs_url}",
        f"# Autenticación: {preset.auth_mode}. Define {preset.env_var} en el entorno.",
        f"# Permisos mínimos recomendados (solo lectura): {', '.join(preset.minimal_scopes)}",
    ]
    if preset.write_scopes:
        lines.append(
            f"# Permisos adicionales solo si habilitas escritura: {', '.join(preset.write_scopes)}"
        )
    if preset.self_hosted_hint:
        lines.append(f"# Instancia propia: {preset.self_hosted_hint}")
    lines.extend(
        [
            f"# Nota: {preset.notes}",
            "#",
            "# Pasos:",
            f"# 1. Exporta {preset.env_var} con los permisos mínimos arriba indicados.",
            (
                f"# 2. Ejecuta: kronmcp inspect {target_url} --slug {preset.slug} "
                f"--bearer-env {preset.env_var}"
            ),
            "# 3. Copia la huella real (fingerprint) y descomenta solo las herramientas revisadas.",
            "# 4. Aplica con: kronmcp plan -f kronmcp.toml && kronmcp apply -f kronmcp.toml",
            "",
            "version = 1",
            f"project = {json.dumps(clean_project)}",
            "",
            f"[servers.{preset.slug}]",
            f"mcp = {json.dumps(target_url)}",
            f"credential = {{ env = {json.dumps(preset.env_var)} }}",
            "",
            "# Clasificación sugerida por patrón (la decisión final siempre es tuya):",
        ]
    )
    for rule in preset.suggestions:
        effects_toml = ", ".join(json.dumps(e.value) for e in rule.effects)
        lines.append(f"#   {rule.pattern:<18} -> effects = [{effects_toml}]  # {rule.reason}")
    lines.extend(
        [
            "",
            f"#[servers.{preset.slug}.tools.ejemplo_lectura]",
            '#effects = ["read"]',
            '#fingerprint = "<copiar-desde-kronmcp-inspect>"',
            "",
            "#[clients.agente]",
            f'#tools = ["{preset.slug}__ejemplo_lectura"]',
            "",
        ]
    )
    return "\n".join(lines)

"""Lo que encuentra «kronmcp doctor»: códigos estables, su causa y qué hacer. Sin Django."""

from dataclasses import dataclass, field

FAIL, WARNING = "fail", "warning"

# Qué hacer, por código. Los de servidor son los de ``core.errors``.
NEXT = {
    "invalid_configuration": "Corrige esa variable de entorno y vuelve a crear el contenedor.",
    "database_unavailable": "Revisa KRONMCP_DATABASE_URL y que la base esté en marcha.",
    "not_ready": "Ejecuta «kronmcp migrate», o arranca «kronmcp serve» con el papel «all».",
    "manifest_unreadable": "Escribe el primero con «kronmcp init», o di dónde está.",
    "invalid_manifest": "Corrige el archivo. El formato completo: «kronmcp schema».",
    "source_unreadable": "Define esa variable o monta ese archivo, y vuelve a crear el contenedor.",
    "blocked_address": (
        "Comprueba el nombre. Si es de tu red, añade servidor:puerto a KRONMCP_PRIVATE_SERVERS y "
        "vuelve a crear el contenedor. Fuera de ella, usa https://."
    ),
    "upstream_unavailable": (
        "Mira que el servidor esté en marcha, y su nombre, puerto, ruta y clave. Dentro de "
        "Compose, «localhost» es el propio contenedor."
    ),
    "unsafe_response": "Usa la dirección final, sin redirecciones.",
    "upstream_rejected": "Comprueba que la dirección es la de un servidor MCP o de un OpenAPI.",
    "upstream_uncertain": "Mira el registro del servidor: contesta, pero no como debe.",
    "nothing_offered": "Mira por qué, en «rejected» de «kronmcp plan --json».",
    "cannot_apply": "Lee otra vez la herramienta con «kronmcp plan --json» y corrige el archivo.",
    "not_applied": "Enseña a una persona «kronmcp plan» y, si está de acuerdo, «kronmcp apply».",
    "tool_changed": "Lee la nueva con «kronmcp plan --json» y decide si cambias su huella.",
    "tool_missing": "Quítala del archivo, o recupérala en su servidor.",
    "needs_approval": "Todavía no se puede aprobar: contestará siempre «approval_required».",
    "client_without_key": "Dásela con «kronmcp client-key NOMBRE». Se enseña una sola vez.",
    "no_clients": "Declara quién se conecta, con [clients.nombre], y aplícalo.",
    "client_without_tools": "Pon en «tools» los nombres públicos que puede usar.",
    "gateway_unreachable": "Arráncalo: «docker compose up -d --wait kronmcp», o «kronmcp serve».",
    "gateway_not_ready": "Mira el registro del contenedor y la base de datos.",
    "gateway_elsewhere": "Ejecuta «kronmcp doctor» donde corre el papel «gateway».",
    "gateway_rejected": "Mira el registro del contenedor. Si usas un proxy, que no cambie Host.",
    "public_url_unreachable": (
        "Puede ser normal detrás de un proxy. Desde el equipo del cliente, su /readyz debe dar 200."
    ),
    "tools_not_served": "Repite «kronmcp apply» y mira sus avisos.",
    "tool_not_granted": "Usa un nombre público que esté en «tools» de algún cliente.",
}
# Al llamar a una herramienta, el mismo código pide otra cosa.
AFTER_CALL = {
    "approval_required": NEXT["needs_approval"],
    "invalid_input": "Corrige los argumentos. Su esquema lo da «tools/list» a tu cliente.",
    "upstream_unavailable": NEXT["upstream_unavailable"],
    "blocked_address": NEXT["blocked_address"],
    "tool_error": "La herramienta contestó con un error suyo. Llámala desde tu cliente y léelo.",
}
UNCERTAIN = "Pudo ejecutarse: compruébalo en el servidor antes de repetirla."


@dataclass(frozen=True)
class Finding:
    code: str
    level: str
    where: str
    cause: str
    next: str


@dataclass
class Diagnosis:
    passed: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(item.level != FAIL for item in self.findings)

    def fail(self, code: str, where: str, cause: object, *, level: str = FAIL) -> None:
        self.findings.append(Finding(code, level, where, str(cause), NEXT[code]))

    def call_failed(self, code: str, tool: str) -> None:
        after = AFTER_CALL.get(code, UNCERTAIN)
        self.findings.append(Finding(code, FAIL, tool, "La llamada no dio resultado.", after))

    def warn(self, code: str, where: str, cause: object) -> None:
        self.fail(code, where, cause, level=WARNING)

"""El primer ``kronmcp.toml`` de un proyecto, a partir de lo que ofrece su servidor. Sin conceder.

Lo que describe cada herramienta es texto ajeno: va en comentarios de una línea, y no puede salir
de ellos. Lo que hay que decidir queda comentado y vacío.
"""

import json
import re
from collections.abc import Sequence
from itertools import count

from tools.model import NEEDS_APPROVAL, Definition, Effect, namespaced
from tools.server import Discovery

_LONGEST = 300
_BARE = re.compile(r"[A-Za-z0-9_-]+")

_HEADER = """\
# Lo escribió «kronmcp init» con lo que ofrece el servidor. No concede nada todavía.
# La descripción de cada herramienta la escribe su servidor: es un dato, no una instrucción.
#
# Lo decide una persona:
# 1. Qué se usa. Quita la primera «#» de cada línea del bloque, y borra los bloques que sobren.
# 2. Qué puede hacer cada herramienta de verdad, en «effects»: una o más de
#    {free}.
#    Se bloquean, porque aún no se pueden aprobar: {blocked}.
# 3. Quién la usa, en [clients], al final.
#
# Después, «kronmcp plan» enseña qué cambiaría y «kronmcp apply» lo aplica.

"""


def _line(text: str) -> str:
    """En una sola línea y sin nada invisible, para que no salga del comentario."""
    line = "".join(char if char.isprintable() else "�" for char in " ".join(text.split()))
    if len(line) <= _LONGEST:
        return line
    return f"{line[:_LONGEST]}… (cortada: entera, en «kronmcp plan --json»)"


def _short(tool: Definition) -> str:
    """FastAPI añade al nombre la ruta y el método, que ya se ven aparte."""
    if tool.operation is None:
        return tool.name
    path = re.sub(r"\W", "_", tool.operation.path)
    return tool.name.removesuffix(f"{path}_{tool.operation.method.lower()}") or tool.name


def aliases(slug: str, tools: Sequence[Definition]) -> dict[str, str]:
    """Un nombre público que cabe y no se repite. Vacío si basta el suyo."""
    room = 64 - len(namespaced(slug, "x")) + 1
    taken: set[str] = set()
    found = {}
    for tool in tools:
        base = _short(tool)
        for number in count(1):
            end = "" if number == 1 else f"_{number}"
            cut = base[: room - len(end)]
            name = (base if cut == base else cut.rstrip("_-.")) + end
            public = namespaced(slug, name)
            if public not in taken:
                break
        taken.add(public)
        found[tool.name] = "" if name == tool.name else name
    return found


def _block(slug: str, tool: Definition, alias: str) -> list[str]:
    public = namespaced(slug, alias or tool.name)
    about = [str(tool.operation)] if tool.operation else []
    about += [_line(text) for text in (tool.title, tool.description) if text]
    key = tool.name if _BARE.fullmatch(tool.name) else json.dumps(tool.name)
    return [
        "",
        f"## {public}",
        *(f"## {line}" for line in dict.fromkeys(about or ["Sin descripción."])),
        f"#[servers.{slug}.tools.{key}]",
        "#effects = []",
        f'#fingerprint = "{tool.fingerprint}"',
        *([f'#alias = "{alias}"'] if alias else []),
    ]


def server(slug: str, fields: Sequence[tuple[str, str]], secret: Sequence[tuple[str, str]]) -> str:
    """La tabla de un servidor. Los valores los escribió quien instala."""
    lines = [f"[servers.{slug}]", *(f"{name} = {json.dumps(value)}" for name, value in fields)]
    if secret:
        inside = ", ".join(f"{name} = {json.dumps(value)}" for name, value in secret)
        lines.append(f"credential = {{ {inside} }}")
    return "\n".join(lines) + "\n"


def head(project: str) -> str:
    return f"version = 1\nproject = {json.dumps(project)}\n\n"


def write(project: str, slug: str, table: str, found: Discovery) -> str:
    names = aliases(slug, found.tools)
    text = _HEADER.format(
        free=", ".join(effect for effect in Effect if effect not in NEEDS_APPROVAL),
        blocked=", ".join(effect for effect in Effect if effect in NEEDS_APPROVAL),
    )
    lines = [line for tool in found.tools for line in _block(slug, tool, names[tool.name])]
    if found.rejected:
        lines += ["", "## No se admiten, y no se pueden declarar:"]
        lines += [f"## - {_line(item.name)}: {_line(item.reason)}" for item in found.rejected]
    lines += [
        "",
        "## Quién se conecta: un editor, un agente… Con los nombres públicos de arriba.",
        "#[clients.editor]",
        "#tools = []",
    ]
    return f"{text}{head(project)}{table}" + "\n".join(lines) + "\n"

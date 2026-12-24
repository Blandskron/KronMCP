"""La orden ``kronmcp``: preparar la instancia, atender e inspeccionar servidores MCP."""

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from importlib.metadata import version
from typing import TYPE_CHECKING, Any

import anyio

from core.errors import KronError
from core.master_key import new_line
from core.net import Guard
from core.secret import Secret
from core.settings import ConfigurationError, Role, load
from tools.model import namespaced

if TYPE_CHECKING:
    from upstream.client import Discovery

_PRIVATE = re.compile(r"[^\s:/@]+:\d{1,5}")


def _clean(text: str) -> str:
    """Nada que el servidor escriba puede mover el cursor ni imitar otra línea de la terminal."""
    return "".join(char if char.isprintable() else "�" for char in text)[:200]


def _report(found: Discovery) -> dict[str, Any]:
    return {
        "protocol": found.protocol,
        "server": {"name": found.name, "version": found.version},
        "tools": [
            {"name": t.name, "description": t.description, "fingerprint": t.fingerprint}
            for t in found.tools
        ],
        "rejected": [{"name": r.name, "reason": r.reason} for r in found.rejected],
    }


def _public(slug: str, tool: str) -> str:
    try:
        return namespaced(slug, tool)
    except ValueError:
        return "necesita un alias"


def _print(found: Discovery, slug: str) -> None:
    print(f"Servidor   {_clean(found.name or 'sin nombre')} {_clean(found.version or '')}")
    print(f"Protocolo  {_clean(found.protocol)}")
    print(f"\n{len(found.tools)} herramientas que se pueden publicar")
    for tool in found.tools:
        summary = (tool.description or "sin descripción").partition("\n")[0]
        print(f"  {tool.name}  →  {_public(slug, tool.name)}\n      {_clean(summary)}")
    if found.rejected:
        print(f"\n{len(found.rejected)} rechazadas")
        for item in found.rejected:
            print(f"  {_clean(item.name)}: {item.reason}")


def inspect(args: argparse.Namespace) -> int:
    # Aquí y no arriba: cargar el SDK de MCP es lo que más tarda, y «migrate» no lo usa.
    from upstream.client import Credential, Server, Upstream

    credential = None
    if args.bearer_env:
        token = os.environ.get(args.bearer_env)
        if not token:
            print(f"La variable {args.bearer_env} está vacía o no existe.", file=sys.stderr)
            return 2
        credential = Credential.bearer(Secret(token))
    guard = Guard(private=frozenset(args.private))
    server = Server(args.slug, args.url, credential)
    try:
        found = anyio.run(Upstream(guard, timeout=args.timeout).discover, server)
    except KronError as error:
        print(f"{error.code}: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(_report(found), indent=2))
    else:
        _print(found, args.slug)
    return 0


def _migrate() -> None:
    from django.conf import settings

    from installation import services

    services.prepare(settings.KRONMCP)
    print("Base de datos al día.")


def _rotate_key() -> None:
    from installation import keys

    _ready()
    done = keys.rotate()
    print(f"Clave nueva: {done.key_id}. Datos renovados: {done.renewed}.")
    print("Copia ahora el archivo de la clave. Después, «kronmcp key retire» quita la anterior.")


def _renew_key() -> None:
    from installation import keys

    _ready()
    done = keys.renew()
    print(f"Clave actual: {done.key_id}. Datos renovados: {done.renewed}.")


def _retire_key() -> None:
    from installation import keys

    _ready()
    done = keys.retire()
    if done.spare:
        # Es externa: KronMCP no la escribe.
        print(f"Todo usa {done.key_id}: ya puedes quitar las demás líneas del archivo.")
    else:
        print(f"Solo queda la clave {done.key_id}.")


def _ready() -> None:
    from django.conf import settings

    from installation import services

    services.check(settings.KRONMCP)


KEY_ORDERS = {"rotate": _rotate_key, "renew": _renew_key, "retire": _retire_key}


def _serve() -> None:
    import uvicorn
    from django.conf import settings
    from django.db import connection

    from config import asgi
    from installation import services

    kronmcp = settings.KRONMCP
    services.check(kronmcp)
    connection.close()
    print(f"KronMCP abre {kronmcp.host}:{kronmcp.port} ({kronmcp.role}).", flush=True)
    uvicorn.run(
        asgi.create(kronmcp),
        host=kronmcp.host,
        port=kronmcp.port,
        log_level="warning",
        # Las direcciones pueden llevar datos, y de un proxy no se cree nada por defecto.
        access_log=False,
        proxy_headers=False,
        server_header=False,
        ws="none",
    )


def _with_django(order: Callable[[], None]) -> int:
    if os.name == "posix":
        # La base guarda sesiones: nadie más en el servidor la lee.
        os.umask(0o077)
    # Siempre los nuestros: la variable puede venir de otro proyecto.
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    try:
        import django

        django.setup()

        from django.db import Error

        try:
            order()
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise ConfigurationError("la base de datos no responde o rechaza el acceso") from None
    except ConfigurationError as error:
        print(f"kronmcp: {error}", file=sys.stderr)
        return 1
    return 0


def serve() -> int:
    """Con el papel «all» prepara la base; los demás esperan a que alguien lo haya hecho.

    En otro proceso, porque la clave que firma se lee al cargar los ajustes: tras crearla en este,
    seguiría vacía.
    """
    try:
        role = load(os.environ).role
    except ConfigurationError as error:
        print(f"kronmcp: {error}", file=sys.stderr)
        return 1
    if role is Role.ALL:
        # «-P»: que un «config» de la carpeta actual no pase por el nuestro.
        done = subprocess.run([sys.executable, "-P", "-m", "config.cli", "migrate"])
        if done.returncode:
            return done.returncode
    return _with_django(_serve)


def _host_and_port(value: str) -> str:
    if not _PRIVATE.fullmatch(value):
        raise argparse.ArgumentTypeError("debe tener la forma servidor:puerto")
    return value.lower()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kronmcp", description="KronMCP by BLANDSKRON")
    parser.add_argument("--version", action="version", version=f"kronmcp {version('kronmcp')}")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("serve", help="Atiende a los clientes y a la consola.")
    commands.add_parser(
        "migrate", help="Prepara o actualiza la base de datos y, la primera vez, la clave maestra."
    )
    keys = commands.add_parser("key", help="Crea o rota la clave maestra.")
    orders = keys.add_subparsers(dest="key", required=True)
    orders.add_parser("new", help="Escribe una clave nueva, para guardarla fuera de KronMCP.")
    orders.add_parser("rotate", help="Pone una clave nueva y pasa a ella lo cifrado.")
    orders.add_parser("renew", help="Pasa lo cifrado a la primera clave del archivo.")
    orders.add_parser("retire", help="Quita las claves que ya no cifran nada.")
    look = commands.add_parser(
        "inspect", help="Conecta con un servidor MCP y enseña qué herramientas se podrían publicar."
    )
    look.add_argument("url", help="Dirección de Streamable HTTP, como https://ejemplo.com/mcp")
    look.add_argument("--slug", default="servidor", help="Prefijo de los nombres públicos.")
    look.add_argument("--bearer-env", metavar="VARIABLE", help="Variable con el token, si lo pide.")
    look.add_argument(
        "--private", action="append", default=[], type=_host_and_port, metavar="SERVIDOR:PUERTO",
        help="Autoriza un destino de la red propia. Se puede repetir.",
    )  # fmt: skip
    look.add_argument("--timeout", type=float, default=30)
    look.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        # Una consola de Windows sin UTF-8 no debe hacer fallar la orden.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    match args.command:
        case "inspect":
            return inspect(args)
        case "migrate":
            return _with_django(_migrate)
        case "serve":
            return serve()
        case "key" if args.key == "new":
            print(new_line())
            return 0
        case "key":
            return _with_django(KEY_ORDERS[args.key])
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

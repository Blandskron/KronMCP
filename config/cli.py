"""La orden ``kronmcp``: preparar la instancia, atender e inspeccionar servidores MCP."""

import argparse
import getpass
import json
import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio

from core.errors import InvalidCredential, KronError
from core.master_key import new_line
from core.net import Guard
from core.secret import Secret
from core.settings import ConfigurationError, Role, Settings, load, private_server
from tools.model import namespaced

if TYPE_CHECKING:
    from manifest.model import Manifest
    from manifest.services import Report
    from tools.server import Discovery, Server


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


def _public_name(slug: str, name: str) -> str | None:
    try:
        return namespaced(slug, name)
    except ValueError:
        return None


def _print(found: Discovery, slug: str) -> None:
    print(f"Servidor   {_clean(found.name or 'sin nombre')} {_clean(found.version or '')}")
    print(f"Protocolo  {_clean(found.protocol)}")
    print(f"\n{len(found.tools)} herramientas que se pueden publicar")
    for tool in found.tools:
        summary = (tool.description or "sin descripción").partition("\n")[0]
        public = _public_name(slug, tool.name) or "necesita un alias"
        print(f"  {tool.name}  →  {public}\n      {_clean(summary)}")
    if found.rejected:
        print(f"\n{len(found.rejected)} rechazadas")
        for item in found.rejected:
            print(f"  {_clean(item.name)}: {item.reason}")


def inspect(args: argparse.Namespace) -> int:
    # Aquí y no arriba: cargar el SDK de MCP es lo que más tarda, y «migrate» no lo usa.
    from tools.server import Credential, Server
    from upstream.client import Upstream

    credential = None
    if args.bearer_env:
        token = os.environ.get(args.bearer_env)
        if not token:
            print(f"La variable {args.bearer_env} está vacía o no existe.", file=sys.stderr)
            return 2
        try:
            credential = Credential.bearer(Secret(token))
        except InvalidCredential as error:
            print(f"{args.bearer_env}: {error}", file=sys.stderr)
            return 2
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


def _password(file: Path | None) -> Secret[str]:
    """Nunca como argumento: quedaría en el historial y en la lista de procesos."""
    if file is not None:
        try:
            return Secret(file.read_text(encoding="utf-8").rstrip("\r\n"))
        except OSError, UnicodeDecodeError:
            raise ConfigurationError("no se puede leer el archivo de --password-file") from None
    if not sys.stdin.isatty():
        raise ConfigurationError("no hay terminal: usa --password-file, o «docker run -it»")
    password = getpass.getpass("Contraseña: ")
    if password != getpass.getpass("Repítela: "):
        raise ConfigurationError("las contraseñas no coinciden")
    return Secret(password)


def _admin(args: argparse.Namespace) -> None:
    from access.services import NewUser, admin_emails, recover_admin
    from installation import setup

    _ready()
    match args.admin:
        case "code":
            code = setup.issue_code()
            # Solo el código va a la salida estándar. No se puede volver a enseñar.
            print(code)
            print(f"Sirve una vez, {_lifetime()}, y anula el anterior.", file=sys.stderr)
        case "create":
            if setup.is_installed():
                raise setup.AlreadyInstalled
            password = _password(args.password_file)
            user = setup.install_from_terminal(NewUser(args.email, password, args.name))
            print(f"Administrador creado: {user.email}")
        case "recover":
            emails = [args.email] if args.email else admin_emails()
            if not emails:
                raise ConfigurationError("aún no hay administrador: usa «kronmcp admin create»")
            if len(emails) > 1:
                raise ConfigurationError(f"hay varios; elige con --email: {', '.join(emails)}")
            user = recover_admin(emails[0], _password(args.password_file))
            print(f"Contraseña cambiada y sesiones cerradas: {user.email}")


def _manifest(file: str) -> tuple[Manifest, Path]:
    """El archivo y la carpeta desde la que se buscan sus secretos. «-» lo lee de la entrada."""
    from manifest.model import parse

    try:
        if file == "-":
            return parse(sys.stdin.buffer.read().decode("utf-8-sig")), Path.cwd()
        path = Path(file)
        return parse(path.read_text(encoding="utf-8-sig")), path.resolve().parent
    except OSError, UnicodeDecodeError:
        raise ConfigurationError("no se puede leer el archivo, o no es UTF-8") from None


def _servers(manifest: Manifest, folder: Path) -> dict[str, Server]:
    from manifest.model import InvalidManifest, read_server

    found, problems = {}, []
    for server in manifest.servers:
        try:
            found[server.slug] = read_server(server, folder, os.environ)
        except InvalidManifest as error:
            problems += error.problems
    if problems:
        raise InvalidManifest(problems)
    return found


def _apply(args: argparse.Namespace) -> None:
    from config.discovery import discover
    from manifest.model import InvalidManifest
    from manifest.services import apply

    dry_run = args.command == "plan"
    try:
        manifest, folder = _manifest(args.file)
        _ready()
        report = apply(manifest, _servers(manifest, folder), discover, dry_run=dry_run)
    except InvalidManifest as error:
        if args.json:
            print(json.dumps({"error": error.code, "problems": error.problems}, indent=2))
        raise
    if args.json:
        print(json.dumps(_changes(report, applied=not dry_run), indent=2))
    else:
        _print_changes(report, dry_run=dry_run)


def _changes(report: Report, *, applied: bool) -> dict[str, Any]:
    return {
        "applied": applied,
        "changes": [vars(change) for change in report.changes],
        "notices": report.notices,
        "undeclared": {
            slug: [
                {
                    "name": t.name,
                    # El método y la ruta, si es de una API: hacen falta para clasificarla.
                    **({"operation": str(t.operation)} if t.operation else {}),
                    # Nulo si no cabe: entonces hace falta un «alias».
                    "public_name": _public_name(slug, t.name),
                    "title": t.title,
                    "description": t.description,
                    "fingerprint": t.fingerprint,
                }
                for t in tools
            ]
            for slug, tools in report.undeclared.items()
        },
        "rejected": {
            slug: [{"name": r.name, "reason": r.reason} for r in rejected]
            for slug, rejected in report.rejected.items()
        },
    }


def _print_changes(report: Report, *, dry_run: bool) -> None:
    title = "Cambiaría" if dry_run else "Ha cambiado"
    print(f"{title}:" if report.changes else "Nada que cambiar.")
    for change in report.changes:
        print(f"  {change.action:<18} {change.target}  {change.detail}".rstrip())
    for notice in report.notices:
        print(f"Aviso: {_clean(notice)}")
    for slug, tools in report.undeclared.items():
        if tools:
            print(f"Sin declarar en {slug}: {len(tools)}. Su descripción y su huella, con --json.")


def _client_key(args: argparse.Namespace) -> None:
    from manifest.services import issue_key

    manifest, _ = _manifest(args.file)
    _ready()
    value = issue_key(manifest, args.client, args.days, replace=args.replace)
    # Solo la clave va a la salida estándar. No se puede volver a enseñar.
    print(value.reveal())
    print(
        f"Clave de {args.client}, para {args.days} días. No se vuelve a enseñar.", file=sys.stderr
    )


def _schema() -> None:
    from manifest.model import SCHEMA

    print(json.dumps(SCHEMA, indent=2, ensure_ascii=False))


def _lifetime() -> str:
    from installation.setup import CODE_LIFETIME

    return f"caduca en {int(CODE_LIFETIME.total_seconds() // 60)} minutos"


def _offer_setup(settings: Settings) -> None:
    """El único secreto que va al registro: sirve una vez, caduca y nadie más lo enseña."""
    from installation import setup

    if settings.role.has_console and not setup.is_installed():
        url = settings.public_url or f"http://localhost:{settings.port}"
        print(f"Falta el primer administrador. Créalo en {url}/setup/")
        print(f"Código: {setup.issue_code()} ({_lifetime()})", flush=True)


def _serve() -> None:
    import uvicorn
    from django.conf import settings
    from django.db import connection

    from config import asgi
    from installation import services

    kronmcp = settings.KRONMCP
    services.check(kronmcp)
    _offer_setup(kronmcp)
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

        from django.core.exceptions import ValidationError
        from django.db import Error

        try:
            order()
        except Error:
            # Sin el mensaje original: puede llevar el servidor y el usuario de la base.
            raise ConfigurationError("la base de datos no responde o rechaza el acceso") from None
        except ValidationError as error:
            raise ConfigurationError(" ".join(error.messages)) from None
    except (ConfigurationError, KronError) as error:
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
    try:
        return private_server(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _add_file(order: argparse.ArgumentParser) -> None:
    order.add_argument(
        "file", nargs="?", default="kronmcp.toml", metavar="ARCHIVO",
        help="kronmcp.toml de esta carpeta si falta; «-» lo lee de la entrada estándar.",
    )  # fmt: skip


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
    admin = commands.add_parser("admin", help="Crea o recupera a quien administra la instancia.")
    # Con abreviaturas, «--password X» valdría por «--password-file X».
    acts = admin.add_subparsers(dest="admin", required=True)
    acts.add_parser("code", help="Da otro código para crear el primero desde el navegador.")
    create = acts.add_parser(
        "create", help="Crea el primero sin navegador. Solo una vez.", allow_abbrev=False
    )
    create.add_argument("--email", required=True)
    create.add_argument("--name", default="")
    recover = acts.add_parser(
        "recover", help="Le pone otra contraseña y cierra sus sesiones.", allow_abbrev=False
    )
    recover.add_argument("--email", help="Hace falta si hay varios.")
    for act in (create, recover):
        act.add_argument(
            "--password-file", type=Path, metavar="ARCHIVO", help="Sin él, se pide sin mostrarla."
        )
    for name, text in (
        ("plan", "Enseña qué cambiaría kronmcp.toml, sin cambiar nada."),
        ("apply", "Lleva la instancia a lo que dice kronmcp.toml."),
    ):
        order = commands.add_parser(name, help=text)
        order.add_argument("--json", action="store_true")
        _add_file(order)
    client = commands.add_parser(
        "client-key", help="Da una clave a un cliente de kronmcp.toml, ya aplicado."
    )
    client.add_argument("client", metavar="CLIENTE")
    client.add_argument(
        "--days", type=int, default=90, help="Cuánto dura, de 1 a 365. 90 si falta."
    )
    client.add_argument("--replace", action="store_true", help="Revoca las que ya tuviera.")
    _add_file(client)
    commands.add_parser("schema", help="Escribe el esquema JSON de kronmcp.toml.")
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
        case "admin":
            return _with_django(lambda: _admin(args))
        case "plan" | "apply":
            return _with_django(lambda: _apply(args))
        case "client-key":
            return _with_django(lambda: _client_key(args))
        case "schema":
            _schema()
            return 0
        case "key" if args.key == "new":
            print(new_line())
            return 0
        case "key":
            return _with_django(KEY_ORDERS[args.key])
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

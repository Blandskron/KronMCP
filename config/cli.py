"""La orden ``kronmcp``: preparar la instancia, atender e inspeccionar servidores MCP."""

import argparse
import getpass
import json
import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from importlib import resources
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio

from core.errors import InvalidCredential, KronError
from core.master_key import new_line
from core.net import Guard
from core.secret import Secret
from core.settings import (
    PRIVATE_SERVERS,
    ConfigurationError,
    Role,
    Settings,
    load,
    private_server,
    private_servers,
)
from tools.model import namespaced
from tools.presets import get_preset, list_presets, render_manifest_template

if TYPE_CHECKING:
    from config.diagnosis import Diagnosis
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


def _backup_save(destination: str) -> None:
    from django.conf import settings

    from installation import backup

    target: Path | Any = sys.stdout.buffer if destination == "-" else Path(destination)
    size = backup.snapshot(settings.KRONMCP, target)
    print(
        f"Copia de la base guardada ({size} bytes). "
        "La clave maestra va aparte y no está en este archivo.",
        file=sys.stderr,
    )


def _backup_restore(source: str, *, force: bool) -> int:
    from installation import backup

    try:
        kronmcp = load(os.environ)
        incoming: Path | Any = sys.stdin.buffer if source == "-" else Path(source)
        backup.stage_restore(kronmcp, incoming, force=force)
    except (ConfigurationError, KronError) as error:
        print(f"kronmcp: {error}", file=sys.stderr)
        return 1

    def finish() -> None:
        from django.conf import settings

        checked = backup.finish_restore(settings.KRONMCP)
        print(f"Base restaurada y comprobada. Secretos verificados: {checked}.")

    return _with_django(finish)


def _backup_verify() -> None:
    from django.conf import settings

    from installation import backup

    checked = backup.verify(settings.KRONMCP)
    print(f"Base de datos y clave maestra correctas. Secretos verificados: {checked}.")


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

    def read(data: bytes) -> Manifest:
        # «kronmcp init > kronmcp.toml» en Windows PowerShell 5.1 escribe UTF-16.
        wide = data.startswith((b"\xff\xfe", b"\xfe\xff"))
        return parse(data.decode("utf-16" if wide else "utf-8-sig"))

    try:
        if file == "-":
            return read(sys.stdin.buffer.read()), Path.cwd()
        path = Path(file)
        return read(path.read_bytes()), path.resolve().parent
    except OSError, UnicodeDecodeError:
        raise ConfigurationError("no se puede leer el archivo, o no es UTF-8") from None


def init(args: argparse.Namespace) -> int:
    """Sin base de datos ni carpeta de datos: se puede usar antes de instalar nada."""
    from config.diagnosis import NEXT
    from config.discovery import ask
    from manifest import draft
    from manifest.model import parse, read_server

    slug = args.server or args.project
    api_specs = [
        (flag, val)
        for flag, val in (
            ("--openapi", args.openapi),
            ("--rest", args.rest),
            ("--graphql", args.graphql),
        )
        if val
    ]
    if args.mcp:
        fields = [("mcp", args.mcp)]
    elif args.rest:
        fields = [("api", args.api), ("rest", args.rest)]
    elif args.graphql:
        fields = [("api", args.api), ("graphql", args.graphql)]
    else:
        openapi = args.openapi or f"{args.api.rstrip('/')}/openapi.json"
        fields = [("api", args.api), ("openapi", openapi)]
    given = (("header", args.header), ("env", args.env), ("file", args.file))
    secret = [(name, value) for name, value in given if value]
    try:
        if args.mcp and api_specs:
            raise ConfigurationError(f"{api_specs[0][0]} va con --api, no con --mcp")
        if len(api_specs) > 1:
            raise ConfigurationError("usa solo uno de --openapi, --rest o --graphql")
        # El mismo juicio que tendrá al aplicarlo: aquí se ve antes.
        table = draft.server(slug, fields, secret)
        [server] = parse(draft.head(args.project) + table).servers
        private = private_servers(os.environ.get(PRIVATE_SERVERS)) | frozenset(args.private)
        found = ask(read_server(server, Path.cwd(), os.environ), private)
    except (ConfigurationError, KronError) as error:
        code = error.code if isinstance(error, KronError) else ""
        print(f"kronmcp: {code}{': ' if code else ''}{error}", file=sys.stderr)
        # «invalid_manifest» habla de un archivo que aún no existe: aquí son los argumentos.
        if code in NEXT and code != "invalid_manifest":
            print(f"→ {NEXT[code]}", file=sys.stderr)
        return 1
    if hasattr(sys.stdout, "reconfigure"):
        # Es un archivo, y TOML es UTF-8 también en una consola que no lo sea.
        sys.stdout.reconfigure(encoding="utf-8")
    print(draft.write(args.project, slug, table, found), end="")
    print(
        f"{len(found.tools)} herramientas, ninguna concedida; {len(found.rejected)} no se admiten. "
        "Una persona decide cuáles se usan, qué pueden hacer y quién las usa: "
        "lo explica el principio del archivo.",
        file=sys.stderr,
    )
    return 0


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
        "notices": [vars(notice) for notice in report.notices],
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
        print(f"Aviso: {_clean(notice.text)}")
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


def connect(args: argparse.Namespace) -> int:
    """Sin base de datos: solo dice qué escribir. La clave la da «client-key»."""
    from config.clients import APPS, variable

    try:
        manifest, _ = _manifest(args.file)
        if args.client not in {client.name for client in manifest.clients}:
            raise ConfigurationError(f"el archivo no declara [clients.{_clean(args.client)}]")
        settings = load(os.environ)
    except (ConfigurationError, KronError) as error:
        print(f"kronmcp: {error}", file=sys.stderr)
        return 1
    app, name = APPS[args.app], variable(manifest.project, args.client)
    url = settings.public_url or f"http://localhost:{settings.port}"
    print(app.write(manifest.project, f"{url}/mcp", name))
    print(
        f"Escríbelo en {app.file}, en UTF-8, en la carpeta del proyecto. "
        f"Si ya existe, {app.place}.\n"
        f"No lleva la clave: {app.title} la lee de la variable {name}, que debe existir al "
        f"abrirlo. Su valor lo da «kronmcp client-key {args.client}».\n{app.then}",
        file=sys.stderr,
    )
    return 0


def _schema() -> None:
    from manifest.model import SCHEMA

    print(json.dumps(SCHEMA, indent=2, ensure_ascii=False))


def _presets(args: argparse.Namespace) -> int:
    if args.preset_action == "show":
        preset = get_preset(args.slug)
        if preset is None:
            known = ", ".join(item.slug for item in list_presets())
            print(
                f"Plantilla desconocida «{args.slug}». Disponibles: {known}.",
                file=sys.stderr,
            )
            return 2
        try:
            rendered = render_manifest_template(
                preset,
                project=args.project,
                url_override=args.url,
            )
        except (KronError, ValueError) as error:
            print(str(error), file=sys.stderr)
            return 2
        print(rendered, end="")
        return 0
    presets = list_presets()
    if args.json:
        payload = [
            {
                "slug": p.slug,
                "name": p.name,
                "url": p.url,
                "docs_url": p.docs_url,
                "auth_mode": p.auth_mode,
                "env_var": p.env_var,
                "minimal_scopes": list(p.minimal_scopes),
                "write_scopes": list(p.write_scopes),
                "suggestions": [
                    {
                        "pattern": s.pattern,
                        "effects": [e.value for e in s.effects],
                        "reason": s.reason,
                    }
                    for s in p.suggestions
                ],
                "notes": p.notes,
                "self_hosted_hint": p.self_hosted_hint,
            }
            for p in presets
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    for p in presets:
        scopes = ", ".join(p.minimal_scopes)
        print(f"{p.slug:<10} {p.name:<28} {p.url}")
        print(f"           permisos mínimos: {scopes} | env: {p.env_var}")
    return 0


def _guide() -> int:
    """Escribe el manual empaquetado sin tocar red, disco ni base de datos."""
    bundled = resources.files("config").joinpath("manual.md")
    if bundled.is_file():
        text = bundled.read_text(encoding="utf-8")
    else:
        source = Path(__file__).resolve().parent.parent / "docs" / "manual.md"
        if not source.is_file():
            print("kronmcp: no se encontró el manual empaquetado.", file=sys.stderr)
            return 1
        text = source.read_text(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(text, end="" if text.endswith("\n") else "\n")
    return 0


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


def _start_django() -> None:
    import django

    if os.name == "posix":
        # La base guarda sesiones: nadie más en el servidor la lee.
        os.umask(0o077)
    # Siempre los nuestros: la variable puede venir de otro proyecto.
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    django.setup()


def _diagnose(args: argparse.Namespace) -> Diagnosis:
    from config.diagnosis import Diagnosis
    from manifest.model import InvalidManifest

    found = Diagnosis()
    try:
        settings = load(os.environ)
    except ConfigurationError as error:
        found.fail("invalid_configuration", "entorno", error)
        return found
    try:
        manifest, folder = _manifest(args.file)
    except ConfigurationError as error:
        found.fail("manifest_unreadable", args.file, error)
        return found
    except InvalidManifest as error:
        for problem in error.problems:
            found.fail("invalid_manifest", args.file, problem)
        return found
    try:
        _start_django()
    except ConfigurationError as error:
        found.fail("not_ready", "instancia", error)
        return found
    from config.doctor import Call, examine

    call = Call(args.call, args.arguments) if args.call else None
    return examine(settings, manifest, folder, os.environ, call)


def doctor(args: argparse.Namespace) -> int:
    found = _diagnose(args)
    if args.json:
        findings = [vars(item) for item in found.findings]
        print(json.dumps({"ok": found.ok, "passed": found.passed, "findings": findings}, indent=2))
    else:
        for line in found.passed:
            print(f"Bien   {_clean(line)}")
        for item in found.findings:
            level = "FALLO" if item.level == "fail" else "Aviso"
            print(f"{level}  {item.code}  {_clean(item.where)}\n       {_clean(item.cause)}")
            print(f"       → {item.next}")
        if found.ok and not args.call:
            print("No se ha llamado a ninguna herramienta: hazlo desde tu cliente.")
    return 0 if found.ok else 1


def _arguments(text: str) -> dict[str, Any]:
    try:
        # Las comillas se pierden en Windows PowerShell: por la entrada llegan enteras.
        value = json.loads(sys.stdin.read() if text == "-" else text)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise argparse.ArgumentTypeError("debe ser un objeto JSON, o «-» para leerlo de la entrada")
    return value


def _with_django(order: Callable[[], None]) -> int:
    try:
        _start_django()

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


def _add_private(order: argparse.ArgumentParser) -> None:
    order.add_argument(
        "--private", action="append", default=[], type=_host_and_port, metavar="SERVIDOR:PUERTO",
        help="Autoriza un destino de la red propia. Se puede repetir.",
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
    backups = commands.add_parser(
        "backup", help="Copia, restaura y comprueba la base de datos (sin la clave maestra)."
    )
    backup_orders = backups.add_subparsers(dest="backup", required=True)
    save_order = backup_orders.add_parser(
        "save", help="Copia consistente de SQLite sin parar el servicio."
    )
    save_order.add_argument(
        "target", metavar="DESTINO", help="Archivo nuevo, o «-» para la salida estándar."
    )
    restore_order = backup_orders.add_parser(
        "restore", help="Restaura SQLite con su clave maestra y comprueba cada secreto."
    )
    restore_order.add_argument(
        "source", metavar="ORIGEN", help="Archivo de copia, o «-» para la entrada estándar."
    )
    restore_order.add_argument(
        "--force", action="store_true", help="Sustituye una base existente (con KronMCP detenido)."
    )
    backup_orders.add_parser(
        "verify", help="Comprueba migraciones, clave maestra y todos los secretos cifrados."
    )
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
    start = commands.add_parser(
        "init",
        help="Escribe en la salida el primer kronmcp.toml de un proyecto, sin conceder nada.",
        allow_abbrev=False,
    )
    start.add_argument("project", metavar="PROYECTO", help="Minúsculas, números y guiones.")
    kind = start.add_mutually_exclusive_group(required=True)
    kind.add_argument("--mcp", metavar="DIRECCIÓN", help="Su servidor MCP, por HTTP.")
    kind.add_argument("--api", metavar="DIRECCIÓN", help="Su API (OpenAPI, REST manual o GraphQL).")
    start.add_argument(
        "--openapi", metavar="DIRECCIÓN|ARCHIVO", help="Su OpenAPI. Si falta, API/openapi.json."
    )
    start.add_argument(
        "--rest",
        metavar="ARCHIVO",
        help="Archivo local JSON o TOML con operaciones REST escritas a mano.",
    )
    start.add_argument(
        "--graphql",
        metavar="ARCHIVO",
        help="Archivo local JSON o TOML con consultas GraphQL fijadas.",
    )
    start.add_argument(
        "--server", metavar="NOMBRE", help="Prefijo de sus herramientas. Si falta, el proyecto."
    )
    start.add_argument("--header", metavar="CABECERA", help="Si la clave no va como «Bearer».")
    place = start.add_mutually_exclusive_group()
    place.add_argument("--env", metavar="VARIABLE", help="Variable de entorno con su clave.")
    place.add_argument("--file", metavar="ARCHIVO", help="Archivo con su clave.")
    _add_private(start)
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
    join = commands.add_parser(
        "connect", help="Escribe en la salida lo que necesita un cliente MCP para entrar."
    )
    join.add_argument("client", metavar="CLIENTE", help="El de [clients] en kronmcp.toml.")
    join.add_argument("--app", required=True, choices=("claude-code", "codex"))
    _add_file(join)
    check = commands.add_parser(
        "doctor", help="Recorre la integración como un cliente real y dice qué falla y qué hacer."
    )
    check.add_argument("--json", action="store_true")
    check.add_argument(
        "--call", metavar="HERRAMIENTA", help="Además la ejecuta, por su nombre público."
    )
    check.add_argument(
        "--arguments", type=_arguments, default={}, metavar="JSON", help="Los de --call, o «-»."
    )
    _add_file(check)
    commands.add_parser("schema", help="Escribe el esquema JSON de kronmcp.toml.")
    commands.add_parser("guide", help="Escribe el manual de integración en la salida estándar.")
    presets_cmd = commands.add_parser(
        "presets",
        help="Plantillas de servicios con servidor MCP oficial (dirección, permisos y efectos).",
    )
    presets_cmd.add_argument("--json", action="store_true")
    presets_sub = presets_cmd.add_subparsers(dest="preset_action")
    preset_show = presets_sub.add_parser(
        "show", help="Escribe un kronmcp.toml inicial para un servicio con servidor MCP oficial."
    )
    preset_show.add_argument(
        "slug", metavar="SERVICIO", help="p. ej. github, gitlab, slack, stripe"
    )
    preset_show.add_argument("--project", default="mi-proyecto", help="Nombre del proyecto.")
    preset_show.add_argument("--url", default=None, help="Dirección HTTPS propia (p. ej. GitLab).")
    look = commands.add_parser(
        "inspect", help="Conecta con un servidor MCP y enseña qué herramientas se podrían publicar."
    )
    look.add_argument("url", help="Dirección de Streamable HTTP, como https://ejemplo.com/mcp")
    look.add_argument("--slug", default="servidor", help="Prefijo de los nombres públicos.")
    look.add_argument("--bearer-env", metavar="VARIABLE", help="Variable con el token, si lo pide.")
    _add_private(look)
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
        case "init":
            return init(args)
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
        case "connect":
            return connect(args)
        case "doctor":
            return doctor(args)
        case "schema":
            _schema()
            return 0
        case "guide":
            return _guide()
        case "presets":
            return _presets(args)
        case "key" if args.key == "new":
            print(new_line())
            return 0
        case "key":
            return _with_django(KEY_ORDERS[args.key])
        case "backup" if args.backup == "save":
            return _with_django(lambda: _backup_save(args.target))
        case "backup" if args.backup == "restore":
            return _backup_restore(args.source, force=args.force)
        case "backup" if args.backup == "verify":
            return _with_django(_backup_verify)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

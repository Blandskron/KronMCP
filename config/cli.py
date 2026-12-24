"""La orden ``kronmcp``. Hoy inspecciona un servidor MCP; el gateway con consola llega en E1."""

import argparse
import json
import os
import re
import sys
from collections.abc import Sequence
from importlib.metadata import version
from typing import Any

import anyio

from core.errors import KronError
from core.net import Guard
from core.secret import Secret
from tools.model import namespaced
from upstream.client import Credential, Discovery, Server, Upstream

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


def _host_and_port(value: str) -> str:
    if not _PRIVATE.fullmatch(value):
        raise argparse.ArgumentTypeError("debe tener la forma servidor:puerto")
    return value.lower()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kronmcp", description="KronMCP by BLANDSKRON")
    parser.add_argument("--version", action="version", version=f"kronmcp {version('kronmcp')}")
    commands = parser.add_subparsers(dest="command")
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
    if args.command == "inspect":
        return inspect(args)
    parser.print_help()
    return 0

"""Piezas comunes: herramientas de ejemplo y servidores locales de verdad, sobre un puerto libre."""

import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import uvicorn

from tools.model import Definition, Effect, Publication

TEXT = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}


def definition(name: str = "echo", schema: object = TEXT, **more: Any) -> Definition:
    return Definition.accept(name, schema, **more)


def publication(name: str = "demo__echo", tool: str = "echo", **more: Any) -> Publication:
    more.setdefault("effects", frozenset({Effect.READ}))
    built = more.pop("definition", None) or definition(tool)
    return Publication(name=name, server="demo", definition=built, **more)


@contextmanager
def serve(app: Any, listener: socket.socket | None = None) -> Iterator[str]:
    """``servidor:puerto`` mientras dure el bloque. Uvicorn real: se prueba el transporte."""
    listener = listener or socket.create_server(("127.0.0.1", 0))
    config = uvicorn.Config(app, log_level="error", timeout_graceful_shutdown=1, ws="none")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    while not server.started:
        if not thread.is_alive():
            raise RuntimeError("el servidor de prueba no arrancó")
        time.sleep(0.01)
    try:
        yield f"127.0.0.1:{listener.getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(5)
        listener.close()

"""T1-20: lo que escribe ``kronmcp connect`` conecta de verdad con cada cliente.

Las últimas pruebas abren el programa real, con su configuración en una carpeta aparte y sin cuenta.
El modelo que pide la herramienta en Claude Code es simulado; Codex deja pedirla sin modelo.
Necesitan su ruta en ``KRONMCP_TEST_CLAUDE`` o ``KRONMCP_TEST_CODEX``.
"""

import json
import os
import queue
import subprocess
import threading
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any

import pytest
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route
from test_doctor import Shop, shop  # noqa: F401
from test_manifest import client, file, tool

from config.cli import main
from config.clients import APPS, variable
from manifest.model import parse
from manifest.services import issue_key

CLAUDE = os.environ.get("KRONMCP_TEST_CLAUDE", "")
CODEX = os.environ.get("KRONMCP_TEST_CODEX", "")
VARIABLE = "MCP_KEY_TIENDA_EDITOR"
# El más largo que publica KronMCP: cada cliente le añade además su prefijo.
LONGEST = "demo__" + "a" * 58


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in [name for name in os.environ if name.startswith("KRONMCP_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("KRONMCP_DATA_DIR", str(tmp_path))


def write(folder: Path, text: str) -> str:
    path = folder / "kronmcp.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("app", APPS)
@pytest.mark.parametrize(
    ("public", "url"),
    [("", "http://localhost:9191/mcp"), ("https://mcp.example.com", "https://mcp.example.com/mcp")],
)
def test_the_address_is_the_one_people_open(
    app: str,
    public: str,
    url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("KRONMCP_PORT", "9191")
    if public:
        monkeypatch.setenv("KRONMCP_PUBLIC_URL", public)

    assert main(["connect", "editor", "--app", app, write(tmp_path, file(client()))]) == 0
    out, err = capsys.readouterr()
    if app == "claude-code":
        [(name, entry)] = json.loads(out)["mcpServers"].items()
        assert entry["headers"] == {"Authorization": f"Bearer ${{{VARIABLE}}}"}
    else:
        [(name, entry)] = tomllib.loads(out)["mcp_servers"].items()
        assert entry["bearer_token_env_var"] == VARIABLE
    assert (name, entry["url"]) == ("tienda", url)
    # Dónde va y de dónde sale la clave, que no está en ningún sitio.
    assert APPS[app].file in err
    assert VARIABLE in err
    assert "client-key editor" in err
    assert "kronmcp_" not in out + err


def test_an_undeclared_client_gets_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["connect", "otro", "--app", "codex", write(tmp_path, file(client()))]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "[clients.otro]" in err


def test_the_variable_is_valid_and_is_not_one_of_ours() -> None:
    assert variable("kronmcp", "1-editor") == "MCP_KEY_KRONMCP_1_EDITOR"


def test_the_order_offers_every_client(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["connect", "--help"])
    assert f"{{{','.join(APPS)}}}" in capsys.readouterr().out


# --- Con el programa de verdad


class Desk:
    """Un proyecto ya integrado, con el archivo de un cliente tal como sale de la orden."""

    def __init__(self, shop: Shop, capsys: pytest.CaptureFixture[str], app: str) -> None:  # noqa: F811
        self.folder = shop.folder / "proyecto"
        shop.write(tool(shop.offered["echo"], alias=LONGEST[6:]), client(LONGEST))
        shop.apply()
        path = self.folder / APPS[app].file
        path.parent.mkdir(parents=True)
        capsys.readouterr()
        assert main(["connect", "editor", "--app", app, write(shop.folder, shop.text)]) == 0
        path.write_text(capsys.readouterr().out, encoding="utf-8")
        self.home = shop.folder / "configuracion"
        self.home.mkdir()
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("KRONMCP_")}
        self.environment[VARIABLE] = issue_key(parse(shop.text), "editor", 1, replace=True).reveal()


def model(offered: list[str]) -> Starlette:
    """En lugar de la API de Claude: pide la herramienta y, con su resultado, lo repite."""

    def event(kind: str, **data: Any) -> str:
        return f"event: {kind}\ndata: {json.dumps({'type': kind, **data})}\n\n"

    async def messages(request: Request) -> Response:
        body = await request.json()
        names = [item["name"] for item in body.get("tools", []) if "mcp__" in item["name"]]
        offered.extend(names)
        content = body["messages"][-1]["content"]
        parts = content if isinstance(content, list) else []
        done = [part for part in parts if part["type"] == "tool_result"]
        if done or not names:
            block: dict[str, Any] = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": json.dumps(done)}
            stop = "end_turn"
        else:
            block = {"type": "tool_use", "id": "toolu_1", "name": names[0], "input": {}}
            delta = {"type": "input_json_delta", "partial_json": '{"text": "hola"}'}
            stop = "tool_use"
        usage = {"input_tokens": 1, "output_tokens": 1}
        message: dict[str, Any] = {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [],
        }
        message |= {"model": body["model"], "stop_reason": None, "usage": usage}
        return Response(
            event("message_start", message=message)
            + event("content_block_start", index=0, content_block=block)
            + event("content_block_delta", index=0, delta=delta)
            + event("content_block_stop", index=0)
            + event("message_delta", delta={"stop_reason": stop}, usage=usage)
            + event("message_stop"),
            media_type="text/event-stream",
        )

    return Starlette(routes=[Route("/v1/messages", messages, methods=["POST"])])


@pytest.mark.skipif(not CLAUDE, reason="sin KRONMCP_TEST_CLAUDE")
def test_claude_code_connects_and_calls_a_tool(
    shop: Shop,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KRONMCP_PORT", str(shop.settings.KRONMCP.port))
    desk = Desk(shop, capsys, "claude-code")
    name, offered = f"mcp__tienda__{LONGEST}", list[str]()
    with serve(model(offered)) as host:
        environment = desk.environment | {
            "CLAUDE_CONFIG_DIR": str(desk.home),
            "ANTHROPIC_BASE_URL": f"http://{host}",
            "ANTHROPIC_API_KEY": "simulada",
            "MCP_CONNECTION_NONBLOCKING": "false",
            "ENABLE_TOOL_SEARCH": "false",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        }
        done = subprocess.run(
            [CLAUDE, "-p", "hola", "--allowedTools", name],
            cwd=desk.folder,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )

    assert set(offered) == {name}
    assert "eco: hola" in done.stdout
    assert shop.fake.calls == [("echo", {"text": "hola"})]


@contextmanager
def codex(desk: Desk) -> Iterator[Any]:
    """Su servidor para editores: lo mismo que usa por dentro, sin conversación ni modelo."""
    trusted = f'[projects.{json.dumps(str(desk.folder))}]\ntrust_level = "trusted"\n'
    (desk.home / "config.toml").write_text(trusted, encoding="utf-8")
    process = subprocess.Popen(
        [CODEX, "app-server"],
        cwd=desk.folder,
        env=desk.environment | {"CODEX_HOME": str(desk.home)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        encoding="utf-8",
    )
    assert process.stdin
    assert process.stdout
    lines: queue.Queue[str] = queue.Queue()

    def read(output: IO[str]) -> None:
        for line in output:
            lines.put(line)

    reader = threading.Thread(target=read, args=(process.stdout,))
    reader.start()

    def ask(method: str, **params: Any) -> Any:
        message = {"id": method, "method": method, "params": params}
        process.stdin.write(json.dumps(message) + "\n")  # type: ignore[union-attr]
        process.stdin.flush()  # type: ignore[union-attr]
        while True:
            answer = json.loads(lines.get(timeout=60))
            if answer.get("id") == method:
                assert "error" not in answer, answer["error"]
                return answer["result"]

    try:
        yield ask
    finally:
        process.kill()
        process.wait(10)
        reader.join(10)
        process.stdin.close()
        process.stdout.close()


@pytest.mark.skipif(not CODEX, reason="sin KRONMCP_TEST_CODEX")
def test_codex_connects_and_calls_a_tool(
    shop: Shop,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KRONMCP_PORT", str(shop.settings.KRONMCP.port))
    desk = Desk(shop, capsys, "codex")
    with codex(desk) as ask:
        ask("initialize", clientInfo={"name": "kronmcp-test", "version": "0"})
        thread = ask("thread/start", cwd=str(desk.folder), ephemeral=True)["thread"]["id"]
        [server] = [
            item
            for item in ask("mcpServerStatus/list", threadId=thread)["data"]
            if item["name"] == "tienda"
        ]
        assert set(server["tools"]) == {LONGEST}
        result = ask(
            "mcpServer/tool/call",
            threadId=thread,
            server="tienda",
            tool=LONGEST,
            arguments={"text": "hola"},
        )
    assert result["content"][0]["text"] == "eco: hola"
    assert shop.fake.calls == [("echo", {"text": "hola"})]

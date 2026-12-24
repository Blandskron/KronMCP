from collections.abc import AsyncIterator

import anyio
import httpx2
import pytest
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from core.errors import BlockedAddress, UnsafeResponse
from core.net import Guard, client


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1%eth0",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::127.0.0.1",
        "2002:7f00:1::",
        "64:ff9b::a00:1",
        "64:ff9b:1::a00:1",
        "2001::1",
    ],
)
def test_internal_addresses_are_blocked(address: str) -> None:
    with pytest.raises(BlockedAddress):
        Guard().check("x.example", 443, "https", [address])


def test_one_internal_address_among_public_ones_is_enough() -> None:
    with pytest.raises(BlockedAddress):
        Guard().check("x.example", 443, "https", ["8.8.8.8", "10.0.0.1"])


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "100.100.100.200",
        "::ffff:100.100.100.200",
        "fd00:ec2::254",
        "0.0.0.0",
    ],
)
def test_cloud_metadata_is_never_allowed(address: str) -> None:
    guard = Guard(private=frozenset({"x.example:443"}))

    with pytest.raises(BlockedAddress, match="nunca"):
        guard.check("x.example", 443, "https", [address])


def test_public_addresses_prefer_ipv4_and_need_https() -> None:
    addresses = ["2606:4700::1111", "8.8.8.8"]

    assert Guard().check("x.example", 443, "https", addresses) == "8.8.8.8"
    with pytest.raises(BlockedAddress, match="https"):
        Guard().check("x.example", 80, "http", addresses)


def test_a_private_destination_is_allowed_only_on_its_port() -> None:
    guard = Guard(private=frozenset({"mcp.lan:8000"}))

    assert guard.check("mcp.lan", 8000, "http", ["10.0.0.1"]) == "10.0.0.1"
    with pytest.raises(BlockedAddress):
        guard.check("mcp.lan", 8001, "http", ["10.0.0.1"])


async def redirect(request: Request) -> Response:
    return RedirectResponse("http://169.254.169.254/latest/meta-data")


async def compressed(request: Request) -> Response:
    return Response(b"x", headers={"content-encoding": "gzip"})


async def endless(request: Request) -> Response:
    async def body() -> AsyncIterator[bytes]:
        while not await request.is_disconnected():
            yield b"x" * 1024
            await anyio.sleep(0.001)

    return StreamingResponse(body())


async def headers(request: Request) -> Response:
    return Response(f"{request.headers['host']} {request.headers['accept-encoding']}")


APP = Starlette(
    routes=[Route(f"/{f.__name__}", f) for f in (redirect, compressed, endless, headers)]
)


async def fetch(url: str, guard: Guard) -> str:
    async with client(guard, headers={}, seconds=5) as http:
        return (await http.get(url)).text


def test_hostile_responses_are_cut() -> None:
    with serve(APP) as host:
        guard = Guard(private=frozenset({host}), max_response=4096)
        for path in ("redirect", "compressed", "endless"):
            with pytest.raises(UnsafeResponse):
                anyio.run(fetch, f"http://{host}/{path}", guard)
        assert anyio.run(fetch, f"http://{host}/headers", guard) == f"{host} identity"


def test_the_name_is_checked_on_every_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS rebinding: público al registrar, interno al conectar."""
    answers = iter(["8.8.8.8", "127.0.0.1"])

    async def getaddrinfo(host: str, port: int, **_: object) -> list[object]:
        return [(None, None, None, "", (next(answers), port))]

    monkeypatch.setattr(anyio, "getaddrinfo", getaddrinfo)
    url = httpx2.URL("https://x.example/mcp")

    assert anyio.run(Guard().resolve, url) == "8.8.8.8"
    with pytest.raises(BlockedAddress):
        anyio.run(Guard().resolve, url)


@pytest.mark.parametrize("url", ["ftp://x.example", "https://u:p@x.example", "file:///etc/passwd"])
def test_odd_urls_are_rejected(url: str) -> None:
    with pytest.raises(BlockedAddress):
        anyio.run(Guard().resolve, httpx2.URL(url))

import json
import logging
from typing import Any

import anyio
import pytest
from samples import definition, publication

from core.errors import UnknownTool, UpstreamUncertain
from engine.engine import Engine, Identity, Outcome, Record
from tools.model import Effect, Publication, Result

ANA = Identity("ana", frozenset({"demo__echo"}))


class Backend:
    """Cuenta lo que de verdad se ejecuta."""

    def __init__(self, answer: Result | Exception | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.answer = answer or Result(({"type": "text", "text": "hola"},))

    async def __call__(self, publication: Publication, arguments: dict[str, Any]) -> Result:
        self.calls.append(arguments)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def call(
    backend: Any, item: Publication | None = None, arguments: Any = None, **options: Any
) -> tuple[Outcome, list[Record]]:
    records: list[Record] = []
    engine = Engine([item or publication()], backend, observe=records.append, **options)
    given = {"text": "x"} if arguments is None else arguments

    async def go() -> Outcome:
        return await engine.call(ANA, "demo__echo", given, request="r-1")

    return anyio.run(go), records


def test_a_granted_tool_runs_once() -> None:
    backend = Backend()

    outcome, records = call(backend)

    assert outcome.result == backend.answer
    assert backend.calls == [{"text": "x"}]
    assert [(r.identity, r.tool, r.server, r.outcome, r.request) for r in records] == [
        ("ana", "demo__echo", "demo", "ok", "r-1")
    ]


def test_ungranted_and_unknown_tools_look_the_same() -> None:
    backend = Backend()
    engine = Engine([publication(), publication("demo__other")], backend)
    messages = set()
    for name in ("demo__other", "demo__nothing"):
        with pytest.raises(UnknownTool) as error:
            anyio.run(engine.call, ANA, name, {"text": "x"})
        messages.add(str(error.value))

    assert len(messages) == 1
    assert not backend.calls
    assert [item.name for item in engine.visible(ANA)] == ["demo__echo"]


@pytest.mark.parametrize("arguments", [{}, {"text": 987654}, {"text": None}])
def test_invalid_arguments_never_reach_the_server(arguments: dict[str, Any]) -> None:
    backend = Backend()

    outcome, _ = call(backend, arguments=arguments)

    assert outcome.code == "invalid_input"
    assert "987654" not in outcome.message
    assert not backend.calls


@pytest.mark.parametrize("effect", ["delete", "execute", "financial", "sensitive", "irreversible"])
def test_dangerous_tools_are_not_run_without_approval(effect: str) -> None:
    backend = Backend()

    outcome, records = call(backend, publication(effects=frozenset({Effect(effect)})))

    assert outcome.code == records[0].outcome == "approval_required"
    assert not backend.calls


def test_an_operator_can_waive_the_approval() -> None:
    item = publication(effects=frozenset({Effect.DELETE}), approval=False)

    assert call(Backend(), item)[0].code is None


def test_a_failure_is_not_repeated() -> None:
    backend = Backend(UpstreamUncertain("Pudo ejecutarse."))

    outcome, _ = call(backend)

    assert (outcome.code, outcome.message) == ("upstream_uncertain", "Pudo ejecutarse.")
    assert len(backend.calls) == 1


def test_an_unexpected_error_does_not_leak() -> None:
    outcome, _ = call(Backend(RuntimeError("clave=s3cr3t")))

    assert outcome.code == "internal_failure"
    assert "s3cr3t" not in outcome.message


def test_the_deadline_stops_the_call_and_says_it_may_have_run() -> None:
    async def slow(publication: Publication, arguments: dict[str, Any]) -> Result:
        await anyio.sleep(30)
        return Result(())

    outcome, _ = call(slow, timeout=0.05)

    assert outcome.code == "timeout"
    assert "pudo ejecutarse" in outcome.message


def test_cancellation_reaches_the_server_and_is_recorded() -> None:
    cancelled: list[bool] = []
    records: list[Record] = []

    async def slow(publication: Publication, arguments: dict[str, Any]) -> Result:
        try:
            await anyio.sleep(30)
        except anyio.get_cancelled_exc_class():
            cancelled.append(True)
            raise
        return Result(())

    async def go() -> None:
        engine = Engine([publication()], slow, observe=records.append)
        with anyio.move_on_after(0.05):
            await engine.call(ANA, "demo__echo", {"text": "x"})

    anyio.run(go)

    assert cancelled == [True]
    assert [record.outcome for record in records] == ["cancelled"]


def test_the_result_must_match_what_was_declared() -> None:
    item = publication(definition=definition(output_schema={"type": "object", "required": ["n"]}))

    assert call(Backend(Result((), {"n": 1})), item)[0].code is None
    for bad in (Result(()), Result((), {})):
        assert call(Backend(bad), item)[0].code == "invalid_result"
    # Un error de la herramienta no tiene por qué cumplirlo.
    failed, records = call(Backend(Result((), None, is_error=True)), item)
    assert (failed.code, records[0].outcome) == (None, "tool_error")


def test_the_log_has_no_arguments(caplog: pytest.LogCaptureFixture) -> None:
    engine = Engine([publication()], Backend())
    with caplog.at_level(logging.INFO, "kronmcp.calls"):
        anyio.run(engine.call, ANA, "demo__echo", {"text": "dni 12345678Z"})

    assert json.loads(caplog.messages[0])["event"] == "tool.call"
    assert "12345678Z" not in caplog.text


def test_names_are_unique_and_similar_ones_do_not_mix() -> None:
    with pytest.raises(ValueError, match="comparten nombre"):
        Engine([publication(), publication()], Backend())
    names = ("demo__a-b", "demo__a_b")
    engine = Engine([publication(name) for name in names], Backend())
    seen = engine.visible(Identity("ana", frozenset({"demo__a_b"})))
    assert [item.name for item in seen] == ["demo__a_b"]

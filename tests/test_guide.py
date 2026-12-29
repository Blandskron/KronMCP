"""``kronmcp guide`` escribe el manual completo sin red, sin base de datos ni variables."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from config.cli import main

ROOT = Path(__file__).parent.parent


def test_guide_prints_the_exact_manual_without_configuration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in [key for key in os.environ if key.startswith("KRONMCP_")]:
        monkeypatch.delenv(name)

    assert main(["guide"]) == 0
    out, err = capsys.readouterr()
    assert err == ""
    expected = (ROOT / "docs" / "manual.md").read_text(encoding="utf-8")
    assert out.replace("\r\n", "\n").rstrip("\n") == expected.replace("\r\n", "\n").rstrip("\n")


def test_guide_is_listed_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as ended:
        main(["--help"])

    assert ended.value.code == 0
    assert "guide" in capsys.readouterr().out

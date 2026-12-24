import re
import tomllib
from graphlib import TopologicalSorter
from pathlib import Path

import pytest
from architecture import ALLOWED, EXTERNAL, FRAMEWORKS, PURE, packages, violations

ROOT = Path(__file__).parent.parent


def test_product_respects_the_rules() -> None:
    assert violations(ROOT) == []


def test_every_module_is_distributed() -> None:
    build = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"]
    targets = build["build"]["targets"]
    allowed = re.findall(r"^!(\w+)$", (ROOT / ".dockerignore").read_text("utf-8"), re.MULTILINE)

    assert set(targets["wheel"]["packages"]) == packages(ROOT)
    assert set(targets["sdist"]["only-include"]) == packages(ROOT)
    assert {name for name in allowed if not name.isupper()} == packages(ROOT)


def test_allowed_dependencies_have_no_cycles() -> None:
    tuple(TopologicalSorter(ALLOWED).static_order())


def test_pure_modules_never_reach_a_framework() -> None:
    for module in PURE:
        assert ALLOWED[module] <= PURE
        assert not EXTERNAL.get(module, set()) & FRAMEWORKS


def test_the_document_has_the_same_rules() -> None:
    text = (ROOT / "docs/arquitectura.md").read_text(encoding="utf-8")
    section = text.partition("### Módulos\n")[2].partition("\n### ")[0]
    documented = {
        module: set(re.findall(r"`(\w+)`", needs))
        for names, needs in re.findall(r"^\| (`.+?) \|.*\| (.+?) \|$", section, re.MULTILINE)
        for module in re.findall(r"`(\w+)`", names)
    }

    assert documented == {name: needs for name, needs in ALLOWED.items() if name != "config"}


def write(root: Path, file: str, code: str) -> None:
    path = root / file
    path.parent.mkdir(parents=True, exist_ok=True)
    (root / file.partition("/")[0] / "__init__.py").touch()
    path.write_text(code, encoding="utf-8")


@pytest.mark.parametrize(
    ("file", "code"),
    [
        ("core/x.py", "import tools"),
        ("core/x.py", "from access.models import ApiKey"),
        ("core/x.py", "def f():\n    import access"),
        ("core/x.py", "import importlib\nimportlib.import_module('access.models')"),
        ("core/x.py", "from django.conf import settings"),
        ("core/sub/x.py", "from access import models"),
        ("tools/x.py", "from mcp import Client"),
        ("tools/x.py", "import httpx2"),
        ("engine/x.py", "from mcp_types import Tool"),
        ("engine/x.py", "from upstream import client"),
        ("engine/x.py", "import agnara_mcp"),
        ("upstream/x.py", "import agnara"),
        ("gateway/x.py", "from upstream import client"),
        ("gateway/x.py", "from registry.models import Server"),
        ("console/x.py", "from engine import engine"),
        ("access/x.py", "from config import cli"),
        ("unknown/x.py", ""),
    ],
)
def test_forbidden_code_is_detected(tmp_path: Path, file: str, code: str) -> None:
    write(tmp_path, file, code)

    assert len(violations(tmp_path)) == 1


@pytest.mark.parametrize(
    ("file", "code"),
    [
        ("upstream/x.py", "from tools.model import Result\nfrom core import net"),
        ("upstream/sub/x.py", "from ..base import Adapter"),
        ("config/x.py", "from console import views\nfrom gateway import app"),
    ],
)
def test_permitted_code_is_accepted(tmp_path: Path, file: str, code: str) -> None:
    write(tmp_path, file, code)

    assert violations(tmp_path) == []

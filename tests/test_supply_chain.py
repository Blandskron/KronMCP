"""Lo que ejecuta la CI está fijado y no recibe credenciales (SECURITY.md, A-14)."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
FILES = [
    *WORKFLOWS,
    ROOT / "Dockerfile",
    *sorted((ROOT / "templates").glob("*/Dockerfile")),
    *sorted((ROOT / "deploy").glob("*.py")),
]
IMAGE = re.compile(
    r"(?:zricethezav/gitleaks|aquasec/trivy|ghcr\.io/astral-sh/uv|\bpython|\bnode|\bpostgres):\d\S*"
)


def name(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=name)
def test_actions_are_pinned_by_commit(workflow: Path) -> None:
    used = re.findall(r"uses: (\S+)", workflow.read_text(encoding="utf-8"))

    assert used
    assert [action for action in used if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action)] == []


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=name)
def test_checks_have_no_credentials(workflow: Path) -> None:
    text = workflow.read_text(encoding="utf-8")

    assert "\npermissions:\n  contents: read\n" in text
    assert text.count("permissions:") == 1
    assert "secrets." not in text
    assert "pull_request_target" not in text
    assert text.count("persist-credentials: false") == text.count("uses: actions/checkout@")


@pytest.mark.parametrize("path", FILES, ids=name)
def test_images_are_pinned_by_digest(path: Path) -> None:
    images = IMAGE.findall(path.read_text(encoding="utf-8"))

    assert [image for image in images if not re.search(r"@sha256:[0-9a-f]{64}", image)] == []


def test_every_base_of_the_dockerfile_is_pinned() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    bases = re.findall(r"^FROM (\S+)", dockerfile, re.MULTILINE)

    assert len(bases) == 3
    assert all("@sha256:" in base for base in bases)

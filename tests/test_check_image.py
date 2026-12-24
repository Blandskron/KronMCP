import io
import json
import tarfile
from datetime import date
from pathlib import Path

import pytest
from check_image import forbidden, invalid_exceptions, listed, scan_layers

TODAY = date(2026, 12, 23)
# Partida para que el detector de secretos no la tome por una clave real.
PRIVATE = b"-----BEGIN PRIVATE" + b" KEY-----\n" + b"A" * 64


def add(archive: tarfile.TarFile, name: str, content: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    archive.addfile(info, io.BytesIO(content))


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("src/.env", b""),
        ("src/.env.local", b""),
        ("data/master.key", b""),
        ("data/kronmcp.sqlite3", b""),
        ("data/otra", b"SQLite format 3\x00"),
        ("opt/clave.pem", PRIVATE),
    ],
)
def test_secrets_and_data_are_rejected(name: str, content: bytes) -> None:
    assert forbidden(name, io.BytesIO(content))


def test_ordinary_files_are_accepted() -> None:
    assert forbidden("opt/kronmcp/x.py", io.BytesIO(b"-----BEGIN PRIVATE KEY-----")) is None


def test_a_file_deleted_by_a_later_layer_is_found(tmp_path: Path) -> None:
    image = tmp_path / "image.tar"
    with tarfile.open(image, "w") as archive:
        for number, name in enumerate(("src/.env", "src/.wh..env")):
            layer = io.BytesIO()
            with tarfile.open(fileobj=layer, mode="w") as files:
                add(files, name, b"")
            add(archive, f"{number}.tar", layer.getvalue())
        add(archive, "manifest.json", json.dumps([{"Layers": ["0.tar", "1.tar"]}]).encode())

    assert [problem.split(":")[0] for problem in scan_layers(image)] == ["capa 1"]


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "CVE-1", "expired_at": "2027-01-10"},
        {"id": "CVE-1", "statement": "no se usa"},
        {"id": "CVE-1", "statement": "no se usa", "expired_at": "2027-12-01"},
    ],
)
def test_exceptions_need_a_reason_and_a_near_date(entry: dict[str, str]) -> None:
    assert len(list(invalid_exceptions({"vulnerabilities": [entry]}, TODAY))) == 1


def test_a_complete_exception_is_accepted() -> None:
    entry = {"id": "CVE-1", "statement": "no se usa", "expired_at": "2027-01-10"}

    assert list(invalid_exceptions({"vulnerabilities": [entry]}, TODAY)) == []


def test_sbom_packages_are_normalized() -> None:
    components = [
        {"purl": "pkg:pypi/Typing_Extensions@4", "name": "Typing_Extensions", "version": "4"},
        {"purl": "pkg:deb/debian/libc6@2", "name": "libc6", "version": "2"},
        {"name": "sin purl", "version": "1"},
    ]

    assert listed({"components": components}) == {
        ("pypi:typing-extensions", "4"),
        ("deb:libc6", "2"),
    }

"""Controla una imagen construida: contenido, SBOM y vulnerabilidades.

Uso: ``python deploy/check_image.py kronmcp:0.1.0 [--sbom sbom.cdx.json]``

Trivy se ejecuta en su propia imagen y lee la imagen desde un archivo: no recibe el
acceso al motor de Docker. No ve el intérprete de Python, que la imagen base compila
desde el código fuente; se actualiza cambiando su digest.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from datetime import date, timedelta
from pathlib import Path, PurePosixPath
from typing import IO, Any

HERE = Path(__file__).parent
EXCEPTIONS = HERE / "vulnerability-exceptions.yaml"
MAX_EXCEPTION = timedelta(days=90)
TRIVY = (
    "aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"
)

# Con contenido codificado detrás: las bibliotecas mencionan la cabecera sin llevar claves.
PRIVATE_KEY = re.compile(
    rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:\\n|\s)+(?:[\w-]+: [^\n]*\n\s*)*[A-Za-z0-9+/=]{40}"
)
SQLITE = b"SQLite format 3\x00"
SECRET_NAMES = re.compile(r"\.env(\..+)?|.*\.sqlite3?(-wal|-shm)?|(master|secret)\.key")
type Package = tuple[str, str]


def forbidden(name: str, stream: IO[bytes]) -> str | None:
    """Motivo por el que un archivo no puede estar en la imagen."""
    path = PurePosixPath(name)
    if SECRET_NAMES.fullmatch(path.name):
        return "nombre reservado a secretos o datos"
    content = stream.read()
    if content.startswith(SQLITE):
        return "base de datos SQLite"
    if PRIVATE_KEY.search(content):
        return "clave privada"
    return None


def _read(archive: tarfile.TarFile, name: str) -> IO[bytes]:
    stream = archive.extractfile(name)
    if stream is None:
        raise ValueError(f"{name} no es un archivo")
    return stream


def scan_layers(archive: Path) -> Iterator[str]:
    """Revisa cada capa por separado: borrar un archivo en otra no lo quita de la imagen."""
    with tarfile.open(archive) as image:
        layers = json.load(_read(image, "manifest.json"))[0]["Layers"]
        if not layers:
            raise ValueError("la imagen no tiene capas")
        for number, layer in enumerate(layers, 1):
            with tarfile.open(fileobj=_read(image, layer)) as files:
                for member in files:
                    if member.isfile() and (stream := files.extractfile(member)):
                        name = member.name.removeprefix("./")
                        if reason := forbidden(name, stream):
                            yield f"capa {number}: {name}: {reason}"


def invalid_exceptions(document: dict[str, Any], today: date) -> Iterator[str]:
    """Una excepción necesita motivo y una caducidad de 90 días como mucho."""
    if document.keys() - {"vulnerabilities"}:
        yield "solo se admiten excepciones en 'vulnerabilities'"
    for entry in document.get("vulnerabilities", []):
        name = entry.get("id", "sin id")
        if not str(entry.get("statement", "")).strip():
            yield f"{name}: falta el motivo en 'statement'"
        try:
            expires = date.fromisoformat(entry["expired_at"])
        except KeyError, TypeError, ValueError:
            yield f"{name}: falta la fecha 'expired_at'"
            continue
        if expires > today + MAX_EXCEPTION:
            yield f"{name}: caduca en más de {MAX_EXCEPTION.days} días"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def installed(image: str) -> set[Package]:
    """Paquetes que la propia imagen dice tener."""
    code = "import importlib.metadata as m\nfor d in m.distributions(): print(d.name, d.version)"
    python = _output("docker", "run", "--rm", "--entrypoint", "python", image, "-c", code)
    debian = _output(
        *("docker", "run", "--rm", "--entrypoint", "dpkg-query", image),
        *("--show", "--showformat=${Package} ${Version}\\n"),
    )
    found = {("pypi:" + normalize(n), v) for n, v in map(str.split, python.splitlines())}
    return found | {("deb:" + n, v) for n, v in map(str.split, debian.splitlines())}


def listed(sbom: dict[str, Any]) -> set[Package]:
    """Paquetes de Python y Debian de un SBOM CycloneDX."""
    found = set()
    for component in sbom["components"]:
        kind = component.get("purl", "").partition("/")[0]
        if kind == "pkg:pypi":
            found.add(("pypi:" + normalize(component["name"]), component["version"]))
        elif kind == "pkg:deb":
            found.add(("deb:" + component["name"], component["version"]))
    return found


def _output(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, encoding="utf-8").stdout


def _trivy(folder: Path, *arguments: str) -> int:
    command = ["docker", "run", "--rm", "--volume", f"{folder}:/work"]
    command += ["--volume", "kronmcp-trivy-cache:/root/.cache/trivy", TRIVY, "image", "--quiet"]
    return subprocess.run([*command, "--input", "/work/image.tar", *arguments]).returncode


def check(image: str, sbom_path: Path | None = None) -> list[str]:
    exceptions = json.loads(EXCEPTIONS.read_text(encoding="utf-8"))
    problems = list(invalid_exceptions(exceptions, date.today()))
    with tempfile.TemporaryDirectory(prefix="kronmcp-image-") as name:
        folder = Path(name)
        _output("docker", "save", "--output", str(folder / "image.tar"), image)
        problems += scan_layers(folder / "image.tar")

        if _trivy(folder, "--format", "cyclonedx", "--output", "/work/sbom.json"):
            return [*problems, "Trivy no pudo generar el SBOM"]
        sbom = json.loads((folder / "sbom.json").read_text(encoding="utf-8"))
        problems += [
            f"SBOM: {name} {version} está solo en {'la imagen' if real else 'el SBOM'}"
            for real, packages in (
                (True, installed(image) - listed(sbom)),
                (False, listed(sbom) - installed(image)),
            )
            for name, version in sorted(packages)
        ]
        if sbom_path:
            shutil.copyfile(folder / "sbom.json", sbom_path)

        shutil.copyfile(EXCEPTIONS, folder / EXCEPTIONS.name)
        if _trivy(
            folder,
            *("--scanners", "vuln", "--severity", "CRITICAL", "--exit-code", "1"),
            *("--ignorefile", f"/work/{EXCEPTIONS.name}"),
        ):
            problems.append("hay vulnerabilidades críticas sin excepción, o falló el análisis")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("--sbom", type=Path, help="Dónde guardar el SBOM CycloneDX.")
    options = parser.parse_args()
    problems = check(options.image, options.sbom)
    print("\n".join(problems) or "Imagen correcta: contenido, SBOM y vulnerabilidades")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

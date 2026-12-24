"""Construye la imagen local ``kronmcp:<versión>``. No publica nada.

Uso: ``python deploy/build_image.py [--platform linux/arm64] [--sbom]``

Lleva los metadatos OCI de la versión y el commit; la fecha es la del commit, así que dos
construcciones del mismo commit coinciden. ``--sbom`` adjunta el SBOM de BuildKit como
atestación, que solo se guarda con el almacén de imágenes de containerd.
"""

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def reference() -> str:
    """Etiqueta que corresponde a la versión del paquete."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return f"kronmcp:{project['version']}"


def git(*arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments], cwd=ROOT, capture_output=True, encoding="utf-8", check=False
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def revision() -> str:
    """El commit, con ``-dirty`` si el árbol tiene cambios: esa imagen no sale de él."""
    commit = git("rev-parse", "HEAD") or "unknown"
    return f"{commit}-dirty" if git("status", "--porcelain") else commit


def containerd_store() -> bool:
    driver = subprocess.run(
        ["docker", "info", "--format", "{{json .DriverStatus}}"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    return "io.containerd.snapshotter" in driver.stdout


def command(tag: str, platform: str | None, sbom: bool) -> list[str]:
    version = tag.partition(":")[2]
    created = git("log", "-1", "--format=%cI") or "1970-01-01T00:00:00Z"
    built = ["docker", "buildx", "build", "--load", "--provenance=false", "--tag", tag]
    for name, value in (("VERSION", version), ("REVISION", revision()), ("CREATED", created)):
        built += ["--build-arg", f"{name}={value}"]
    if platform:
        built += ["--platform", platform]
    if sbom:
        built += ["--attest", "type=sbom"]
    return [*built, str(ROOT)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Construye la imagen local de KronMCP.")
    parser.add_argument("--platform", help="Por ejemplo linux/arm64. Por defecto, la del equipo.")
    parser.add_argument("--sbom", action="store_true", help="Adjunta el SBOM como atestación.")
    args = parser.parse_args(argv)
    if args.sbom and not containerd_store():
        print("--sbom necesita el almacén de imágenes de containerd en Docker.", file=sys.stderr)
        return 2
    tag = reference()
    result = subprocess.run(command(tag, args.platform, args.sbom))
    if result.returncode == 0:
        print(tag)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())

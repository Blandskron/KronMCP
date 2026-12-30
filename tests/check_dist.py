"""Comprueba que los paquetes construidos solo contienen el producto.

Uso: ``python tests/check_dist.py dist``
"""

import sys
import tarfile
import zipfile
from pathlib import Path

from architecture import packages

ROOT = Path(__file__).parent.parent
SDIST_METADATA = {
    "PKG-INFO",
    "pyproject.toml",
    ".gitignore",
    "README.md",
    "LICENSE",
    "NOTICE",
    "docs/manual.md",
}


def _is_product(name: str) -> bool:
    if name == "config/manual.md":
        return True
    return name.partition("/")[0] in packages(ROOT) and name.endswith(
        (".py", ".html", ".json", ".css", ".js")
    )


def unexpected(archive: Path) -> list[str]:
    if archive.suffix == ".whl":
        with zipfile.ZipFile(archive) as wheel:
            names = wheel.namelist()
        return [n for n in names if not _is_product(n) and ".dist-info/" not in n]
    with tarfile.open(archive) as sdist:
        names = [m.name.partition("/")[2] for m in sdist.getmembers() if not m.isdir()]
    return [n for n in names if not _is_product(n) and n not in SDIST_METADATA]


def main(folder: Path) -> int:
    archives = [*folder.glob("*.whl"), *folder.glob("*.tar.gz")]
    if len(archives) != 2:
        print(f"Se esperaban un wheel y un sdist en {folder}; hay {len(archives)}")
        return 1
    bad = [f"{a.name}: {name}" for a in archives for name in unexpected(a)]
    print("\n".join(bad) or "Solo contienen el producto")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))

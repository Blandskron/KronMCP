"""Comprueba de dónde viene un pull request, cómo se llama su rama y su título.

Uso: ``python deploy/check_pr.py``, con ``PR_BASE``, ``PR_HEAD``, ``PR_TITLE`` y ``PR_FORK``
(``true`` si llega de otro repositorio). Las reglas están en ``CONTRIBUTING.md``. Lo ejecuta el
flujo ``pr.yml``.
"""

import os
import re
import sys

BRANCHES = "feature|fix|hotfix|docs|refactor|test|chore|ci|perf|security|spike"
COMMITS = "feat|fix|docs|refactor|test|chore|build|ci|perf|style|revert|security"
BRANCH = re.compile(rf"(?:{BRANCHES})/[a-z0-9]+(?:-[a-z0-9]+)+")
TITLE = re.compile(rf"(?:{COMMITS})(?:\([a-z0-9._/-]+\))?!?: \S.*")


def problems(base: str, head: str, title: str, *, fork: bool) -> list[str]:
    found = []
    if base == "main":
        if fork or not (head == "develop" or head.startswith("hotfix/")):
            found.append("A main solo se llega desde develop o desde hotfix/. Apunta a develop.")
    elif base == "develop" and head.startswith("hotfix/") and not fork:
        found.append("Un hotfix/ va a main; después, un PR de main lo trae a develop.")
    permanent = head == "develop" if base == "main" else head == "main"
    if not fork and not permanent and not BRANCH.fullmatch(head):
        found.append(f"La rama «{head}» no sigue tipo/id-descripcion, en minúsculas y con guiones.")
    if not TITLE.fullmatch(title):
        found.append("El título no sigue Conventional Commits, como «fix(routing): descripción».")
    return found


def main() -> int:
    base, head, title, fork = (os.environ[f"PR_{n}"] for n in ("BASE", "HEAD", "TITLE", "FORK"))
    found = problems(base, head, title, fork=fork == "true")
    for problem in found:
        print(problem, file=sys.stderr)
    if found:
        print("Las reglas están en CONTRIBUTING.md.", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

import pytest
from check_pr import problems


@pytest.mark.parametrize(
    ("base", "head", "title", "fork"),
    [
        ("develop", "feature/t1-07-claves-api", "feat(access): claves de API", False),
        ("develop", "main", "chore: traer un hotfix a develop", False),
        ("develop", "lo-que-sea", "fix: algo", True),
        ("main", "develop", "chore: versión 0.1.0", False),
        ("main", "hotfix/t1-07-revocar", "fix(access)!: revocar al momento", False),
    ],
)
def test_accepted(base: str, head: str, title: str, fork: bool) -> None:
    assert problems(base, head, title, fork=fork) == []


@pytest.mark.parametrize(
    ("base", "head", "title", "fork"),
    [
        ("main", "feature/t1-07-claves-api", "feat: claves", False),
        ("main", "develop", "chore: versión", True),
        ("develop", "hotfix/t1-07-revocar", "fix: revocar", False),
        ("develop", "Feature/Claves", "feat: claves", False),
        ("develop", "feature/t1-07-claves-api", "Claves de API", False),
    ],
)
def test_rejected(base: str, head: str, title: str, fork: bool) -> None:
    assert len(problems(base, head, title, fork=fork)) == 1

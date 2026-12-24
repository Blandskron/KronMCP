"""Un valor que no se enseña por accidente: ni en registros, ni en errores, ni al depurar."""

from typing import Final, NoReturn

HIDDEN: Final = "[secreto]"


class Secret[T: (str, bytes)]:
    """Solo ``reveal`` devuelve el valor. No es una protección contra quien ejecuta código."""

    __slots__ = ("_value",)

    def __init__(self, value: T) -> None:
        self._value: T = value

    def reveal(self) -> T:
        return self._value

    def __repr__(self) -> str:
        return HIDDEN

    def __format__(self, spec: str) -> str:
        return HIDDEN

    def __reduce__(self) -> NoReturn:
        # Copiarlo a una caché o a una cola lo sacaría de aquí sin cifrar.
        raise TypeError("un secreto no se serializa")

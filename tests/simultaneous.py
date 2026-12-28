"""Ejecutar lo mismo desde muchos hilos a la vez, cada uno con su conexión a la base."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from django.db import connections


def simultaneous[T](times: int, action: Callable[[int], T]) -> list[T | Exception]:
    """El resultado de cada uno, o su excepción."""
    start = Barrier(times)

    def run(number: int) -> T | Exception:
        try:
            start.wait(timeout=30)
            return action(number)
        except Exception as error:
            return error
        finally:
            connections.close_all()

    with ThreadPoolExecutor(times) as pool:
        return list(pool.map(run, range(times)))

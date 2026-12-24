from typing import TYPE_CHECKING, Any

from django.db import models
from django.db.backends.base.base import BaseDatabaseWrapper

from core.cipher import Purpose, is_sealed

if TYPE_CHECKING:
    _Text = models.TextField[str, str]
else:
    _Text = models.TextField


class SealedField(_Text):
    """Solo admite lo que devuelve ``vault.services.seal``. Texto en claro es un error.

    Lo que haya en una columna así se renueva solo al rotar la clave maestra.
    """

    def __init__(self, *args: Any, purpose: str, **kwargs: Any) -> None:
        self.purpose = Purpose(purpose)
        super().__init__(*args, **kwargs)

    def deconstruct(self) -> Any:
        name, path, args, kwargs = super().deconstruct()
        return name, path, args, {**kwargs, "purpose": self.purpose.value}

    def get_db_prep_save(self, value: Any, connection: BaseDatabaseWrapper) -> Any:
        # También con «update» y «bulk_create». El error no cita el valor.
        if value and not (isinstance(value, str) and is_sealed(value)):
            raise ValueError(f"{self.name}: solo guarda datos cifrados")
        return super().get_db_prep_save(value, connection)

"""Validación pura de solicitudes de elicitation procedentes de servidores remotos (T2-05).

Todo lo que llega de un servidor MCP es dato hostil: se rechazan caracteres invisibles,
esquemas peligrosos o demasiado profundos, URLs sin HTTPS o con credenciales y tamaños sin tope.
"""

import re
from collections.abc import Sequence

from core.elicitation import (
    MAX_ELICITATION_MESSAGE,
    MAX_ELICITATION_REQUESTS,
    MAX_UPSTREAM_STATE_BYTES,
    ElicitationChallenge,
    ElicitationForm,
    ElicitationItem,
    ElicitationUrl,
)
from core.errors import BlockedAddress, UnsafeDefinition
from core.net import address
from tools.model import SLUG, hidden
from tools.schema import Schema, nodes

_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_ELICIT_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")


def validate_elicitation_challenge(
    server: str,
    items: Sequence[ElicitationItem],
    upstream_state: str | None = None,
) -> ElicitationChallenge:
    """Comprueba que cada solicitud de datos del servidor es segura antes de mostrarla."""
    if not SLUG.fullmatch(server):
        raise UnsafeDefinition("Identificador de servidor no válido.")
    if not items or len(items) > MAX_ELICITATION_REQUESTS:
        raise UnsafeDefinition(
            f"Una interacción debe incluir entre 1 y {MAX_ELICITATION_REQUESTS} solicitudes."
        )
    if (
        upstream_state is not None
        and len(upstream_state.encode("utf-8")) > MAX_UPSTREAM_STATE_BYTES
    ):
        raise UnsafeDefinition("El estado remoto supera el tamaño máximo permitido.")

    seen_keys: set[str] = set()
    validated: list[ElicitationItem] = []
    for item in items:
        if not _KEY.fullmatch(item.key) or item.key in seen_keys:
            raise UnsafeDefinition("La clave de la solicitud de datos no es válida o se repite.")
        seen_keys.add(item.key)

        if item.form is not None and item.url is None:
            msg = item.form.message
            if not msg or len(msg) > MAX_ELICITATION_MESSAGE or hidden(msg):
                raise UnsafeDefinition("El mensaje de solicitud contiene texto no admitido.")
            schema = Schema.accept(item.form.requested_schema)
            if schema.document.get("type") != "object":
                raise UnsafeDefinition("El esquema de elicitation debe ser de tipo «object».")
            if any(isinstance(part, str) and hidden(part) for _, part in nodes(schema.document)):
                raise UnsafeDefinition("El esquema de elicitation contiene caracteres invisibles.")
            validated.append(
                ElicitationItem(
                    key=item.key,
                    form=ElicitationForm(message=msg, requested_schema=dict(schema.document)),
                )
            )
        elif item.url is not None and item.form is None:
            msg = item.url.message
            if not msg or len(msg) > MAX_ELICITATION_MESSAGE or hidden(msg):
                raise UnsafeDefinition("El mensaje de solicitud URL contiene texto no admitido.")
            if item.url.elicitation_id is not None and not _ELICIT_ID.fullmatch(
                item.url.elicitation_id
            ):
                raise UnsafeDefinition("El identificador de elicitation URL no es válido.")
            try:
                normalized = address(item.url.url)
            except BlockedAddress as err:
                raise UnsafeDefinition("La dirección de elicitation no es segura.") from err
            if (
                not normalized.startswith("https://")
                or len(normalized) > 2048
                or hidden(normalized)
            ):
                raise UnsafeDefinition("La elicitation por URL exige HTTPS válido.")
            validated.append(
                ElicitationItem(
                    key=item.key,
                    url=ElicitationUrl(
                        message=msg,
                        url=normalized,
                        elicitation_id=item.url.elicitation_id,
                    ),
                )
            )
        else:
            raise UnsafeDefinition("Cada solicitud debe ser de formulario o de URL.")

    return ElicitationChallenge(
        server=server, items=tuple(validated), upstream_state=upstream_state
    )

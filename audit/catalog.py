"""Las acciones que se registran y los únicos detalles que admite cada una.

Un detalle es un identificador, un número o un sí o no: nunca un secreto, un correo ni un texto
que escriba otro. Añadir uno aquí es decidir que se conserva.
"""

ACTIONS: dict[str, frozenset[str]] = {
    "installation.prepared": frozenset({"key_id", "version"}),
    "installation.updated": frozenset({"migrations", "version"}),
    "key.rotated": frozenset(),
    "key.renewed": frozenset({"renewed", "broken"}),
    "key.retired": frozenset({"removed"}),
    "installation.code_issued": frozenset(),
    "account.created": frozenset({"admin"}),
    "account.enabled": frozenset(),
    "account.disabled": frozenset(),
    "account.recovered": frozenset(),
    "session.started": frozenset(),
    "api_key.created": frozenset({"days"}),
    "api_key.revoked": frozenset(),
    "organization.created": frozenset(),
    "project.created": frozenset(),
}

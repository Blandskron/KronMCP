"""Las acciones que se registran y los únicos detalles que admite cada una.

Un detalle es un identificador, un número o un sí o no: nunca un secreto, un correo ni un texto
que escriba otro. Añadir uno aquí es decidir que se conserva.
"""

ACTIONS: dict[str, frozenset[str]] = {
    "installation.prepared": frozenset({"key_id", "version"}),
    "installation.updated": frozenset({"migrations", "version"}),
    "installation.restored": frozenset({"key_id", "version"}),
    "key.rotated": frozenset(),
    "key.renewed": frozenset({"renewed", "broken"}),
    "key.retired": frozenset({"removed"}),
    "installation.code_issued": frozenset(),
    "account.created": frozenset({"admin"}),
    "account.enabled": frozenset(),
    "account.disabled": frozenset(),
    "account.recovered": frozenset(),
    "role.assigned": frozenset({"role"}),
    "role.removed": frozenset({"role"}),
    "permission.set": frozenset({"permission", "effect", "server", "tool"}),
    "permission.removed": frozenset({"permission", "effect", "server", "tool"}),
    "server.permissions_cleared": frozenset({"removed"}),
    "session.started": frozenset(),
    "api_key.created": frozenset({"days"}),
    "api_key.revoked": frozenset(),
    "server.created": frozenset({"credential"}),
    "server.credential_replaced": frozenset({"credential"}),
    "server.checked": frozenset({"added", "changed", "removed", "rejected"}),
    "server.removed": frozenset(),
    "tool.accepted": frozenset({"revision"}),
    "tool.published": frozenset(),
    "tool.unpublished": frozenset({"grants"}),
    "tool.granted": frozenset({"key"}),
    "tool.withdrawn": frozenset({"key"}),
    "manifest.created": frozenset(),
    "organization.created": frozenset(),
    "project.created": frozenset(),
}

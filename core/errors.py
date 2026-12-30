"""Errores del dominio. Su mensaje se puede enseñar: nunca lleva secretos ni datos ajenos."""

from typing import ClassVar


class KronError(Exception):
    """``code`` es estable y forma parte del contrato; el mensaje, no."""

    code: ClassVar[str] = "error"


class BlockedAddress(KronError):
    """La salida de red no lo permite. No se envió nada a esa dirección."""

    code = "blocked_address"


class UnsafeResponse(KronError):
    """Redirige, viene comprimida o no acaba. La petición **sí** llegó a su destino."""

    code = "unsafe_response"


class InvalidCredential(KronError):
    """No se puede enviar tal cual. El mensaje no la cita."""

    code = "invalid_credential"


class UnsafeDefinition(KronError):
    """Una definición de herramienta que no se puede publicar tal como llega."""

    code = "unsafe_definition"


class UnknownTool(KronError):
    """No existe o quien pregunta no la puede usar. No dice cuál de las dos."""

    code = "unknown_tool"


class UpstreamUnavailable(KronError):
    """La operación no llegó al servidor: repetirla es seguro."""

    code = "upstream_unavailable"


class UpstreamUncertain(KronError):
    """Se envió y no hay respuesta válida: **pudo ejecutarse**. Nadie la repite por su cuenta."""

    code = "upstream_uncertain"


class UpstreamRejected(KronError):
    """El servidor respondió con un error del protocolo."""

    code = "upstream_rejected"


class InvalidResult(KronError):
    """Se ejecutó, pero el resultado no cumple lo que la herramienta declara."""

    code = "invalid_result"


class UpstreamTimeout(KronError):
    """Se agotó el plazo hacia el servidor: la operación pudo ejecutarse."""

    code = "timeout"


class CircuitOpen(KronError):
    """El servidor está en pausa temporal tras fallos repetidos. No se envió nada."""

    code = "circuit_open"


class ServerBusy(KronError):
    """El servidor tiene demasiadas llamadas en curso. No se envió nada."""

    code = "server_busy"

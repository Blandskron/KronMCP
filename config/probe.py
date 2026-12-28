"""La sonda de la imagen: termina con 0 si ``/readyz`` contesta 200.

Sin Django, porque se ejecuta cada pocos segundos. Va directa: un proxy del entorno no cuenta.
"""

import os
import sys
from http.client import HTTPConnection, HTTPException

from core.settings import ConfigurationError, load


def main() -> int:
    try:
        settings = load(os.environ)
        connection = HTTPConnection(settings.local_host, settings.port, timeout=4)
        try:
            connection.request("GET", "/readyz")
            status = connection.getresponse().status
        finally:
            connection.close()
    except (ConfigurationError, OSError, HTTPException) as error:
        # Lo guarda Docker: «docker inspect» lo enseña.
        print(f"kronmcp: no contesta: {error}", file=sys.stderr)
        return 1
    print(status)
    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())

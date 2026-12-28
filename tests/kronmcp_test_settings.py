"""Los ajustes reales, con SQLite temporal o el PostgreSQL de ``KRONMCP_TEST_DATABASE_URL``."""

import os
import tempfile
from pathlib import Path
from unittest import mock

from core import master_key, settings

# Una carpeta por ejecución, que se borra al terminar: varias suites pueden ir a la vez.
_folder = tempfile.TemporaryDirectory(prefix="kronmcp-", ignore_cleanup_errors=True)
_environment = {name: value for name, value in os.environ.items() if name[:8] != "KRONMCP_"}
_environment["KRONMCP_DATA_DIR"] = _folder.name
if _url := os.environ.get("KRONMCP_TEST_DATABASE_URL"):
    _environment["KRONMCP_DATABASE_URL"] = _url
master_key.create(settings.load(_environment))

with mock.patch.dict(os.environ, _environment, clear=True):
    from config.settings import *

if not _url:
    # En archivo, como en producción: en memoria, dos hilos no compiten de verdad por escribir.
    DATABASES["default"]["TEST"] = {"NAME": Path(_folder.name) / "test.sqlite3"}
INSTALLED_APPS = [*INSTALLED_APPS, "vault_sample"]
MIGRATION_MODULES = {"vault_sample": None}
# El mismo algoritmo, sin el coste que lo hace seguro: solo para no esperar.
PASSWORD_HASHERS = ["hashers.FastScrypt"]

"""Copia y restauración de la base de datos. La clave maestra va siempre aparte (ADR-18).

En SQLite usa la API de copia en línea del propio motor, así que funciona sin parar el servicio
incluso en modo WAL. En PostgreSQL, la copia y la restauración van con ``pg_dump`` y
``pg_restore``; ``verify`` comprueba migraciones, clave maestra y cada secreto en ambos motores.
"""

import os
import secrets
import shutil
import sqlite3
import tempfile
from importlib.metadata import version
from pathlib import Path
from typing import BinaryIO

from core import master_key
from core.master_key import MasterKeyError
from core.settings import ConfigurationError, Settings

SQLITE_HEADER = b"SQLite format 3\x00"


class BackupError(ConfigurationError):
    """La copia o la restauración no puede continuar. No se ha sustituido nada."""


def _sqlite_path(settings: Settings, action: str) -> Path:
    if settings.postgresql is not None:
        raise BackupError(action)
    return settings.data_dir / "kronmcp.sqlite3"


def _sync_folder(folder: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _create_temp(folder: Path, prefix: str) -> Path:
    """Archivo temporal con permisos 0600 en la misma carpeta que el destino."""
    path = folder / f".{prefix}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    os.close(descriptor)
    return path


def _fsync_file(path: Path) -> None:
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _sqlite_copy(source: Path, target: Path) -> None:
    src = sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True, timeout=20)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
    except sqlite3.Error as error:
        raise BackupError(f"no se pudo copiar la base de datos: {error}") from None
    finally:
        dst.close()
        src.close()


def _inspect_sqlite(path: Path) -> str:
    """Comprueba que es una base SQLite íntegra de KronMCP y devuelve el id de su clave."""
    try:
        with path.open("rb") as file:
            header = file.read(len(SQLITE_HEADER))
    except OSError as error:
        raise BackupError(f"no se puede leer la copia: {error.strerror}") from None
    if header != SQLITE_HEADER:
        raise BackupError("la copia no es una base de datos SQLite válida")
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
        try:
            check = conn.execute("PRAGMA integrity_check").fetchall()
            if check != [("ok",)]:
                raise BackupError("la copia SQLite está dañada")
            rows = conn.execute(
                "SELECT key_id FROM installation_installation WHERE id = 1"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        raise BackupError("la copia no contiene una base de datos íntegra de KronMCP") from None
    if len(rows) != 1 or not isinstance(rows[0][0], str) or not rows[0][0]:
        raise BackupError("la copia no corresponde a una instancia preparada de KronMCP")
    return rows[0][0]


def snapshot(settings: Settings, destination: Path | BinaryIO) -> int:
    """Copia consistente de SQLite sin parar el servicio. Nunca incluye la clave maestra."""
    from installation import services

    live = _sqlite_path(
        settings,
        "con PostgreSQL, haz la copia con pg_dump (mira el manual)",
    )
    services.check(settings)
    if not live.is_file():
        raise BackupError("no se encuentra el archivo de la base de datos SQLite")
    if isinstance(destination, Path):
        resolved = destination.resolve()
        if resolved == live.resolve():
            raise BackupError("el destino no puede ser la propia base de datos")
        if destination.exists():
            raise BackupError(f"{destination}: el archivo ya existe")
        if not resolved.parent.is_dir():
            raise BackupError(f"{resolved.parent}: la carpeta de destino no existe")
        staged = _create_temp(resolved.parent, "kronmcp-backup")
        try:
            _sqlite_copy(live, staged)
            _fsync_file(staged)
            size = staged.stat().st_size
            os.link(staged, destination)
            _sync_folder(resolved.parent)
            return size
        except FileExistsError:
            raise BackupError(f"{destination}: el archivo ya existe") from None
        except OSError as error:
            raise BackupError(f"no se puede escribir {destination}: {error.strerror}") from None
        finally:
            staged.unlink(missing_ok=True)
    staged = _create_temp(Path(tempfile.gettempdir()), "kronmcp-backup")
    try:
        _sqlite_copy(live, staged)
        size = staged.stat().st_size
        with staged.open("rb") as file:
            shutil.copyfileobj(file, destination)
        destination.flush()
        return size
    except OSError as error:
        raise BackupError(f"no se puede escribir la copia: {error.strerror}") from None
    finally:
        staged.unlink(missing_ok=True)


def stage_restore(settings: Settings, source: Path | BinaryIO, *, force: bool = False) -> None:
    """Comprueba clave maestra e integridad y sustituye SQLite antes de abrir Django."""
    live = _sqlite_path(
        settings,
        "con PostgreSQL, restaura con pg_restore y ejecuta después «kronmcp migrate» y "
        "«kronmcp backup verify»",
    )
    keyring = master_key.load(settings)
    if live.exists() and not force:
        raise BackupError(
            "ya existe una base de datos en esta carpeta; detén KronMCP y repite con --force "
            "para sustituirla"
        )
    if isinstance(source, Path):
        if not source.is_file():
            raise BackupError(f"{source}: el archivo no existe")
        if source.resolve() == live.resolve():
            raise BackupError("el origen no puede ser la propia base de datos")
    staged = _create_temp(settings.data_dir, "kronmcp-restore")
    try:
        try:
            if isinstance(source, Path):
                with source.open("rb") as incoming, staged.open("wb") as out:
                    shutil.copyfileobj(incoming, out)
                    out.flush()
                    os.fsync(out.fileno())
            else:
                with staged.open("wb") as out:
                    shutil.copyfileobj(source, out)
                    out.flush()
                    os.fsync(out.fileno())
        except OSError as error:
            raise BackupError(f"no se puede leer la copia: {error.strerror}") from None
        key_id = _inspect_sqlite(staged)
        if key_id not in {key.id for key in keyring.keys}:
            raise MasterKeyError(
                "clave maestra: no es la de esta copia. Recupera la suya antes de restaurar"
            )
        # Un -wal o -shm de otra base corrompería la recién restaurada al abrirla.
        for suffix in ("-wal", "-shm"):
            live.with_name(f"{live.name}{suffix}").unlink(missing_ok=True)
        staged.replace(live)
        _sync_folder(settings.data_dir)
    finally:
        staged.unlink(missing_ok=True)


def finish_restore(settings: Settings) -> int:
    """Migra si la copia es anterior, comprueba cada secreto y deja rastro en auditoría."""
    from django.db import transaction

    from audit.services import SERVER, record
    from installation import services
    from vault import services as vault

    services.prepare(settings)
    checked, broken = vault.verify()
    if broken:
        raise BackupError(
            f"{len(broken)} secretos no se pueden abrir con esta clave maestra:\n"
            + "\n".join(broken)
        )
    key_id = master_key.load(settings).current.id
    with transaction.atomic():
        record("installation.restored", SERVER, key_id=key_id, version=version("kronmcp"))
    return checked


def verify(settings: Settings) -> int:
    """Comprueba base al día, integridad SQLite, clave maestra y todos los secretos cifrados."""
    from django.db import connection

    from installation import services
    from vault import services as vault

    services.check(settings)
    if connection.vendor == "sqlite":
        name = Path(str(connection.settings_dict.get("NAME", "")))
        if name.is_file():
            _inspect_sqlite(name)
    checked, broken = vault.verify()
    if broken:
        raise BackupError(
            f"{len(broken)} secretos no se pueden abrir con esta clave maestra:\n"
            + "\n".join(broken)
        )
    return checked

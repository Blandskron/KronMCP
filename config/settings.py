"""Configuración de Django. Los valores vienen de ``core.settings``; aquí solo se traducen."""

import os
from typing import Any
from urllib.parse import urlsplit

from core import master_key
from core.cipher import Purpose
from core.master_key import MasterKeyMissing
from core.settings import Settings, load

KRONMCP = load(os.environ)


def _database(settings: Settings) -> dict[str, Any]:
    if (server := settings.postgresql) is None:
        return {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": settings.data_dir / "kronmcp.sqlite3",
            "OPTIONS": {
                "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
                "transaction_mode": "IMMEDIATE",
                "timeout": 20,  # segundos de espera si otro proceso está escribiendo
            },
        }
    return {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": server.host,
        "PORT": server.port,
        "NAME": server.name,
        "USER": server.user,
        "PASSWORD": server.password.reveal(),
        "OPTIONS": {"connect_timeout": "5", **server.options},
    }


def _signing_keys(settings: Settings) -> list[str]:
    try:
        keyring = master_key.load(settings)
    except MasterKeyMissing:
        # Antes de «migrate» no la hay. Vacía, Django falla en cuanto algo quiera firmar.
        return [""]
    return [key.derive(Purpose.DJANGO).hex() for key in keyring.keys]


SECRET_KEY, *SECRET_KEY_FALLBACKS = _signing_keys(KRONMCP)
DATABASES = {"default": _database(KRONMCP)}
# Los usuarios llegan en T1-05, con su propio modelo: cambiarlo después de migrar es muy costoso.
INSTALLED_APPS = ["audit", "installation", "tenancy", "vault", "django.contrib.sessions"]
ROOT_URLCONF = "config.urls"

# Del plano de control. El gateway no pasa por aquí (ADR-04).
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

# HTTPS lo dice la configuración, no la petición. Con «__Host-», otro subdominio no puede poner
# la cookie; el navegador solo lo admite con Secure.
_url = urlsplit(KRONMCP.public_url or "")
_https = _url.scheme == "https"
_prefix = "__Host-" if _https else ""
ALLOWED_HOSTS = [_url.netloc.rpartition(":")[0] if _url.port else _url.netloc]
if KRONMCP.public_url is None:
    ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
CSRF_TRUSTED_ORIGINS = [KRONMCP.public_url] if KRONMCP.public_url else []
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = _https
SESSION_COOKIE_NAME = f"{_prefix}kronmcp_session"
CSRF_COOKIE_NAME = f"{_prefix}kronmcp_csrf"
CSRF_COOKIE_HTTPONLY = True
X_FRAME_OPTIONS = "DENY"

# Django, sin DEBUG, manda sus errores a un correo que aquí no existe.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
    "loggers": {
        "django": {"handlers": [], "level": "WARNING"},
        "kronmcp": {"level": "INFO"},
    },
}

LANGUAGE_CODE = "es"
TIME_ZONE = "UTC"
USE_TZ = True

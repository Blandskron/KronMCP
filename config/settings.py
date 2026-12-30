"""Configuración de Django. Los valores vienen de ``core.settings``; aquí solo se traducen."""

import os
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from config.execution import run_publication
from core import master_key
from core.cipher import Purpose
from core.master_key import MasterKeyMissing
from core.settings import Settings, load

KRONMCP = load(os.environ)
KRONMCP_TOOL_RUNNER = run_publication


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
INSTALLED_APPS = [
    "access",
    "api",
    "audit",
    "console",
    "installation",
    "manifest",
    "registry",
    "tenancy",
    "vault",
    # Sin «rest_framework» aquí: la API v1 es solo JSON y sus locales alteran textos de Django.
    "drf_spectacular",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
]
ROOT_URLCONF = "config.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": ["django.contrib.auth.context_processors.auth"]},
    }
]

# Del plano de control. El gateway no pasa por aquí (ADR-04).
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # Toda página exige sesión salvo que diga lo contrario.
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "console.middleware.ConsoleSecurityHeadersMiddleware",
]

LOGIN_URL = "login"
AUTH_USER_MODEL = "access.User"
# Es una de las opciones de OWASP (N=2^14, r=8, p=5) y no añade ninguna dependencia.
PASSWORD_HASHERS = ["django.contrib.auth.hashers.ScryptPasswordHasher"]
_VALIDATION = "django.contrib.auth.password_validation"
AUTH_PASSWORD_VALIDATORS: list[dict[str, Any]] = [
    # Lo que pide NIST SP 800-63B-4 cuando no hay segundo factor (ADR-20).
    {"NAME": f"{_VALIDATION}.MinimumLengthValidator", "OPTIONS": {"min_length": 15}},
    {
        "NAME": f"{_VALIDATION}.UserAttributeSimilarityValidator",
        "OPTIONS": {"user_attributes": ("email", "name")},
    },
    {"NAME": f"{_VALIDATION}.CommonPasswordValidator"},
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
# Desde que se entra, se use o no: una sesión robada también caduca.
SESSION_COOKIE_AGE = int(timedelta(hours=12).total_seconds())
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

REST_FRAMEWORK: dict[str, Any] = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "api.errors.handle",
}

SPECTACULAR_SETTINGS: dict[str, Any] = {
    "TITLE": "KronMCP Admin API",
    "DESCRIPTION": "API de administración v1 de KronMCP.",
    "VERSION": "1.0.0",
    "OAS_VERSION": "3.1.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SCHEMA_PATH_PREFIX": r"/api/v1",
}

"""Páginas y API de administración del plano de control. El gateway no pasa por aquí (ADR-04)."""

from django.urls import include, path

from console.urls import urlpatterns as console_urls

urlpatterns = [
    *console_urls,
    path("api/v1/", include("api.urls")),
]

"""Rutas HTML de la consola de administración (T1-10)."""

from django.urls import path

from console import views

urlpatterns = [
    path("static/console/<str:asset>", views.asset, name="console-asset"),
    path("", views.home, name="home"),
    path("login/", views.login, name="login"),
    path("logout/", views.logout, name="logout"),
    path("setup/", views.setup, name="setup"),
    path("org/<uuid:org_id>/", views.org_overview, name="console-org"),
    path("org/<uuid:org_id>/servers/", views.servers, name="console-servers"),
    path("org/<uuid:org_id>/catalog/", views.catalog, name="console-catalog"),
    path(
        "org/<uuid:org_id>/servers/<uuid:server_id>/",
        views.server_detail,
        name="console-server-detail",
    ),
    path(
        "org/<uuid:org_id>/tools/<uuid:tool_id>/",
        views.tool_review,
        name="console-tool-review",
    ),
    path("org/<uuid:org_id>/playground/", views.playground, name="console-playground"),
    path("org/<uuid:org_id>/gateways/", views.gateways, name="console-gateways"),
    path(
        "org/<uuid:org_id>/gateways/<uuid:gateway_id>/",
        views.gateway_detail,
        name="console-gateway-detail",
    ),
    path("org/<uuid:org_id>/keys/", views.keys, name="console-keys"),
    path("org/<uuid:org_id>/members/", views.members, name="console-members"),
    path("org/<uuid:org_id>/network/", views.network, name="console-network"),
    path("org/<uuid:org_id>/audit/", views.audit_log, name="console-audit"),
]

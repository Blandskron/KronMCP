"""Política de red por organización (T2-13): destinos privados y orígenes dentro de la instalación.

Una organización puede restringir sus destinos privados o habilitar orígenes de navegador concretos,
pero nunca superar lo que autoriza la instalación (``KRONMCP_PRIVATE_SERVERS`` y
``KRONMCP_ALLOWED_ORIGINS``). La intersección se aplica también al leer, por seguridad.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from django.db import transaction

from audit.services import Actor, record
from core.errors import KronError
from core.settings import allowed_origin, private_server
from tenancy.models import NetworkPolicy, Organization


class InvalidNetworkPolicy(KronError):
    code = "invalid_network_policy"


class OutsideInstallationPolicy(KronError):
    code = "outside_installation_policy"


@dataclass(frozen=True)
class EffectiveNetwork:
    """Límites efectivos de red para una organización dentro del techo de la instalación."""

    private_servers: frozenset[str]
    allowed_origins: frozenset[str]


def get_network_policy(organization: Organization) -> NetworkPolicy | None:
    return NetworkPolicy.objects.in_organization(organization).first()


def _normalize_private(values: Iterable[str] | None, ceiling: frozenset[str]) -> list[str] | None:
    if values is None:
        return None
    normalized: set[str] = set()
    for raw in values:
        try:
            item = private_server(raw)
        except ValueError:
            raise InvalidNetworkPolicy(
                "Cada destino privado debe tener la forma servidor:puerto, sin comodines."
            ) from None
        if item not in ceiling:
            raise OutsideInstallationPolicy(
                "Solo se pueden autorizar destinos privados que permita la instalación."
            )
        normalized.add(item)
    return sorted(normalized)


def _normalize_origins(values: Iterable[str], ceiling: frozenset[str]) -> list[str]:
    normalized: set[str] = set()
    for raw in values:
        try:
            item = allowed_origin(raw)
        except ValueError:
            raise InvalidNetworkPolicy(
                "Cada origen debe tener la forma https://servidor o https://servidor:puerto."
            ) from None
        if item not in ceiling:
            raise OutsideInstallationPolicy(
                "Solo se pueden autorizar orígenes que permita la instalación."
            )
        normalized.add(item)
    return sorted(normalized)


@transaction.atomic
def set_network_policy(
    organization: Organization,
    actor: Actor,
    *,
    private_servers: Iterable[str] | None,
    allowed_origins: Iterable[str],
    installation_private: frozenset[str],
    installation_origins: frozenset[str],
) -> NetworkPolicy:
    """Guarda la política de red de la organización validando el techo de la instalación."""
    clean_private = _normalize_private(private_servers, installation_private)
    clean_origins = _normalize_origins(allowed_origins, installation_origins)
    existing = NetworkPolicy.objects.in_organization(organization).select_for_update().first()
    if existing is None:
        policy = NetworkPolicy.objects.create(
            organization=organization,
            private_servers=clean_private,
            allowed_origins=clean_origins,
        )
    else:
        existing.private_servers = clean_private
        existing.allowed_origins = clean_origins
        existing.save(update_fields=["private_servers", "allowed_origins", "updated_at"])
        policy = existing
    record(
        "network_policy.updated",
        actor,
        target=str(organization.id),
        organization=organization.id,
        private_count=len(clean_private) if clean_private is not None else 0,
        origins_count=len(clean_origins),
        inherits_private=clean_private is None,
    )
    return policy


def effective_network(
    organization: Organization,
    *,
    installation_private: frozenset[str],
    installation_origins: frozenset[str],
) -> EffectiveNetwork:
    """Devuelve los destinos y orígenes efectivos, siempre intersecados con la instalación."""
    policy = get_network_policy(organization)
    if policy is None:
        return EffectiveNetwork(
            private_servers=installation_private,
            allowed_origins=frozenset(),
        )
    if policy.private_servers is None:
        private = installation_private
    else:
        private = frozenset(policy.private_servers) & installation_private
    origins = frozenset(policy.allowed_origins) & installation_origins
    return EffectiveNetwork(private_servers=private, allowed_origins=origins)


def effective_private_servers(
    organization: Organization, installation_private: frozenset[str]
) -> frozenset[str]:
    return effective_network(
        organization,
        installation_private=installation_private,
        installation_origins=frozenset(),
    ).private_servers


def effective_origins(
    organization: Organization, installation_origins: frozenset[str]
) -> frozenset[str]:
    return effective_network(
        organization,
        installation_private=frozenset(),
        installation_origins=installation_origins,
    ).allowed_origins

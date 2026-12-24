"""Alta de organizaciones y proyectos. Si quien llama puede hacerlo lo decide ``access`` (T1-05)."""

from django.db import IntegrityError, transaction

from audit.services import Actor, record
from core.errors import KronError
from tenancy.models import NAME_LENGTH, Organization, Project


class InvalidName(KronError):
    code = "invalid_name"


class NameTaken(KronError):
    """Solo entre los proyectos de la misma organización: no revela nada de otra."""

    code = "name_taken"


def valid_name(value: str) -> str:
    value = value.strip()
    # Sin saltos, marcas de dirección ni caracteres invisibles: un nombre no imita a otro así.
    if not value or len(value) > NAME_LENGTH or not value.isprintable():
        raise InvalidName(f"El nombre va de 1 a {NAME_LENGTH} caracteres visibles.")
    return value


@transaction.atomic
def create_organization(name: str, actor: Actor) -> Organization:
    organization = Organization.objects.create(name=valid_name(name))
    record(
        "organization.created",
        actor,
        target=str(organization.id),
        organization=organization.id,
    )
    return organization


@transaction.atomic
def create_project(organization: Organization, name: str, actor: Actor) -> Project:
    name = valid_name(name)
    try:
        project = Project.objects.create(organization=organization, name=name)
    except IntegrityError:
        raise NameTaken("Ya hay un proyecto con ese nombre.") from None
    record("project.created", actor, target=str(project.id), organization=organization.id)
    return project

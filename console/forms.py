"""Solo recogen los datos de la consola. Las reglas y permisos los aplican los servicios."""

from django import forms

from access.api_keys import MAX_DAYS
from access.policy import Permission, Role, RuleEffect
from registry.models import PUBLIC_LENGTH, SLUG_LENGTH, URL_LENGTH
from tenancy.models import NAME_LENGTH
from tools.model import Effect


def _password(autocomplete: str) -> forms.CharField:
    # Sin recortar: un espacio al principio o al final también es parte de la contraseña.
    widget = forms.PasswordInput(attrs={"autocomplete": autocomplete, "class": "k-input"})
    return forms.CharField(label="Contraseña", max_length=1000, strip=False, widget=widget)


class LoginForm(forms.Form):
    email = forms.EmailField(
        label="Correo",
        widget=forms.EmailInput(attrs={"autocomplete": "username", "class": "k-input"}),
    )
    password = _password("current-password")


class SetupForm(forms.Form):
    code = forms.CharField(
        label="Código del registro",
        max_length=100,
        widget=forms.TextInput(attrs={"autocomplete": "off", "class": "k-input"}),
    )
    name = forms.CharField(
        label="Nombre",
        max_length=100,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )
    email = forms.EmailField(
        label="Correo",
        widget=forms.EmailInput(attrs={"autocomplete": "username", "class": "k-input"}),
    )
    password = _password("new-password")


class NameForm(forms.Form):
    name = forms.CharField(
        label="Nombre",
        max_length=NAME_LENGTH,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )


class ServerCreateForm(forms.Form):
    slug = forms.CharField(
        label="Identificador (slug)",
        max_length=SLUG_LENGTH,
        widget=forms.TextInput(attrs={"class": "k-input", "placeholder": "p. ej. kronflow"}),
    )
    url = forms.CharField(
        label="Dirección",
        max_length=URL_LENGTH,
        widget=forms.URLInput(attrs={"class": "k-input", "placeholder": "https://servidor/mcp"}),
    )
    credential_header = forms.CharField(
        label="Cabecera de credencial (opcional)",
        max_length=64,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input", "placeholder": "Authorization"}),
    )
    credential_value = forms.CharField(
        label="Valor del secreto (opcional)",
        max_length=4000,
        required=False,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password", "class": "k-input"}),
    )
    credential_bearer = forms.BooleanField(
        label="Enviar como Bearer",
        required=False,
        widget=forms.CheckboxInput(attrs={"class": "k-check"}),
    )


class CredentialReplaceForm(forms.Form):
    credential_header = forms.CharField(
        label="Cabecera",
        max_length=64,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input", "placeholder": "Authorization"}),
    )
    credential_value = forms.CharField(
        label="Nuevo secreto (vacío para quitarla)",
        max_length=4000,
        required=False,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password", "class": "k-input"}),
    )
    credential_bearer = forms.BooleanField(
        label="Enviar como Bearer",
        required=False,
        widget=forms.CheckboxInput(attrs={"class": "k-check"}),
    )


class ToolAcceptForm(forms.Form):
    fingerprint = forms.CharField(max_length=64, widget=forms.HiddenInput())
    effects = forms.MultipleChoiceField(
        label="Efectos",
        choices=[(e.value, e.value) for e in Effect],
        widget=forms.CheckboxSelectMultiple(attrs={"class": "k-check"}),
    )
    repeatable = forms.BooleanField(
        label="Declarar repetible (permite reintento ante fallos de disponibilidad)",
        required=False,
        widget=forms.CheckboxInput(attrs={"class": "k-check"}),
    )


class ToolPublishForm(forms.Form):
    alias = forms.CharField(
        label="Alias (opcional, conserva el prefijo del servidor)",
        max_length=PUBLIC_LENGTH,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )


class ToolTestForm(forms.Form):
    arguments_json = forms.CharField(
        label="Argumentos (objeto JSON)",
        required=False,
        initial="{}",
        widget=forms.Textarea(attrs={"class": "k-input", "rows": 5, "spellcheck": "false"}),
    )
    confirm_real = forms.BooleanField(
        label="Confirmo que esta prueba realiza una ejecución real contra el servidor remoto",
        required=False,
        widget=forms.CheckboxInput(attrs={"class": "k-check"}),
    )


class GatewayCreateForm(forms.Form):
    slug = forms.CharField(
        label="Identificador (slug)",
        max_length=SLUG_LENGTH,
        widget=forms.TextInput(attrs={"class": "k-input", "placeholder": "p. ej. app-ventas"}),
    )
    name = forms.CharField(
        label="Nombre visible (opcional)",
        max_length=NAME_LENGTH,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )
    project_id = forms.CharField(
        label="Proyecto (vacío para toda la organización)",
        required=False,
        widget=forms.Select(attrs={"class": "k-input"}),
    )


class ApiKeyCreateForm(forms.Form):
    project_id = forms.UUIDField(label="Proyecto", widget=forms.Select(attrs={"class": "k-input"}))
    name = forms.CharField(
        label="Nombre del cliente",
        max_length=NAME_LENGTH,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )
    days = forms.IntegerField(
        label="Duración (días)",
        min_value=1,
        max_value=MAX_DAYS,
        initial=30,
        widget=forms.NumberInput(attrs={"class": "k-input"}),
    )


class MemberCreateForm(forms.Form):
    email = forms.EmailField(
        label="Correo",
        widget=forms.EmailInput(attrs={"autocomplete": "off", "class": "k-input"}),
    )
    name = forms.CharField(
        label="Nombre",
        max_length=NAME_LENGTH,
        required=False,
        widget=forms.TextInput(attrs={"class": "k-input"}),
    )
    password = _password("new-password")
    role = forms.ChoiceField(
        label="Rol inicial",
        required=False,
        choices=[("", "Sin rol (deniega por defecto)"), *((r.value, r.value) for r in Role)],
        widget=forms.Select(attrs={"class": "k-input"}),
    )


class ScopedPermissionForm(forms.Form):
    user_id = forms.UUIDField(label="Persona", widget=forms.Select(attrs={"class": "k-input"}))
    permission = forms.ChoiceField(
        label="Permiso",
        choices=[(p.value, p.value) for p in Permission],
        widget=forms.Select(attrs={"class": "k-input"}),
    )
    effect = forms.ChoiceField(
        label="Efecto",
        choices=[(e.value, e.value) for e in RuleEffect],
        widget=forms.Select(attrs={"class": "k-input"}),
    )
    server_id = forms.UUIDField(
        label="Servidor (opcional)",
        required=False,
        widget=forms.Select(attrs={"class": "k-input"}),
    )
    tool_id = forms.UUIDField(
        label="Herramienta (opcional)",
        required=False,
        widget=forms.Select(attrs={"class": "k-input"}),
    )

"""Solo recogen los datos. Las reglas las ponen los servicios."""

from django import forms


def _password(autocomplete: str) -> forms.CharField:
    # Sin recortar: un espacio al principio o al final también es parte de la contraseña.
    widget = forms.PasswordInput(attrs={"autocomplete": autocomplete})
    return forms.CharField(label="Contraseña", max_length=1000, strip=False, widget=widget)


class LoginForm(forms.Form):
    email = forms.EmailField(
        label="Correo", widget=forms.EmailInput(attrs={"autocomplete": "username"})
    )
    password = _password("current-password")


class SetupForm(forms.Form):
    code = forms.CharField(
        label="Código del registro",
        max_length=100,
        widget=forms.TextInput(attrs={"autocomplete": "off"}),
    )
    name = forms.CharField(label="Nombre", max_length=100, required=False)
    email = forms.EmailField(
        label="Correo", widget=forms.EmailInput(attrs={"autocomplete": "username"})
    )
    password = _password("new-password")

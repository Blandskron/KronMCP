"""Alta del primer administrador, entrada y salida. Sin diseño todavía: es de T1-10."""

from django.contrib.auth.decorators import login_not_required
from django.core.exceptions import ValidationError
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from access.limits import TooManyAttempts
from access.services import InvalidCredentials, NewUser, log_in, log_out
from console.forms import LoginForm, SetupForm
from core.secret import Secret
from installation.setup import InvalidCode, install_with_code, is_installed


def _page(
    request: HttpRequest, title: str, form: LoginForm | SetupForm, status: int = 200
) -> HttpResponse:
    context = {"title": title, "form": form, "installed": is_installed()}
    return render(request, "console/form.html", context, status=status)


@login_not_required
@never_cache
@require_http_methods(["GET", "POST"])
def setup(request: HttpRequest) -> HttpResponse:
    if is_installed():
        raise Http404
    title = "Crea el primer administrador"
    form = SetupForm(request.POST or None)
    if not form.is_valid():
        return _page(request, title, form, 400 if form.is_bound else 200)
    data = form.cleaned_data
    try:
        install_with_code(
            data["code"], NewUser(data["email"], Secret(data["password"]), data["name"])
        )
    except InvalidCode as error:
        form.add_error("code", str(error))
    except ValidationError as error:
        form.add_error(None if hasattr(error, "error_dict") else "password", error)
    else:
        return redirect("login")
    return _page(request, title, form, 400)


@login_not_required
@never_cache
@require_http_methods(["GET", "POST"])
def login(request: HttpRequest) -> HttpResponse:
    form = LoginForm(request.POST or None)
    if not form.is_valid():
        return _page(request, "Entra", form, 400 if form.is_bound else 200)
    try:
        log_in(request, form.cleaned_data["email"], Secret(form.cleaned_data["password"]))
    except InvalidCredentials as error:
        form.add_error(None, str(error))
        return _page(request, "Entra", form, 400)
    except TooManyAttempts as error:
        form.add_error(None, str(error))
        response = _page(request, "Entra", form, 429)
        response["Retry-After"] = str(error.retry_after)
        return response
    return redirect("home")


@require_POST
def logout(request: HttpRequest) -> HttpResponse:
    log_out(request)
    return redirect("login")


@never_cache
@require_GET
def home(request: HttpRequest) -> HttpResponse:
    return render(request, "console/home.html", {"title": "KronMCP"})

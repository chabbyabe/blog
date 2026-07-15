from urllib.parse import urlencode, urljoin

import jwt
from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme

from magic_link.exceptions import InvalidLink
from magic_link.models import MagicLink


class MagicLinkGenerationForm(forms.Form):
    identifier = forms.CharField(
        label="Username or email",
        max_length=254,
        help_text="Use an exact username or email address for the target user.",
    )
    redirect_to = forms.CharField(
        label="Frontend path",
        max_length=255,
        required=False,
        initial="/",
        help_text="React path on sample-site.nl where the user should land after sign-in.",
    )

    def clean_identifier(self):
        identifier = self.cleaned_data["identifier"].strip()
        User = get_user_model()

        try:
            return User.objects.get(username=identifier)
        except User.DoesNotExist:
            matches = User.objects.filter(email__iexact=identifier)
            if not matches.exists():
                raise forms.ValidationError("No user matches that username or email.")
            if matches.count() > 1:
                raise forms.ValidationError(
                    "More than one user has that email address. Use a username instead."
                )
            return matches.get()

    def clean_redirect_to(self):
        redirect_to = self.cleaned_data["redirect_to"].strip() or "/"
        if not url_has_allowed_host_and_scheme(
            redirect_to,
            allowed_hosts=None,
            require_https=False,
        ) or not redirect_to.startswith("/"):
            raise forms.ValidationError("Use a local path such as / or /search/.")
        return redirect_to


def generate_magic_link(request):
    generated_link = None

    if request.method == "POST":
        form = MagicLinkGenerationForm(request.POST)
        if form.is_valid():
            link = MagicLink.objects.create(
                user=form.cleaned_data["identifier"],
                redirect_to=form.cleaned_data["redirect_to"],
            )
            generated_link = _build_magic_link_url(request, link)
    else:
        form = MagicLinkGenerationForm()

    return render(
        request,
        "blog/magic_link_generator.html",
        {
            "form": form,
            "generated_link": generated_link,
        },
    )


def _build_magic_link_url(request, link):
    public_base_url = getattr(
        settings,
        "MAGIC_LINK_PUBLIC_BASE_URL",
        request.build_absolute_uri("/").rstrip("/"),
    ).rstrip("/")
    return f"{public_base_url}{link.get_absolute_url()}"


def _build_frontend_redirect_url(path, token):
    frontend_base_url = settings.MAGIC_LINK_FRONTEND_BASE_URL.rstrip("/")
    destination = urljoin(f"{frontend_base_url}/", path.lstrip("/"))
    fragment = urlencode({"token": token})
    return f"{destination}#{fragment}"


def _build_frontend_jwt(link):
    jwt_settings = getattr(settings, "MAGIC_LINK_JWT", {})
    issued_at = timezone.now()
    expires_at = issued_at + timezone.timedelta(
        seconds=jwt_settings.get("EXPIRY_SECONDS", 300)
    )
    payload = {
        "sub": str(link.user_id),
        "username": link.user.get_username(),
        "email": link.user.email,
        "redirect_to": link.redirect_to,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
        "aud": jwt_settings.get("AUDIENCE", "sample-site-react"),
        "iss": jwt_settings.get("ISSUER", "sample-site-blog"),
    }
    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=jwt_settings.get("ALGORITHM", "HS256"),
    )


def _decode_frontend_jwt(token):
    jwt_settings = getattr(settings, "MAGIC_LINK_JWT", {})
    return jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[jwt_settings.get("ALGORITHM", "HS256")],
        audience=jwt_settings.get("AUDIENCE", "sample-site-react"),
        issuer=jwt_settings.get("ISSUER", "sample-site-blog"),
    )


def _get_bearer_token(request):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.removeprefix("Bearer ").strip()

    if request.method == "POST":
        return request.POST.get("token", "").strip()

    return request.GET.get("token", "").strip()


def magic_link_login(request, token):
    link = get_object_or_404(MagicLink, token=token)

    try:
        link.validate()
        link.authorize(request.user)
    except (PermissionDenied, InvalidLink) as ex:
        link.audit(request, error=ex)
        return render(
            request,
            template_name="magic_link/error.html",
            context={"link": link, "error": ex},
            status=403,
        )

    if request.method == "GET":
        link.audit(request)
        return render(
            request,
            template_name="magic_link/logmein.html",
            context={"link": link},
            status=200,
        )

    jwt_token = _build_frontend_jwt(link)
    link.logged_in_at = timezone.now()
    link.save(update_fields=["logged_in_at"])
    link.disable()
    link.audit(request, timestamp=link.logged_in_at)
    return HttpResponseRedirect(_build_frontend_redirect_url(
        link.redirect_to, jwt_token))


def magic_link_user_data(request):
    token = _get_bearer_token(request)
    if not token:
        return JsonResponse(
            {"detail": "Missing JWT token."},
            status=401,
        )

    try:
        payload = _decode_frontend_jwt(token)
    except jwt.PyJWTError:
        return JsonResponse(
            {"detail": "Invalid or expired JWT token."},
            status=401,
        )

    User = get_user_model()
    user = get_object_or_404(User, pk=payload["sub"])

    return JsonResponse(
        {
            "id": user.id,
            "username": user.get_username(),
            "email": user.email,
            "redirect_to": payload.get("redirect_to", "/"),
            "token": payload,
        }
    )

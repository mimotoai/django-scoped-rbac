"""
The IRIs that Role and RoleAssignment representations use for references.

A role is named by its absolute detail URL on the front end serving the request;
either front end's detail URL is accepted on input. A user is named by the IRI of
the ``SCOPED_RBAC["USER_IRI"]`` hook (by default ``urn:scoped-rbac:user:<pk>``)
and found again through ``SCOPED_RBAC["USER_FROM_IRI"]``.

This module needs neither Django REST framework nor django-ninja.
"""

from urllib.parse import urlsplit

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.urls import Resolver404, get_script_prefix, resolve

from . import conf

USER_URN_PREFIX = "urn:scoped-rbac:user:"

#: The URL names of the role detail routes. Each front end adds its own (DRF
#: ``"role-detail"``, ninja ``"scoped-rbac-role-detail"``).
ROLE_DETAIL_URL_NAMES: set[str] = set()


def absolute(request, path: str) -> str:
    """The absolute IRI of `path` on the host serving `request`."""
    return request.build_absolute_uri(path)


def user_iri(request, user) -> str:
    """The IRI of `user`, from the ``USER_IRI`` setting."""
    return conf.user_iri_hook()(request, user)


def user_from_iri(request, iri: str):
    """The user `iri` names, or ``None``, from the ``USER_FROM_IRI`` setting."""
    return conf.user_from_iri_hook()(request, iri)


def default_user_iri(request, user) -> str:
    """``urn:scoped-rbac:user:<pk>``."""
    return f"{USER_URN_PREFIX}{user.pk}"


def default_user_from_iri(request, iri: str):
    """The user whose primary key ends ``urn:scoped-rbac:user:<pk>``, or ``None``."""
    if not isinstance(iri, str) or not iri.startswith(USER_URN_PREFIX):
        return None
    return _lookup(get_user_model(), iri[len(USER_URN_PREFIX) :])


def role_from_iri(request, iri: str):
    """
    The Role whose detail URL is `iri`, or ``None``.

    The URL's scheme and host (ignoring case) must be those of `request`, it has
    no query or fragment, and its path must resolve to a route named in
    :data:`ROLE_DETAIL_URL_NAMES` (with a ``pk``) for a Role that exists.
    """
    from .models import Role

    if not isinstance(iri, str):
        return None
    try:
        parts = urlsplit(iri)
    except ValueError:
        return None
    if (
        parts.scheme != request.scheme
        or parts.netloc.lower() != request.get_host().lower()
        or parts.query
        or parts.fragment
    ):
        return None
    path = parts.path
    prefix = get_script_prefix()
    if not path.startswith(prefix):
        return None
    try:
        match = resolve("/" + path[len(prefix) :])
    except Resolver404:
        return None
    if match.url_name not in ROLE_DETAIL_URL_NAMES or "pk" not in match.kwargs:
        return None
    return _lookup(Role, match.kwargs["pk"])


def _lookup(model, pk):
    """The `model` row with primary key `pk` (a string), or ``None``."""
    try:
        pk = model._meta.pk.to_python(pk)
    except ValidationError:
        return None
    if pk is None or pk == "":
        return None
    return model._default_manager.filter(pk=pk).first()

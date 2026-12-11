"""
The IRIs that Role and RoleAssignment representations use for references.

A role is named by its absolute detail URL on the front end serving the request;
either front end's detail URL is accepted on input. A user is named by the IRI of
the ``SCOPED_RBAC["USER_IRI"]`` hook (by default ``urn:scoped-rbac:user:<pk>``)
and found again through ``SCOPED_RBAC["USER_FROM_IRI"]``.

This module needs neither Django REST framework nor django-ninja.
"""

import logging
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.urls import Resolver404, ResolverMatch, get_script_prefix, resolve

from . import conf

USER_URN_PREFIX = "urn:scoped-rbac:user:"

#: The role detail routes: each URL name, and a predicate telling whether the
#: route a URL resolves to (its ``ResolverMatch``) is really scoped-rbac's role
#: detail view, and not another app's route with the same name (e.g. another
#: DRF ``router.register("roles", ...)``). Each front end adds its own (DRF
#: ``"role-detail"``, ninja ``"scoped-rbac-role-detail"``) with
#: :func:`register_role_detail_route`.
ROLE_DETAIL_URL_NAMES: dict[str, Callable[[ResolverMatch], bool]] = {}


def register_role_detail_route(
    url_name: str, is_role_detail: Callable[[ResolverMatch], bool]
) -> None:
    """Accept the routes named `url_name` for which `is_role_detail(match)` is
    true as role detail URLs in :func:`role_from_iri`."""
    ROLE_DETAIL_URL_NAMES[url_name] = is_role_detail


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


#: Builders of a Role's IRI, each ``(request, pk) -> str | None``: ``None`` when
#: it does not serve `request`. Each front end adds its own with
#: :func:`register_role_iri_builder`: the app config does it for each installed
#: front end when the app is ready (DRF first), and the front end's modules
#: (``scoped_rbac.serializers``, ``scoped_rbac.ninja.api``) do it again, harmlessly,
#: when imported.
ROLE_IRI_BUILDERS: list[Callable[[Any, Any], str | None]] = []

logger = logging.getLogger(__name__)
_warned_no_builders = False


def register_role_iri_builder(builder: Callable[[Any, Any], str | None]) -> None:
    """Ask `builder` for Role IRIs in :func:`role_iri`. A builder must return
    ``None`` for a request it does not serve. The app config registers each
    installed front end's builder when the app is ready (idempotent)."""
    if builder not in ROLE_IRI_BUILDERS:
        ROLE_IRI_BUILDERS.append(builder)


def role_iri(request, pk) -> str | None:
    """
    The IRI of the Role `pk` as the front end serving `request` writes it (its
    detail URL there, as a RoleAssignment's ``role``): the first answer of the
    registered builders, or ``None`` when none answers (that front end has no
    role detail route). When no builder is registered at all, that is logged
    once per process at WARNING: no front end is installed, or the app is not
    ready.
    """
    global _warned_no_builders
    if not ROLE_IRI_BUILDERS and not _warned_no_builders:
        _warned_no_builders = True
        logger.warning(
            "scoped_rbac: no front end has registered a role IRI builder, so a "
            "role has no IRI (a RoleAssignment's role is left out of its CEL "
            "resource). Install the [drf] or [ninja] extra and scoped_rbac in "
            "INSTALLED_APPS."
        )
    for builder in ROLE_IRI_BUILDERS:
        iri = builder(request, pk)
        if iri is not None:
            return iri
    return None


def role_from_iri(request, iri: str):
    """
    The Role whose detail URL is `iri`, or ``None``.

    The URL's scheme and host (ignoring case) must be those of `request`, it has
    no query or fragment, and its path must resolve to a route named in
    :data:`ROLE_DETAIL_URL_NAMES` whose predicate accepts it, with a ``pk`` that
    is the canonical spelling of the primary key (for an integer key, its
    decimal digits: not ``"01"``, ``"+1"`` or ``"1_0"``), of a Role that exists.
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
    is_role_detail = ROLE_DETAIL_URL_NAMES.get(match.url_name)
    if is_role_detail is None or "pk" not in match.kwargs:
        return None
    if not is_role_detail(match):
        return None
    return _lookup(Role, match.kwargs["pk"])


def _lookup(model, pk):
    """
    The `model` row with primary key `pk` (a string), or ``None``. An integer key
    must be spelled canonically (``str(int(pk)) == pk``), so that one row has one
    IRI: Python's ``int`` also reads ``"01"``, ``"+1"``, ``" 1"``, ``"1_0"`` and
    non-ASCII digits.
    """
    try:
        value = model._meta.pk.to_python(pk)
    except ValidationError:
        return None
    if value is None or value == "":
        return None
    if isinstance(value, int) and isinstance(pk, str) and str(value) != pk:
        return None
    return model._default_manager.filter(pk=value).first()

"""System checks. Registered by :class:`scoped_rbac.apps.ScopedRbacConfig`."""

from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured
from django.urls import NoReverseMatch, get_resolver, reverse

from . import conf, semantic


def _urlconf_imported():
    """Import the URLconf, so the front ends register what they serve. False when
    there is none or it cannot be imported (not these checks' to report: Django's
    own checks do)."""
    if not getattr(settings, "ROOT_URLCONF", None):
        return False
    try:
        _ = get_resolver().url_patterns
    except (ImportError, ImproperlyConfigured):
        return False
    return True


def check_schemas_registered(app_configs, **kwargs):
    """E001: a resource served by both front ends needs one explicit schema, as
    each front end would otherwise generate its own, differing one."""
    if not _urlconf_imported():
        return []
    return [
        checks.Error(
            f"resource {iri} is served by both DRF and ninja but has no "
            "explicitly registered schema",
            hint="Call scoped_rbac.semantic.register_schema(iri, schema).",
            id="scoped_rbac.E001",
        )
        for iri, front_ends in sorted(semantic.served_by.items())
        if {"drf", "ninja"} <= front_ends and not semantic.has_explicit_schema(iri)
    ]


def check_semantic_urls_mounted(app_configs, **kwargs):
    """E002: when a front end serves a resource, every response links to the
    schema and context views of :mod:`scoped_rbac.semantic_urls`, which must be
    in the URLconf (the links are reversed by name)."""
    if not _urlconf_imported() or not semantic.served_by:
        return []
    try:
        reverse("scoped-rbac-schema", kwargs={"iri": "rbac.Role"})
    except NoReverseMatch:
        return [
            checks.Error(
                "scoped_rbac.semantic_urls is not in the URLconf; every Semantic "
                "HTTP response would fail",
                hint='Add path("semantic/", include("scoped_rbac.semantic_urls")) '
                "to the URLconf.",
                id="scoped_rbac.E002",
            )
        ]
    return []


def check_conditional_list_max_rows(app_configs, **kwargs):
    """E003: ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` must be a positive
    ``int`` (it is checked per request too)."""
    try:
        conf.conditional_list_max_rows()
    except (ImportError, ImproperlyConfigured) as exc:
        return [
            checks.Error(
                str(exc),
                hint="Set it to a positive int below the database's limit on "
                "query parameters, or leave it out (10 000).",
                id="scoped_rbac.E003",
            )
        ]
    return []

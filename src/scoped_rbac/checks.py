"""System checks. Registered by :class:`scoped_rbac.apps.ScopedRbacConfig`."""

from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured
from django.urls import get_resolver

from . import semantic


def check_schemas_registered(app_configs, **kwargs):
    """E001: a resource served by both front ends needs one explicit schema, as
    each front end would otherwise generate its own, differing one."""
    # Import the URLconf, so the front ends register what they serve.
    if not getattr(settings, "ROOT_URLCONF", None):
        return []
    try:
        _ = get_resolver().url_patterns
    except (ImportError, ImproperlyConfigured):
        return []  # Not this check's to report: Django's own checks do.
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

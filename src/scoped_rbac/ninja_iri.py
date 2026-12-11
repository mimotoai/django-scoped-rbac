"""
The ninja front end's Role IRI builder, lazily. This module sits outside the
:mod:`scoped_rbac.ninja` package (whose ``__init__`` imports ninja and pydantic), so
the app config can register the builder when the app is ready without importing any
of ninja. The ninja code is imported on the first request the builder serves.
"""

from . import iris


def _role_iri(request, pk):
    """The ninja detail URL of Role `pk`, for a request that is not DRF's.
    A DRF request is declined before anything is imported."""
    if hasattr(request, "versioning_scheme"):
        return None
    from .ninja.role_iri import ninja_role_iri

    return ninja_role_iri(request, pk)


def register_role_iri_builder() -> None:
    """Have :func:`scoped_rbac.iris.role_iri` ask the ninja builder (idempotent)."""
    iris.register_role_iri_builder(_role_iri)

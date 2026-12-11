"""
The ninja front end's Role IRI builder, in a module with no side effects (unlike
:mod:`scoped_rbac.ninja.api`, which builds a ``NinjaAPI`` when imported), so the
app config can register it when the app is ready.
"""

from django.urls import NoReverseMatch

from .. import iris
from .blocks import detail_iri
from .schemas import ROLE_DETAIL


def _role_iri(request, pk):
    """The ninja detail URL of Role `pk`, for a request that is not DRF's."""
    if hasattr(request, "versioning_scheme"):
        return None
    try:
        return detail_iri(request, ROLE_DETAIL, pk)
    except NoReverseMatch:
        return None


def register_role_iri_builder() -> None:
    """Have :func:`scoped_rbac.iris.role_iri` ask the ninja builder (idempotent)."""
    iris.register_role_iri_builder(_role_iri)

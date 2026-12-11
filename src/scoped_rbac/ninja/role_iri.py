"""
The ninja front end's Role IRI builder. The function the app config and
:mod:`scoped_rbac.ninja.api` register is the lazy one in
:mod:`scoped_rbac.ninja_iri` (importing this package imports ninja); it calls
:func:`ninja_role_iri` here on the first request ninja serves.
"""

from django.urls import NoReverseMatch

from ..ninja_iri import _role_iri, register_role_iri_builder  # noqa: F401
from .blocks import detail_iri
from .schemas import ROLE_DETAIL


def ninja_role_iri(request, pk):
    """The ninja detail URL of Role `pk`, or ``None`` when it has no route."""
    try:
        return detail_iri(request, ROLE_DETAIL, pk)
    except NoReverseMatch:
        return None

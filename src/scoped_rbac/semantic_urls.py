"""
Plain Django views serving the registered schemas and JSON-LD contexts. Include
once, whichever front ends are used::

    path("semantic/", include("scoped_rbac.semantic_urls"))

This module needs neither Django REST framework nor django-ninja.
"""

import json

from django.http import Http404, HttpResponse
from django.urls import path
from django.views.decorators.http import require_safe

from . import semantic


def _json_response(document, content_type):
    return HttpResponse(json.dumps(document), content_type=content_type)


@require_safe
def schema_view(request, iri):
    try:
        schema = semantic.schema_for(iri)
    except KeyError:
        raise Http404(iri) from None
    return _json_response(schema, "application/schema+json")


@require_safe
def context_view(request, iri):
    try:
        context = semantic.context_for(iri)
    except KeyError:
        raise Http404(iri) from None
    if isinstance(context, str):
        # Hosted by the adopter: linked, not served.
        raise Http404(iri)
    return _json_response(context, "application/ld+json")


urlpatterns = [
    path("schemas/<str:iri>.json", schema_view, name="scoped-rbac-schema"),
    path("contexts/<str:iri>.jsonld", context_view, name="scoped-rbac-context"),
]

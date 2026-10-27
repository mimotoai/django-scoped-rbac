"""
A multi-context resource served by both front ends, for the parity corpus:
``ExampleWithMultipleContexts`` (its contexts are ``context_1`` and
``context_2``, no ``rbac_context`` column), whose ``contexts_from`` names the
contexts a body writes, any one of which allowed passes the request-level check,
and takes a list body (the union of its objects', ``access.contexts_of_each``).
"""

from typing import Annotated

from ninja import Schema
from rest_framework import serializers

from scoped_rbac import access, semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleWithMultipleContexts
from .serializers import multiple_contexts_written

IRI = ExampleWithMultipleContexts.resource_type.iri
DRF_DETAIL = "examplewithmultiplecontexts-detail"
NINJA_DETAIL = "multi-example-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ExampleWithMultipleContexts",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "context_1": {"type": "string", "maxLength": 128},
        "context_2": {"type": "string", "maxLength": 128},
    },
}
semantic.register_schema(IRI, SCHEMA)

contexts_from = access.contexts_of_each(multiple_contexts_written)


class MultiSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)
    contexts_from = staticmethod(contexts_from)

    class Meta:
        model = ExampleWithMultipleContexts
        fields = ["url", "context_1", "context_2"]


class MultiViewSet(AccessControlledModelViewSet):
    queryset = ExampleWithMultipleContexts.objects.order_by("pk")
    serializer_class = MultiSerializer
    resource_type_iri = IRI


class MultiIn(Schema):
    context_1: Annotated[str, CharField(max_length=128)] = ""
    context_2: Annotated[str, CharField(max_length=128)] = ""


class MultiOut(Schema):
    url: str
    context_1: str
    context_2: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)


def ninja_router():
    return crud_router(
        model=ExampleWithMultipleContexts,
        iri=IRI,
        schema_in=MultiIn,
        schema_out=MultiOut,
        contexts_from=contexts_from,
        queryset=ExampleWithMultipleContexts.objects.order_by("pk"),
        url_name=NINJA_DETAIL,
        schema=SCHEMA,
    )

"""
``ExampleUndeletedModel``, whose default manager hides the rows named "deleted",
served by both front ends for the parity suite: a hidden row is missing to the
detail requests as to the list. The DRF viewset's ``queryset`` is the default
manager's; the ninja router is given no ``queryset``, so it defaults to it.
Served by both, it needs an explicit schema (the system check
``scoped_rbac.E001``), for the item and the list.
"""

from typing import Annotated

from ninja import Schema
from rest_framework import serializers
from scrudful.collection import collection_schema

from scoped_rbac import semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField, RbacContext
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleUndeletedModel

IRI = ExampleUndeletedModel.resource_type.iri
DRF_DETAIL = "exampleundeletedmodel-detail"
NINJA_DETAIL = "undeleted-example-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ExampleUndeletedModel",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "rbac_context": {"type": "string", "maxLength": 2048},
        "name": {"type": "string", "maxLength": 128},
    },
}

semantic.register_schema(IRI, SCHEMA)
semantic.register_schema(
    f"{IRI}.list", collection_schema(f"{IRI}.json", title=f"{IRI} list")
)


# DRF


class UndeletedSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)

    class Meta:
        model = ExampleUndeletedModel
        fields = ["url", "rbac_context", "name"]


class UndeletedViewSet(AccessControlledModelViewSet):
    queryset = ExampleUndeletedModel.objects.order_by("pk")
    serializer_class = UndeletedSerializer
    resource_type_iri = IRI


# ninja


class UndeletedIn(Schema):
    rbac_context: RbacContext = ""
    name: Annotated[str, CharField(max_length=128, allow_blank=True)] = ""


class UndeletedOut(Schema):
    url: str
    rbac_context: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)


def ninja_router():
    # No queryset: the default manager's, as the DRF viewset's.
    return crud_router(
        model=ExampleUndeletedModel,
        iri=IRI,
        schema_in=UndeletedIn,
        schema_out=UndeletedOut,
        url_name=NINJA_DETAIL,
        schema=SCHEMA,
    )

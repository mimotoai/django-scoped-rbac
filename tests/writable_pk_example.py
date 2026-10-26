"""
``ExampleUuidPkModel``, whose primary key a body may give, served by both front
ends for the parity suite: an update that changes the primary key is a 400 in
both (design section 3). Served by both, it needs an explicit schema (the system
check ``scoped_rbac.E001``), for the item and the list.
"""

from typing import Annotated
from uuid import UUID

from ninja import Schema
from rest_framework import serializers
from scrudful.collection import collection_schema

from scoped_rbac import semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField, RbacContext
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleUuidPkModel

IRI = ExampleUuidPkModel.resource_type.iri
DRF_DETAIL = "exampleuuidpkmodel-detail"
NINJA_DETAIL = "writable-pk-example-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ExampleUuidPkModel",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "id": {"type": "string", "format": "uuid"},
        "rbac_context": {"type": "string", "maxLength": 2048},
        "name": {"type": "string", "maxLength": 128},
    },
}

semantic.register_schema(IRI, SCHEMA)
semantic.register_schema(
    f"{IRI}.list", collection_schema(f"{IRI}.json", title=f"{IRI} list")
)


# DRF


class WritablePkSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)
    # Declared explicitly, so DRF adds no UniqueValidator: the pk is writable.
    id = serializers.UUIDField(required=False)

    class Meta:
        model = ExampleUuidPkModel
        fields = ["url", "id", "rbac_context", "name"]


class WritablePkViewSet(AccessControlledModelViewSet):
    queryset = ExampleUuidPkModel.objects.order_by("pk")
    serializer_class = WritablePkSerializer
    resource_type_iri = IRI


# ninja


class WritablePkIn(Schema):
    id: UUID = None
    rbac_context: RbacContext = ""
    name: Annotated[str, CharField(max_length=128, allow_blank=True)] = ""


class WritablePkOut(Schema):
    url: str
    id: str
    rbac_context: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)

    @staticmethod
    def resolve_id(obj):
        return str(obj.pk)


def ninja_router():
    return crud_router(
        model=ExampleUuidPkModel,
        iri=IRI,
        schema_in=WritablePkIn,
        schema_out=WritablePkOut,
        queryset=ExampleUuidPkModel.objects.order_by("pk"),
        url_name=NINJA_DETAIL,
        schema=SCHEMA,
    )

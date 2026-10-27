"""
``ExampleAccessControlledModel`` served by both front ends under a resource type
other than the model's (``rbac.AliasedExample``), through an annotated queryset,
for the parity corpus: every check, request or object, uses the view's (the
router's) IRI, and an update answers with the saved object read back through the
queryset (its annotation reflecting the update) on both front ends.
"""

from typing import Annotated

from django.db.models.functions import Length
from ninja import Schema
from rest_framework import serializers

from scoped_rbac import semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField, RbacContext
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleAccessControlledModel

IRI = "rbac.AliasedExample"
DRF_DETAIL = "aliasedexample-detail"
NINJA_DETAIL = "aliased-example-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "AliasedExample",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "rbac_context": {"type": "string", "maxLength": 2048},
        "name": {"type": "string", "minLength": 1, "maxLength": 128},
        "name_length": {"type": "integer", "readOnly": True},
    },
    "required": ["name"],
}
semantic.register_schema(IRI, SCHEMA)


def queryset():
    return ExampleAccessControlledModel.objects.annotate(
        name_length=Length("name")
    ).order_by("pk")


class AliasedSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)
    name_length = serializers.IntegerField(read_only=True)

    class Meta:
        model = ExampleAccessControlledModel
        fields = ["url", "rbac_context", "name", "name_length"]


class AliasedViewSet(AccessControlledModelViewSet):
    queryset = queryset()
    serializer_class = AliasedSerializer
    resource_type_iri = IRI


class AliasedIn(Schema):
    rbac_context: RbacContext = ""
    name: Annotated[str, CharField(max_length=128)]


class AliasedOut(Schema):
    url: str
    rbac_context: str
    name: str
    name_length: int

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)


def ninja_router():
    return crud_router(
        model=ExampleAccessControlledModel,
        iri=IRI,
        schema_in=AliasedIn,
        schema_out=AliasedOut,
        queryset=queryset(),
        url_name=NINJA_DETAIL,
        schema=SCHEMA,
    )

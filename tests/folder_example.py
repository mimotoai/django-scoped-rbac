"""
``ExampleDerivedContextModel`` (an ``rbac_context`` column) served by both front
ends with a custom ``contexts_for``, its folder's context: lists and detail
requests decide by the same contexts, per object, not by the column (which goes
stale when the folder moves). The parity corpus's ``folder-*`` cases.
"""

from typing import Annotated

from ninja import Schema
from rest_framework import serializers

from scoped_rbac import semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleDerivedContextModel

IRI = "rbac.FolderDoc"
DRF_DETAIL = "folderdoc-detail"
NINJA_DETAIL = "folder-doc-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "FolderDoc",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "name": {"type": "string", "maxLength": 128},
    },
}
semantic.register_schema(IRI, SCHEMA)


def folder_contexts(obj):
    return [obj.folder.ctx]


def queryset():
    return ExampleDerivedContextModel.objects.select_related("folder").order_by("pk")


class FolderDocSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)

    class Meta:
        model = ExampleDerivedContextModel
        fields = ["url", "name"]


class FolderIsAuthorized(IsAuthorized):
    def contexts_for(self, obj):
        return folder_contexts(obj)


class FolderDocViewSet(AccessControlledModelViewSet):
    queryset = queryset()
    serializer_class = FolderDocSerializer
    permission_classes = [FolderIsAuthorized]
    resource_type_iri = IRI
    http_method_names = ["get", "head", "options"]


class FolderDocIn(Schema):
    name: Annotated[str, CharField(max_length=128)] = ""


class FolderDocOut(Schema):
    url: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)


def ninja_router():
    return crud_router(
        model=ExampleDerivedContextModel,
        iri=IRI,
        schema_in=FolderDocIn,
        schema_out=FolderDocOut,
        contexts_for=folder_contexts,
        queryset=queryset(),
        url_name=NINJA_DETAIL,
        schema=SCHEMA,
    )

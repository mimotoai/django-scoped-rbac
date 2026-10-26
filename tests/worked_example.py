"""
The adopter worked example: ``ExampleAccessControlledModel`` served by both front
ends, the DRF ``AccessControlledModelViewSet`` and the ninja ``crud_router``, with
the same representation, validators, Links and errors. Served by both, it needs an
explicitly registered schema (the system check ``scoped_rbac.E001``), for the item
and the list; its JSON-LD contexts are registered too.
"""

from dataclasses import dataclass
from typing import Annotated

from ninja import Schema
from ninja.throttling import BaseThrottle as NinjaBaseThrottle
from rest_framework import serializers
from rest_framework.throttling import BaseThrottle
from scrudful.collection import collection_context, collection_schema

from scoped_rbac import semantic
from scoped_rbac.ninja import crud_router, detail_iri
from scoped_rbac.ninja.schemas import CharField, RbacContext
from scoped_rbac.rest import AccessControlledModelViewSet
from scoped_rbac.serializers import DetailIRIField

from .models import ExampleAccessControlledModel

IRI = ExampleAccessControlledModel.resource_type.iri
DRF_DETAIL = "exampleaccesscontrolledmodel-detail"
NINJA_DETAIL = "worked-example-detail"

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ExampleAccessControlledModel",
    "type": "object",
    "properties": {
        "url": {"type": "string", "format": "uri", "readOnly": True},
        "rbac_context": {"type": "string", "maxLength": 2048},
        "name": {"type": "string", "minLength": 1, "maxLength": 128},
    },
    "required": ["name"],
}

semantic.register_schema(IRI, SCHEMA)
# Its entries' "$ref" is relative to the list schema's URL, next to the item's.
semantic.register_schema(
    f"{IRI}.list", collection_schema(f"{IRI}.json", title=f"{IRI} list")
)

VOCABULARY = "https://example.org/worked-example#"
semantic.register_context(
    IRI,
    {
        "@context": {
            "@version": 1.1,
            "@vocab": VOCABULARY,
            "url": "@id",
            "rbac_context": f"{semantic.VOCABULARY}rbacContext",
        }
    },
)
semantic.register_context(
    f"{IRI}.list", collection_context(f"{IRI}.jsonld", vocabulary=VOCABULARY)
)


# The validators: the model has no etag field.


def example_etag(obj):
    return f"{obj.pk}.{obj.updated_at.strftime('%Y%m%d%H%M%S%f')}"


def example_modified(obj):
    return obj.updated_at


# Throttles: the parity suite throttles the worked example on both front ends
# (a corpus case's `throttled`). Otherwise they let every request through.


@dataclass
class Throttling:
    #: Whether the throttles refuse every request.
    deny: bool = False
    #: What their ``wait()`` returns (seconds, or ``None``).
    wait: float | None = None


THROTTLING = Throttling()


class WorkedExampleThrottle(BaseThrottle):
    def allow_request(self, request, view):
        return not THROTTLING.deny

    def wait(self):
        return THROTTLING.wait


class WorkedExampleNinjaThrottle(NinjaBaseThrottle):
    def allow_request(self, request):
        return not THROTTLING.deny

    def wait(self):
        return THROTTLING.wait


# DRF


class WorkedExampleSerializer(serializers.ModelSerializer):
    url = DetailIRIField(DRF_DETAIL)

    class Meta:
        model = ExampleAccessControlledModel
        fields = ["url", "rbac_context", "name"]


class WorkedExampleViewSet(AccessControlledModelViewSet):
    queryset = ExampleAccessControlledModel.objects.order_by("pk")
    serializer_class = WorkedExampleSerializer
    resource_type_iri = IRI
    throttle_classes = [WorkedExampleThrottle]

    class Meta:
        etag_func = example_etag
        last_modified_func = example_modified


# ninja


class ExampleIn(Schema):
    rbac_context: RbacContext = ""
    name: Annotated[str, CharField(max_length=128)]


class ExampleOut(Schema):
    url: str
    rbac_context: str
    name: str

    @staticmethod
    def resolve_url(obj, context):
        return detail_iri(context["request"], NINJA_DETAIL, obj.pk)


def ninja_router():
    router = crud_router(
        model=ExampleAccessControlledModel,
        iri=IRI,
        schema_in=ExampleIn,
        schema_out=ExampleOut,
        queryset=ExampleAccessControlledModel.objects.order_by("pk"),
        url_name=NINJA_DETAIL,
        etag_func=example_etag,
        last_modified_func=example_modified,
        schema=SCHEMA,
    )
    router.throttle = WorkedExampleNinjaThrottle()
    return router

"""A create's Location: `get_success_headers` keeps DRF's signature (it takes the
response data, as DRF's ``CreateModelMixin.create`` passes it), and the URL is
the created object's, which the viewset tracks."""

import pytest
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate

from scoped_rbac.rest import AccessControlledModelViewSet

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel


class PlainSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExampleAccessControlledModel
        fields = ["id", "rbac_context", "name"]


class PlainViewSet(AccessControlledModelViewSet):
    """No object validators, so scrudful sets no Location of its own: it is
    the viewset's (`get_success_headers`)."""

    queryset = ExampleAccessControlledModel.objects.order_by("pk")
    serializer_class = PlainSerializer
    resource_type_iri = EXAMPLE
    basename = "exampleaccesscontrolledmodel"


class DrfStyleCreate(PlainViewSet):
    """`create` as DRF's ``CreateModelMixin`` writes it."""

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        headers = self.get_success_headers(serializer.data)
        return Response(
            serializer.data, status=status.HTTP_201_CREATED, headers=headers
        )


class BrokenDetailUrl(PlainViewSet):
    def detail_url(self, obj, request=None):
        raise AttributeError("a bug in detail_url")


def post(viewset, user, data):
    request = APIRequestFactory().post("/", data, format="json")
    force_authenticate(request, user=user)
    return viewset.as_view({"post": "create"})(request).render()


@pytest.mark.parametrize("viewset", [PlainViewSet, DrfStyleCreate])
@pytest.mark.django_db
def test_a_create_answers_with_the_created_objects_location(user, viewset):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")

    response = post(viewset, user, {"name": "x", "rbac_context": "A"})

    assert response.status_code == 201, response.content
    created = ExampleAccessControlledModel.objects.get()
    assert response["Location"] == (
        f"http://testserver/api/example-access-controlled-models/{created.pk}/"
    )


@pytest.mark.django_db
def test_an_unexpected_error_building_the_location_is_not_swallowed(user):
    grant(user, {"http.POST": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")

    with pytest.raises(AttributeError, match="a bug in detail_url"):
        post(BrokenDetailUrl, user, {"name": "x", "rbac_context": "A"})

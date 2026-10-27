"""DRF's object checks use the view's resource type (`resource_type_iri_for`),
as its request check, `RbacFilter` and ninja's router do, not the object's
``resource_type``: a model without one is served, and an IRI other than the
model's is the one granted. Parity with ninja: tests/semantic (aliased cases)."""

import pytest
from rest_framework import serializers
from rest_framework.test import APIRequestFactory, force_authenticate

from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledModelViewSet

from .helpers import grant
from .models import ExampleFolder

FOLDER = "rbac.ExampleFolder"


class FolderSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExampleFolder
        fields = ["id", "ctx"]


class FolderIsAuthorized(IsAuthorized):
    def contexts_for(self, obj):
        return [obj.ctx]


class FolderViewSet(AccessControlledModelViewSet):
    """`ExampleFolder` has no ``resource_type``: the view names it."""

    queryset = ExampleFolder.objects.order_by("pk")
    serializer_class = FolderSerializer
    permission_classes = [FolderIsAuthorized]
    resource_type_iri = FOLDER


def call(user, method, pk):
    request = getattr(APIRequestFactory(), method)("/", format="json")
    force_authenticate(request, user=user)
    actions = {"get": "retrieve", "delete": "destroy"}
    view = FolderViewSet.as_view({method: actions[method]})
    return view(request, pk=str(pk)).render()


@pytest.mark.parametrize(
    "method, folder_ctx, status",
    [
        ("get", "A", 200),
        ("get", "B", 404),  # not readable there: hidden
        ("delete", "A", 403),  # readable, not deletable
        ("delete", "B", 404),
    ],
)
@pytest.mark.django_db
def test_a_model_without_a_resource_type_is_checked_as_the_view_names_it(
    user, method, folder_ctx, status
):
    grant(user, {"http.GET": [FOLDER]}, "A")
    grant(user, {"http.DELETE": [FOLDER]}, "C")  # passes the request check
    folder = ExampleFolder.objects.create(ctx=folder_ctx)

    response = call(user, method, folder.pk)

    assert response.status_code == status, response.content
    assert ExampleFolder.objects.filter(pk=folder.pk).exists()


@pytest.mark.django_db
def test_a_model_without_contexts_or_resource_type_is_a_superusers(
    user, django_user_model
):
    grant(user, {"http.GET": [FOLDER]}, "A", "")
    folder = ExampleFolder.objects.create(ctx="__x")
    superuser = django_user_model.objects.create_superuser("su", "su@x.test", "pw")

    assert call(user, "get", folder.pk).status_code == 404
    assert call(superuser, "get", folder.pk).status_code == 200

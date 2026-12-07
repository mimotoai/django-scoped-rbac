"""
`AccessControlledAPIView`'s permission checks are cooperative: they call
``super()``, so a mixin after it in the bases (as scrud-django's
``ReadableMixin, AccessControlledAPIView, ResourceViewMixin, ModelViewSet``)
has its own ``check_permissions`` and ``check_object_permissions`` run.
"""

import pytest
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.viewsets import ModelViewSet

from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledAPIView

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel
from .serializers import ExampleNamedModelSerializer

pytestmark = pytest.mark.django_db


class CooperativeChecks:
    """Records each of its checks it reaches, then defers to the next in the
    bases; refuses with its own message when the view's `refuse` names it."""

    reached = None
    refuse = None

    def check_permissions(self, request):
        self.reached.append("check_permissions")
        if self.refuse == "check_permissions":
            raise PermissionDenied("The mixin's request check.")
        super().check_permissions(request)

    def check_object_permissions(self, request, obj):
        self.reached.append("check_object_permissions")
        if self.refuse == "check_object_permissions":
            raise PermissionDenied("The mixin's object check.")
        super().check_object_permissions(request, obj)


class CooperativeViewSet(AccessControlledAPIView, CooperativeChecks, ModelViewSet):
    queryset = ExampleAccessControlledModel.objects.all()
    serializer_class = ExampleNamedModelSerializer
    resource_type_iri = EXAMPLE
    permission_classes = [IsAuthorized]


def retrieve(user, obj, reached, refuse=None):
    request = APIRequestFactory().get("/")
    force_authenticate(request, user=user)
    view = CooperativeViewSet.as_view(
        {"get": "retrieve"}, reached=reached, refuse=refuse
    )
    return view(request, pk=str(obj.pk)).render()


@pytest.fixture
def readable(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    return ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")


def test_a_mixin_after_the_view_runs_both_checks(user, readable):
    reached = []
    response = retrieve(user, readable, reached)
    assert response.status_code == 200, response.content
    assert reached == ["check_permissions", "check_object_permissions"]


@pytest.mark.parametrize("refuse", ["check_permissions", "check_object_permissions"])
def test_a_mixin_after_the_view_may_refuse(user, readable, refuse):
    reached = []
    response = retrieve(user, readable, reached, refuse=refuse)
    assert response.status_code == 403, response.content
    assert reached[-1] == refuse

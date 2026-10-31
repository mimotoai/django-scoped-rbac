"""Shared helpers for the update-authorization tests (GitLab issue #1)."""

import json

from django.db import router
from django.test import override_settings
from django.utils.http import http_date, quote_etag
from django.utils.timezone import now
from rest_framework.permissions import BasePermission
from rest_framework.test import APIClient, APIRequestFactory, force_authenticate

from scoped_rbac import access
from scoped_rbac.models import Role, RoleAssignment
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.rest import AccessControlledModelViewSet

from .models import (
    ExampleAccessControlledModel,
    ExampleBothContextsModel,
    ExampleCachedContextsModel,
    ExampleContextTag,
    ExampleDerivedContextModel,
    ExampleFolder,
    ExampleProjectModel,
    ExampleTaggedContextsModel,
    ExampleUuidPkModel,
    ExampleWithMultipleContexts,
)
from .serializers import (
    ExampleBothContextsModelSerializer,
    ExampleNamedModelSerializer,
    ExampleProjectModelSerializer,
    ExampleUuidPkModelSerializer,
)

RA = "rbac.RoleAssignment"
ROLE = "rbac.Role"
DERIVED = ExampleDerivedContextModel.resource_type.iri
TAGGED = ExampleTaggedContextsModel.resource_type.iri
CACHED = ExampleCachedContextsModel.resource_type.iri
EXAMPLE = ExampleAccessControlledModel.resource_type.iri
MULTI = ExampleWithMultipleContexts.resource_type.iri
PROJECT = ExampleProjectModel.resource_type.iri
UUID_PK = ExampleUuidPkModel.resource_type.iri
BOTH_CONTEXTS = ExampleBothContextsModel.resource_type.iri

RA_URL = "/api/scoped-rbac/role-assignments/{}/"
RA_LIST_URL = "/api/scoped-rbac/role-assignments/"
ROLE_URL = "/api/scoped-rbac/roles/{}/"
DERIVED_URL = "/api/example-derived-context-models/{}/"
DERIVED_LIST_URL = "/api/example-derived-context-models/"
TAGGED_URL = "/api/example-tagged-contexts-models/{}/"
CACHED_URL = "/api/example-cached-contexts-models/{}/"
EXAMPLE_URL = "/api/example-access-controlled-models/{}/"
MULTI_URL = "/api/example-with-multiple-contexts/{}/"

PERMISSION_DENIED = "You do not have permission to perform this action."


# Rows


def make_role(definition, rbac_context=""):
    return Role.objects.create(
        definition=definition, rbac_context=rbac_context, modified_at=now(), etag="r"
    )


def assign(user, role, rbac_context):
    return RoleAssignment.objects.create(
        user=user, role=role, rbac_context=rbac_context, modified_at=now(), etag="a"
    )


def grant(user, definition, *contexts):
    """Grant `definition` to `user` in each of `contexts`; return the Role."""
    role = make_role(definition)
    for rbac_context in contexts:
        assign(user, role, rbac_context)
    return role


#: The names the #55 tests grant in: what the values that are not a str they
#: try (``"A"``, ``5``, ``1.5``, ``True``, ...) would stand for, read as names.
NAMES = ("A", "5", "1.5", "True")


def granted(user, definition, everywhere):
    """`user` granted `definition` in each of `NAMES`, and in every context
    (``"*"``) too when `everywhere`."""
    grant(user, definition, *NAMES)
    if everywhere:
        assign(user, make_role(definition), "*")


def tagged(*contexts):
    obj = ExampleTaggedContextsModel.objects.create()
    obj.tags.set([ExampleContextTag.objects.create(ctx=c) for c in contexts])
    return obj


def multi(context_1, context_2):
    return ExampleWithMultipleContexts.objects.create(
        context_1=context_1, context_2=context_2
    )


def derived(name="doc", ctx="A"):
    return ExampleDerivedContextModel.objects.create(
        name=name, folder=ExampleFolder.objects.create(ctx=ctx)
    )


def role_link(role):
    return f"http://testserver{ROLE_URL.format(role.pk)}"


def user_link(user):
    """The default user IRI (``SCOPED_RBAC["USER_IRI"]``)."""
    return f"urn:scoped-rbac:user:{user.pk}"


# Requests


def client_for(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


VIEW_ACTIONS = {
    "patch": "partial_update",
    "put": "update",
    "post": "create",
    "delete": "destroy",
}


def call_view(viewset, user, method, data=None, pk=None, headers=None):
    """Call `viewset`'s action for `method` directly (no URL routing) as `user`,
    with `headers` (WSGI names, e.g. those of `scrudful_preconditions`)."""
    request = getattr(APIRequestFactory(), method)(
        "/", data, format="json", **(headers or {})
    )
    force_authenticate(request, user=user)
    view = viewset.as_view({method: VIEW_ACTIONS[method]})
    kwargs = {} if pk is None else {"pk": str(pk)}
    return view(request, **kwargs).render()


def scrudful_preconditions(obj):
    # Under scrudful 0.6 the ETag is exactly `obj.etag` (no version suffix). `save`
    # renews `etag` and `modified_at`, so `obj` must be the instance last saved.
    return {
        "HTTP_IF_MATCH": quote_etag(obj.etag),
        "HTTP_IF_UNMODIFIED_SINCE": http_date(obj.modified_at.timestamp()),
    }


# Assertions


def problem_body(response):
    """The problem details body of a (rendered) error response."""
    assert response["Content-Type"] == "application/problem+json", response.content
    return json.loads(response.content)


def assert_permission_denied(response):
    assert response.status_code == 403, response.content
    body = problem_body(response)
    assert body["detail"] == PERMISSION_DENIED
    assert body["code"] == "permission_denied"


def assert_reserved_context_rejected(response):
    assert response.status_code == 400, response.content
    assert problem_body(response)["code"] == "reserved_rbac_context"


# Permissions and views


class DenyAll(BasePermission):
    def has_permission(self, request, view):
        return False

    def has_object_permission(self, request, view, obj):
        return False


class AllowAll(BasePermission):
    def has_permission(self, request, view):
        return True

    def has_object_permission(self, request, view, obj):
        return True


class ProjectIsAuthorized(IsAuthorized):
    """The object's (and the request body's) context is its `project`."""

    def contexts_for(self, obj):
        return [obj.project]

    def contexts_from(self, view, content):
        return access.contexts_of_each(lambda item: [item.get("project", "")])(content)


class ProjectViewSet(AccessControlledModelViewSet):
    queryset = ExampleProjectModel.objects.all()
    serializer_class = ExampleProjectModelSerializer
    resource_type_iri = ExampleProjectModel.resource_type.iri
    permission_classes = [ProjectIsAuthorized]


class NamedModelViewSet(AccessControlledModelViewSet):
    """`ExampleAccessControlledModel` with a writable `rbac_context`."""

    queryset = ExampleAccessControlledModel.objects.all()
    serializer_class = ExampleNamedModelSerializer
    resource_type_iri = EXAMPLE
    permission_classes = [IsAuthorized]


class UuidPkViewSet(AccessControlledModelViewSet):
    queryset = ExampleUuidPkModel.objects.all()
    serializer_class = ExampleUuidPkModelSerializer
    resource_type_iri = UUID_PK
    permission_classes = [IsAuthorized]


class BothContextsViewSet(AccessControlledModelViewSet):
    queryset = ExampleBothContextsModel.objects.all()
    serializer_class = ExampleBothContextsModelSerializer
    resource_type_iri = BOTH_CONTEXTS
    permission_classes = [IsAuthorized]


def with_permissions(viewset, *permission_classes):
    """A subclass of `viewset` using `permission_classes`."""
    return type(
        viewset.__name__, (viewset,), {"permission_classes": list(permission_classes)}
    )


# Database routers


class ReadReplicaRouter:
    """Primary/replica: every read goes to the replica, every write to the primary."""

    def db_for_read(self, model, **hints):
        return "replica"

    def db_for_write(self, model, **hints):
        return "default"

    def allow_relation(self, obj1, obj2, **hints):
        return True


class OtherDatabaseRouter:
    """Routes the derived-context models (reads and writes) to "other"."""

    routed = (ExampleDerivedContextModel, ExampleFolder)

    def db_for_read(self, model, **hints):
        return "other" if model in self.routed else None

    db_for_write = db_for_read


def installed_routers(*routers):
    """Install `routers` for the duration; check Django resets them afterwards."""
    with override_settings(DATABASE_ROUTERS=list(routers)):
        assert router.routers == list(routers)
        yield
    assert router.routers == []

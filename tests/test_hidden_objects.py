"""An object the user cannot read is 404 for every method; one the user can read but
not act on is 403 (design section 3)."""

from types import SimpleNamespace

import pytest
from django.utils.http import http_date, quote_etag
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.test import APIRequestFactory, force_authenticate

from scoped_rbac import access
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.policy import Permission

from .helpers import (
    EXAMPLE,
    EXAMPLE_URL,
    RA,
    RA_URL,
    ROLE,
    ROLE_URL,
    AllowAll,
    DenyAll,
    NamedModelViewSet,
    ProjectViewSet,
    assert_permission_denied,
    assign,
    call_view,
    client_for,
    grant,
    make_role,
    problem_body,
    with_permissions,
)
from .models import ExampleAccessControlledModel, ExampleProjectModel

EVERY_METHOD = ["GET", "PUT", "PATCH", "DELETE"]
DETAIL_ACTIONS = {
    "get": "retrieve",
    "put": "update",
    "patch": "partial_update",
    "delete": "destroy",
}


def access_methods():
    return [f"http.{m}" for m in EVERY_METHOD]


def send(user, method, target, data=None):
    client = client_for(user)
    return getattr(client, method.lower())(
        EXAMPLE_URL.format(target), data, format="json"
    )


def call_named(viewset, user, method, pk, data=None):
    """Call `viewset`'s detail action for `method` as `user` (`None`: no
    authentication is forced, so the request is anonymous)."""
    request = getattr(APIRequestFactory(), method.lower())("/", data, format="json")
    if user is not None:
        force_authenticate(request, user=user)
    view = viewset.as_view(DETAIL_ACTIONS)
    return view(request, pk=str(pk)).render()


def assert_not_found(response):
    assert response.status_code == 404, response.content
    assert problem_body(response)["code"] == "not_found"


@pytest.fixture
def hidden(user):
    """An object in "A", where `user` has nothing; `user` may do everything in "B"
    (so each method passes the view-level check and reaches the object)."""
    grant(user, {m: [EXAMPLE] for m in access_methods()}, "B")
    return ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")


@pytest.mark.parametrize("method", EVERY_METHOD)
@pytest.mark.django_db
def test_unreadable_object_is_404_for_every_method(user, hidden, method):
    response = send(user, method, hidden.pk, {"name": "y", "rbac_context": "B"})

    assert_not_found(response)
    hidden.refresh_from_db()
    assert (hidden.name, hidden.rbac_context) == ("x", "A")


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
@pytest.mark.django_db
def test_readable_but_not_permitted_is_403(user, method):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    # Writes allowed elsewhere, so the view-level check passes and the object
    # check is the one that denies.
    grant(user, {m: [EXAMPLE] for m in access_methods()}, "B")
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    response = send(user, method, target.pk, {"name": "y", "rbac_context": "B"})

    assert_permission_denied(response)
    target.refresh_from_db()
    assert target.name == "x"


@pytest.mark.django_db
def test_write_only_grant_still_writes(user):
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    response = send(user, "PATCH", target.pk, {"name": "y"})

    assert response.status_code == 200, response.content
    target.refresh_from_db()
    assert target.name == "y"


@pytest.mark.django_db
def test_moving_into_an_unreadable_context_is_403_not_404(user):
    grant(user, {"http.PATCH": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    response = call_view(
        NamedModelViewSet, user, "patch", {"rbac_context": "V"}, pk=target.pk
    )

    assert_permission_denied(response)
    target.refresh_from_db()
    assert target.rbac_context == "A"


@pytest.mark.parametrize("method", EVERY_METHOD)
@pytest.mark.django_db
def test_missing_object_is_404(user, method):
    grant(user, {m: [EXAMPLE] for m in access_methods()}, "A")
    missing = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    missing_pk = missing.pk
    missing.delete()

    response = call_named(
        NamedModelViewSet, user, method, missing_pk, {"name": "y", "rbac_context": "A"}
    )

    assert_not_found(response)


@pytest.mark.django_db
def test_readability_uses_the_permissions_contexts_for(user):
    # ProjectIsAuthorized reads the object's context from `project`, not
    # `rbac_context`: readable in its project means 403, not 404.
    grant(user, {"http.GET": [ExampleProjectModel.resource_type.iri]}, "P")
    target = ExampleProjectModel.objects.create(project="P")

    response = call_view(ProjectViewSet, user, "delete", pk=target.pk)

    assert_permission_denied(response)


@pytest.mark.parametrize(
    "permissions",
    [[IsAuthenticated & IsAuthorized], [DenyAll | IsAuthorized]],
    ids=["and", "or"],
)
@pytest.mark.django_db
def test_composed_rbac_permission_hides_unreadable_objects(user, hidden, permissions):
    viewset = with_permissions(NamedModelViewSet, *permissions)

    response = call_view(viewset, user, "delete", pk=hidden.pk)

    assert_not_found(response)


@pytest.mark.django_db
def test_without_rbac_permission_a_denial_stays_403(user, hidden):
    viewset = with_permissions(NamedModelViewSet, AllowAll, DenyAll)

    response = call_view(viewset, user, "delete", pk=hidden.pk)

    assert_permission_denied(response)


class DenyObjects(BasePermission):
    def has_object_permission(self, request, view, obj):
        return False


@pytest.mark.django_db
def test_unauthenticated_denial_of_a_hidden_object_is_404():
    # DenyObjects | IsAuthorized lets the anonymous request reach the object.
    # The anonymous user may not read it (it reads only in ""): it is missing to
    # it, as to anyone (not a 401 NotAuthenticated, which would reveal it).
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    viewset = with_permissions(NamedModelViewSet, DenyObjects | IsAuthorized)

    response = call_named(viewset, None, "DELETE", target.pk)

    assert response.status_code == 404, response.content
    assert problem_body(response)["code"] == "not_found"


@pytest.mark.django_db
def test_unauthenticated_denial_of_a_readable_object_is_401():
    # The anonymous user may read objects in "": the denial asks it to
    # authenticate, as DRF's NotAuthenticated does.
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="")
    viewset = with_permissions(NamedModelViewSet, DenyObjects | IsAuthorized)

    response = call_named(viewset, None, "DELETE", target.pk)

    assert response.status_code == 401, response.content
    assert problem_body(response)["code"] == "not_authenticated"


@pytest.mark.django_db
def test_check_object_access_raises_not_found_and_denied(user):
    grant(user, {"http.GET": [EXAMPLE]}, "R")
    grant(user, {"http.PATCH": [EXAMPLE]}, "W")
    request = SimpleNamespace(user=user, method="PATCH")
    patch = Permission("http.PATCH", EXAMPLE)
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="R")

    with pytest.raises(access.ObjectNotFound):
        access.check_object_access(request, patch, obj, ["H"])
    with pytest.raises(access.AccessDenied):
        access.check_object_access(request, patch, obj, ["R"])
    assert access.check_object_access(request, patch, obj, ["W"]) is None
    assert access.check_object_access(request, patch, obj, ["H", "W"]) is None
    with pytest.raises(access.ObjectNotFound):
        access.check_object_access(request, patch, obj, [])


@pytest.mark.parametrize("method", EVERY_METHOD)
@pytest.mark.django_db
def test_hidden_and_missing_objects_get_identical_responses(user, hidden, method):
    missing = ExampleAccessControlledModel.objects.create(name="m", rbac_context="B")
    missing_pk = missing.pk
    missing.delete()
    data = {"name": "y", "rbac_context": "B"}

    hidden_response = call_named(NamedModelViewSet, user, method, hidden.pk, data)
    missing_response = call_named(NamedModelViewSet, user, method, missing_pk, data)

    assert hidden_response.status_code == missing_response.status_code == 404
    assert hidden_response.content == missing_response.content
    assert (
        problem_body(hidden_response)["detail"] == access.ObjectNotFound.default_message
    )


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("resource", ["role", "role-assignment"])
@pytest.mark.django_db
def test_hidden_and_missing_roles_get_identical_responses(user, method, resource):
    # The scrudful validators (etag_func, last_modified_func) look the object up
    # before get_object(); a missing one must not answer with a different body.
    grant(user, {"http.GET": [ROLE if resource == "role" else RA]}, "B")
    if resource == "role":
        url = ROLE_URL
        hidden_object, missing = make_role({}, "A"), make_role({}, "A")
    else:
        url = RA_URL
        hidden_object, missing = (assign(user, make_role({}), "A") for _ in "ab")
    missing_pk = missing.pk
    missing.delete()
    client = client_for(user)

    hidden_response = getattr(client, method.lower())(url.format(hidden_object.pk))
    missing_response = getattr(client, method.lower())(url.format(missing_pk))

    assert hidden_response.status_code == missing_response.status_code == 404
    assert hidden_response.content == missing_response.content
    assert hidden_response.get("Content-Length") == missing_response.get(
        "Content-Length"
    )


def _conditional_headers(obj):
    """Each precondition a client could send for `obj`, by method: with the
    validators computed before authorization, each would answer other than 404."""
    etag = quote_etag(obj.etag)
    later = http_date(obj.modified_at.timestamp() + 3600)
    return [
        ("GET", {"HTTP_IF_NONE_MATCH": etag}),
        ("GET", {"HTTP_IF_NONE_MATCH": "*"}),
        ("GET", {"HTTP_IF_MODIFIED_SINCE": later}),
        ("HEAD", {"HTTP_IF_NONE_MATCH": etag}),
        ("HEAD", {"HTTP_IF_MODIFIED_SINCE": later}),
        ("PUT", {"HTTP_IF_MATCH": etag}),
        ("PUT", {"HTTP_IF_MATCH": '"stale"'}),
        ("PATCH", {"HTTP_IF_MATCH": etag}),
        ("PATCH", {}),
        ("DELETE", {"HTTP_IF_MATCH": etag}),
        ("DELETE", {"HTTP_IF_MATCH": "*"}),
    ]


@pytest.mark.parametrize("case", range(11))
@pytest.mark.parametrize("resource", ["role", "role-assignment"])
@pytest.mark.django_db
def test_hidden_and_missing_roles_get_identical_conditional_responses(
    user, resource, case
):
    # Plan 1's "404 for every method" holds for conditional requests too: the
    # preconditions are evaluated only after the object checks (#14).
    iri = ROLE if resource == "role" else RA
    grant(user, {m: [iri] for m in access_methods()}, "B")
    if resource == "role":
        url = ROLE_URL
        hidden_object, missing = make_role({}, "A"), make_role({}, "A")
    else:
        url = RA_URL
        hidden_object, missing = (assign(user, make_role({}), "A") for _ in "ab")
    missing_pk = missing.pk
    missing.delete()
    method, headers = _conditional_headers(hidden_object)[case]
    client = client_for(user)

    def send_to(pk):
        return getattr(client, method.lower())(
            url.format(pk), {"rbac_context": "B"}, format="json", **headers
        )

    hidden_response, missing_response = send_to(hidden_object.pk), send_to(missing_pk)

    assert hidden_response.status_code == missing_response.status_code == 404
    assert hidden_response.content == missing_response.content
    assert dict(hidden_response.headers) == dict(missing_response.headers)
    assert "ETag" not in hidden_response
    assert "Last-Modified" not in hidden_response

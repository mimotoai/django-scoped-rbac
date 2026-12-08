"""
Grant conditions that read the requester (#73), on every path that evaluates
one, on both front ends: detail, list, writes, a create, a role assignment.
A request body cannot set the requester.
"""

from unittest import mock

import pytest

from scoped_rbac import iris

from .helpers import EXAMPLE, RA, grant, user_link
from .models import ExampleAccessControlledModel
from .semantic.exchanges import call
from .test_create_preconditions import _ra_body

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]
LIST = EXAMPLE + "/list"
PATH = "example/example-access-controlled-models/"
OWN_ONLY = {"condition": "requester.iri == name"}
ANY_IF_MATCH = {"If-Match": "*"}


def make(name):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")


def detail(obj):
    return f"{PATH}{obj.pk}/"


@pytest.fixture
def own(user):
    return make(user_link(user))


@pytest.fixture
def other():
    return make("other")


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_detail_get_follows_the_requester(front_end, user, own, other):
    grant(user, {"http.GET": {EXAMPLE: OWN_ONLY}}, "A")
    # A request for one object is denied before the object is looked up unless
    # some grant allows it outright: this one, in a context with no objects.
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    assert call(front_end, user, "GET", detail(own)).status == 200
    assert call(front_end, user, "GET", detail(other)).status == 404


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_list_shows_only_the_requesters_rows(front_end, user, own, other):
    grant(user, {"http.GET": {EXAMPLE: OWN_ONLY, LIST: OWN_ONLY}}, "A")
    got = call(front_end, user, "GET", PATH)
    assert got.status == 200
    assert [item["content"]["name"] for item in got.body["content"]] == [own.name]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_put_and_delete_follow_the_requester(front_end, user, own, other):
    grant(
        user,
        {
            "http.GET": [EXAMPLE],
            "http.PUT": {EXAMPLE: OWN_ONLY},
            "http.DELETE": {EXAMPLE: OWN_ONLY},
        },
        "A",
    )
    # Requests with no body (DELETE) need a grant that allows them outright to
    # reach the object check: this one, in a context with no objects.
    grant(user, {"http.DELETE": [EXAMPLE]}, "B")
    body = lambda obj: {"rbac_context": "A", "name": obj.name}  # noqa: E731
    for obj, status in ((other, 403), (own, 200)):
        got = call(
            front_end, user, "PUT", detail(obj), json=body(obj), headers=ANY_IF_MATCH
        )
        assert got.status == status, got
    for obj, status in ((other, 403), (own, 204)):
        got = call(front_end, user, "DELETE", detail(obj), headers=ANY_IF_MATCH)
        assert got.status == status, got
    assert ExampleAccessControlledModel.objects.filter(pk=other.pk).exists()
    assert not ExampleAccessControlledModel.objects.filter(pk=own.pk).exists()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_body_cannot_set_the_requester(front_end, user):
    grant(
        user,
        {"http.POST": [{EXAMPLE: {"condition": "requester.iri == 'nobody'"}}]},
        "A",
    )
    body = {"rbac_context": "A", "name": "x", "requester": {"iri": "nobody"}}
    got = call(front_end, user, "POST", PATH, json=body)
    assert got.status == 403, got
    assert not ExampleAccessControlledModel.objects.exists()
    # The control: the same body is created for a grant on the requester it
    # does not name.
    own = {"condition": f"requester.iri == '{user_link(user)}'"}
    grant(user, {"http.POST": [{EXAMPLE: own}]}, "A")
    got = call(front_end, user, "POST", PATH, json=body)
    assert got.status == 201, got
    assert ExampleAccessControlledModel.objects.get().name == "x"


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_patch_body_cannot_set_the_requester(front_end, user, own, other):
    grant(
        user,
        {"http.GET": [EXAMPLE], "http.PATCH": {EXAMPLE: OWN_ONLY}},
        "A",
    )
    # As for a DELETE: an outright grant in a context with no objects.
    grant(user, {"http.PATCH": [EXAMPLE]}, "B")
    body = {"requester": {"iri": "other"}}
    got = call(front_end, user, "PATCH", detail(other), json=body, headers=ANY_IF_MATCH)
    assert got.status == 403, got
    # Nor can it take the requester away: its own object stays writable, though
    # the body names another requester.
    got = call(front_end, user, "PATCH", detail(own), json=body, headers=ANY_IF_MATCH)
    assert got.status == 200, got


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_role_assignment_routes_read_the_requester(front_end, user):
    grant(user, {"http.POST": [{RA: {"condition": "user == requester.iri"}}]}, "A")
    path = "scoped-rbac/role-assignments/"
    body = _ra_body(front_end, "A")
    assert call(front_end, user, "POST", path, json=body).status == 403
    own_body = {**body, "user": user_link(user)}
    got = call(front_end, user, "POST", path, json=own_body)
    assert got.status == 201, got


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_conditional_list_computes_the_iri_once(front_end, user):
    for _ in range(25):
        make(user_link(user))
    grant(user, {"http.GET": {EXAMPLE: OWN_ONLY, LIST: OWN_ONLY}}, "A")
    with mock.patch.object(iris, "user_iri", wraps=iris.user_iri) as wrapped:
        got = call(front_end, user, "GET", PATH)
    assert got.status == 200
    assert wrapped.call_count == 1

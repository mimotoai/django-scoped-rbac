"""GET lists are filtered to the contexts of a user's policy (RbacFilter); a grant
in any context ("*") leaves them unfiltered only for the permission it grants
outright."""

from types import SimpleNamespace

import pytest

from .helpers import EXAMPLE, client_for, grant
from .models import ExampleAccessControlledModel
from .test_role_merging import overridden_defaults

LIST_URL = "/api/example-access-controlled-models/"
EXAMPLE_LIST = f"{EXAMPLE}/list"


@pytest.fixture
def default_for_authenticated(monkeypatch):
    def apply(json_policy):
        defaults = overridden_defaults(
            monkeypatch, POLICY_FOR_AUTHENTICATED=json_policy
        )
        next(defaults)
        applied.append(defaults)

    applied = []
    yield apply
    for defaults in applied:
        next(defaults, None)


@pytest.fixture
def objects():
    return {
        context: ExampleAccessControlledModel.objects.create(
            name=context, rbac_context=context
        )
        for context in ("ctx1", "ctx2")
    }


def listed(user):
    response = client_for(user).get(LIST_URL)
    assert response.status_code == 200, response.content
    return sorted(item["content"]["name"] for item in response.data["results"])


@pytest.mark.django_db
def test_a_grant_of_another_type_in_any_context_does_not_unfilter_lists(
    user, objects, default_for_authenticated
):
    default_for_authenticated({"*": {"http.GET": ["app.Announcement"]}})
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")

    assert listed(user) == ["ctx1"]
    assert client_for(user).get(f"{LIST_URL}{objects['ctx2'].pk}/").status_code == 404


@pytest.mark.django_db
def test_a_grant_of_the_listed_type_in_any_context_unfilters_lists(
    user, objects, default_for_authenticated
):
    default_for_authenticated({"*": {"http.GET": [EXAMPLE, EXAMPLE_LIST]}})

    assert listed(user) == ["ctx1", "ctx2"]


@pytest.mark.django_db
def test_a_conditional_grant_in_any_context_alone_lists_nothing(
    user, objects, default_for_authenticated
):
    # The condition allows the list request (it has no resource), but objects are
    # not filtered by it: the list is restricted to the named contexts, of which
    # there is only __SOME_CONTEXT__ (where the "*" grant is copied), so no object
    # is listed.
    default_for_authenticated({"*": {"http.GET": {EXAMPLE_LIST: "true"}}})

    assert listed(user) == []


class StubPolicy:
    def __init__(self, contexts):
        self.contexts = contexts

    def get_contexts_for(self, permission):
        return self.contexts


@pytest.mark.parametrize(
    "contexts, expected",
    [(None, ["ctx1", "ctx2"]), ([], []), (["ctx2"], ["ctx2"]), (["ctx3"], [])],
    ids=repr,
)
@pytest.mark.django_db
def test_rbac_filter_restricts_to_the_contexts_of_the_policy(
    objects, monkeypatch, contexts, expected
):
    """No restriction for None, and nothing for no contexts (failing closed)."""
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory

    from scoped_rbac import filters

    monkeypatch.setattr(filters, "policy_for", lambda request: StubPolicy(contexts))
    view = SimpleNamespace(resource_type_iri_for=lambda request: EXAMPLE_LIST)
    request = Request(APIRequestFactory().get("/"))

    queryset = filters.RbacFilter().filter_queryset(
        request, ExampleAccessControlledModel.objects.all(), view
    )

    assert sorted(o.rbac_context for o in queryset) == expected


@pytest.mark.django_db
def test_rbac_filter_keeps_every_context_of_the_policy(monkeypatch):
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory

    from scoped_rbac import filters

    from .sizes import WIDE

    contexts = [f"c{i}" for i in range(WIDE)]
    for context in [*contexts, "other"]:
        ExampleAccessControlledModel.objects.create(name=context, rbac_context=context)
    monkeypatch.setattr(filters, "policy_for", lambda request: StubPolicy(contexts))
    view = SimpleNamespace(resource_type_iri_for=lambda request: EXAMPLE_LIST)
    request = Request(APIRequestFactory().get("/"))

    queryset = filters.RbacFilter().filter_queryset(
        request, ExampleAccessControlledModel.objects.all(), view
    )

    assert sorted(o.rbac_context for o in queryset) == sorted(contexts)

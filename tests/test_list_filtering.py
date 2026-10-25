"""GET and HEAD lists are filtered (RbacFilter) to the objects the list permission
may be granted on: the contexts granting it outright, and the objects for which a
conditional grant's condition holds. A grant in any context ("*") leaves them
unfiltered only for the permission it grants outright."""

from types import SimpleNamespace

import pytest
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from scoped_rbac.filters import RbacFilter
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.policy import ListScope
from scoped_rbac.rest import AccessControlledAPIView

from .helpers import EXAMPLE, client_for, grant
from .models import ExampleAccessControlledModel
from .rest import ExampleAccessControlledModelViewSet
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
def test_a_conditional_grant_in_any_context_lists_matching_objects(
    user, objects, default_for_authenticated
):
    # The list request has no resource, so the condition is undetermined and the
    # request passes; each object is then listed only if the condition holds for it.
    default_for_authenticated({"*": {"http.GET": {EXAMPLE_LIST: "name == 'ctx2'"}}})

    assert listed(user) == ["ctx2"]


@pytest.mark.django_db
def test_list_is_filtered_per_permission(user, objects):
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")
    grant(user, {"http.GET": ["app.Other"]}, "ctx2")

    assert listed(user) == ["ctx1"]  # #5 item 1: ctx2 no longer leaks


@pytest.mark.django_db
def test_head_list_is_filtered_like_get(user, objects):
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")

    get = client_for(user).get(LIST_URL)
    head = client_for(user).head(LIST_URL)

    assert head.status_code == 200
    assert int(head["Content-Length"]) == len(get.content)  # #5 item 3


@pytest.mark.django_db
def test_conditional_list_grant_counts_only_matching_objects(user):
    # More objects than a page (100), with a match on each side of the page
    # boundary: the list is filtered before it is paged.
    ExampleAccessControlledModel.objects.bulk_create(
        ExampleAccessControlledModel(name=f"n{i}", rbac_context="c") for i in range(105)
    )
    grant(
        user,
        {"http.GET": {EXAMPLE_LIST: {"condition": "name in ['n1', 'n103']"}}},
        "c",
    )

    response = client_for(user).get(LIST_URL)

    assert response.status_code == 200, response.content
    assert response.data["count"] == 2
    assert sorted(item["content"]["name"] for item in response.data["results"]) == [
        "n1",
        "n103",
    ]


@pytest.mark.django_db
def test_a_conditional_grant_mixed_with_an_outright_one(user, objects):
    ExampleAccessControlledModel.objects.create(name="other", rbac_context="ctx2")
    grant(user, {"http.GET": [EXAMPLE_LIST]}, "ctx1")
    grant(user, {"http.GET": {EXAMPLE_LIST: {"condition": "name == 'ctx2'"}}}, "ctx2")

    assert listed(user) == ["ctx1", "ctx2"]


@pytest.mark.parametrize(
    "definition",
    [{"http.GET": ["app.Other"]}, {"http.GET": {EXAMPLE_LIST: {"condition": "false"}}}],
    ids=["no list grant", "denying condition"],
)
@pytest.mark.django_db
def test_a_list_without_a_grant_is_still_forbidden(user, objects, definition):
    grant(user, definition, "ctx1")

    assert client_for(user).get(LIST_URL).status_code == 403
    assert client_for(user).head(LIST_URL).status_code == 403


@pytest.mark.django_db
def test_a_conditional_patch_grant_is_still_forbidden_at_the_gate(user, objects):
    # Unchanged: only GET and HEAD pass an undetermined decision at the gate.
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")
    grant(user, {"http.PATCH": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx1")

    response = client_for(user).patch(
        f"{LIST_URL}{objects['ctx1'].pk}/", {"name": "ctx1"}, format="json"
    )

    assert response.status_code == 403


class StubPolicy:
    """Grants `permission` outright in `contexts`, or everywhere for ``None``."""

    def __init__(self, contexts):
        self.contexts = contexts

    def list_scope(self, permission, *, exclude=()):
        return ListScope(
            unrestricted=self.contexts is None,
            outright=frozenset(self.contexts or ()) - set(exclude),
            conditional=frozenset(),
            conditional_anywhere=False,
        )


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


@pytest.mark.django_db
def test_a_conditional_object_grant_reads_only_matching_objects(user, objects):
    # The gate passes the undetermined GET; the object is then filtered (404) or
    # allowed by its own condition.
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx1")
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx2")
    client = client_for(user)

    assert client.get(f"{LIST_URL}{objects['ctx1'].pk}/").status_code == 200
    assert client.get(f"{LIST_URL}{objects['ctx2'].pk}/").status_code == 404


class SecretView(AccessControlledAPIView, APIView):
    """A GET view with no per-object check after IsAuthorized's gate."""

    permission_classes = [IsAuthorized]
    resource_type_iri = EXAMPLE

    def get(self, request):
        return Response({"secret": 42})


class UnfilteredViewSet(ExampleAccessControlledModelViewSet):
    filter_backends = []


class StatsViewSet(ExampleAccessControlledModelViewSet):
    @action(detail=False, methods=["get"])
    def stats(self, request):
        return Response({"count": ExampleAccessControlledModel.objects.count()})


def get_as(user, view):
    request = APIRequestFactory().get("/")
    force_authenticate(request, user)
    return view(request)


FIELD_CONDITIONAL = {"condition": "name == 'ctx1'"}


@pytest.mark.django_db
def test_a_view_without_object_checks_keeps_undetermined_closed(user, objects):
    grant(user, {"http.GET": {EXAMPLE: FIELD_CONDITIONAL}}, "ctx1")

    assert get_as(user, SecretView.as_view()).status_code == 403


@pytest.mark.django_db
def test_a_list_action_without_object_checks_keeps_undetermined_closed(user, objects):
    grant(user, {"http.GET": {EXAMPLE: FIELD_CONDITIONAL}}, "ctx1")

    assert get_as(user, StatsViewSet.as_view({"get": "stats"})).status_code == 403


@pytest.mark.django_db
def test_a_list_without_rbac_filter_keeps_undetermined_closed(user, objects):
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx1")

    assert get_as(user, UnfilteredViewSet.as_view({"get": "list"})).status_code == 403


@pytest.mark.django_db
def test_a_list_with_rbac_filter_passes_undetermined_and_is_filtered(user, objects):
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx1")
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx2")

    assert listed(user) == ["ctx1"]


class SubclassedRbacFilter(RbacFilter):
    pass


@pytest.mark.parametrize(
    "viewset_action, backends, expected",
    [
        ("list", [RbacFilter], True),
        ("list", [SubclassedRbacFilter], True),
        ("list", [], False),
        ("retrieve", [], True),
        ("stats", [RbacFilter], False),
        ("destroy", [RbacFilter], False),
    ],
)
def test_defers_to_object_checks(viewset_action, backends, expected):
    view = ExampleAccessControlledModelViewSet()
    view.action = viewset_action
    view.filter_backends = backends

    assert view.defers_to_object_checks(None) is expected


def test_an_api_view_does_not_defer_to_object_checks_by_default():
    assert SecretView().defers_to_object_checks(None) is False

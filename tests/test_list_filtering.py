"""GET and HEAD lists are filtered (RbacFilter) to the objects the list permission
may be granted on: the contexts granting it outright, and the objects for which a
conditional grant's condition holds. A grant in any context ("*") leaves them
unfiltered only for the permission it grants outright."""

from types import SimpleNamespace

import pytest
from django.http import Http404
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.views import APIView

from scoped_rbac.filters import RbacFilter
from scoped_rbac.models import Role, RoleAssignment
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.policy import ListScope, RootPolicy
from scoped_rbac.rbac_contexts import SOME_CONTEXT
from scoped_rbac.rest import AccessControlledAPIView, AccessControlledModelViewSet

from .helpers import (
    EXAMPLE,
    AllowAll,
    NamedModelViewSet,
    assign,
    client_for,
    grant,
    make_role,
    multi,
    with_permissions,
)
from .models import ExampleAccessControlledModel
from .rest import (
    ExampleAccessControlledModelViewSet,
    ExampleMultipleContextsModelViewSet,
)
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
def test_a_conditional_only_object_grant_is_forbidden_at_the_gate(user, objects):
    # Retrieve does not defer to object checks: validators and conditional
    # responses run before get_object().
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx1")

    assert client_for(user).get(f"{LIST_URL}{objects['ctx1'].pk}/").status_code == 403


@pytest.mark.django_db
def test_a_conditional_object_grant_is_decided_per_object(user, objects):
    # With an outright grant elsewhere the gate passes; the conditional grant then
    # decides per object: filtered out (404) or allowed by its condition.
    grant(user, {"http.GET": [EXAMPLE]}, "ctx3")
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx1")
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'ctx1'"}}}, "ctx2")
    client = client_for(user)

    assert client.get(f"{LIST_URL}{objects['ctx1'].pk}/").status_code == 200
    assert client.get(f"{LIST_URL}{objects['ctx2'].pk}/").status_code == 404


@pytest.mark.parametrize(
    "headers",
    [
        {"HTTP_IF_MODIFIED_SINCE": "Fri, 01 Jan 2100 00:00:00 GMT"},
        {"HTTP_IF_NONE_MATCH": "*"},
    ],
    ids=["If-Modified-Since", "If-None-Match"],
)
@pytest.mark.parametrize("resource", ["example", "role"])
@pytest.mark.django_db
def test_a_conditional_get_by_a_conditional_only_user_reveals_nothing(
    user, objects, headers, resource
):
    if resource == "example":
        type_iri, url = EXAMPLE, f"{LIST_URL}{objects['ctx2'].pk}/"
    else:
        role = make_role({"http.GET": [EXAMPLE]}, "ctx2")
        type_iri, url = "rbac.Role", f"/api/scoped-rbac/roles/{role.pk}/"
    grant(user, {"http.GET": {type_iri: {"condition": "name == 'ctx1'"}}}, "ctx1")

    response = client_for(user).get(url, **headers)

    assert response.status_code == 403
    assert "ETag" not in response
    assert "Last-Modified" not in response


@pytest.mark.django_db
def test_head_of_a_conditional_only_list_is_filtered_like_get(user, objects):
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx1")
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx2")

    get = client_for(user).get(LIST_URL)
    head = client_for(user).head(LIST_URL)

    assert listed(user) == ["ctx1"]
    assert head.status_code == 200
    assert int(head["Content-Length"]) == len(get.content)


class PrefetchingViewSet(ExampleAccessControlledModelViewSet):
    queryset = ExampleAccessControlledModel.objects.prefetch_related("parent_context")


@pytest.mark.django_db
def test_a_conditional_list_of_a_prefetching_queryset(user, objects):
    grant(user, {"http.GET": {EXAMPLE_LIST: FIELD_CONDITIONAL}}, "ctx1")

    response = get_as(user, PrefetchingViewSet.as_view({"get": "list"}))

    assert response.status_code == 200
    assert [item["content"]["name"] for item in response.data["results"]] == ["ctx1"]


class OpenMultipleContextsViewSet(ExampleMultipleContextsModelViewSet):
    permission_classes = [AllowAny]
    list = AccessControlledModelViewSet.list  # without the test viewset's @condition


@pytest.mark.django_db
def test_nothing_granted_lists_nothing_without_an_rbac_context_column(user):
    multi("ctx1", "ctx2")

    response = get_as(user, OpenMultipleContextsViewSet.as_view({"get": "list"}))

    assert response.status_code == 200
    assert response.data["results"] == []


@pytest.mark.django_db
def test_objects_stored_in_some_context_are_not_listed(user, default_for_authenticated):
    ExampleAccessControlledModel.objects.create(name="a", rbac_context="ctx1")
    ExampleAccessControlledModel.objects.create(name="b", rbac_context=SOME_CONTEXT)
    default_for_authenticated({"*": {"http.GET": {EXAMPLE_LIST: "name in ['a', 'b']"}}})

    assert listed(user) == ["a"]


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
        ("retrieve", [RbacFilter], False),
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


@pytest.fixture
def should_allow_calls(monkeypatch):
    """The number of `RootPolicy.should_allow` calls made so far."""
    calls = []
    original = RootPolicy.should_allow

    def counting(self, *args, **kwargs):
        calls.append(args)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(RootPolicy, "should_allow", counting)
    return calls


MANY = 120


@pytest.fixture
def conditional_detail_grant(user, default_for_authenticated):
    """`MANY` objects in "c", readable by `user` only if named 'n7': by a condition
    in any context ("*") or in "c". An outright grant in "B" passes the gate."""

    def apply(where):
        ExampleAccessControlledModel.objects.bulk_create(
            ExampleAccessControlledModel(name=f"n{i}", rbac_context="c")
            for i in range(MANY)
        )
        grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "B")
        condition = "name == 'n7'"
        if where == "*":
            default_for_authenticated(
                {"*": {"http.GET": {EXAMPLE: condition, EXAMPLE_LIST: condition}}}
            )
        else:
            grant(
                user,
                {
                    "http.GET": {
                        EXAMPLE: {"condition": condition},
                        EXAMPLE_LIST: {"condition": condition},
                    }
                },
                "c",
            )
        return {o.name: o for o in ExampleAccessControlledModel.objects.all()}

    return apply


@pytest.mark.parametrize("method", ["get", "head"])
@pytest.mark.parametrize("where", ["*", "c"])
@pytest.mark.django_db
def test_a_detail_request_does_not_evaluate_conditions_per_row(
    user, conditional_detail_grant, should_allow_calls, where, method
):
    # The detail queryset is narrowed by context only; the condition is decided
    # once, for the object, by the object check.
    by_name = conditional_detail_grant(where)
    client = client_for(user)
    should_allow_calls.clear()

    response = getattr(client, method)(f"{LIST_URL}{by_name['n7'].pk}/")

    assert response.status_code == 200, response.content
    assert len(should_allow_calls) <= 5, len(should_allow_calls)


@pytest.mark.parametrize("method", ["get", "head"])
@pytest.mark.parametrize("where", ["*", "c"])
@pytest.mark.django_db
def test_a_detail_request_not_matching_the_condition_is_404_like_missing(
    user, conditional_detail_grant, where, method
):
    by_name = conditional_detail_grant(where)
    missing = ExampleAccessControlledModel.objects.create(name="m", rbac_context="c")
    missing_pk = missing.pk
    missing.delete()
    # NamedModelViewSet: the example viewset's validators fail on a missing pk.
    view = NamedModelViewSet.as_view({"get": "retrieve"})

    def retrieve(pk):
        request = getattr(APIRequestFactory(), method)("/")
        force_authenticate(request, user)
        return view(request, pk=str(pk)).render()

    hidden = retrieve(by_name["n8"].pk)
    absent = retrieve(missing_pk)

    assert hidden.status_code == absent.status_code == 404
    assert hidden.content == absent.content
    assert hidden.get("Content-Length") == absent.get("Content-Length")


@pytest.mark.parametrize("where", ["*", "c"])
@pytest.mark.django_db
def test_a_list_under_a_conditional_grant_is_still_filtered_per_object(
    user, conditional_detail_grant, where
):
    conditional_detail_grant(where)

    assert listed(user) == ["n7"]


ONLY_OK = {"condition": "name == 'ok'"}


class SiblingsViewSet(NamedModelViewSet):
    """A detail action (its URL has the lookup keyword) that lists objects."""

    @action(detail=True, methods=["get"])
    def siblings(self, request, pk=None):
        self.get_object()
        return Response(
            sorted(o.name for o in self.filter_queryset(self.get_queryset()))
        )


def call_as(user, view, **kwargs):
    request = APIRequestFactory().get("/")
    force_authenticate(request, user)
    return view(request, **kwargs)


@pytest.fixture
def ok_and_secrets():
    """'ok', 'secret1' and 'secret2' in "c", and 'b' in "B"."""
    for name in ("ok", "secret1", "secret2"):
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="c")
    ExampleAccessControlledModel.objects.create(name="b", rbac_context="B")
    return ExampleAccessControlledModel.objects.get(name="ok")


@pytest.mark.parametrize(
    "outright, expected",
    [(False, ["ok"]), (True, ["b", "ok"])],
    ids=["conditional only", "outright and conditional"],
)
@pytest.mark.django_db
def test_list_route_with_lookup_named_kwarg_is_filtered_per_object(
    user, ok_and_secrets, outright, expected
):
    # e.g. path("groups/<pk>/things/", ViewSet.as_view({"get": "list"})): the URL
    # has a keyword named like the lookup, but the request lists objects.
    if outright:
        grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "B")
    grant(user, {"http.GET": {EXAMPLE: ONLY_OK, EXAMPLE_LIST: ONLY_OK}}, "c")

    response = call_as(user, NamedModelViewSet.as_view({"get": "list"}), pk="123")

    assert response.status_code == 200, response.data
    names = sorted(entry["content"]["name"] for entry in response.data["content"])
    assert names == expected


@pytest.mark.django_db
def test_detail_action_listing_via_filter_queryset_is_filtered_per_object(
    user, ok_and_secrets
):
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "B")
    grant(user, {"http.GET": {EXAMPLE: ONLY_OK, EXAMPLE_LIST: ONLY_OK}}, "c")

    response = call_as(
        user, SiblingsViewSet.as_view({"get": "siblings"}), pk=str(ok_and_secrets.pk)
    )

    assert response.status_code == 200, response.data
    assert response.data == ["b", "ok"]


class MarkRecordingViewSet(NamedModelViewSet):
    """Records `RbacFilter.is_detail_request` around a failing `get_object`."""

    @action(detail=True, methods=["get"])
    def marks(self, request, pk=None):
        seen = [RbacFilter.is_detail_request(request, self)]
        try:
            self.get_object()
        except Http404:
            seen.append("404")
        seen.append(RbacFilter.is_detail_request(request, self))
        return Response(seen)

    def get_queryset(self):
        queryset = super().get_queryset()
        if self.action == "marks" and self.request.method == "GET":
            self.inside.append(RbacFilter.is_detail_request(self.request, self))
        return queryset


@pytest.mark.django_db
def test_only_get_object_marks_a_detail_request(user, ok_and_secrets):
    # "ok" is in "c", where nothing is granted: get_object raises, and the mark
    # is cleared all the same.
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "B")
    MarkRecordingViewSet.inside = []

    response = call_as(
        user,
        MarkRecordingViewSet.as_view({"get": "marks"}),
        pk=str(ok_and_secrets.pk),
    )

    assert response.status_code == 200, response.data
    assert response.data == [False, "404", False]
    assert MarkRecordingViewSet.inside == [True]


@pytest.mark.parametrize(
    "permission_classes",
    [[AllowAny], [IsAuthenticated], [IsAuthorized | AllowAll]],
    ids=["AllowAny", "IsAuthenticated", "IsAuthorized | AllowAll"],
)
@pytest.mark.parametrize("method", ["get", "head"])
@pytest.mark.django_db
def test_a_lookup_without_a_top_level_is_authorized_is_filtered_per_object(
    user, method, permission_classes
):
    # Without a top-level IsAuthorized no object check decides the condition, so
    # the lookup must not use the context-only scope: a denied object is a 404
    # like a missing one.
    ok = ExampleAccessControlledModel.objects.create(name="ok", rbac_context="c")
    secret = ExampleAccessControlledModel.objects.create(
        name="secret", rbac_context="c"
    )
    missing = ExampleAccessControlledModel.objects.create(name="m", rbac_context="c")
    missing_pk = missing.pk
    missing.delete()
    grant(user, {"http.GET": {EXAMPLE: ONLY_OK, EXAMPLE_LIST: ONLY_OK}}, "c")
    view = with_permissions(NamedModelViewSet, *permission_classes).as_view(
        {"get": "retrieve"}
    )

    def retrieve(pk):
        request = getattr(APIRequestFactory(), method)("/")
        force_authenticate(request, user)
        return view(request, pk=str(pk)).render()

    hidden = retrieve(secret.pk)
    absent = retrieve(missing_pk)

    assert retrieve(ok.pk).status_code == 200
    assert hidden.status_code == absent.status_code == 404
    assert hidden.content == absent.content


ROLE_LIST_URL = "/api/scoped-rbac/roles/"
RA_LIST_URL = "/api/scoped-rbac/role-assignments/"


@pytest.mark.django_db
def test_a_conditional_role_list_grant_reads_the_roles_fields(user):
    """Role.to_cel: a condition on a role's fields filters the role list (it used
    to fail with "CEL data must be a mapping")."""
    grant(
        user,
        {
            "http.GET": {
                "rbac.Role/list": {
                    "condition": "rbac_context == 'B' && 'http.GET' in definition"
                }
            }
        },
        "*",
    )
    wanted = make_role({"http.GET": ["x"]}, "B")
    make_role({"http.PUT": ["x"]}, "B")

    response = client_for(user).get(ROLE_LIST_URL)

    assert response.status_code == 200, response.content
    hrefs = [entry["href"] for entry in response.json()["content"]]
    assert hrefs == [f"http://testserver{ROLE_LIST_URL}{wanted.pk}/"]


@pytest.mark.django_db
def test_a_conditional_role_assignment_list_grant_reads_its_fields(user):
    """RoleAssignment.to_cel: rbac_context, user_id and role_id."""
    role = grant(
        user,
        {
            "http.GET": {
                "rbac.RoleAssignment/list": {
                    "condition": f"user_id == {user.pk} && rbac_context == 'C'"
                }
            }
        },
        "*",
    )
    wanted = assign(user, role, "C")

    response = client_for(user).get(RA_LIST_URL)

    assert response.status_code == 200, response.content
    hrefs = [entry["href"] for entry in response.json()["content"]]
    assert hrefs == [f"http://testserver{RA_LIST_URL}{wanted.pk}/"]


def test_role_and_role_assignment_to_cel():
    role = Role(pk=3, rbac_context="A", definition={"http.GET": ["x"]})
    assert role.to_cel() == {"rbac_context": "A", "definition": {"http.GET": ["x"]}}
    assignment = RoleAssignment(rbac_context="B", user_id=5, role_id=3)
    assert assignment.to_cel() == {"rbac_context": "B", "user_id": 5, "role_id": 3}


@pytest.mark.parametrize(
    "permission_classes, one_object",
    [
        ([IsAuthorized], True),
        ([IsAuthenticated & IsAuthorized], True),
        ([IsAuthorized & IsAuthenticated], True),
        ([(IsAuthorized & AllowAll) | (IsAuthenticated & IsAuthorized)], True),
        ([IsAuthenticated, IsAuthorized], True),
        # Another operand may allow the object without its condition: per object.
        ([IsAuthorized | AllowAll], False),
    ],
    ids=["plain", "and", "and-first", "or-of-ands", "list", "or"],
)
@pytest.mark.django_db
def test_a_detail_lookup_is_scoped_by_context_when_is_authorized_decides(
    user, permission_classes, one_object, monkeypatch
):
    # Wherever IsAuthorized's object check must pass (through & and both sides
    # of |), the lookup takes the context-only scope: no condition is evaluated
    # per row, and the conditional-list limit cannot answer a detail GET.
    from scoped_rbac import access, conf

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": 1}]),
    )
    ok = ExampleAccessControlledModel.objects.create(name="ok", rbac_context="c")
    ExampleAccessControlledModel.objects.create(name="other", rbac_context="c")
    grant(user, {"http.GET": {EXAMPLE: ONLY_OK, EXAMPLE_LIST: ONLY_OK}}, "c")
    # An outright grant elsewhere passes the detail request-level check.
    grant(user, {"http.GET": [EXAMPLE]}, "d")
    calls = []
    filter_authorized = access.filter_authorized

    def counting(*args, **kwargs):
        calls.append(args)
        return filter_authorized(*args, **kwargs)

    monkeypatch.setattr(access, "filter_authorized", counting)
    view = with_permissions(NamedModelViewSet, *permission_classes).as_view(
        {"get": "retrieve"}
    )
    request = APIRequestFactory().get("/")
    force_authenticate(request, user)

    response = view(request, pk=str(ok.pk)).render()

    if one_object:
        assert response.status_code == 200, response.content
        assert calls == []
    else:
        assert calls, "filtered per object"


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
@pytest.mark.parametrize(
    "grant_context, definition",
    [
        ("*", {"http.GET": [EXAMPLE, EXAMPLE_LIST]}),
        ("*", {"http.GET": {EXAMPLE: ONLY_OK, EXAMPLE_LIST: {"condition": "true"}}}),
        ("A", {"http.GET": [EXAMPLE, EXAMPLE_LIST]}),
    ],
    ids=["outright-anywhere", "conditional-anywhere", "outright-in-a"],
)
@pytest.mark.django_db
def test_objects_in_reserved_contexts_are_never_listed_or_read(
    user, front_end, grant_context, definition
):
    from .semantic.exchanges import call

    grant(user, definition, grant_context)
    for context in ("A", "__x", "*", "__SOME_CONTEXT__"):
        ExampleAccessControlledModel.objects.create(name="ok", rbac_context=context)
    hidden = ExampleAccessControlledModel.objects.get(rbac_context="__x")

    listed = call(front_end, user, "GET", "example/example-access-controlled-models/")
    read = call(
        front_end,
        user,
        "GET",
        f"example/example-access-controlled-models/{hidden.pk}/",
    )

    assert listed.status == 200, listed
    contexts = {entry["content"]["rbac_context"] for entry in listed.body["content"]}
    assert contexts == {"A"}
    # Hidden like a missing object (a conditional-only grantee gets the 403 of
    # every detail request).
    conditional_only = grant_context == "*" and isinstance(definition["http.GET"], dict)
    assert read.status == (403 if conditional_only else 404), read


@pytest.mark.django_db
def test_excluding_reserved_contexts_adds_no_query(django_assert_num_queries):
    # The exclusion is part of the list's (or lookup's) own query: no query of
    # its own, no scan of the table.
    from scoped_rbac import access

    for context in ("A", "__x", "*"):
        ExampleAccessControlledModel.objects.create(name="n", rbac_context=context)

    with django_assert_num_queries(0):
        queryset = access.exclude_reserved(ExampleAccessControlledModel.objects.all())
    with django_assert_num_queries(1):
        contexts = sorted(queryset.values_list("rbac_context", flat=True))

    assert contexts == ["A"]


RESERVED_STORED = ["__SOME_CONTEXT__", "__x", "*", "​__x", "＊", " __x"]


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
@pytest.mark.parametrize("context", RESERVED_STORED)
@pytest.mark.parametrize(
    "method, body",
    [
        ("GET", None),
        ("HEAD", None),
        ("PUT", {"name": "x", "rbac_context": "A"}),
        ("PATCH", {"rbac_context": "A"}),
        ("DELETE", None),
    ],
)
@pytest.mark.django_db
def test_an_object_stored_in_a_reserved_context_is_missing_for_every_method(
    user, front_end, context, method, body
):
    # Stored by a write that bypassed both front ends (the ORM): hidden like a
    # missing object for every method and every user, also once normalised.
    from .semantic.exchanges import call

    everything = {
        m: [EXAMPLE, EXAMPLE_LIST]
        for m in ("http.GET", "http.PUT", "http.PATCH", "http.DELETE")
    }
    grant(user, everything, "A")
    grant(user, everything, "*")
    stored = ExampleAccessControlledModel.objects.create(
        name="stored", rbac_context=context
    )

    exchange = call(
        front_end,
        user,
        method,
        f"example/example-access-controlled-models/{stored.pk}/",
        json=body,
        headers={"If-Match": "*"},
    )

    assert exchange.status == 404, exchange
    stored.refresh_from_db()
    assert (stored.name, stored.rbac_context) == ("stored", context)


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
@pytest.mark.parametrize(
    "method, who",
    [("GET", "user"), ("DELETE", "user"), ("PATCH", "user"), ("GET", "anonymous")],
)
@pytest.mark.django_db
def test_a_normalised_reserved_object_is_missing_before_permissions(
    user, front_end, method, who
):
    # Readable through "*" and deletable in B (not the object's): the object
    # check would refuse (403 / 401); the reserved check comes first, a 404.
    from .semantic.exchanges import call

    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "*")
    grant(user, {"http.DELETE": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "B")
    stored = ExampleAccessControlledModel.objects.create(
        name="stored", rbac_context="​__x"
    )

    exchange = call(
        front_end,
        None if who == "anonymous" else user,
        method,
        f"example/example-access-controlled-models/{stored.pk}/",
        json={"name": "y"} if method == "PATCH" else None,
        headers={"If-Match": "*"},
    )

    assert exchange.status == 404, exchange
    assert ExampleAccessControlledModel.objects.filter(name="stored").exists()

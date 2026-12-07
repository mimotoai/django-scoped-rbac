import subprocess
import sys
from types import SimpleNamespace

import pytest
from rest_framework.exceptions import ValidationError

from scoped_rbac import access
from scoped_rbac.policy import Permission
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .helpers import EXAMPLE, NamedModelViewSet, call_view, grant
from .models import ExampleAccessControlledModel


@pytest.fixture
def superuser(django_user_model):
    # Shadows the project's `superuser` fixture (tests/fixtures.py) in this module.
    return django_user_model.objects.create_superuser("root", "root@example.com", "pw")


def request_for(user, method="GET"):
    return SimpleNamespace(user=user, method=method)


def test_access_imports_without_rest_framework():
    code = (
        "import sys; sys.modules['rest_framework'] = None\n"
        "import django; from django.conf import settings\n"
        "settings.configure(INSTALLED_APPS=['django.contrib.auth',"
        "'django.contrib.contenttypes','scoped_rbac'])\n"
        "django.setup(); import scoped_rbac.access"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def test_action_iri_for_maps_head_to_get():
    assert access.action_iri_for("HEAD") == "http.GET"
    assert access.action_iri_for("PATCH") == "http.PATCH"


@pytest.mark.django_db
def test_may_act_on_any_one_context(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="B")
    perm = Permission("http.GET", EXAMPLE)
    assert access.may_act_on(request_for(user), perm, obj, ["B", "A"])
    assert not access.may_act_on(request_for(user), perm, obj, ["B"])


@pytest.mark.django_db
def test_may_act_on_no_contexts_is_superuser_only(user, superuser):
    obj = ExampleAccessControlledModel.objects.create(name="x")
    perm = Permission("http.GET", EXAMPLE)
    assert not access.may_act_on(request_for(user), perm, obj, [])
    assert access.may_act_on(request_for(superuser), perm, obj, [])


@pytest.mark.django_db
@pytest.mark.parametrize("reserved", [SOME_CONTEXT, "*", "__x", "\uff0a"])
def test_may_act_on_ignores_reserved_contexts(user, superuser, reserved):
    # Every grant is also held in SOME_CONTEXT: an object's reserved context
    # must not grant; with only reserved contexts it has none (superusers only).
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    perm = Permission("http.GET", EXAMPLE)
    assert not access.may_act_on(request_for(user), perm, obj, [reserved])
    assert access.may_act_on(request_for(user), perm, obj, [reserved, "A"])
    assert access.may_act_on(request_for(superuser), perm, obj, [reserved])


@pytest.mark.django_db
def test_only_a_superusers_per_object_list_is_unfiltered_and_uncapped(
    user, superuser, monkeypatch
):
    # A superuser lists everything, unlimited. Anyone else, even with a grant
    # in every context, is listed per object as detail requests decide (an
    # object without usable contexts is a 404, so not listed), every examined
    # row counting against the cap.
    from .helpers import TAGGED, tagged
    from .models import ExampleTaggedContextsModel

    grant(user, {"http.GET": [f"{TAGGED}/list", TAGGED]}, "*")
    kept = tagged("A")
    for contexts in ((), ("__x",), (SOME_CONTEXT,)):
        tagged(*contexts)
    perm = Permission("http.GET", f"{TAGGED}/list")

    def listed(who):
        request = request_for(who)
        return access.filter_authorized(
            ExampleTaggedContextsModel.objects.all(),
            access.policy_for(request),
            perm,
            request=request,
        )

    assert [o.pk for o in listed(user)] == [kept.pk]
    with_max_rows(monkeypatch, 1)
    assert listed(superuser).count() == 4
    with pytest.raises(access.ConditionalListTooLarge):
        listed(user)


@pytest.mark.parametrize("granted, listed", [("A", False), ("B", True)])
@pytest.mark.django_db
def test_a_model_defining_rbac_contexts_lists_as_its_detail_decides(
    user, granted, listed
):
    # The column says "A", rbac_contexts (what the object checks read) "B".
    from .helpers import BOTH_CONTEXTS
    from .models import ExampleBothContextsModel

    grant(user, {"http.GET": [f"{BOTH_CONTEXTS}/list", BOTH_CONTEXTS]}, granted)
    obj = ExampleBothContextsModel.objects.create(rbac_context="A", ctx_a="B")
    request = request_for(user)
    policy = access.policy_for(request)
    rows = ExampleBothContextsModel.objects.all()

    in_list = access.filter_authorized(
        rows, policy, Permission("http.GET", f"{BOTH_CONTEXTS}/list"), request=request
    )
    lookup = access.scope_queryset(
        rows, policy, Permission("http.GET", BOTH_CONTEXTS), one_object=True
    )

    assert in_list.filter(pk=obj.pk).exists() is listed
    # The lookup is not narrowed by the column: the object check decides.
    assert lookup.filter(pk=obj.pk).exists()
    assert (
        access.may_read(request, BOTH_CONTEXTS, obj, access.object_contexts(obj))
        is listed
    )


@pytest.mark.django_db
def test_passing_object_contexts_is_the_default(user, monkeypatch):
    # contexts_for=access.object_contexts is the default (None): a column
    # model is listed by the column, uncapped for grants outright.
    with_max_rows(monkeypatch, 2)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "A")
    for n in range(3):
        ExampleAccessControlledModel.objects.create(name=str(n), rbac_context="A")
    request = request_for(user)

    listed = access.authorized_list(
        request,
        ExampleAccessControlledModel.objects.all(),
        Permission("http.GET", f"{EXAMPLE}/list"),
        contexts_for=access.object_contexts,
    )

    assert listed.count() == 3


def test_a_permission_whose_contexts_for_is_object_contexts_is_default():
    from scoped_rbac.permissions import IsAuthorized, custom_contexts_for

    class Explicit(IsAuthorized):
        contexts_for = staticmethod(access.object_contexts)

    class Custom(IsAuthorized):
        def contexts_for(self, obj):
            return ["x"]

    assert custom_contexts_for(IsAuthorized()) is None
    assert custom_contexts_for(Explicit()) is None
    assert custom_contexts_for(Custom()) is not None


@pytest.mark.django_db
def test_filter_authorized_matches_rbac_filter_today(user):
    for context in ("ctx1", "ctx2"):
        ExampleAccessControlledModel.objects.create(name=context, rbac_context=context)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "ctx1")
    queryset = access.filter_authorized(
        ExampleAccessControlledModel.objects.all(),
        access.policy_for(request_for(user)),
        Permission("http.GET", f"{EXAMPLE}/list"),
    )
    assert [o.rbac_context for o in queryset] == ["ctx1"]


@pytest.mark.parametrize(
    "definitions, expected",
    [
        ({"ctx1": [EXAMPLE]}, ["ctx1"]),
        (
            {"ctx1": [EXAMPLE], "ctx2": {EXAMPLE: {"condition": "false"}}},
            ["ctx1", "ctx2"],
        ),
        ({"*": {EXAMPLE: {"condition": "false"}}}, ["ctx1", "ctx2", "ctx3"]),
        # Objects in a reserved context are never read, even unrestricted.
        ({"*": [EXAMPLE]}, ["ctx1", "ctx2", "ctx3"]),
        ({"ctx1": ["Other"]}, []),
    ],
    ids=["outright", "conditional", "conditional anywhere", "unrestricted", "none"],
)
@pytest.mark.django_db
def test_scope_by_context_evaluates_no_condition(
    user, definitions, expected, monkeypatch
):
    for context in ("ctx1", "ctx2", "ctx3", SOME_CONTEXT):
        ExampleAccessControlledModel.objects.create(name=context, rbac_context=context)
    for context, definition in definitions.items():
        grant(user, {"http.GET": definition}, context)
    effective_policy = access.policy_for(request_for(user))
    monkeypatch.setattr(
        type(effective_policy), "should_allow", pytest.fail, raising=True
    )

    queryset = access.scope_by_context(
        ExampleAccessControlledModel.objects.all(),
        effective_policy,
        Permission("http.GET", EXAMPLE),
    )

    assert sorted(o.rbac_context for o in queryset) == sorted(expected)


@pytest.mark.parametrize(
    "condition, allowed, allowed_if_undetermined",
    [("name == 'x'", False, True), ("false", False, False), ("true", True, True)],
)
@pytest.mark.django_db
def test_may_request_allow_undetermined(
    user, condition, allowed, allowed_if_undetermined
):
    """Without a resource, a condition on it is undetermined: denied by default,
    passed with `allow_undetermined`. A denying condition denies either way."""
    grant(user, {"http.GET": {EXAMPLE: {"condition": condition}}}, "A")
    perm = Permission("http.GET", EXAMPLE)
    request = request_for(user)

    assert access.may_request(request, perm, [SOME_CONTEXT]) is allowed
    assert (
        access.may_request(request, perm, [SOME_CONTEXT], allow_undetermined=True)
        is allowed_if_undetermined
    )


def test_errors_carry_codes():
    assert access.ReservedContext().code == "reserved_rbac_context"
    assert (
        access.PrimaryKeyChanged().message
        == "The primary key cannot be changed by an update."
    )
    assert access.AccessDenied("no").message == "no"


# Viewset hooks stay honoured by perform_create / perform_update


class HookedViewSet(NamedModelViewSet):
    persisted_calls = []

    def check_not_reserved_context(self, instance):
        if instance.name == "forbidden":
            raise ValidationError("hook rejected", code="hook_rejected")
        super().check_not_reserved_context(instance)

    def _persisted_instance(self, instance, db):
        type(self).persisted_calls.append(instance.pk)
        return super()._persisted_instance(instance, db)


@pytest.fixture
def hooked():
    return type("Hooked", (HookedViewSet,), {"persisted_calls": []})


@pytest.mark.django_db
def test_check_not_reserved_context_override_is_honoured_on_create(user, hooked):
    grant(user, {"http.POST": [EXAMPLE]}, "A")

    response = call_view(
        hooked, user, "post", {"name": "forbidden", "rbac_context": "A"}
    )

    # The hook's error (its own code is not a canonical one) is a non-field error.
    assert response.status_code == 400, response.content
    assert response.data["errors"] == {
        "": [{"code": "invalid", "message": "This value is not valid."}]
    }
    assert not ExampleAccessControlledModel.objects.exists()


@pytest.mark.django_db
def test_check_not_reserved_context_override_is_honoured_on_update(user, hooked):
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    target = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    response = call_view(hooked, user, "patch", {"name": "forbidden"}, pk=target.pk)

    assert response.status_code == 400, response.content
    target.refresh_from_db()
    assert target.name == "x"


@pytest.mark.django_db
def test_persisted_instance_override_is_honoured(user, hooked):
    grant(user, {"http.POST": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")

    created = call_view(hooked, user, "post", {"name": "x", "rbac_context": "A"})
    assert created.status_code == 201, created.content
    pk = created.data["id"]
    assert hooked.persisted_calls == [pk]

    updated = call_view(hooked, user, "patch", {"name": "y"}, pk=pk)
    assert updated.status_code == 200, updated.content
    assert hooked.persisted_calls == [pk, pk]


# The order of checks, shared by the front ends (Ruling 12)


@pytest.mark.parametrize(
    "list_request, expected", [(False, False), (True, True)], ids=["detail", "list"]
)
@pytest.mark.django_db
def test_authorize_request_passes_undetermined_only_for_lists(
    user, list_request, expected
):
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'x'"}}}, "A")
    perm = Permission("http.GET", EXAMPLE)

    if expected:
        access.authorize_request(
            request_for(user),
            perm,
            [SOME_CONTEXT],
            list_request=list_request,
            written=False,
        )
    else:
        with pytest.raises(access.AccessDenied):
            access.authorize_request(
                request_for(user),
                perm,
                [SOME_CONTEXT],
                list_request=list_request,
                written=False,
            )


@pytest.mark.django_db
def test_authorize_request_uses_the_given_contexts_and_resource(user):
    grant(user, {"http.POST": {EXAMPLE: {"condition": "name == 'x'"}}}, "A")
    perm = Permission("http.POST", EXAMPLE)
    request = request_for(user, "POST")

    access.authorize_request(request, perm, ["A"], {"name": "x"}, list_request=False)
    for contexts, resource in ((["B"], {"name": "x"}), (["A"], {"name": "y"})):
        with pytest.raises(access.AccessDenied):
            access.authorize_request(
                request, perm, contexts, resource, list_request=False
            )


@pytest.mark.django_db
def test_authorized_list_gates_then_filters_per_object(user):
    for name, context in (("yes", "A"), ("no", "A"), ("yes", "B")):
        ExampleAccessControlledModel.objects.create(name=name, rbac_context=context)
    perm = Permission("http.GET", f"{EXAMPLE}/list")
    queryset = ExampleAccessControlledModel.objects.order_by("pk")

    with pytest.raises(access.AccessDenied):
        access.authorized_list(request_for(user), queryset, perm)

    grant(user, {"http.GET": {f"{EXAMPLE}/list": {"condition": "name == 'yes'"}}}, "A")
    listed = access.authorized_list(request_for(user), queryset, perm)
    assert [(o.name, o.rbac_context) for o in listed] == [("yes", "A")]


@pytest.mark.django_db
def test_authorized_object_gates_before_loading(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    perm = Permission("http.PATCH", EXAMPLE)

    def load():
        pytest.fail("loaded before the request-level check")

    with pytest.raises(access.AccessDenied):
        access.authorized_object(
            request_for(user, "PATCH"), perm, load, access.object_contexts
        )


@pytest.mark.django_db
def test_authorized_object_hidden_visible_missing_allowed(user):
    grant(user, {"http.GET": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "A")
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    perm = Permission("http.PATCH", EXAMPLE)
    request = request_for(user, "PATCH")
    objects = {
        c: ExampleAccessControlledModel.objects.create(name=c, rbac_context=c)
        for c in ("A", "B", "C")
    }

    def authorized(obj):
        return access.authorized_object(
            request, perm, lambda: obj, access.object_contexts
        )

    assert authorized(objects["A"]) == objects["A"]
    with pytest.raises(access.AccessDenied):
        authorized(objects["B"])
    with pytest.raises(access.ObjectNotFound):
        authorized(objects["C"])

    def missing():
        raise access.ObjectNotFound()

    with pytest.raises(access.ObjectNotFound):
        access.authorized_object(request, perm, missing, access.object_contexts)
    # A load returning None is missing too.
    with pytest.raises(access.ObjectNotFound):
        access.authorized_object(request, perm, lambda: None, access.object_contexts)


@pytest.mark.django_db
def test_authorized_object_gate_uses_body_contexts(user):
    """PUT gates with the body's contexts and resource, as IsAuthorized does."""
    grant(user, {"http.PUT": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    perm = Permission("http.PUT", EXAMPLE)
    request = request_for(user, "PUT")

    def load():
        return obj

    assert (
        access.authorized_object(
            request, perm, load, access.object_contexts, contexts=["A"], resource={}
        )
        == obj
    )
    with pytest.raises(access.AccessDenied):
        access.authorized_object(
            request, perm, load, access.object_contexts, contexts=["B"], resource={}
        )


@pytest.mark.django_db
def test_scope_queryset_detail_by_context_list_per_object(user):
    for name in ("yes", "no"):
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'yes'"}}}, "A")
    perm = Permission("http.GET", EXAMPLE)
    queryset = ExampleAccessControlledModel.objects.order_by("pk")
    effective_policy = access.policy_for(request_for(user))

    detail = access.scope_queryset(queryset, effective_policy, perm, one_object=True)
    listed = access.scope_queryset(queryset, effective_policy, perm, one_object=False)

    assert [o.name for o in detail] == ["yes", "no"]
    assert [o.name for o in listed] == ["yes"]


@pytest.mark.django_db
def test_recheck_saved(user):
    grant(user, {"http.PATCH": [EXAMPLE]}, "A")
    grant(user, {"http.PATCH": {EXAMPLE: {"condition": "name == 'x'"}}}, "B")
    perm = Permission("http.PATCH", EXAMPLE)
    request = request_for(user, "PATCH")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")

    access.recheck_saved(request, perm, obj, ["A"], None)
    access.recheck_saved(request, perm, obj, ["A"], "B")
    with pytest.raises(access.AccessDenied):
        access.recheck_saved(request, perm, obj, ["C"], None)
    with pytest.raises(access.AccessDenied):
        access.recheck_saved(request, perm, obj, ["A"], "C")
    obj.name = "y"
    with pytest.raises(access.AccessDenied):
        access.recheck_saved(request, perm, obj, ["A"], "B")


@pytest.mark.django_db
def test_may_read(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    assert access.may_read(request_for(user, "PATCH"), EXAMPLE, obj, ["A"])
    assert not access.may_read(request_for(user, "PATCH"), EXAMPLE, obj, ["B"])


@pytest.mark.django_db
@pytest.mark.parametrize("request_", [SimpleNamespace(method="GET"), request_for(None)])
def test_a_missing_or_none_user_is_the_anonymous_user(request_):
    # A request without a user (no authentication middleware) is authorized as
    # the anonymous user, not a 500 (AttributeError).
    anonymous = access.build_policy([access.policy_for_unauthenticated()], [])

    assert access.policy_for(request_).to_json() == anonymous.to_json()
    assert not access.may_act_on(
        request_, Permission("http.GET", EXAMPLE), object(), []
    )


# The limit on the objects a conditional list grant is evaluated on
# (SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]).


def with_max_rows(monkeypatch, max_rows):
    from scoped_rbac import conf

    sources = [*conf.scoped_rbac_settings().sources]
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": max_rows}]),
    )


def test_conditional_list_max_rows_defaults_to_10_000():
    from scoped_rbac import conf

    assert conf.conditional_list_max_rows() == 10_000


LIST = Permission("http.GET", f"{EXAMPLE}/list")
KEEP = {"http.GET": {f"{EXAMPLE}/list": {"condition": "name.startsWith('keep')"}}}


@pytest.mark.parametrize("context", ["A", "*"], ids=["conditional", "anywhere"])
@pytest.mark.parametrize("candidates, too_many", [(3, False), (4, True)])
@pytest.mark.django_db
def test_filter_authorized_evaluates_at_most_max_rows(
    user, monkeypatch, context, candidates, too_many
):
    with_max_rows(monkeypatch, 3)
    grant(user, KEEP, context)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "outright")
    names = ["keep-1", "drop", "keep-2", "drop-2"][:candidates]
    for name in names:
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    # Granted outright: not candidates, never counted.
    for n in range(5):
        ExampleAccessControlledModel.objects.create(
            name=f"o{n}", rbac_context="outright"
        )
    effective_policy = access.policy_for(request_for(user))
    evaluated = []
    should_allow = type(effective_policy).should_allow

    def counting(self, permission, context_id, resource=None):
        evaluated.append(resource)
        return should_allow(self, permission, context_id, resource)

    monkeypatch.setattr(type(effective_policy), "should_allow", counting)

    def listed():
        return access.filter_authorized(
            ExampleAccessControlledModel.objects.all(), effective_policy, LIST
        )

    if too_many:
        with pytest.raises(access.ConditionalListTooLarge) as raised:
            listed()
        assert raised.value.code == "conditional_list_too_large"
    else:
        assert sorted(o.name for o in listed()) == [
            "keep-1",
            "keep-2",
            *(f"o{n}" for n in range(5)),
        ]
    assert len(evaluated) <= 3


@pytest.mark.django_db
def test_an_unconditional_list_has_no_limit(user, monkeypatch):
    with_max_rows(monkeypatch, 3)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "A")
    for n in range(5):
        ExampleAccessControlledModel.objects.create(name=f"n{n}", rbac_context="A")

    listed = access.filter_authorized(
        ExampleAccessControlledModel.objects.all(),
        access.policy_for(request_for(user)),
        LIST,
    )

    assert listed.count() == 5


@pytest.mark.parametrize("value", [0, -1, True, "10", 1.5, None])
def test_conditional_list_max_rows_must_be_a_positive_int(monkeypatch, value):
    from django.core.exceptions import ImproperlyConfigured

    from scoped_rbac import conf

    with_max_rows(monkeypatch, value)

    with pytest.raises(ImproperlyConfigured, match="CONDITIONAL_LIST_MAX_ROWS"):
        conf.conditional_list_max_rows()


@pytest.mark.parametrize(
    "content, contexts",
    [
        # None: the body writes no context (request_contexts decides by method).
        ({}, None),
        ({"rbac_context": "A"}, ["A"]),
        ({"rbac_context": ""}, [""]),
        ({"rbac_context": ["A"]}, ["A"]),
        ({"rbac_context": ["A", "B"]}, ["A", "B"]),
        ({"rbac_context": []}, []),
        # rbac_contexts is not the written column: a contexts_from of the
        # model's own names it.
        ({"rbac_contexts": ["A", "B"]}, None),
        ({"rbac_contexts": "A"}, None),
        ({"rbac_context": "A", "rbac_contexts": ["B"]}, ["A"]),
        ([1, 2], None),
        (None, None),
    ],
)
def test_body_contexts_is_the_written_column(content, contexts):
    assert access.body_contexts(content) == contexts


@pytest.mark.django_db
@pytest.mark.parametrize(
    "contexts, allowed",
    [
        (["A"], True),
        (["B"], False),
        (["B", "A"], True),  # any of the contexts
        ([["B", "A"]], True),  # a list stands for each of its contexts
        ([[]], False),
        ([], False),
    ],
)
def test_may_request_allows_any_one_context(user, contexts, allowed):
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = request_for(user, "POST")

    assert (
        access.may_request(request, Permission("http.POST", EXAMPLE), contexts)
        is allowed
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    "column, allowed",
    [
        (["A"], True),
        (["A", "A"], True),
        (["A", "B"], False),
        (["B", "A"], False),
        ([], False),
    ],
)
def test_a_repeated_rbac_context_needs_each_value(user, column, allowed):
    # The object's one rbac_context may be any of the values given (a single-
    # valued form parameter reads one of them): each must be allowed.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = request_for(user, "POST")
    body = {"rbac_context": column}
    permission = Permission("http.POST", EXAMPLE)

    if allowed:
        access.authorize_request(
            request, permission, access.body_contexts(body), body, list_request=False
        )
    else:
        with pytest.raises(access.AccessDenied):
            access.authorize_request(
                request,
                permission,
                access.body_contexts(body),
                body,
                list_request=False,
            )


@pytest.mark.django_db
def test_role_assignment_iris_are_computed_once_per_request(user, monkeypatch):
    # A conditional list over many RoleAssignments evaluates each row: their
    # role and user IRIs are computed once per role and user in a request.
    from django.contrib.auth import get_user_model
    from django.test import RequestFactory

    from scoped_rbac import iris
    from scoped_rbac.models import RoleAssignment

    from .helpers import RA, assign, make_role

    role = make_role({})
    other = get_user_model().objects.create(username="other")
    for _ in range(5):
        assign(other, role, "A")
    grant(user, {"http.GET": {f"{RA}/list": {"condition": "user != ''"}}}, "A")
    calls = {"role": 0}
    user_calls = []
    user_iri, role_iri = iris.user_iri, iris.role_iri

    def counting_user_iri(request, value):
        user_calls.append(value.pk)
        return user_iri(request, value)

    def counting_role_iri(request, pk):
        calls["role"] += 1
        return role_iri(request, pk)

    monkeypatch.setattr(iris, "user_iri", counting_user_iri)
    monkeypatch.setattr(iris, "role_iri", counting_role_iri)
    request = RequestFactory().get("/")
    request.user = user

    rows = access.authorized_list(
        request,
        RoleAssignment.objects.filter(user=other),
        Permission("http.GET", f"{RA}/list"),
    )

    assert rows.count() == 5
    # The requester's IRI is now computed too, for the `requester` field.
    assert sorted(user_calls) == sorted([user.pk, other.pk])
    assert calls["role"] == 1


def _is_own_assignment(resource, configuration):
    # An adopter operator reading the model instance's attributes, as on
    # master (it got the RoleAssignment itself).
    if resource is None:
        return None
    return resource.user_id == configuration["user_id"]


@pytest.mark.django_db
def test_operators_get_the_instance_cel_gets_its_fields(user, monkeypatch):
    from django.contrib.auth import get_user_model
    from django.test import RequestFactory

    from scoped_rbac import conf
    from scoped_rbac.models import RoleAssignment

    from .helpers import RA, assign, make_role

    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([*sources, {"OPERATORS": {"is_own": _is_own_assignment}}]),
    )
    other = get_user_model().objects.create(username="other")
    role = make_role({})
    mine = assign(user, role, "A")
    theirs = assign(other, role, "A")
    own = {"condition": {"operator": "is_own", "user_id": user.pk}}
    grant(user, {"http.GET": {f"{RA}/list": own}}, "A")
    grant(user, {"http.GET": {RA: own}}, "A")
    request = RequestFactory().get("/")
    request.user = user
    permission = Permission("http.GET", RA)

    # Detail: the operator reads the instance's user_id.
    assert access.may_act_in(request, permission, "A", mine) is True
    assert access.may_act_in(request, permission, "A", theirs) is False
    # List: filtered per object with the same operator.
    rows = access.authorized_list(
        request,
        RoleAssignment.objects.filter(rbac_context="A"),
        Permission("http.GET", f"{RA}/list"),
    )
    assert mine in rows and theirs not in rows
    assert {row.user_id for row in rows} == {user.pk}


@pytest.mark.parametrize(
    "method, contexts, keeps, expected",
    [
        # (contexts, resource, written): written when they come from the body.
        ("POST", None, False, ([""], {"n": 1}, False)),
        ("POST", None, True, ([""], {"n": 1}, False)),
        ("PUT", None, False, ([""], {"n": 1}, False)),
        ("PUT", None, True, ([SOME_CONTEXT], None, False)),
        ("PATCH", None, False, ([SOME_CONTEXT], None, False)),
        ("PUT", ["A"], True, (["A"], {"n": 1}, True)),
        ("POST", [], False, ([], {"n": 1}, True)),
    ],
)
def test_request_contexts_decides_a_body_writing_no_context_by_method(
    method, contexts, keeps, expected
):
    assert (
        access.request_contexts(method, {"n": 1}, contexts, put_keeps_context=keeps)
        == expected
    )


@pytest.mark.parametrize(
    "body, contexts",
    [
        ({"rbac_context": "A"}, ["A"]),
        ({}, None),
        ([], None),
        ([1, "x", None], None),
        ([{}], None),
        (
            [{"rbac_context": "A"}, {"rbac_context": "B"}, {"rbac_context": "A"}],
            ["A", "B"],
        ),
        ([1, {"rbac_context": "A"}, {}], ["A"]),
    ],
)
def test_contexts_of_each_takes_a_list_body(body, contexts):
    contexts_from = access.contexts_of_each(access.body_contexts)

    assert contexts_from(body) == contexts


def test_call_contexts_from_refuses_a_body_it_raises_on():
    assert access.call_contexts_from(lambda body: [body.get("x")], [1]) == []
    assert access.call_contexts_from(lambda body: [body["x"]], {}) == []


def test_a_raising_contexts_from_is_logged_as_an_error(caplog):
    def contexts_from(body):
        return [body.get("rbac_context")]

    with caplog.at_level("ERROR", logger="scoped_rbac.access"):
        contexts = access.call_contexts_from(contexts_from, [1], where="ProjectView")

    assert contexts == []
    (record,) = [r for r in caplog.records if r.name == "scoped_rbac.access"]
    assert record.levelname == "ERROR"
    assert record.exc_info is not None and record.exc_info[0] is AttributeError
    assert "ProjectView" in record.getMessage()
    assert "contexts_from" in record.getMessage()


@pytest.mark.django_db
def test_a_passed_check_is_not_reused_for_another_user(user, django_user_model):
    # policy_for re-resolves when request.user changes: the memo of passed
    # checks must not answer for the previous user.
    other = django_user_model.objects.create(username="other")
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = request_for(user, "POST")
    permission = Permission("http.POST", EXAMPLE)
    body = {"rbac_context": "A"}
    access.authorize_request(request, permission, ["A"], body, list_request=False)

    request.user = other

    with pytest.raises(access.AccessDenied):
        access.authorize_request(request, permission, ["A"], body, list_request=False)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "resource",
    [None, {"rbac_context": "x"}, [{"a": 1}], "s", SimpleNamespace(a=1)],
    ids=["none", "mapping", "list", "string", "object"],
)
@pytest.mark.parametrize("context", ["__x", "__SOME_CONTEXT__", "*"])
def test_authorize_request_refuses_reserved_contexts_it_is_given(
    user, resource, context
):
    # Contexts a caller names (written, the default) are refused when
    # reserved, whatever the resource; the library's own SOME_CONTEXT
    # (written=False) is not.
    grant(user, {"http.POST": [EXAMPLE]}, "A")
    request = request_for(user, "POST")
    permission = Permission("http.POST", EXAMPLE)

    with pytest.raises(access.ReservedContext):
        access.authorize_request(
            request, permission, [context], resource, list_request=False
        )
    access.authorize_request(
        request, permission, [SOME_CONTEXT], None, list_request=False, written=False
    )


def _model_whose_rbac_context_is(field):
    def get_field(name):
        from django.core.exceptions import FieldDoesNotExist

        if name != "rbac_context" or field is None:
            raise FieldDoesNotExist(name)
        return field

    return SimpleNamespace(_meta=SimpleNamespace(get_field=get_field))


@pytest.mark.parametrize(
    "field, column",
    [
        (None, False),
        (SimpleNamespace(concrete=False, attname=None), False),  # e.g. a relation
        (SimpleNamespace(concrete=True, attname="rbac_context"), True),
    ],
)
def test_only_a_concrete_rbac_context_field_is_a_context_column(field, column):
    model = _model_whose_rbac_context_is(field)
    assert access.has_context_column(model) is column

    class Untouched:
        pass

    queryset = Untouched()
    queryset.model = model
    if not column:
        # Nothing to exclude by: the queryset as it is.
        assert access.exclude_reserved(queryset) is queryset


def test_a_non_concrete_rbac_context_is_read_from_the_instance():
    field = SimpleNamespace(concrete=False, attname=None)
    instance = SimpleNamespace(
        _meta=_model_whose_rbac_context_is(field)._meta, rbac_context="A"
    )
    assert access._stored_column(instance, "default") == "A"


@pytest.mark.django_db
def test_a_body_changed_in_place_is_checked_again(user):
    # The same body object, changed between two checks of a request: the
    # second check sees the change (a condition on it is evaluated again).
    grant(user, {"http.POST": {EXAMPLE: {"condition": "name == 'x'"}}}, "A")
    request = request_for(user, "POST")
    permission = Permission("http.POST", EXAMPLE)
    body = {"rbac_context": "A", "name": "x"}
    access.authorize_request(request, permission, ["A"], body, list_request=False)

    body["name"] = "y"

    with pytest.raises(access.AccessDenied):
        access.authorize_request(request, permission, ["A"], body, list_request=False)


@pytest.mark.parametrize(
    "value, contexts",
    [
        ("AB", ["AB"]),
        (frozenset({"A"}), ["A"]),
        ({"B"}, ["B"]),
        (("A", "B"), ["A", "B"]),
    ],
)
def test_contexts_are_read_by_one_normaliser(value, contexts):
    # A str is one context (not its characters), a set its contexts: in an
    # object's rbac_contexts, a contexts_for's result and an item's contexts.
    obj = SimpleNamespace(rbac_contexts=value, rbac_context="C")

    assert access.object_contexts(obj) == contexts
    assert access.usable_contexts(value) == contexts
    assert access.contexts_of_each(lambda item: value)([{}, {}]) == contexts
    assert access.written_contexts(obj) == ["C", *contexts]
    assert access.written_contexts(SimpleNamespace(), [lambda o: value]) == contexts

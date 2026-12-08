"""A refusal on a policy decision says why: `AccessDenied.reasons` holds the
messages of the requester's conditions that did not allow it (issue #73)."""

import pytest
from django.test import RequestFactory
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIRequestFactory, force_authenticate

from scoped_rbac import access
from scoped_rbac.permissions import IsAuthorized
from scoped_rbac.policy import Permission, RootPolicy

from .helpers import EXAMPLE, NamedModelViewSet, grant
from .models import ExampleAccessControlledModel

P = Permission("http.PUT", EXAMPLE)


def request_by(user):
    request = RequestFactory().put("/")
    request.user = user
    return request


def conditional(condition, message=None):
    """A grant of `P` on `condition`, with `message` when given."""
    json_condition = {"condition": condition}
    if message is not None:
        json_condition["message"] = message
    return {"http.PUT": [{EXAMPLE: json_condition}]}


def x_or_y(user, *contexts):
    """`user` granted `P` in each of `contexts` by two roles: one for a
    ``name`` of ``x``, one for ``y``, each with its message."""
    grant(user, conditional("name == 'x'", "Only x."), *contexts)
    grant(user, conditional("name == 'y'", "Only y."), *contexts)


@pytest.mark.django_db
def test_refusal_reasons_are_the_unmet_messages(user):
    x_or_y(user, "A")
    reasons = access.refusal_reasons(request_by(user), P, ["A"], {"name": "z"})
    assert reasons == ("Only x.", "Only y.")


@pytest.mark.django_db
def test_reasons_skip_met_and_messageless_conditions(user):
    grant(user, conditional("name == 'z'", "Met."), "A")
    grant(user, conditional("name == 'x'"), "B")
    grant(user, conditional("name == 'y'", "Only y."), "B")
    reasons = access.refusal_reasons(request_by(user), P, ["A", "B"], {"name": "z"})
    assert reasons == ("Only y.",)


@pytest.mark.django_db
def test_reasons_are_unique(user):
    grant(user, conditional("name == 'x'", "Only x."), "A", "B")
    reasons = access.refusal_reasons(request_by(user), P, ["A", "B"], {"name": "z"})
    assert reasons == ("Only x.",)


@pytest.mark.django_db
def test_no_conditions_no_reasons(user):
    assert access.refusal_reasons(request_by(user), P, ["A"], {"name": "z"}) == ()
    assert access.AccessDenied().reasons == ()
    assert access.AccessDenied(reasons=["a", "b"]).reasons == ("a", "b")


@pytest.mark.django_db
def test_authorize_request_refusal_carries_reasons(user):
    x_or_y(user, "A")
    with pytest.raises(access.AccessDenied) as refused:
        access.authorize_request(
            request_by(user), P, ["A"], {"name": "z"}, list_request=False
        )
    assert refused.value.reasons == ("Only x.", "Only y.")


@pytest.mark.django_db
def test_each_value_of_a_list_column_is_explained_as_written_there(user):
    """Value ``B`` is refused as the object written in ``B``: the negated
    condition is false of ``"B"`` (though true of the whole list)."""
    grant(user, {"http.PUT": [EXAMPLE]}, "A")
    grant(user, conditional("rbac_context != 'B'", "Not in B."), "B")
    with pytest.raises(access.AccessDenied) as refused:
        access.authorize_request(
            request_by(user),
            P,
            ["A", "B"],
            {"rbac_context": ["A", "B"]},
            list_request=False,
        )
    assert refused.value.reasons == ("Not in B.",)


@pytest.mark.django_db
def test_a_context_named_beside_a_list_column_carries_reasons(user):
    grant(user, {"http.PUT": [EXAMPLE]}, "A")
    grant(user, conditional("name == 'x'", "Only x."), "Z")
    with pytest.raises(access.AccessDenied) as refused:
        access.authorize_request(
            request_by(user),
            P,
            ["Z"],
            {"rbac_context": ["A"], "name": "z"},
            list_request=False,
        )
    assert refused.value.reasons == ("Only x.",)


@pytest.mark.django_db
def test_check_object_access_403_carries_reasons_404_does_not(user, django_user_model):
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    x_or_y(user, "A")
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    with pytest.raises(access.AccessDenied) as refused:
        access.check_object_access(request_by(user), P, obj, ["A"])
    assert refused.value.reasons == ("Only x.", "Only y.")

    stranger = django_user_model.objects.create(username="stranger")
    x_or_y(stranger, "A")
    with pytest.raises(access.ObjectNotFound) as hidden:
        access.check_object_access(request_by(stranger), P, obj, ["A"])
    assert hidden.value.reasons == ()


@pytest.mark.django_db
def test_recheck_saved_carries_reasons(user):
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    x_or_y(user, "A")
    with pytest.raises(access.AccessDenied) as refused:
        access.recheck_saved(request_by(user), P, obj, ["A"], None)
    assert refused.value.reasons == ("Only x.", "Only y.")

    grant(user, {"http.PUT": [EXAMPLE]}, "C")
    x_or_y(user, "B")
    with pytest.raises(access.AccessDenied) as moved:
        access.recheck_saved(request_by(user), P, obj, ["C"], "B")
    assert moved.value.reasons == ("Only x.", "Only y.")


@pytest.mark.django_db
def test_drf_post_save_refusal_carries_reasons(user):
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    x_or_y(user, "A")
    grant(user, conditional("name == 'w'", "Only w."), "B")
    grant(user, {"http.PUT": [EXAMPLE]}, "C")
    request = APIRequestFactory().put("/", {}, format="json")
    force_authenticate(request, user=user)
    view = NamedModelViewSet(action_map={"put": "update"})
    view.request = view.initialize_request(request)
    view.format_kwarg = None
    with pytest.raises(PermissionDenied) as refused:
        view.check_post_save_permissions(view.request, obj)
    assert refused.value.reasons == ("Only x.", "Only y.")

    obj.rbac_context = "C"
    with pytest.raises(PermissionDenied) as moved:
        view.check_post_save_permissions(view.request, obj, new_rbac_context="B")
    assert moved.value.reasons == ("Only w.",)


@pytest.mark.django_db
def test_an_allowed_request_never_explains(user, monkeypatch):
    def explain(*args, **kwargs):
        raise AssertionError("explain() on an allowed request")

    monkeypatch.setattr(RootPolicy, "explain", explain)
    x_or_y(user, "A")
    obj = ExampleAccessControlledModel.objects.create(name="y", rbac_context="A")
    request = request_by(user)
    access.authorize_request(request, P, ["A"], {"name": "y"}, list_request=False)
    access.check_object_access(request, P, obj, ["A"])
    access.recheck_saved(request, P, obj, ["A"], "A")


@pytest.fixture
def explains(monkeypatch):
    """The calls of `access.refusal_reasons` and `RootPolicy.explain`, counted
    (each still answers)."""
    calls = []
    refusal_reasons = access.refusal_reasons
    explain = RootPolicy.explain

    def counted_reasons(*args, **kwargs):
        calls.append("refusal_reasons")
        return refusal_reasons(*args, **kwargs)

    def counted_explain(self, *args, **kwargs):
        calls.append("explain")
        return explain(self, *args, **kwargs)

    monkeypatch.setattr(access, "refusal_reasons", counted_reasons)
    monkeypatch.setattr(RootPolicy, "explain", counted_explain)
    return calls


def test_reasons_may_be_deferred():
    calls = []

    def reasons():
        calls.append(None)
        return ["a", "b"]

    refusal = access.AccessDenied(reasons=reasons)
    assert calls == []
    assert refusal.reasons == ("a", "b")
    assert refusal.reasons == ("a", "b")
    assert len(calls) == 1


def test_recorded_reasons_may_be_deferred():
    calls = []

    def reasons():
        calls.append(None)
        return ["a"]

    request = RequestFactory().get("/")
    access.record_reasons(request, reasons)
    assert calls == []
    assert access.recorded_reasons(request) == ("a",)
    assert access.recorded_reasons(request) == ("a",)
    assert len(calls) == 1
    access.record_reasons(request, ())
    assert access.recorded_reasons(request) == ()


@pytest.mark.django_db
def test_a_refusal_explains_only_when_its_reasons_are_read(user, explains):
    x_or_y(user, "A")
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    request = request_by(user)
    refusals = []
    for check in (
        lambda: access.authorize_request(
            request, P, ["A"], {"name": "z"}, list_request=False
        ),
        lambda: access.authorize_request(
            request, P, ["A", "B"], {"name": "z"}, list_request=False
        ),
        lambda: access.authorize_request(
            request, P, ["A"], {"rbac_context": ["A"], "name": "z"}, list_request=False
        ),
        lambda: access.check_object_access(request, P, obj, ["A"]),
        lambda: access.recheck_saved(request, P, obj, ["A"], None),
    ):
        with pytest.raises(access.AccessDenied) as refused:
            check()
        refusals.append(refused.value)
    assert explains == []
    for refusal in refusals:
        assert refusal.reasons == ("Only x.", "Only y.")
    assert explains


class TwoContexts(IsAuthorized):
    def contexts_for(self, obj):
        return ["A", "B"]


@pytest.mark.django_db
def test_has_object_permission_records_its_refusal_unexplained(user, explains):
    """Contexts ``A`` and ``B`` refuse: one deferred record, their messages in
    order, each once, explained only when read."""
    grant(user, conditional("name == 'x'", "Only x."), "A")
    grant(user, conditional("name == 'y'", "Only y."), "B")
    grant(user, conditional("name == 'x'", "Only x."), "B")
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    request = APIRequestFactory().put("/", {}, format="json")
    force_authenticate(request, user=user)
    view = NamedModelViewSet(action_map={"put": "update"})
    view.request = view.initialize_request(request)
    assert not TwoContexts().has_object_permission(view.request, view, obj)
    assert explains == []
    assert access.recorded_reasons(view.request) == ("Only x.", "Only y.")


@pytest.mark.django_db
def test_a_post_save_refusal_is_explained_before_the_rollback(user, explains):
    """The save is checked in its transaction, and the reasons of its refusal
    read the object as saved there, not as the rollback leaves it."""
    x_or_y(user, "A")
    obj = ExampleAccessControlledModel.objects.create(name="z", rbac_context="A")
    request = request_by(user)
    check = access.SaveCheck(
        request,
        written_contexts=access.object_contexts,
        recheck=lambda saved, column: access.recheck_saved(
            request, P, saved, ["A"], column
        ),
    )
    with pytest.raises(access.AccessDenied) as refused:
        check.update(obj, obj.save, db="default")
    assert "explain" in explains
    explained = len(explains)
    assert refused.value.reasons == ("Only x.", "Only y.")
    assert len(explains) == explained

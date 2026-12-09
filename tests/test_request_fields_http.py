"""
What the request fields and refusal reasons of #73 do over HTTP (#77), on both
front ends, with identical answers: the after-save recheck refusing on a
condition that reads the requester; a ``REQUEST_FIELDS`` hook that fails; and
``reasons`` on every 401 and 403 problem, none on a 404.
"""

import logging

import pytest

from scoped_rbac import access

from .helpers import EXAMPLE, PERMISSION_DENIED, grant, user_link
from .models import ExampleAccessControlledModel
from .semantic.exchanges import call

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]
PATH = "example/example-access-controlled-models/"
LIST = EXAMPLE + "/list"
MESSAGE = "Only the named user may do it."
OWN_ONLY = {"condition": "requester.iri == name", "message": MESSAGE}
REFUSING = {"condition": "requester.iri == 'nobody'", "message": MESSAGE}
# An anonymous requester is null: a condition reading its IRI is undetermined
# for a list (which then answers 200 with what it may show), so a list is
# refused by a condition that reads no field.
LIST_REFUSING = {"condition": "false", "message": MESSAGE}
ALLOWING = {"condition": "true"}
ANY_IF_MATCH = {"If-Match": "*"}


def make(name):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")


def detail(obj):
    return f"{PATH}{obj.pk}/"


# The after-save recheck: the request check reads the body, the recheck the
# object as saved, so a save that rewrites what the condition reads passes the
# one and is refused by the other.


@pytest.fixture
def shouting_save(monkeypatch):
    """Call it, once the test's rows exist: the model's save then upper-cases
    its name, so that the saved name is not the body's."""
    save = ExampleAccessControlledModel.save

    def shouting(self, *args, **kwargs):
        self.name = self.name.upper()
        return save(self, *args, **kwargs)

    return lambda: monkeypatch.setattr(ExampleAccessControlledModel, "save", shouting)


def own_name_grant(user):
    grant(
        user,
        {
            "http.GET": [EXAMPLE],
            "http.POST": [{EXAMPLE: OWN_ONLY}],
            "http.PUT": [{EXAMPLE: OWN_ONLY}],
            "http.PATCH": [{EXAMPLE: OWN_ONLY}],
        },
        "A",
    )
    # A request on one object is refused before the object is looked up unless a
    # grant allows it outright: this one, in a context with no objects.
    grant(user, {"http.PUT": [EXAMPLE], "http.PATCH": [EXAMPLE]}, "B")


def writes(user):
    """The writes of the body that names the requester, by method."""
    name = user_link(user)
    return {
        "POST": {"rbac_context": "A", "name": name},
        "PUT": {"rbac_context": "A", "name": name},
        "PATCH": {"name": name},
    }


def send(front_end, user, method, obj):
    path = PATH if method == "POST" else detail(obj)
    return call(
        front_end,
        user,
        method,
        path,
        json=writes(user)[method],
        headers=None if method == "POST" else ANY_IF_MATCH,
    )


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_write_is_allowed_when_the_save_keeps_the_requesters_name(
    front_end, method, user
):
    own_name_grant(user)
    obj = make(user_link(user))
    assert send(front_end, user, method, obj).status in (200, 201)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_the_after_save_recheck_refuses_with_reasons(
    front_end, method, user, shouting_save
):
    obj = make(user_link(user))
    own_name_grant(user)
    shouting_save()
    got = send(front_end, user, method, obj)
    assert got.status == 403, got
    assert got.body["reasons"] == [MESSAGE]
    assert got.body["code"] == "permission_denied"
    assert got.body["detail"] == PERMISSION_DENIED
    # Rolled back: nothing created, nothing changed.
    assert ExampleAccessControlledModel.objects.count() == 1
    obj.refresh_from_db()
    assert obj.name == user_link(user)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
def test_both_front_ends_refuse_the_save_alike(method, user, shouting_save):
    obj = make(user_link(user))
    own_name_grant(user)
    shouting_save()
    drf = send("drf", user, method, obj)
    assert drf.status == 403, drf
    assert "reasons" in drf.body
    assert drf == send("ninja", user, method, obj)


# A REQUEST_FIELDS hook that fails: refused, logged at ERROR, and conditions
# reading no field still decide.


def raising_hook(request, *, permission, context, resource):
    raise RuntimeError("the hook failed")


def non_mapping_hook(request, *, permission, context, resource):
    return ["requester"]


FAILING_HOOKS = [
    pytest.param(raising_hook, "failed", id="raises"),
    pytest.param(non_mapping_hook, "not a mapping", id="not-a-mapping"),
]


def errors(caplog):
    return [
        r
        for r in caplog.records
        if r.name == "scoped_rbac.access" and r.levelno == logging.ERROR
    ]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("hook, logged", FAILING_HOOKS)
def test_a_failing_hook_refuses_a_condition_reading_the_requester(
    front_end, hook, logged, user, settings, caplog
):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    grant(user, {"http.POST": [{EXAMPLE: OWN_ONLY}]}, "A")
    body = {"rbac_context": "A", "name": user_link(user)}
    with caplog.at_level(logging.ERROR, logger="scoped_rbac.access"):
        got = call(front_end, user, "POST", PATH, json=body)
    assert got.status == 403, got
    assert got.body["code"] == "permission_denied"
    assert not ExampleAccessControlledModel.objects.exists()
    assert errors(caplog)
    assert hook.__name__ in errors(caplog)[0].getMessage()
    assert logged in errors(caplog)[0].getMessage()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("hook, logged", FAILING_HOOKS)
def test_a_failing_hook_still_allows_a_condition_reading_no_field(
    front_end, hook, logged, user, settings
):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    grant(user, {"http.POST": [{EXAMPLE: ALLOWING}]}, "A")
    body = {"rbac_context": "A", "name": "x"}
    assert call(front_end, user, "POST", PATH, json=body).status == 201


@pytest.mark.parametrize("hook, logged", FAILING_HOOKS)
def test_both_front_ends_refuse_alike_on_a_failing_hook(hook, logged, user, settings):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    grant(user, {"http.POST": [{EXAMPLE: OWN_ONLY}]}, "A")
    body = {"rbac_context": "A", "name": user_link(user)}
    drf = call("drf", user, "POST", PATH, json=body)
    assert drf.status == 403, drf
    assert drf == call("ninja", user, "POST", PATH, json=body)


# Reasons on every 401 and 403 problem: the refusal is of a requester who may
# read the object (or of a request for no one object); a hidden object is a 404
# without them.

OPERATIONS = ["list", "create", "get", "put", "patch", "delete"]
METHODS = {
    "list": "GET",
    "create": "POST",
    "get": "GET",
    "put": "PUT",
    "patch": "PATCH",
    "delete": "DELETE",
}
BODIES = {
    "create": {"rbac_context": "A", "name": "x"},
    "put": {"rbac_context": "A", "name": "x"},
    "patch": {"name": "x"},
}


def policy(operation, *, readable=True):
    """What the requester may do in "A" and "B" so that `operation` is refused
    by a condition with a message: by the request check (a list, a create), or
    by the object check of an object the requester can read (a PUT, PATCH or
    DELETE; a GET of one is refused before the object is looked up, since one
    that is refused is not readable)."""
    method = METHODS[operation]
    if operation == "list":
        return {"A": {"http.GET": [{EXAMPLE: ALLOWING}, {LIST: LIST_REFUSING}]}}
    if operation in ("create", "get"):
        return {"A": {f"http.{method}": [{EXAMPLE: REFUSING}]}}
    return {
        "A": {f"http.{method}": [{EXAMPLE: REFUSING}], "http.GET": [EXAMPLE]},
        "B": {f"http.{method}": [EXAMPLE]},
    }


def set_policy(requester, user, settings, contexts):
    if requester == "anonymous":
        settings.SCOPED_RBAC = {
            **settings.SCOPED_RBAC,
            "POLICY_FOR_UNAUTHENTICATED": contexts,
        }
        return None
    for context, definition in contexts.items():
        grant(user, definition, context)
    return user


def send_operation(front_end, who, operation, obj):
    path = PATH if operation in ("list", "create") else detail(obj)
    return call(
        front_end,
        who,
        METHODS[operation],
        path,
        json=BODIES.get(operation),
        headers=ANY_IF_MATCH,
    )


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("requester", ["user", "anonymous"])
@pytest.mark.parametrize("operation", OPERATIONS)
def test_a_refusal_carries_reasons(front_end, requester, operation, user, settings):
    obj = make("other")
    who = set_policy(requester, user, settings, policy(operation))
    got = send_operation(front_end, who, operation, obj)
    status, code = (
        (403, "permission_denied")
        if requester == "user"
        else (401, "not_authenticated")
    )
    assert got.status == status, got
    assert got.body["code"] == code
    assert got.body["reasons"] == [MESSAGE]
    assert ExampleAccessControlledModel.objects.get(pk=obj.pk).name == "other"


@pytest.mark.parametrize("requester", ["user", "anonymous"])
@pytest.mark.parametrize("operation", OPERATIONS)
def test_both_front_ends_refuse_alike(requester, operation, user, settings):
    obj = make("other")
    who = set_policy(requester, user, settings, policy(operation))
    drf = send_operation("drf", who, operation, obj)
    assert "reasons" in drf.body, drf
    assert drf == send_operation("ninja", who, operation, obj)


UNREADABLE_BODY = {"rbac_context": "A", "name": "o"}
NAMED_O = {"condition": "name == 'o'", "message": MESSAGE}


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("requester", ["user", "anonymous"])
@pytest.mark.parametrize("operation", ["get", "put", "patch", "delete"])
def test_an_unreadable_object_is_a_404_without_reasons(
    front_end, requester, operation, user, settings
):
    # The object is named "other": a condition on the name "o" refuses it, so
    # that the requester cannot read it (the GET condition hides it: it is a
    # 404 for every method), and the body's name "o" passes the write method's
    # request check.
    obj = make("other")
    method = METHODS[operation]
    contexts = {
        "A": {"http.GET": [{EXAMPLE: NAMED_O}]},
        "B": {f"http.{method}": [EXAMPLE]},
    }
    if operation != "get":
        contexts["A"][f"http.{method}"] = [{EXAMPLE: NAMED_O}]
    who = set_policy(requester, user, settings, contexts)
    body = {"put": UNREADABLE_BODY, "patch": {"name": "o"}}.get(operation)
    got = call(front_end, who, method, detail(obj), json=body, headers=ANY_IF_MATCH)
    assert got.status == 404, got
    assert "reasons" not in got.body
    assert ExampleAccessControlledModel.objects.get(pk=obj.pk).name == "other"

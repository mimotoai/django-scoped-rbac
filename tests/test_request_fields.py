"""Grant conditions read the requester: the ``REQUEST_FIELDS`` hook and the
policy ``access.policy_for`` binds to the request (issue #73)."""

import copy
import logging
import pickle

import pytest
from django.contrib.auth.models import AnonymousUser
from django.test import RequestFactory

from scoped_rbac import access
from scoped_rbac.policy import Decision, Permission, RootPolicy

from .helpers import EXAMPLE, grant, user_link
from .models import ExampleAccessControlledModel

P = Permission("http.GET", EXAMPLE)


def request_by(user):
    request = RequestFactory().get("/")
    request.user = user
    return request


def counting_hook():
    calls = []

    def hook(request, *, permission, context, resource):
        calls.append((permission, context, resource))
        return access.default_request_fields(
            request, permission=permission, context=context, resource=resource
        )

    return hook, calls


def use_hook(settings, hook):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}


@pytest.mark.django_db
def test_policy_for_returns_a_request_policy(user):
    request = request_by(user)
    bound = access.policy_for(request)
    assert isinstance(bound, access.RequestPolicy)
    assert isinstance(bound, RootPolicy)
    assert bound.request is request
    assert access.policy_for(request) is bound


@pytest.mark.django_db
def test_a_pickled_request_policy_is_its_root_policy(user):
    """A pickle holds the policy, not the request: read back, it is a
    `RootPolicy` of the same node, evaluated without request fields."""
    grant(
        user,
        {
            "http.GET": [
                {EXAMPLE: {"condition": "name == 'x'"}},
                {EXAMPLE: {"condition": "requester.iri == name"}},
            ]
        },
        "A",
    )
    bound = access.policy_for(request_by(user))
    pickled = pickle.loads(pickle.dumps(bound))
    assert type(pickled) is RootPolicy
    assert pickled.policy == bound.policy
    assert pickled.to_json() == bound.to_json()
    for resource in ({"name": "x"}, {"name": "y"}, None):
        assert pickled.evaluate(P, "A", resource) == RootPolicy.evaluate(
            bound, P, "A", resource
        )
    mine = {"name": user_link(user)}
    assert bound.should_allow(P, "A", mine) is True
    assert pickled.evaluate(P, "A", mine) is Decision.UNDETERMINED


@pytest.mark.django_db
def test_request_policy_from_json_is_a_root_policy(user):
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}, "A")
    wire = access.policy_for(request_by(user)).to_json()
    read = access.RequestPolicy.from_json(wire)
    assert type(read) is RootPolicy
    assert read.to_json() == wire


@pytest.mark.django_db
def test_default_fields_name_the_requester(user):
    def fields(request):
        return access.default_request_fields(
            request, permission=P, context="A", resource=None
        )

    assert fields(request_by(user)) == {
        "requester": {"iri": f"urn:scoped-rbac:user:{user.pk}"}
    }
    assert fields(request_by(AnonymousUser())) == {"requester": None}
    assert fields(RequestFactory().get("/")) == {"requester": None}


@pytest.mark.django_db
def test_a_condition_reads_the_requester(user):
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}, "A")
    effective = access.policy_for(request_by(user))
    assert effective.should_allow(P, "A", {"name": user_link(user)}) is True
    assert effective.should_allow(P, "A", {"name": "other"}) is False


@pytest.mark.django_db
def test_hook_fields_win_over_resource_fields(user):
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}, "A")
    effective = access.policy_for(request_by(user))
    body = {"name": "x", "requester": {"iri": "x"}}
    assert effective.should_allow(P, "A", body) is False

    instance = ExampleAccessControlledModel(name="x", rbac_context="A")
    instance.to_cel = lambda: {"requester": {"iri": "x"}, "name": "x"}
    assert effective.should_allow(P, "A", instance) is False


@pytest.mark.django_db
def test_a_requester_only_condition_is_decided_without_a_resource(
    user, django_user_model
):
    condition = f"requester.iri == '{user_link(user)}'"
    definition = {"http.GET": [{EXAMPLE: {"condition": condition}}]}
    grant(user, definition, "A")
    other = django_user_model.objects.create(username="other")
    grant(other, definition, "A")
    assert access.policy_for(request_by(user)).evaluate(P, "A", None) is (
        Decision.ALLOWED
    )
    assert access.policy_for(request_by(other)).evaluate(P, "A", None) is (
        Decision.DENIED
    )


@pytest.mark.django_db
def test_an_application_hook_extends_the_default(user, settings):
    def hook(request, *, permission, context, resource):
        default = access.default_request_fields(
            request, permission=permission, context=context, resource=resource
        )
        return {**default, "tenant": "t1"}

    use_hook(settings, hook)
    condition = "tenant == 't1' && requester != null"
    grant(user, {"http.GET": [{EXAMPLE: {"condition": condition}}]}, "A")
    assert access.policy_for(request_by(user)).should_allow(P, "A", {}) is True


@pytest.mark.django_db
def test_the_hook_is_not_called_for_an_outright_grant(user, settings):
    hook, calls = counting_hook()
    use_hook(settings, hook)
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    assert access.policy_for(request_by(user)).should_allow(P, "A", {}) is True
    assert len(calls) == 0


@pytest.mark.django_db
def test_the_hook_is_called_once_per_evaluation(user, settings):
    hook, calls = counting_hook()
    use_hook(settings, hook)
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "name == 'a'"}}]}, "A")
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester == null"}}]}, "A")
    effective = access.policy_for(request_by(user))
    resource = {"name": "c"}
    assert effective.should_allow(P, "A", resource) is False
    assert len(calls) == 1
    assert calls[0] == (P, "A", resource)
    assert effective.should_allow(P, "A", resource) is False
    assert len(calls) == 2


@pytest.mark.django_db
def test_operators_still_get_the_instance(user, settings):
    seen = []

    def record(resource, configuration):
        seen.append(resource)
        return True

    settings.SCOPED_RBAC = {
        **settings.SCOPED_RBAC,
        "OPERATORS": {**settings.SCOPED_RBAC["OPERATORS"], "record": record},
    }
    grant(user, {"http.GET": [{EXAMPLE: {"condition": {"operator": "record"}}}]}, "A")
    instance = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    assert access.policy_for(request_by(user)).should_allow(P, "A", instance) is True
    assert seen == [instance]
    assert seen[0] is instance


def _raising_hook(request, *, permission, context, resource):
    raise RuntimeError("no tenant")


def _non_mapping_hook(request, *, permission, context, resource):
    return ["not", "a", "mapping"]


@pytest.mark.django_db
@pytest.mark.parametrize("hook", [_raising_hook, _non_mapping_hook])
def test_a_failing_hook_leaves_conditions_undetermined(user, settings, caplog, hook):
    use_hook(settings, hook)
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}, "A")
    effective = access.policy_for(request_by(user))
    spoofed = {"requester": {"iri": user_link(user)}, "name": user_link(user)}
    with caplog.at_level(logging.ERROR, logger="scoped_rbac.access"):
        assert effective.evaluate(P, "A", spoofed) is Decision.UNDETERMINED
    errors = [
        record
        for record in caplog.records
        if record.name == "scoped_rbac.access" and record.levelno == logging.ERROR
    ]
    assert len(errors) == 1
    assert effective.should_allow(P, "A", spoofed) is False
    assert (
        access._decided(effective, P, "A", lambda: spoofed, allow_undetermined=True)
        is True
    )


@pytest.mark.django_db
def test_anonymous_requester_is_null(settings):
    settings.SCOPED_RBAC = {
        **settings.SCOPED_RBAC,
        "POLICY_FOR_UNAUTHENTICATED": {
            "A": {
                "http.GET": [{EXAMPLE: {"condition": "requester == null"}}],
                "http.PUT": [{EXAMPLE: {"condition": "requester.iri == 'x'"}}],
            }
        },
    }
    effective = access.policy_for(request_by(AnonymousUser()))
    assert effective.should_allow(P, "A", {}) is True
    assert effective.should_allow(Permission("http.PUT", EXAMPLE), "A", {}) is False


@pytest.mark.django_db
@pytest.mark.parametrize("duplicate", [copy.copy, copy.deepcopy])
def test_a_copy_of_a_bound_policy_is_bound_to_the_same_request(user, duplicate):
    grant(user, {"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}, "A")
    request = request_by(user)
    bound = access.policy_for(request)
    duplicated = duplicate(bound)
    assert isinstance(duplicated, access.RequestPolicy)
    assert duplicated is not bound
    assert duplicated.request is request
    resource = {"name": user_link(user)}
    assert duplicated.evaluate(P, "A", resource) is Decision.ALLOWED
    assert duplicated.evaluate(P, "A", {"name": "x"}) is Decision.DENIED
    assert duplicated.should_allow(P, "A", resource) is True


@pytest.mark.django_db
def test_a_deep_copy_keeps_one_copy_of_a_shared_bound_policy(user):
    bound = access.policy_for(request_by(user))
    first, second = copy.deepcopy([bound, bound])
    assert first is second
    assert first is not bound
    assert isinstance(first, access.RequestPolicy)

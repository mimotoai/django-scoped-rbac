"""A ``REQUEST_FIELDS`` setting that does not resolve to a hook (#78) is handled
as a hook that raises: logged at ERROR, its fields are none, so conditions
reading a field are undetermined and conditions reading none still decide, with
no 500, on both front ends."""

import logging

import pytest

from .helpers import EXAMPLE, grant, user_link
from .models import ExampleAccessControlledModel
from .semantic.exchanges import call

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]
PATH = "example/example-access-controlled-models/"
OWN_ONLY = {"condition": "requester.iri == name"}
ALWAYS = {"condition": "true"}
MISCONFIGURED = [
    pytest.param(None, id="none"),
    pytest.param(42, id="not-callable"),
    pytest.param("no.such.module.hook", id="no-such-module"),
]


def errors(caplog):
    return [
        r
        for r in caplog.records
        if r.name == "scoped_rbac.access" and r.levelno == logging.ERROR
    ]


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("hook", MISCONFIGURED)
def test_a_condition_reading_the_requester_is_refused(
    front_end, hook, user, settings, caplog
):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    obj = ExampleAccessControlledModel.objects.create(
        name=user_link(user), rbac_context="A"
    )
    grant(user, {"http.GET": {EXAMPLE: OWN_ONLY}}, "A")
    # A detail request is refused before the object is looked up unless a
    # grant allows it outright: this one, in a context with no objects.
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    with caplog.at_level(logging.ERROR, logger="scoped_rbac.access"):
        got = call(front_end, user, "GET", f"{PATH}{obj.pk}/")
    assert got.status == 404
    assert "reasons" not in got.body
    assert errors(caplog)
    assert repr(hook) in errors(caplog)[0].getMessage()


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("hook", MISCONFIGURED)
def test_a_condition_reading_no_field_still_allows(front_end, hook, user, settings):
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    grant(user, {"http.GET": {EXAMPLE: ALWAYS}}, "A")
    assert call(front_end, user, "GET", f"{PATH}{obj.pk}/").status == 200


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize("hook", MISCONFIGURED)
def test_a_condition_reading_only_a_member_is_undetermined_too(
    front_end, hook, user, settings
):
    # With the hook failing, the whole activation is none: a condition that
    # reads only a member of the resource is undetermined as well, while
    # `true` still decides.
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="A")
    grant(user, {"http.GET": {EXAMPLE: {"condition": "name == 'x'"}}}, "A")
    # A detail request needs a grant allowing it outright, here in a context
    # with no objects.
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    assert call(front_end, user, "GET", f"{PATH}{obj.pk}/").status == 200
    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}
    assert call(front_end, user, "GET", f"{PATH}{obj.pk}/").status == 404
    grant(user, {"http.GET": {EXAMPLE: ALWAYS}}, "A")
    assert call(front_end, user, "GET", f"{PATH}{obj.pk}/").status == 200

"""
An adopter's own ninja item and create operations
(``@scrudful(..., **item_check(iri))``) against the DRF front end, throttled:
DRF's order is authentication, the request-level check (which reads a PUT's or
POST's body), the throttles, then the lookup, preconditions and validation.
(The parity corpus covers ``crud_router``'s operations, tests/semantic/corpus.py.)
"""

import functools
import json
import sys
from dataclasses import dataclass

import pytest
from django.test import Client
from django.urls import include, path
from ninja import NinjaAPI
from ninja.throttling import BaseThrottle
from rest_framework.routers import DefaultRouter
from rest_framework.throttling import BaseThrottle as DRFBaseThrottle
from scrudful.ninja import ScrudfulRouter, scrudful, scrudful_create
from scrudful.rest_framework import hsr_urls

from scoped_rbac import access
from scoped_rbac.ninja import (
    authorize_write,
    default_contexts_from,
    install_error_handlers,
    item_check,
    rbac_load,
    request_content,
    request_json,
    save_checked,
    validate_body,
)

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel
from .rest import ExampleAccessControlledModelViewSet
from .test_ninja_blocks import ExampleIn, ExampleOut, _updater, href

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]


@dataclass
class Throttling:
    deny: bool = False


THROTTLING = Throttling()


class DRFThrottle(DRFBaseThrottle):
    def allow_request(self, request, view):
        return not THROTTLING.deny


class NinjaThrottle(BaseThrottle):
    def allow_request(self, request):
        return not THROTTLING.deny


class ThrottledViewSet(ExampleAccessControlledModelViewSet):
    throttle_classes = [DRFThrottle]


drf_router = DefaultRouter()
drf_router.register(r"examples", ThrottledViewSet, basename="throttled")

load_example = rbac_load(ExampleAccessControlledModel, EXAMPLE)
router = ScrudfulRouter()


@router.api_operation(
    ["GET", "HEAD"], "/checked/{pk}/", response=ExampleOut, throttle=NinjaThrottle()
)
@scrudful(load=load_example, **item_check(EXAMPLE))
def get_checked(request, pk: str, obj):
    return obj


# As docs/ninja.rst shows it: no typed payload parameter (ninja would validate
# it before load); the body is validated in the handler, after the lookup.
@router.put("/checked/{pk}/", response=ExampleOut, throttle=NinjaThrottle())
@scrudful(load=load_example, **item_check(EXAMPLE))
def put_checked(request, pk: str, obj):
    values = validate_body(request, ExampleIn, request_json(request))
    return save_checked(request, EXAMPLE, instance=obj, save=_updater(obj, values))


@router.delete("/checked/{pk}/", response={204: None}, throttle=NinjaThrottle())
@scrudful(load=load_example, **item_check(EXAMPLE))
def delete_checked(request, pk: str, obj):
    raise AssertionError("never reached here")


@router.post("/checked/", response={201: ExampleOut}, throttle=NinjaThrottle())
@scrudful_create(location_func=href, **item_check(EXAMPLE))
def create_checked(request, payload: ExampleIn):
    body = request_content(request)
    authorize_write(request, EXAMPLE, [payload.rbac_context], body)
    return save_checked(
        request,
        EXAMPLE,
        instance=None,
        model=ExampleAccessControlledModel,
        save=lambda: ExampleAccessControlledModel.objects.create(
            **payload.model_dump()
        ),
    )


@router.api_operation(
    ["GET", "HEAD"], "/unchecked/{pk}/", response=ExampleOut, throttle=NinjaThrottle()
)
@scrudful(load=load_example)
def get_unchecked(request, pk: str, obj):
    return obj


api = NinjaAPI(urls_namespace="test-ninja-item-throttles", docs_url=None)
api.add_router("/", router)
install_error_handlers(api)

urlpatterns = [
    path("drf/", include(drf_router.urls)),
    path("ninja/", api.urls),
    path("", include(hsr_urls())),
]


@pytest.fixture
def throttled(monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "THROTTLING", Throttling(deny=True))


def send(user, method, url, content=None, content_type="application/json"):
    client = Client()
    if user is not None:
        client.force_login(user)
    if content is None:
        return client.generic(method, url)
    return client.generic(method, url, content, content_type=content_type)


def answer(response):
    return (
        response.status_code,
        response["Content-Type"],
        json.loads(response.content) if response.content else None,
    )


def assert_same(user, method, item=None, content=None, **kwargs):
    suffix = "" if item is None else f"{item.pk}/"
    drf = answer(send(user, method, "/drf/examples/" + suffix, content, **kwargs))
    ninja = answer(send(user, method, "/ninja/checked/" + suffix, content, **kwargs))
    assert ninja == drf
    return drf


BODY = json.dumps({"rbac_context": "A", "name": "x"})
OPERATIONS = [("GET", True, None), ("HEAD", True, None), ("PUT", True, BODY)]
OPERATIONS += [("DELETE", True, None), ("POST", False, BODY)]


def example():
    return ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")


@pytest.mark.parametrize("method, on_item, body", OPERATIONS)
def test_the_request_level_check_comes_before_the_throttles(
    user, method, on_item, body, throttled
):
    item = example() if on_item else None

    anonymous = assert_same(None, method, item, body)
    no_grant = assert_same(user, method, item, body)

    # The test settings' anonymous policy may GET in "" (so GET and HEAD pass
    # the check and are throttled).
    assert anonymous[0] == (429 if method in ("GET", "HEAD") else 401)
    assert no_grant[0] == 403


@pytest.mark.parametrize("method, on_item, body", OPERATIONS)
def test_a_granted_request_is_throttled(user, method, on_item, body, throttled):
    grant(user, {f"http.{m}": [EXAMPLE] for m in ("GET", "PUT", "DELETE", "POST")}, "A")
    item = example() if on_item else None

    status, _, _ = assert_same(user, method, item, body)

    assert status == 429


@pytest.mark.parametrize("method, on_item", [("PUT", True), ("POST", False)])
@pytest.mark.parametrize(
    "content, content_type, status",
    [("{", "application/json", 400), ("name=x", "text/plain", 415)],
)
def test_a_body_drf_cannot_read_is_answered_before_the_throttles(
    user, method, on_item, content, content_type, status, throttled
):
    item = example() if on_item else None

    answered = assert_same(user, method, item, content, content_type=content_type)

    assert answered[0] == status


@pytest.mark.parametrize(
    "context, status", [("B", 403), ("C", 404)], ids=["visible", "hidden"]
)
@pytest.mark.parametrize(
    "body", [{"rbac_context": "A"}, {"rbac_context": "A", "name": 5}]
)
def test_the_body_is_validated_after_the_lookup(user, context, status, body):
    # May PUT in "A" and GET in "A" and "B": the object in "B" is visible but
    # not writable (403), the one in "C" hidden (404), whatever the body's
    # fields, as DRF validates the body after the lookup and object check.
    grant(user, {"http.PUT": [EXAMPLE], "http.GET": [EXAMPLE]}, "A")
    grant(user, {"http.GET": [EXAMPLE]}, "B")
    item = ExampleAccessControlledModel.objects.create(name="a", rbac_context=context)

    answered = assert_same(user, "PUT", item, json.dumps(body))

    assert answered[0] == status


def test_the_documented_put_saves_a_valid_body(user):
    grant(user, {"http.PUT": [EXAMPLE]}, "A")
    item = example()

    response = send(user, "PUT", f"/ninja/checked/{item.pk}/", BODY)

    assert response.status_code == 200, response.content
    item.refresh_from_db()
    assert item.name == "x"


def test_rbac_load_still_checks_without_item_check(user, throttled, monkeypatch):
    # Without the hook the throttles come first, but no request reaches the
    # handler unchecked: rbac_load makes the request-level check.
    item = example()
    assert send(user, "GET", f"/ninja/unchecked/{item.pk}/").status_code == 429
    monkeypatch.setattr(sys.modules[__name__], "THROTTLING", Throttling(deny=False))

    response = send(user, "GET", f"/ninja/unchecked/{item.pk}/")

    assert response.status_code == 403, response.content


def test_item_check_gives_one_hook():
    assert set(item_check(EXAMPLE)) == {"before"}


def test_item_check_checks_a_put_in_the_bodys_contexts(user, rf):
    grant(user, {"http.PUT": [EXAMPLE]}, "B")
    before = item_check(EXAMPLE)["before"]

    def put(body):
        request = rf.put("/", body, "application/json")
        request.user = user
        request._dont_enforce_csrf_checks = True
        return request

    before(put(json.dumps({"rbac_context": "B"})))  # allowed in B
    with pytest.raises(access.AccessDenied):
        before(put(json.dumps({"rbac_context": "A"})))
    # A PUT whose body writes no context (not a JSON object here): checked in
    # the default "" by default (its handler might write it)...
    with pytest.raises(access.AccessDenied):
        before(put("[]"))
    # ...but kept as the object's, in SOME_CONTEXT (allowed: PUT in B), for an
    # operation that saves with save_checked.
    keeping = rbac_load(ExampleAccessControlledModel, EXAMPLE, post_save_checked=True)
    item_check(EXAMPLE, load=keeping)["before"](put("[]"))
    # A POST writes "" by default: not allowed.
    request = rf.post("/", "[]", "application/json")
    request.user = user
    request._dont_enforce_csrf_checks = True
    with pytest.raises(access.AccessDenied):
        before(request)


@pytest.mark.parametrize(
    "contexts_from",
    [
        None,
        functools.partial(default_contexts_from),
        lambda b: default_contexts_from(b),
    ],
    ids=["default", "partial", "lambda"],
)
@pytest.mark.parametrize("keeps", [False, True])
def test_a_wrapped_default_contexts_from_is_the_default(user, rf, contexts_from, keeps):
    # A PUT writing no context: in "" (refused, PUT only in A) by default, kept
    # (SOME_CONTEXT) with post_save_checked; the same for a wrapped default.
    grant(user, {"http.PUT": [EXAMPLE]}, "A")
    kwargs = {} if contexts_from is None else {"contexts_from": contexts_from}
    load = rbac_load(
        ExampleAccessControlledModel, EXAMPLE, post_save_checked=keeps, **kwargs
    )
    before = item_check(EXAMPLE, load=load)["before"]
    request = rf.put("/", json.dumps({"name": "x"}), "application/json")
    request.user = user
    request._dont_enforce_csrf_checks = True

    if keeps:
        before(request)
    else:
        with pytest.raises(access.AccessDenied):
            before(request)


def test_item_check_takes_contexts_from_or_load_not_both():
    with pytest.raises(TypeError):
        item_check(EXAMPLE, contexts_from=default_contexts_from, load=load_example)


def test_a_contexts_from_raising_on_a_body_shape_refuses_it(user, rf):
    # The same refusal as DRF's: a contexts_from that raises on a list body
    # names no context that could be allowed.
    grant(user, {"http.POST": [EXAMPLE]}, "A", "")
    before = item_check(
        EXAMPLE, contexts_from=lambda body: [body.get("rbac_context", "")]
    )["before"]
    request = rf.post("/", "[1]", "application/json")
    request.user = user
    request._dont_enforce_csrf_checks = True

    with pytest.raises(access.AccessDenied):
        before(request)

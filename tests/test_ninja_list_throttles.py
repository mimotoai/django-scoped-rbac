"""
An adopter's own ninja list operations (``scrudful_list(**list_check(...))``,
sync and async) against the DRF front end, both throttled: DRF's order is
authentication, the request-level check, the throttles, then the per-object
filter (with its ``CONDITIONAL_LIST_MAX_ROWS`` limit) and the page parameters.
(The parity corpus covers ``crud_router``'s list, tests/semantic/corpus.py.)
"""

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
from scrudful.ninja import ScrudfulRouter, scrudful_list
from scrudful.rest_framework import hsr_urls

from scoped_rbac import access, conf
from scoped_rbac.ninja import checked_list, install_error_handlers, list_check

from .helpers import EXAMPLE, grant
from .models import ExampleAccessControlledModel
from .rest import ExampleAccessControlledModelViewSet
from .test_ninja_blocks import ExampleOut, examples, href

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]


@dataclass
class Throttling:
    deny: bool = False
    wait: float | None = None


THROTTLING = Throttling()


class DRFThrottle(DRFBaseThrottle):
    def allow_request(self, request, view):
        return not THROTTLING.deny

    def wait(self):
        return THROTTLING.wait


class NinjaThrottle(BaseThrottle):
    def allow_request(self, request):
        return not THROTTLING.deny

    def wait(self):
        return THROTTLING.wait


class ThrottledViewSet(ExampleAccessControlledModelViewSet):
    throttle_classes = [DRFThrottle]


drf_router = DefaultRouter()
drf_router.register(r"examples", ThrottledViewSet, basename="throttled")

router = ScrudfulRouter()


@router.api_operation(
    ["GET", "HEAD"], "/sync", response=list[ExampleOut], throttle=NinjaThrottle()
)
@scrudful_list(href_func=href, **list_check(EXAMPLE, lambda request: examples()))
def sync_list(request):
    return checked_list(request)


@router.api_operation(
    ["GET", "HEAD"], "/async", response=list[ExampleOut], throttle=NinjaThrottle()
)
@scrudful_list(href_func=href, **list_check(EXAMPLE, lambda request: examples()))
async def async_list(request):
    return checked_list(request)


api = NinjaAPI(urls_namespace="test-ninja-list-throttles", docs_url=None)
api.add_router("/", router)
install_error_handlers(api)

urlpatterns = [
    path("drf/", include(drf_router.urls)),
    path("ninja/", api.urls),
    path("", include(hsr_urls())),
]

NINJA_LISTS = ("/ninja/sync", "/ninja/async")


@pytest.fixture
def throttled(monkeypatch):
    def throttle(wait=None):
        monkeypatch.setattr(
            sys.modules[__name__], "THROTTLING", Throttling(deny=True, wait=wait)
        )

    return throttle


@pytest.fixture
def max_rows(monkeypatch):
    def limit(rows):
        sources = conf.scoped_rbac_settings().sources
        monkeypatch.setattr(
            conf,
            "RESOLVED_SETTINGS",
            conf.Settings([*sources, {"CONDITIONAL_LIST_MAX_ROWS": rows}]),
        )

    return limit


@pytest.fixture
def filter_calls(monkeypatch):
    calls = []
    filter_authorized = access.filter_authorized

    def counting(*args, **kwargs):
        calls.append(args)
        return filter_authorized(*args, **kwargs)

    monkeypatch.setattr(access, "filter_authorized", counting)
    return calls


def over_the_limit(user, max_rows):
    """A conditional list grant on 3 candidates, the limit 2."""
    grant(user, {"http.GET": {f"{EXAMPLE}/list": {"condition": "name != 'b'"}}}, "A")
    for name in "abc":
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")
    max_rows(2)


def get(user, url, method="GET"):
    client = Client()
    if user is not None:
        client.force_login(user)
    return client.generic(method, url)


def answer(response):
    """What both front ends must agree on, for an error."""
    return (
        response.status_code,
        response["Content-Type"],
        response.get("Retry-After"),
        json.loads(response.content) if response.content else None,
    )


def assert_same(user, query="", method="GET"):
    drf = answer(get(user, "/drf/examples/" + query, method))
    for url in NINJA_LISTS:
        assert answer(get(user, url + query, method)) == drf, url
    return drf


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("query", ["", "?page=x", "?page_size=0"])
def test_a_throttled_list_is_429_before_its_filter(
    user, method, query, throttled, max_rows, filter_calls
):
    over_the_limit(user, max_rows)
    throttled()

    status, _, retry_after, body = assert_same(user, query, method)

    assert (status, retry_after) == (429, None)
    if method == "GET":
        assert body["code"] == "throttled"
        assert body["detail"] == "Request was throttled."
    # No condition was evaluated for a throttled request.
    assert filter_calls == []


@pytest.mark.parametrize(
    "wait, retry_after, detail",
    [
        (0, None, "Request was throttled. Expected available in 0 seconds."),
        (0.2, "1", "Request was throttled. Expected available in 1 second."),
        (0.5, "1", "Request was throttled. Expected available in 1 second."),
        (2.5, "3", "Request was throttled. Expected available in 3 seconds."),
    ],
)
def test_a_throttles_wait_is_worded_as_drf_words_it(
    user, wait, retry_after, detail, throttled, max_rows
):
    over_the_limit(user, max_rows)
    throttled(wait)

    status, _, sent_retry_after, body = assert_same(user)

    assert (status, sent_retry_after, body["detail"]) == (429, retry_after, detail)


@pytest.mark.parametrize("query", ["", "?page=x"])
def test_the_request_level_check_comes_before_the_throttles(
    user, query, throttled, filter_calls
):
    throttled()

    anonymous = assert_same(None, query)
    no_grant = assert_same(user, query)

    assert (anonymous[0], anonymous[3]["code"]) == (401, "not_authenticated")
    assert (no_grant[0], no_grant[3]["code"]) == (403, "permission_denied")
    assert filter_calls == []


@pytest.mark.parametrize("query", ["", "?page=x"])
def test_unthrottled_the_limit_comes_before_the_page_parameters(user, query, max_rows):
    over_the_limit(user, max_rows)

    status, _, _, body = assert_same(user, query)

    assert (status, body["code"]) == (400, "conditional_list_too_large")


@pytest.mark.parametrize("url", NINJA_LISTS)
def test_unthrottled_lists_what_the_filter_authorized(user, url, filter_calls):
    grant(user, {"http.GET": {f"{EXAMPLE}/list": {"condition": "name != 'b'"}}}, "A")
    for name in "abc":
        ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")

    response = get(user, url)

    assert response.status_code == 200, response.content
    names = [entry["content"]["name"] for entry in response.json()["content"]]
    assert names == ["a", "c"]
    assert len(filter_calls) == 1


@pytest.mark.parametrize("throttle", [False, True])
def test_an_unrouted_method_is_answered_as_drf_on_sync_and_async(
    user, throttle, throttled
):
    # scrudful's 405 for a method no operation routes, on a sync and an async
    # path: DRF's throttles first (429), else DRF's 405 problem.
    if throttle:
        throttled()

    status, content_type, _, body = assert_same(user, method="DELETE")

    assert status == (429 if throttle else 405)
    assert content_type == "application/problem+json"
    assert body["code"] == ("throttled" if throttle else "method_not_allowed")

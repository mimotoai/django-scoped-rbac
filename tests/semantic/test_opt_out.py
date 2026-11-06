"""
``SCOPED_RBAC["UNIFORM_ERRORS"]``: a front end that opts out answers its
framework's native error bodies and media types, with the statuses unchanged
(validation: DRF 400, ninja 422), and keeps its Links, validators and OPTIONS.

The DRF front end reads the setting per request; the ninja front end when its
API is built, so each test builds a fresh ninja API under the setting.
"""

import json
import sys
import types
from itertools import count

import pytest
from django.test import override_settings
from django.urls import include, path
from ninja import NinjaAPI
from scrudful.ninja import ScrudfulRouter

import scoped_rbac.ninja.api
from scoped_rbac import conf
from scoped_rbac.ninja import install_error_handlers

from .. import urls as test_urls
from .. import worked_example
from ..helpers import EXAMPLE, PERMISSION_DENIED, grant
from ..models import ExampleAccessControlledModel
from .exchanges import HSR_LINK, call, hsr_get

pytestmark = pytest.mark.django_db

PROBLEM_JSON = "application/problem+json"
ITEMS = "example/example-access-controlled-models/"
_modules = count()


@pytest.fixture
def mounts(monkeypatch):
    """``mounts(setting)``: the setting applied, and the DRF and a fresh ninja
    mount served at ``/drf/`` and ``/ninja/``."""

    def apply(value):
        monkeypatch.setattr(
            conf, "RESOLVED_SETTINGS", conf.Settings([{"UNIFORM_ERRORS": value}])
        )
        namespace = f"ninja-opt-out-{next(_modules)}"
        api = NinjaAPI(
            urls_namespace=namespace, default_router=ScrudfulRouter(), docs_url=None
        )
        api.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())
        api.add_router(
            "example/example-access-controlled-models/",
            worked_example.ninja_router(),
        )
        install_error_handlers(api)
        module = types.ModuleType(namespace)
        # The test URLconf, with the DRF mount of it and a fresh ninja mount.
        module.urlpatterns = [
            *(p for p in test_urls.urlpatterns if str(p.pattern) != "ninja/"),
            path("ninja/", api.urls),
        ]
        monkeypatch.setitem(sys.modules, namespace, module)
        override = override_settings(ROOT_URLCONF=namespace)
        override.enable()
        apply.overrides.append(override)

    apply.overrides = []
    yield apply
    for override in reversed(apply.overrides):
        override.disable()


@pytest.fixture
def editor(user):
    grant(
        user,
        {
            m: [EXAMPLE, f"{EXAMPLE}/list"]
            for m in ("http.GET", "http.POST", "http.PUT", "http.PATCH", "http.DELETE")
        },
        "A",
    )
    return user


def make(name="x", context="A"):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context=context)


def is_problem(exchange):
    return exchange.headers["Content-Type"].startswith(PROBLEM_JSON)


def native_exchanges(front_end, user):
    """The error exchanges of `front_end`: missing, anonymous, no precondition,
    invalid body."""
    obj = make()
    return {
        "missing": call(front_end, user, "GET", f"{ITEMS}9999/"),
        "anonymous": call(front_end, None, "GET", f"{ITEMS}{obj.pk}/"),
        "no_precondition": call(
            front_end,
            user,
            "PUT",
            f"{ITEMS}{obj.pk}/",
            json={"name": "y", "rbac_context": "A"},
        ),
        "invalid": call(front_end, user, "POST", ITEMS, json={"rbac_context": "A"}),
    }


def test_uniform_errors_off_drf_native_bodies(mounts, editor):
    mounts({"drf": False})
    got = native_exchanges("drf", editor)

    assert got["missing"].status == 404
    assert got["missing"].body == {"detail": "Not found."}
    assert got["anonymous"].status == 401
    assert set(got["anonymous"].body) == {"detail"}
    assert got["no_precondition"].status == 428
    assert "detail" in got["no_precondition"].body
    assert "type" not in got["no_precondition"].body
    assert got["invalid"].status == 400
    assert got["invalid"].body == {"name": ["This field is required."]}
    for exchange in got.values():
        assert not is_problem(exchange)
        # No problem details' Links: the HSR link alone (scrudful 0.10).
        assert exchange.headers["Link"] == HSR_LINK


def test_uniform_errors_off_ninja_native_bodies(mounts, editor):
    mounts({"ninja": False})
    got = native_exchanges("ninja", editor)

    assert got["missing"].status == 404
    assert set(got["missing"].body) == {"detail"}
    assert got["anonymous"].status == 401
    assert set(got["anonymous"].body) == {"detail"}
    assert got["no_precondition"].status == 428
    assert "detail" in got["no_precondition"].body
    assert "type" not in got["no_precondition"].body
    assert got["invalid"].status == 422
    assert isinstance(got["invalid"].body["detail"], list)
    for exchange in got.values():
        assert not is_problem(exchange)
        # No problem details' Links: the HSR link alone (scrudful 0.10).
        assert exchange.headers["Link"] == HSR_LINK


@pytest.mark.parametrize("off, on", [("drf", "ninja"), ("ninja", "drf")])
def test_uniform_errors_opt_out_per_front_end(mounts, editor, off, on):
    mounts({off: False})
    native = native_exchanges(off, editor)
    uniform = native_exchanges(on, editor)

    for name, exchange in uniform.items():
        assert is_problem(exchange), name
        assert exchange.body["status"] == exchange.status
        assert exchange.body["code"]
        assert exchange.headers["Link"]
    for name, exchange in native.items():
        assert not is_problem(exchange), name
        # Statuses are the decided ones, but for validation (native).
        if name != "invalid":
            assert exchange.status == uniform[name].status


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
def test_opt_out_keeps_links_and_validators(mounts, editor, front_end):
    obj = make()
    path_ = f"{ITEMS}{obj.pk}/"
    mounts(True)
    expected = {
        method: call(front_end, editor, method, path_) for method in ("GET", "OPTIONS")
    }
    described = hsr_get(front_end, path_)
    mounts({front_end: False})
    for method, before in expected.items():
        after = call(front_end, editor, method, path_)
        assert after.status == before.status == (200 if method == "GET" else 204)
        assert after.headers == before.headers
        assert after.body == before.body
    # The HSR describes the same operations, validators and success responses;
    # only the error responses stop claiming problem details.
    after, before = hsr_get(front_end, path_).body, described.body
    assert after.keys() == before.keys()
    assert "problem+json" in json.dumps(before)
    assert "problem+json" not in json.dumps(after)
    for name, operation in before.items():
        assert after[name].get("requestBody") == operation.get("requestBody")
        for status, response in operation["responses"].items():
            if status.startswith("2"):
                assert after[name]["responses"][status] == response
    got = call(front_end, editor, "GET", path_)
    assert "ETag" in got.headers
    assert "describedby" in got.headers["Link"]

    # The validators still decide: a stale If-Match is a 412, natively worded.
    stale = call(
        front_end,
        editor,
        "PUT",
        path_,
        json={"name": "y", "rbac_context": "A"},
        headers={"If-Match": '"stale"'},
    )
    assert stale.status == 412
    assert "detail" in stale.body
    assert "type" not in stale.body


def test_compare_errors_skips_the_error_body(mounts, editor):
    mounts({"ninja": False})
    skipped = call("ninja", editor, "GET", f"{ITEMS}9999/", compare_errors=False)
    kept = call("drf", editor, "GET", f"{ITEMS}9999/")

    assert skipped.status == kept.status == 404
    assert skipped.body is None
    assert kept.body is not None
    ok = call("ninja", editor, "GET", ITEMS, compare_errors=False)
    assert ok.status == 200 and ok.body is not None


def test_success_exchanges_agree_with_an_opted_out_front_end(mounts, editor):
    obj = make()
    mounts({"ninja": False})
    for path_ in (ITEMS, f"{ITEMS}{obj.pk}/"):
        drf = call("drf", editor, "GET", path_)
        ninja = call("ninja", editor, "GET", path_, compare_errors=False)
        assert drf == ninja


def test_permission_denied_is_403_natively(mounts, user):
    mounts(False)
    obj = make()
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    for front_end in ("drf", "ninja"):
        denied = call(front_end, user, "DELETE", f"{ITEMS}{obj.pk}/")
        assert denied.status == 403
        assert not is_problem(denied)
        assert PERMISSION_DENIED in str(denied.body) or front_end == "ninja"


def test_uniform_errors_off_conditional_list_too_large(mounts, user, monkeypatch):
    # Both front ends' native body: {"detail": <scoped-rbac's message>}, 400.
    mounts(False)
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"UNIFORM_ERRORS": False, "CONDITIONAL_LIST_MAX_ROWS": 1}]),
    )
    grant(user, {"http.GET": {f"{EXAMPLE}/list": {"condition": "name != ''"}}}, "A")
    make("a")
    make("b")

    for front_end in ("drf", "ninja"):
        exchange = call(front_end, user, "GET", ITEMS)

        assert exchange.status == 400, (front_end, exchange)
        assert not is_problem(exchange)
        assert exchange.body == {
            "detail": (
                "This list needs checking object by object on more objects than the "
                "configured limit; narrow it or ask for an unconditional grant."
            )
        }


def test_uniform_errors_off_checks_a_list_before_its_page_parameters(mounts, user):
    # ninja's native 422 for a bad page comes after the request-level check,
    # as DRF's 400 does: the anonymous user gets 401 from both.
    mounts(False)

    for front_end in ("drf", "ninja"):
        exchange = call(front_end, None, "GET", f"{ITEMS}?page=x")

        assert exchange.status == 401, (front_end, exchange)


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
def test_uniform_errors_off_a_405_is_native(mounts, user, front_end):
    # No problem details, and none of DRF's refusals put first by scoped-rbac
    # on ninja: each front end's own 405, with its Allow.
    mounts({front_end: False})

    got = call(front_end, user, "TRACE", "scoped-rbac/roles/")

    assert got.status == 405, got
    assert not is_problem(got)
    assert "Allow" in got.headers


@pytest.mark.parametrize("front_end", ["drf", "ninja"])
@pytest.mark.parametrize(
    "headers, status", [({"If-Match": '"nope"'}, 412), ({"If-Match": "x y"}, 400)]
)
def test_uniform_errors_off_a_conditional_create_is_native(
    mounts, editor, front_end, headers, status
):
    # #62: a create's 412 and 400 are scrudful's native bodies, no problem.
    mounts({front_end: False})

    got = call(
        front_end,
        editor,
        "POST",
        ITEMS,
        json={"rbac_context": "A", "name": "x"},
        headers=headers,
    )

    assert got.status == status, got
    assert not is_problem(got)
    assert "detail" in got.body

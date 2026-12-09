"""
A refusal on an ``async def`` ninja operation says why, as on a sync one and
as DRF says it (#74): its ``reasons`` are worked out in the check, which
scrudful (or the handler, through ``sync_to_async``) runs in a thread, not in
the error handler, which ninja calls on the event loop. Working them out
evaluates the refused conditions again, and those may query: a model's
``to_cel()``, the ``REQUEST_FIELDS`` hook. Each building block an async
operation uses is covered: ``list_check``, ``authorized_list``, ``item_check``,
``rbac_load`` and ``authorize_write``.
"""

import base64
import json
import logging

import pytest
from asgiref.sync import sync_to_async
from django.contrib.auth import authenticate, get_user_model
from django.test import Client
from django.urls import include, path
from ninja import NinjaAPI, Status
from ninja.security import HttpBasicAuth
from rest_framework.authentication import BasicAuthentication
from scrudful.ninja import ScrudfulRouter, scrudful, scrudful_create, scrudful_list
from scrudful.rest_framework import hsr_urls

import scoped_rbac.urls
from scoped_rbac import access
from scoped_rbac.ninja import (
    authorize_write,
    authorized_list,
    checked_list,
    install_error_handlers,
    item_check,
    list_check,
    rbac_load,
    request_content,
    save_checked,
)
from scoped_rbac.policy import RootPolicy

from . import worked_example
from .helpers import EXAMPLE, grant, user_link
from .models import ExampleAccessControlledModel
from .test_ninja_blocks import ExampleIn, ExampleOut, ExamplePatch, _updater

pytestmark = [pytest.mark.urls(__name__), pytest.mark.django_db]

LIST = EXAMPLE + "/list"
MESSAGE = "Only the named user may change it."
#: Refuses anyone, the anonymous user included, on the requester alone: a
#: refusal before any object is looked up (a list's included).
REFUSING = {
    "condition": "requester != null && requester.iri == 'nobody'",
    "message": MESSAGE,
}
#: Refuses an object whose name is not the requester's IRI: an object check.
NAMED_ONLY = {"condition": "requester.iri == name", "message": MESSAGE}
BASIC_CHALLENGE = 'Basic realm="api"'
ANY_IF_MATCH = {"If-Match": "*"}


# DRF: the worked example, authenticated as the ninja API below is: HTTP
# Basic (whose challenge a 401 sends), an anonymous request let through.


class DrfViewSet(worked_example.WorkedExampleViewSet):
    authentication_classes = [BasicAuthentication]


drf_router = scoped_rbac.urls.OpenRouter()
drf_router.register(r"examples", DrfViewSet, basename="exampleaccesscontrolledmodel")


# ninja: async operations over the building blocks.


class Basic(HttpBasicAuth):
    def authenticate(self, request, username, password):
        return authenticate(request, username=username, password=password)


def examples():
    return ExampleAccessControlledModel.objects.order_by("pk")


def href(request, obj):
    return request.build_absolute_uri(f"/ninja/examples/{obj.pk}/")


load = rbac_load(ExampleAccessControlledModel, EXAMPLE)
router = ScrudfulRouter()


@router.api_operation(["GET", "HEAD"], "/", response=list[ExampleOut])
@scrudful_list(href_func=href, **list_check(EXAMPLE, lambda request: examples()))
async def list_examples(request):
    return checked_list(request)


def _create(request, payload):
    data = payload.model_dump()
    authorize_write(request, EXAMPLE, [payload.rbac_context], request_content(request))
    return save_checked(
        request,
        EXAMPLE,
        instance=None,
        model=ExampleAccessControlledModel,
        save=lambda: ExampleAccessControlledModel.objects.create(**data),
    )


@router.post("/", response={201: ExampleOut})
@scrudful_create(location_func=href, **item_check(EXAMPLE))
async def create_example(request, payload: ExampleIn):
    return Status(201, await sync_to_async(_create)(request, payload))


@router.api_operation(["GET", "HEAD"], "/{int:pk}/", response=ExampleOut)
@scrudful(load=load, **item_check(EXAMPLE, load=load))
async def get_example(request, pk: int, obj):
    return obj


@router.put("/{int:pk}/", response=ExampleOut)
@scrudful(load=load, **item_check(EXAMPLE, load=load))
async def put_example(request, pk: int, payload: ExampleIn, obj):
    save = _updater(obj, payload.model_dump())
    return await sync_to_async(save)()


@router.patch("/{int:pk}/", response=ExampleOut)
@scrudful(load=load, **item_check(EXAMPLE, load=load))
async def patch_example(request, pk: int, payload: ExamplePatch, obj):
    save = _updater(obj, payload.model_dump(exclude_unset=True))
    return await sync_to_async(save)()


@router.delete("/{int:pk}/", response={204: None})
@scrudful(load=load, **item_check(EXAMPLE, load=load))
async def delete_example(request, pk: int, obj):
    await sync_to_async(obj.delete)()
    return Status(204, None)


# The same, checked only in the handler, through sync_to_async: no hook.
unhooked = ScrudfulRouter()


@unhooked.api_operation(["GET", "HEAD"], "/", response=list[ExampleOut])
@scrudful_list(href_func=href)
async def list_unhooked(request):
    return await sync_to_async(
        lambda: list(authorized_list(request, examples(), EXAMPLE))
    )()


@unhooked.post("/", response={201: ExampleOut})
@scrudful_create(location_func=href)
async def create_unhooked(request, payload: ExampleIn):
    return Status(201, await sync_to_async(_create)(request, payload))


api = NinjaAPI(
    urls_namespace="refusal-reasons-async",
    default_router=ScrudfulRouter(),
    docs_url=None,
    # DRF's BasicAuthentication: an anonymous request reaches the anonymous
    # grants (tests/test_www_authenticate.py).
    auth=[Basic(), lambda request: True],
)
api.add_router("examples/", router)
api.add_router("unhooked/", unhooked)
install_error_handlers(api)

urlpatterns = [
    path("drf/", include(drf_router.urls)),
    path("ninja/", api.urls),
    path("", include(hsr_urls())),
]


# Requests


def make(name):
    return ExampleAccessControlledModel.objects.create(name=name, rbac_context="A")


PASSWORD = "secret"


def send(mount, user, method, url, body=None, headers=None):
    """`method` `url` on `mount` as `user` (HTTP Basic; ``None``: anonymous)."""
    client = Client()
    headers = dict(headers or {})
    if user is not None:
        token = base64.b64encode(f"{user.username}:{PASSWORD}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    kwargs = {"headers": headers}
    if body is not None:
        kwargs["data"] = json.dumps(body)
        kwargs["content_type"] = "application/json"
    return client.generic(method, f"/{mount}/{url}", **kwargs)


def answers(user, method, url, body=None, *, ninja_list="examples/"):
    """`method` `url` (``{list}``, or ``{list}{pk}/`` with its ``pk`` given)
    sent to DRF's mount and to the async ninja one, whose list is
    `ninja_list`: the two responses."""
    drf = send("drf", user, method, url.format(list="examples/"), body, ANY_IF_MATCH)
    ninja = send("ninja", user, method, url.format(list=ninja_list), body, ANY_IF_MATCH)
    return drf, ninja


def problem(response):
    return json.loads(response.content)


def querying_hook(request, *, permission, context, resource):
    """An application's hook reading the database (e.g. memberships)."""
    user = access.request_user(request)
    get_user_model().objects.filter(pk=getattr(user, "pk", None)).exists()
    return access.default_request_fields(
        request, permission=permission, context=context, resource=resource
    )


def querying_to_cel(self):
    """A model's ``to_cel()`` reading the database (e.g. a field read through
    a relation)."""
    ExampleAccessControlledModel.objects.filter(pk=self.pk).exists()
    return {"name": self.name}


@pytest.fixture(params=["to_cel", "hook", "both"])
def querying(request, settings, monkeypatch):
    """A model whose ``to_cel()`` queries, a ``REQUEST_FIELDS`` hook that
    queries, or both. Alone, each is the one query of a refusal's reasons
    (a hook that fails leaves ``to_cel()`` unread)."""
    if request.param in ("to_cel", "both"):
        monkeypatch.setattr(ExampleAccessControlledModel, "to_cel", querying_to_cel)
    if request.param in ("hook", "both"):
        settings.SCOPED_RBAC = {
            **settings.SCOPED_RBAC,
            "REQUEST_FIELDS": querying_hook,
        }


@pytest.fixture
def user(user):
    """The conftest's user, with a password for HTTP Basic."""
    user.set_password(PASSWORD)
    user.save()
    return user


@pytest.fixture
def other():
    return make("other")


def errors(caplog):
    return [
        record
        for record in caplog.records
        if record.name == "scoped_rbac.access" and record.levelno >= logging.ERROR
    ]


# The refusals: (method, url, body, grants in "A", grants in "B"). A grant in
# "B" (no objects there) lets a request through the request-level check to the
# object check; an object's refusal reads it (to_cel()).

REQUESTER = "{requester}"

REFUSALS = {
    "list": ("GET", "{list}", None, {"http.GET": [{LIST: REFUSING}]}, None),
    "create": (
        "POST",
        "{list}",
        {"rbac_context": "A", "name": "x"},
        {"http.POST": [{EXAMPLE: REFUSING}]},
        None,
    ),
    "get": ("GET", "{list}{pk}/", None, {"http.GET": [{EXAMPLE: REFUSING}]}, None),
    "put-body": (
        "PUT",
        "{list}{pk}/",
        {"rbac_context": "A", "name": "other"},
        {"http.GET": [EXAMPLE], "http.PUT": [{EXAMPLE: NAMED_ONLY}]},
        None,
    ),
    "put-object": (
        "PUT",
        "{list}{pk}/",
        {"rbac_context": "A", "name": REQUESTER},
        {"http.GET": [EXAMPLE], "http.PUT": [{EXAMPLE: NAMED_ONLY}]},
        None,
    ),
    "patch": (
        "PATCH",
        "{list}{pk}/",
        {"name": "y"},
        {"http.GET": [EXAMPLE], "http.PATCH": [{EXAMPLE: NAMED_ONLY}]},
        {"http.PATCH": [EXAMPLE]},
    ),
    "delete": (
        "DELETE",
        "{list}{pk}/",
        None,
        {"http.GET": [EXAMPLE], "http.DELETE": [{EXAMPLE: NAMED_ONLY}]},
        {"http.DELETE": [EXAMPLE]},
    ),
}

#: The refusals made in the handler, not a hook (ninja's ``unhooked/``).
UNHOOKED = ("list", "create")


def _body(body, user):
    if body is None or user is None:
        return body
    return {
        key: (user_link(user) if value == REQUESTER else value)
        for key, value in body.items()
    }


def _refused(refusal, user, other, unhooked=False):
    method, url, body, _, _ = REFUSALS[refusal]
    url = url.replace("{pk}", str(other.pk))
    ninja_list = "unhooked/" if unhooked else "examples/"
    return answers(user, method, url, _body(body, user), ninja_list=ninja_list)


def grant_refusal(user, refusal):
    _, _, _, in_a, in_b = REFUSALS[refusal]
    grant(user, in_a, "A")
    if in_b is not None:
        grant(user, in_b, "B")


@pytest.fixture
def anonymous_grants(settings):
    def granted(refusal):
        _, _, _, in_a, in_b = REFUSALS[refusal]
        policy = {"A": in_a}
        if in_b is not None:
            policy["B"] = in_b
        settings.SCOPED_RBAC = {
            **settings.SCOPED_RBAC,
            "POLICY_FOR_UNAUTHENTICATED": policy,
        }

    return granted


CASES = [(refusal, False) for refusal in REFUSALS] + [
    (refusal, True) for refusal in UNHOOKED
]
IDS = [f"{refusal}{'-unhooked' if unhooked else ''}" for refusal, unhooked in CASES]


@pytest.mark.parametrize(("refusal", "unhooked"), CASES, ids=IDS)
def test_403_carries_reasons(refusal, unhooked, user, other, querying, caplog):
    grant_refusal(user, refusal)
    caplog.set_level(logging.ERROR)
    drf, ninja = _refused(refusal, user, other, unhooked)
    assert ninja.status_code == 403, ninja.content
    assert problem(ninja)["reasons"] == [MESSAGE]
    assert problem(ninja)["code"] == "permission_denied"
    assert errors(caplog) == []
    assert drf.status_code == 403, drf.content
    assert problem(ninja) == problem(drf)


@pytest.mark.parametrize(("refusal", "unhooked"), CASES, ids=IDS)
def test_401_carries_reasons_and_the_challenge(
    refusal, unhooked, anonymous_grants, other, querying, caplog
):
    anonymous_grants(refusal)
    caplog.set_level(logging.ERROR)
    drf, ninja = _refused(refusal, None, other, unhooked)
    assert ninja.status_code == 401, ninja.content
    assert problem(ninja)["reasons"] == [MESSAGE]
    assert problem(ninja)["code"] == "not_authenticated"
    assert ninja["WWW-Authenticate"] == BASIC_CHALLENGE
    assert errors(caplog) == []
    assert drf.status_code == 401, drf.content
    assert problem(ninja) == problem(drf)


#: A non-reader of the object: (method, body, grants in "A", grants in "B").
HIDDEN = {
    "get": (
        "GET",
        None,
        {"http.GET": [{EXAMPLE: NAMED_ONLY}]},
        {"http.GET": [EXAMPLE]},
    ),
    "put": (
        "PUT",
        {"rbac_context": "A", "name": REQUESTER},
        {"http.PUT": [{EXAMPLE: NAMED_ONLY}]},
        None,
    ),
    "patch": (
        "PATCH",
        {"name": "y"},
        {"http.PATCH": [{EXAMPLE: NAMED_ONLY}]},
        {"http.PATCH": [EXAMPLE]},
    ),
    "delete": (
        "DELETE",
        None,
        {"http.DELETE": [{EXAMPLE: NAMED_ONLY}]},
        {"http.DELETE": [EXAMPLE]},
    ),
}


@pytest.mark.parametrize("hidden", HIDDEN)
def test_a_non_reader_gets_404_without_reasons(hidden, user, other, querying, caplog):
    method, body, in_a, in_b = HIDDEN[hidden]
    grant(user, in_a, "A")
    if in_b is not None:
        grant(user, in_b, "B")
    caplog.set_level(logging.ERROR)
    drf, ninja = answers(user, method, f"{{list}}{other.pk}/", _body(body, user))
    assert ninja.status_code == 404, ninja.content
    assert "reasons" not in problem(ninja)
    assert errors(caplog) == []
    assert drf.status_code == 404, drf.content
    assert problem(ninja) == problem(drf)
    assert ExampleAccessControlledModel.objects.get(pk=other.pk).name == "other"


# An OPTIONS checks each method for its Allow: a method refused is left out,
# its reasons never computed, on an async path too.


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


def test_options_probes_explain_none(user, other, querying, explains):
    grant(user, {"http.GET": [EXAMPLE], "http.DELETE": [{EXAMPLE: NAMED_ONLY}]}, "A")
    for response in answers(user, "OPTIONS", f"{{list}}{other.pk}/"):
        assert response.status_code == 204, response.content
        assert "DELETE" not in response["Allow"], response["Allow"]
    assert explains == []

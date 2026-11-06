"""
Parity: the DRF and the ninja front end answer every request of the corpus
(:mod:`tests.semantic.corpus`) alike, normalized only as the design allows: the
mount prefix replaced, ``Date``, ``Vary``, ``WWW-Authenticate`` and framework
cookies ignored. Both are mounted at once (tests/urls.py), over one database.

Each case runs on each front end on fresh data: the setup and the request run in
a savepoint that is then rolled back, with a clock and ETag sequence started
afresh, so both front ends see the same rows, primary keys, times and ETags.
"""

import dataclasses
import datetime
import itertools
import json
import uuid

import pytest
from django.db import transaction
from django.test import Client

from scoped_rbac import conf, models, problems
from scoped_rbac.models import Role
from scoped_rbac.policy import policy_from_json

from .. import helpers, worked_example
from ..helpers import RA, ROLE, grant, make_role
from ..models import ExampleUuidPkModel
from . import exchanges
from .corpus import CASES, CASES_BY_ID, HIDDEN_PAIRS
from .exchanges import MOUNT, MOUNTS, call, hsr_target, split_links

FRONT_ENDS = ("drf", "ninja")

SETUP_TIME = datetime.datetime(2026, 10, 1, 12, 0, 0, tzinfo=datetime.UTC)
REQUEST_TIME = SETUP_TIME + datetime.timedelta(minutes=1)

CSRF_SECRET = "a" * 32


class Clock:
    """``now()`` for the setup, then for the request; ``uuid4()`` a sequence."""

    def __init__(self):
        self.start()

    def start(self):
        self.time = SETUP_TIME
        self.ids = itertools.count(1)

    def now(self):
        return self.time

    def uuid4(self):
        return uuid.UUID(int=next(self.ids))


@pytest.fixture
def clock(monkeypatch):
    from django.utils import timezone

    clock = Clock()
    monkeypatch.setattr(timezone, "now", clock.now)
    monkeypatch.setattr(models, "now", clock.now)
    monkeypatch.setattr(models, "uuid4", clock.uuid4)
    monkeypatch.setattr(helpers, "now", clock.now)
    monkeypatch.setattr(ExampleUuidPkModel._meta.pk, "default", clock.uuid4)
    return clock


def _client(who):
    if who in ("csrf", "csrf-token"):
        client = Client(enforce_csrf_checks=True)
        if who == "csrf-token":
            client.cookies["csrftoken"] = CSRF_SECRET
        return client
    return Client()


def run(case, front_end, user, clock, monkeypatch):
    """The exchange of `case` on `front_end`, on fresh data (rolled back)."""
    with transaction.atomic():
        clock.start()
        with monkeypatch.context() as patch:
            if case.anonymous_policy is not None:
                policy = policy_from_json(case.anonymous_policy)
                patch.setattr(
                    conf,
                    "RESOLVED_SETTINGS",
                    conf.Settings([{"POLICY_FOR_UNAUTHENTICATED": policy}]),
                )
            if case.settings is not None:
                sources = conf.scoped_rbac_settings().sources
                patch.setattr(
                    conf, "RESOLVED_SETTINGS", conf.Settings([*sources, case.settings])
                )
            if case.throttled:
                patch.setattr(
                    worked_example,
                    "THROTTLING",
                    worked_example.Throttling(deny=True, wait=case.throttle_wait),
                )
            names = case.setup(user)
            names["mount"] = MOUNTS[front_end]
            (names["other_mount"],) = (
                mount for name, mount in MOUNTS.items() if name != front_end
            )
            clock.time = REQUEST_TIME
            headers = dict(case.headers(names)) if case.headers else {}
            if case.who == "csrf-token":
                headers["X-CSRFToken"] = CSRF_SECRET
            body = case.json(names) if callable(case.json) else case.json
            content = case.content(names) if callable(case.content) else case.content
            exchange = call(
                front_end,
                None if case.who == "anonymous" else user,
                case.method,
                case.path.format(**names),
                json=body,
                headers=headers,
                client=_client(case.who),
                content=content,
                content_type=case.content_type,
                every_header=True,
            )
        transaction.set_rollback(True)
    return exchange


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
@pytest.mark.django_db
def test_same_response_from_both(case, user, clock, monkeypatch):
    drf = run(case, "drf", user, clock, monkeypatch)
    ninja = run(case, "ninja", user, clock, monkeypatch)

    assert drf == ninja


#: One OPTIONS case per path the corpus describes (the anonymous one).
HSR_CASES = [
    c for c in CASES if c.method == "OPTIONS" and c.id.startswith("options-anonymous-")
]


def http_schema_resource(case, front_end, user, clock, monkeypatch):
    """The HSR `front_end` links `case`'s path to: its GET's status, Link and
    document (parsed, the mount replaced)."""
    # The HSR link's own target, which the exchanges otherwise mask.
    monkeypatch.setattr(exchanges, "masked_hsr", lambda value: value)
    exchange = run(case, front_end, user, clock, monkeypatch)
    monkeypatch.undo()
    target = hsr_target(exchange.headers.get("Link", ""))
    assert target, exchange
    response = Client().get(target.replace(MOUNT, MOUNTS[front_end]))
    links = ", ".join(sorted(split_links(response.headers.get("Link", ""))))
    document = json.loads(
        response.content.decode().replace(MOUNTS[front_end], MOUNT) or "null"
    )
    return response.status_code, links, document


@pytest.mark.parametrize("case", HSR_CASES, ids=[c.id for c in HSR_CASES])
@pytest.mark.django_db
def test_same_http_schema_resource(case, user, clock, monkeypatch):
    """The HSR links of both front ends target their own URLs (masked by the
    exchanges), and serve the same document."""
    drf = http_schema_resource(case, "drf", user, clock, monkeypatch)
    ninja = http_schema_resource(case, "ninja", user, clock, monkeypatch)

    assert drf[0] == 200
    assert drf == ninja


@pytest.mark.parametrize(
    "hidden, missing", HIDDEN_PAIRS, ids=[hidden for hidden, _ in HIDDEN_PAIRS]
)
@pytest.mark.django_db
def test_hidden_same_as_missing_in_both(hidden, missing, user, clock, monkeypatch):
    exchanges = {
        (front_end, name): run(CASES_BY_ID[name], front_end, user, clock, monkeypatch)
        for front_end in FRONT_ENDS
        for name in (hidden, missing)
    }

    drf_hidden = exchanges["drf", hidden]
    assert drf_hidden.status == 404, drf_hidden
    for key, exchange in exchanges.items():
        assert exchange == drf_hidden, key


def test_the_corpus_covers_every_contract_row():
    ids = set(CASES_BY_ID)
    for required in (
        "role-get",
        "role-get-304-etag",
        "role-put-412",
        "role-put-428",
        "role-put-400-malformed-if-match",
        "role-create",
        "role-put-ok",
        "role-patch-ok",
        "role-delete-ok",
        "role-list-page-1",
        "conditional-list-page-2",
        "role-list-head",
        "options-anonymous-scoped-rbac/roles/{role}/",
        "options-anonymous-scoped-rbac/roles/",
        "role-patch-into-write-only-context",
        "role-put-into-forbidden-context",
        "role-create-reserved-context",
        "role-post-body-definition-list",
        "role-get-anonymous",
        "405-patch-scoped-rbac/roles/",
        "policy-get",
    ):
        assert required in ids, required
    for method in ("get", "head", "put", "patch", "delete"):
        assert f"role-{method}-hidden" in ids
    for method in ("put", "patch", "delete"):
        assert f"role-{method}-visible-403" in ids


# Both mounted at once, over one database


def _etag(response):
    return response.headers["ETag"]


@pytest.mark.django_db
def test_both_mounted_share_state(user):
    grant(
        user,
        {m: [ROLE, f"{ROLE}/list"] for m in ("http.GET", "http.POST", "http.PATCH")},
        "A",
    )
    drf, ninja = Client(), Client()
    drf.force_login(user)
    ninja.force_login(user)

    created = drf.post(
        "/drf/scoped-rbac/roles/",
        data='{"rbac_context": "A", "definition": {"http.GET": ["x"]}}',
        content_type="application/json",
    )
    assert created.status_code == 201, created.content
    pk = Role.objects.get(definition={"http.GET": ["x"]}).pk
    path = f"/ninja/scoped-rbac/roles/{pk}/"

    not_modified = ninja.get(path, headers={"If-None-Match": _etag(created)})
    assert not_modified.status_code == 304, not_modified.content
    assert _etag(not_modified) == _etag(created)

    patched = ninja.patch(
        path,
        data='{"definition": {"http.GET": ["y"]}}',
        content_type="application/json",
        headers={"If-Match": _etag(created)},
    )
    assert patched.status_code == 200, patched.content
    assert patched.json()["definition"] == {"http.GET": ["y"]}
    assert _etag(patched) != _etag(created)

    seen_by_drf = drf.get(f"/drf/scoped-rbac/roles/{pk}/")
    assert _etag(seen_by_drf) == _etag(patched)
    assert seen_by_drf.json()["definition"] == {"http.GET": ["y"]}


@pytest.mark.django_db
def test_role_iri_accepted_across_mounts(user, django_user_model):
    grant(user, {"http.POST": [RA], "http.GET": [RA]}, "A")
    other = django_user_model.objects.create(username="other")
    role = make_role({"http.GET": ["thing"]}, "A")
    client = Client()
    client.force_login(user)

    response = client.post(
        "/ninja/scoped-rbac/role-assignments/",
        data=json.dumps(
            {
                "rbac_context": "A",
                "user": f"urn:scoped-rbac:user:{other.pk}",
                "role": f"http://testserver/drf/scoped-rbac/roles/{role.pk}/",
            }
        ),
        content_type="application/json",
    )

    assert response.status_code == 201, response.content
    # The body names the role by the serving (ninja) front end's IRI.
    assert (
        response.json()["role"]
        == f"http://testserver/ninja/scoped-rbac/roles/{role.pk}/"
    )
    assert other.roleassignment_set.get().role == role


LISTED_CONTEXT_STATUSES = {
    # The request-level check is in the column a body writes, rbac_context
    # ("" when absent; each value of a list required); rbac_contexts is not a
    # way past it. The object is then checked where it lands (any one of its
    # contexts, and after an update its new rbac_context).
    "listed-contexts-only-post": 403,  # lands in "", no grant there
    "listed-contexts-only-str-post": 403,
    "listed-contexts-only-empty-post": 403,
    "listed-contexts-only-put": 200,  # writes no rbac_context: keeps A
    "listed-context-a-contexts-b-post": 201,  # lands in A
    "listed-context-a-contexts-b-put": 200,
    "listed-contexts-one-forbidden-post": 201,  # lands in A
    "listed-context-list-one-forbidden-post": 403,
    "listed-context-list-empty-post": 403,
    "listed-context-list-allowed-post": 400,  # checked, then not a string
    "listed-contexts-allowed-post": 201,
    "listed-context-a-contexts-b-allowed-post": 201,
    "listed-context-a-contexts-b-allowed-put": 200,
    "listed-contexts-only-allowed-post": 201,
    "listed-contexts-only-allowed-put": 200,
    "listed-into-b-contexts-list-put": 403,
    "listed-into-b-contexts-str-put": 403,
    "listed-into-b-contexts-list-post": 403,
    "listed-into-b-contexts-str-post": 403,
    **{
        f"{name}-{method}-into-{label}": 400
        for name in ("role", "ra", "example")
        for method in ("put", "patch", "create")
        for label in ("some-context", "reserved-no-grant", "star")
    },
    **{
        f"deep-{depth}-{shape}-{charset}-{method}": 400
        for depth in (3000, 100000)
        for shape in ("list", "field")
        for charset in ("utf-8", "latin-1")
        for method in ("post", "put")
    },
    **{f"{name}-put-keeps-context": 200 for name in ("role", "ra", "example")},
    **{f"{name}-put-keeps-context-hidden": 404 for name in ("role", "ra", "example")},
    **{f"{name}-put-keeps-context-visible": 403 for name in ("role", "ra", "example")},
    # Reads of a model without an rbac_context column, per object.
    "multi-list-in-a": 200,
    "multi-list-none": 403,
    "multi-list-at-limit": 200,
    "multi-list-over-limit": 400,
    "multi-list-conditional-at-limit": 200,
    "multi-list-conditional-over-limit": 400,
    "multi-get-multi_ab-in-a": 200,
    "multi-get-multi_ab-in-b": 200,
    "multi-get-multi_cd-in-a": 404,
    "multi-get-multi_ab-none": 403,
    "multi-get-multi_ab-anywhere": 200,
    # A create conditional on the RoleAssignment's role or user IRI.
    "delegated-ra-create-role": 201,
    "delegated-ra-create-other-role": 403,
    "delegated-ra-create-user": 201,
    "delegated-ra-create-other-user": 403,
    # A resource type other than the model's: checked as the view's.
    "aliased-get": 200,
    "aliased-get-model-type-only": 403,
    "aliased-list": 200,
    "aliased-delete-readable-as-model": 404,
    "aliased-delete-deletable-as-model": 403,
    "aliased-patch": 200,
    "aliased-put": 200,
    "aliased-post": 201,
    **{
        f"suffix-{label}{who}": 404
        for label in ("list-json", "root", "root-json")
        for who in ("", "-anonymous")
    },
    **{
        f"{prefix}not-allowed-{m}": status
        for prefix, status in (("", 405), ("throttled-", 429))
        for m in ("patch", "put", "delete", "post")
    },
    # A custom contexts_for on a column model: lists as the detail decides.
    "folder-list-in-a": 200,
    "folder-get-in-a": 404,
    "folder-list-in-b": 200,
    "folder-get-in-b": 200,
}


@pytest.mark.parametrize("name, status", list(LISTED_CONTEXT_STATUSES.items()))
@pytest.mark.django_db
def test_listed_contexts_are_checked_where_the_object_lands(
    name, status, user, clock, monkeypatch
):
    for front_end in FRONT_ENDS:
        exchange = run(CASES_BY_ID[name], front_end, user, clock, monkeypatch)
        assert exchange.status == status, (front_end, exchange)


@pytest.mark.parametrize("name, name_length", [("patch", 7), ("put", 13), ("post", 7)])
@pytest.mark.django_db
def test_an_update_answers_with_the_annotations_of_the_saved_object(
    name, name_length, user, clock, monkeypatch
):
    for front_end in FRONT_ENDS:
        exchange = run(
            CASES_BY_ID[f"aliased-{name}"], front_end, user, clock, monkeypatch
        )
        assert json.loads(exchange.body)["name_length"] == name_length, front_end


@pytest.mark.parametrize("label, listed", [("in-a", 0), ("in-b", 1)])
@pytest.mark.django_db
def test_a_custom_contexts_for_lists_what_the_detail_shows(
    label, listed, user, clock, monkeypatch
):
    for front_end in FRONT_ENDS:
        exchange = run(
            CASES_BY_ID[f"folder-list-{label}"], front_end, user, clock, monkeypatch
        )
        assert json.loads(exchange.body)["count"] == listed, (front_end, exchange)


@pytest.mark.parametrize("suffix", [".json", ".api"])
@pytest.mark.parametrize("route", ["roles", "role-assignments"])
@pytest.mark.django_db
def test_no_format_suffix_on_scoped_rbac_items(user, route, suffix):
    # DRF answers 404 at once; ninja redirects to the slash-ended URL
    # (APPEND_SLASH), whose primary key is then not one: 404 too.
    grant(user, {"http.GET": [ROLE, RA]}, "A")
    role = make_role({}, "A")
    pk = (
        role.pk
        if route == "roles"
        else models.RoleAssignment.objects.create(
            user=user, role=role, rbac_context="A"
        ).pk
    )
    client = Client()
    client.force_login(user)
    for mount in MOUNTS.values():
        response = client.get(f"{mount}scoped-rbac/{route}/{pk}{suffix}", follow=True)
        assert response.status_code == 404, (mount, response.content[:200])


MULTI_CASES = [c for c in CASES if c.id.startswith("multi-")]


@pytest.mark.parametrize("case", MULTI_CASES, ids=[c.id for c in MULTI_CASES])
@pytest.mark.django_db
def test_list_and_non_object_bodies_never_500(case, user, clock, monkeypatch):
    statuses = {
        front_end: run(case, front_end, user, clock, monkeypatch).status
        for front_end in FRONT_ENDS
    }

    assert statuses["drf"] == statuses["ninja"] < 500, statuses


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.django_db
def test_a_model_without_a_context_column_is_listed_per_object(
    front_end, user, clock, monkeypatch
):
    # Any one of an object's contexts (context_1, context_2) grants it.
    exchange = run(CASES_BY_ID["multi-list-in-a"], front_end, user, clock, monkeypatch)

    assert exchange.status == 200, exchange
    rows = {
        (e["content"]["context_1"], e["content"]["context_2"])
        for e in json.loads(exchange.body)["content"]
    }
    assert rows == {("A", "B"), ("A", "")}


@pytest.mark.parametrize("uniform", [True, False])
@pytest.mark.parametrize("method, item", [("POST", False), ("PUT", True)])
@pytest.mark.django_db
def test_a_body_over_the_upload_limit_is_a_413_on_both(
    user, settings, monkeypatch, method, item, uniform
):
    # Over DATA_UPLOAD_MAX_MEMORY_SIZE, Django refuses to read the body
    # (RequestDataTooBig): the same 413 from both front ends, not Django's
    # HTML 400. With uniform errors off (DRF reads it per request; the ninja
    # mount was built with them on), DRF's body is {"detail": ...}.
    settings.DATA_UPLOAD_MAX_MEMORY_SIZE = 100
    if not uniform:
        monkeypatch.setattr(
            conf,
            "RESOLVED_SETTINGS",
            conf.Settings(
                [*conf.scoped_rbac_settings().sources, {"UNIFORM_ERRORS": False}]
            ),
        )
    grant(user, {f"http.{method}": [helpers.EXAMPLE]}, "A")
    from ..models import ExampleAccessControlledModel

    obj = ExampleAccessControlledModel.objects.create(name="a", rbac_context="A")
    path = "example/example-access-controlled-models/" + (f"{obj.pk}/" if item else "")
    client = Client(raise_request_exception=False)
    client.force_login(user)
    body = json.dumps({"name": "x" * 120, "rbac_context": "A"})

    answers = {
        mount: client.generic(
            method,
            f"{prefix}{path}",
            body,
            content_type="application/json",
            headers={"If-Match": "*"},
        )
        for mount, prefix in MOUNTS.items()
    }

    for mount, response in answers.items():
        assert response.status_code == 413, (mount, response.content[:200])
    drf, ninja = answers["drf"], answers["ninja"]
    if not uniform:
        assert json.loads(drf.content) == {"detail": problems.REQUEST_TOO_LARGE_DETAIL}
        return
    assert json.loads(drf.content) == json.loads(ninja.content)
    assert drf["Content-Type"] == ninja["Content-Type"] == "application/problem+json"
    assert json.loads(drf.content)["code"] == "request_too_large"
    # RFC 9110's reason phrase, whatever the interpreter's table says.
    assert json.loads(drf.content)["title"] == "Content Too Large"

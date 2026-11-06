"""
A create's preconditions (#62): a POST to a list evaluates If-Match,
If-None-Match and If-Unmodified-Since against the list as the requester would
GET it (scrudful 0.10, with scoped-rbac's list validators), on both front
ends, and a list sends its validators.
"""

from unittest import mock

import pytest
from django.contrib.auth import get_user_model

from scoped_rbac import access, conf
from scoped_rbac.models import CollectionLock, Role, RoleAssignment

from .helpers import EXAMPLE, RA, ROLE, assign, grant, make_role
from .models import ExampleAccessControlledModel
from .semantic.corpus import METHODS, everywhere
from .semantic.exchanges import MOUNTS, call

pytestmark = pytest.mark.django_db

FRONT_ENDS = ["drf", "ninja"]

PAST = "Sat, 01 Jan 2000 00:00:00 GMT"


class Resource:
    def __init__(self, name, iri, path, model, body):
        self.name, self.iri, self.path, self.model = name, iri, path, model
        self.body = body

    def __repr__(self):
        return self.name


def _ra_body(front_end, context):
    other = get_user_model().objects.get_or_create(username="other")[0]
    role = Role.objects.order_by("pk").first() or make_role({}, "A")
    mount = MOUNTS[front_end]
    return {
        "rbac_context": context,
        "user": f"urn:scoped-rbac:user:{other.pk}",
        "role": f"http://testserver{mount}scoped-rbac/roles/{role.pk}/",
    }


RESOURCES = [
    Resource(
        "role",
        ROLE,
        "scoped-rbac/roles/",
        Role,
        lambda front_end, context: {"rbac_context": context, "definition": {}},
    ),
    Resource("ra", RA, "scoped-rbac/role-assignments/", RoleAssignment, _ra_body),
    Resource(
        "example",
        EXAMPLE,
        "example/example-access-controlled-models/",
        ExampleAccessControlledModel,
        lambda front_end, context: {"rbac_context": context, "name": "x"},
    ),
]

TYPES = [ROLE, RA, EXAMPLE]


def existing(resource, context="A"):
    """A row of `resource` in `context`."""
    if resource.model is Role:
        return make_role({}, context)
    if resource.model is RoleAssignment:
        other = get_user_model().objects.get_or_create(username="other")[0]
        return assign(other, make_role({}, context), context)
    return ExampleAccessControlledModel.objects.create(name="e", rbac_context=context)


@pytest.fixture
def editor(user):
    """`user` may do everything to every type in "A" (the list included)."""
    grant(user, everywhere(*METHODS, types=TYPES), "A")
    return user


def post(front_end, user, resource, headers=None, context="A"):
    return call(
        front_end,
        user,
        "POST",
        resource.path,
        json=resource.body(front_end, context),
        headers=headers or {},
    )


def rows(resource, context="A"):
    return resource.model.objects.filter(rbac_context=context).count()


def list_etag(front_end, user, resource):
    exchange = call(front_end, user, "GET", resource.path)
    assert exchange.status == 200, exchange
    return exchange.headers["ETag"]


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_list_sends_its_validators_and_answers_if_none_match(
    front_end, resource, editor
):
    existing(resource)
    got = call(front_end, editor, "GET", resource.path)

    assert got.status == 200
    assert got.headers["ETag"].startswith('"')
    assert "Last-Modified" in got.headers
    again = call(
        front_end,
        editor,
        "GET",
        resource.path,
        headers={"If-None-Match": got.headers["ETag"]},
    )
    assert again.status == 304, again
    assert again.headers["ETag"] == got.headers["ETag"]


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
def test_both_front_ends_send_one_list_etag(resource, editor):
    existing(resource)

    assert list_etag("drf", editor, resource) == list_etag("ninja", editor, resource)


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_the_current_etag_creates_once(front_end, resource, editor):
    existing(resource)
    etag = list_etag(front_end, editor, resource)
    before = rows(resource)

    created = post(front_end, editor, resource, {"If-Match": etag})
    assert created.status == 201, created
    assert rows(resource) == before + 1

    stale = post(front_end, editor, resource, {"If-Match": etag})
    assert stale.status == 412, stale
    assert stale.body["code"] == "precondition_failed"
    assert stale.headers["Content-Type"] == "application/problem+json"
    assert rows(resource) == before + 1


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "headers, status",
    [
        ({"If-Match": '"nope"'}, 412),
        ({"If-Match": "*"}, 201),
        ({"If-None-Match": "*"}, 412),
        ({"If-Unmodified-Since": PAST}, 412),
        ({"If-Match": "bad etag"}, 400),
        ({"If-None-Match": "bad etag"}, 400),
        ({"If-Modified-Since": PAST}, 201),
        ({}, 201),
    ],
)
def test_the_preconditions_decide_the_create(
    front_end, resource, editor, headers, status
):
    existing(resource)
    before = rows(resource)

    got = post(front_end, editor, resource, headers)

    assert got.status == status, got
    assert rows(resource) == before + (1 if status == 201 else 0)
    if status == 400:
        assert got.body["code"] == "malformed_precondition"


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_authorization_comes_before_the_preconditions(front_end, resource, user):
    existing(resource)
    grant(user, everywhere("http.GET", types=TYPES), "A")

    denied = post(front_end, user, resource, {"If-Match": "bad etag"})
    anonymous = post(front_end, None, resource, {"If-Match": '"nope"'})

    assert denied.status == 403, denied
    assert anonymous.status == 401, anonymous


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_create_only_grantee_gets_the_empty_lists_validators(
    front_end, resource, user
):
    # May create in "A", may not list anywhere: the preconditions are
    # evaluated against an empty list, never a 403, revealing no row.
    existing(resource)
    grant(user, {"http.POST": [resource.iri], "http.GET": [ROLE, RA]}, "A")

    assert post(front_end, user, resource, {"If-Match": '"x"'}).status == 412
    assert post(front_end, user, resource, {"If-Match": "*"}).status == 201


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_row_the_requester_cant_see_leaves_their_etag(front_end, resource, editor):
    existing(resource)
    etag = list_etag(front_end, editor, resource)
    existing(resource, "B")

    assert list_etag(front_end, editor, resource) == etag
    assert post(front_end, editor, resource, {"If-Match": etag}).status == 201


@pytest.mark.parametrize("front_end", FRONT_ENDS)
@pytest.mark.parametrize(
    "headers, locked",
    [
        ({"If-Match": '"x"'}, True),
        ({"If-Unmodified-Since": PAST}, True),
        ({"If-Match": "*"}, False),
        ({"If-None-Match": "*"}, False),
        ({"If-Match": "bad etag"}, False),
        ({}, False),
    ],
)
def test_only_a_precondition_needing_the_validators_locks(
    front_end, editor, headers, locked
):
    resource = RESOURCES[0]
    existing(resource)
    # The list's rows are read (filtered) only for the validators.
    with mock.patch.object(
        access, "filter_authorized", wraps=access.filter_authorized
    ) as read:
        post(front_end, editor, resource, headers)

    held = CollectionLock.objects.filter(label="scoped_rbac.role").values_list(
        "holds", flat=True
    )
    assert list(held) == ([1] if locked else [])
    assert read.called is locked


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_list_is_filtered_once_per_get(front_end, user):
    # A conditional grant: the list is filtered object by object, once.
    grant(user, {"http.GET": {f"{ROLE}/list": {"condition": "true"}}}, "A")
    make_role({}, "A")
    with mock.patch.object(
        access, "filter_authorized", wraps=access.filter_authorized
    ) as filtered:
        got = call(front_end, user, "GET", "scoped-rbac/roles/")

    assert got.status == 200, got
    assert filtered.call_count == 1


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_the_conditional_list_limit_applies_to_a_create(front_end, user, monkeypatch):
    # The validators of a list checked object by object: the GET's limit, the
    # GET's 400; a precondition needing no validator reads no row.
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"CONDITIONAL_LIST_MAX_ROWS": 1}]),
    )
    grant(
        user,
        {
            "http.GET": {f"{ROLE}/list": {"condition": "true"}},
            "http.POST": [ROLE],
        },
        "A",
    )
    make_role({}, "A")
    make_role({}, "A")
    resource = RESOURCES[0]

    too_large = post(front_end, user, resource, {"If-Match": '"x"'})
    assert too_large.status == 400, too_large
    assert too_large.body["code"] == "conditional_list_too_large"
    assert post(front_end, user, resource, {"If-Match": "*"}).status == 201


_PAGE_GAP = pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="scrudful 0.10's ninja list evaluates its preconditions before "
    "slicing the page: a page past the last is a 304 with If-None-Match, not the "
    "404 (RFC 9110 13.2.1). Known difference, until scrudful slices first.",
)


@pytest.mark.parametrize(
    "front_end, query, status",
    [
        ("drf", "?page=x", 400),
        ("ninja", "?page=x", 400),
        ("drf", "?page=99", 404),
        pytest.param("ninja", "?page=99", 404, marks=_PAGE_GAP),
    ],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_list_page_that_is_an_error_ignores_the_preconditions(
    front_end, editor, query, status, method
):
    # RFC 9110 13.2.1: preconditions are ignored when the request without them
    # would not be a 2xx (or 412).
    make_role({}, "A")
    got = call(
        front_end,
        editor,
        method,
        "scoped-rbac/roles/" + query,
        headers={"If-None-Match": "*"},
    )

    assert got.status == status, got


@pytest.mark.parametrize("resource", RESOURCES, ids=repr)
@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_create_only_grantees_validators_are_an_empty_lists(
    front_end, resource, user
):
    # The rows they may not list don't count: the empty list's own ETag is
    # current for them (If-Match passes, If-None-Match fails), so no answer
    # tells whether rows exist.
    from django.utils.http import quote_etag

    from scoped_rbac import conditional
    from scoped_rbac.models import model_etag

    existing(resource)
    grant(user, {"http.POST": [resource.iri], "http.GET": [ROLE, RA]}, "A")
    if resource.model is ExampleAccessControlledModel:
        from .worked_example import example_etag as etag_func
    else:
        etag_func = model_etag
    empty = quote_etag(conditional.list_etag(resource.model.objects.none(), etag_func))

    assert post(front_end, user, resource, {"If-None-Match": empty}).status == 412
    assert post(front_end, user, resource, {"If-Match": empty}).status == 201


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_conditional_create_refused_after_its_save_writes_nothing(front_end, user):
    # The lock taken, the create saved, then refused by the post-save check
    # (the condition is false of the saved role): the whole transaction, the
    # lock's included, is rolled back.
    grant(
        user,
        {
            "http.GET": [ROLE, f"{ROLE}/list"],
            "http.POST": {ROLE: {"condition": "definition == {}"}},
        },
        "A",
    )
    make_role({}, "A")
    etag = list_etag(front_end, user, RESOURCES[0])
    before = Role.objects.count()

    got = call(
        front_end,
        user,
        "POST",
        "scoped-rbac/roles/",
        json={"rbac_context": "A", "definition": {}},
        headers={"If-Match": etag},
    )
    refused = call(
        front_end,
        user,
        "POST",
        "scoped-rbac/roles/",
        json={"rbac_context": "A", "definition": {"http.GET": ["x"]}},
        headers={"If-Match": list_etag(front_end, user, RESOURCES[0])},
    )

    assert got.status == 201, got
    assert refused.status == 403, refused
    assert Role.objects.count() == before + 1


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_a_list_answers_head_and_if_modified_since_with_304(front_end, editor):
    make_role({}, "A")
    got = call(front_end, editor, "GET", "scoped-rbac/roles/")

    head = call(
        front_end,
        editor,
        "HEAD",
        "scoped-rbac/roles/",
        headers={"If-None-Match": got.headers["ETag"]},
    )
    since = call(
        front_end,
        editor,
        "GET",
        "scoped-rbac/roles/",
        headers={"If-Modified-Since": got.headers["Last-Modified"]},
    )

    assert head.status == 304, head
    assert since.status == 304, since


@pytest.mark.parametrize("front_end", FRONT_ENDS)
def test_each_requester_has_their_own_list_etag(front_end, editor, django_user_model):
    make_role({}, "A")
    make_role({}, "B")
    other = django_user_model.objects.create(username="reader-b")
    grant(other, {"http.GET": [ROLE, f"{ROLE}/list"]}, "B")

    assert list_etag(front_end, editor, RESOURCES[0]) != list_etag(
        front_end, other, RESOURCES[0]
    )

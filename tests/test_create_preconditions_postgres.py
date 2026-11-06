"""
Two conditional creates carrying one list ETag serialize (#62): the first holds
the collection lock (``CollectionLock``) from its precondition check until its
create commits, so the second, blocked meanwhile, sees the new row and fails its
``If-Match`` (412). Only a database with row locks shows it: run with
``SCOPED_RBAC_TEST_PG_HOST`` (the CI job ``test-postgres``).
"""

import threading

import pytest
from django.db import connection, connections

from scoped_rbac.models import Role

from .helpers import ROLE, grant, make_role
from .semantic.exchanges import call

pytestmark = [pytest.mark.postgres, pytest.mark.django_db(transaction=True)]

PATH = "scoped-rbac/roles/"
FIRST = "first-create"


@pytest.fixture(autouse=True)
def _postgresql_only():
    if connection.vendor != "postgresql":
        pytest.skip("needs PostgreSQL (SCOPED_RBAC_TEST_PG_HOST)")


@pytest.fixture
def editor(user):
    grant(user, {m: [ROLE, f"{ROLE}/list"] for m in ("http.GET", "http.POST")}, "A")
    make_role({}, "A")
    return user


@pytest.fixture
def first_holds_the_lock(monkeypatch):
    """The first request (its thread named :data:`FIRST`) pauses as it saves
    the new role, until the test releases it: it has passed its precondition
    check and holds the lock, the window in which an unserialized second create
    would pass the same check. ``(held, release)`` events."""
    held, release = threading.Event(), threading.Event()
    save = Role.save

    def save_then_wait(self, *args, **kwargs):
        if threading.current_thread().name == FIRST:
            held.set()
            assert release.wait(10), "the test never released the first create"
        return save(self, *args, **kwargs)

    monkeypatch.setattr(Role, "save", save_then_wait)
    return held, release


def _create(front_end, user, etag, answers, name):
    try:
        answers[name] = call(
            front_end,
            user,
            "POST",
            PATH,
            json={"rbac_context": "A", "definition": {}},
            headers={"If-Match": etag},
        ).status
    finally:
        connections.close_all()


def race(first, second, user, held, release):
    """`first` and `second` (front ends) POST with the same list ETag, `first`
    pausing once it holds the lock. Their statuses, and whether `second` was
    still waiting while `first` held the lock."""
    etag = call(first, user, "GET", PATH).headers["ETag"]
    answers = {}
    one = threading.Thread(
        target=_create, args=(first, user, etag, answers, "first"), name=FIRST
    )
    two = threading.Thread(target=_create, args=(second, user, etag, answers, "second"))
    one.start()
    assert held.wait(10), "the first create never reached its save"
    two.start()
    two.join(0.5)
    blocked = two.is_alive()
    release.set()
    one.join(10)
    two.join(10)
    return answers, blocked


@pytest.mark.parametrize(
    "first, second", [("drf", "drf"), ("ninja", "ninja"), ("drf", "ninja")]
)
def test_two_conditional_creates_with_one_etag_give_one_201_and_one_412(
    first, second, editor, first_holds_the_lock
):
    before = Role.objects.filter(rbac_context="A").count()

    answers, blocked = race(first, second, editor, *first_holds_the_lock)

    assert blocked, "the second create did not wait for the first one's lock"
    assert answers == {"first": 201, "second": 412}
    assert Role.objects.filter(rbac_context="A").count() == before + 1

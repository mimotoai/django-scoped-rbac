"""
The list validators a create's preconditions are evaluated against (#62), as
both front ends compute them (:mod:`scoped_rbac.conditional`).
"""

import datetime

import pytest

from scoped_rbac import conditional
from scoped_rbac.models import Role, RoleAssignment, model_etag, model_modified_at

from .helpers import ROLE, grant, make_role

VALID_DATE = "Sat, 01 Jan 2000 00:00:00 GMT"


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({}, False),
        ({"If-Match": ""}, False),
        ({"If-Modified-Since": VALID_DATE}, False),
        ({"If-Match": "*"}, True),
        ({"If-None-Match": '"a"'}, True),
        ({"If-Unmodified-Since": VALID_DATE}, True),
        ({"if-match": '"a"'}, True),
    ],
)
def test_has_create_preconditions(headers, expected):
    assert conditional.has_create_preconditions(headers) is expected


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({}, False),
        ({"If-Match": "*"}, False),
        ({"If-Match": '"a"'}, True),
        ({"If-Match": 'W/"a"'}, True),
        ({"If-None-Match": "*"}, False),
        ({"If-None-Match": 'W/"a"'}, True),
        ({"If-Unmodified-Since": VALID_DATE}, True),
        ({"If-Unmodified-Since": "garbage"}, False),
        ({"If-Match": "*", "If-Unmodified-Since": VALID_DATE}, False),
        ({"If-Match": "bad etag"}, False),
        ({"If-None-Match": "bad etag", "If-Match": '"a"'}, False),
        ({"If-Modified-Since": VALID_DATE}, False),
        ({"if-match": '"a"'}, True),
    ],
)
def test_list_validators_needed(headers, expected):
    assert conditional.list_validators_needed(headers) is expected


def roles():
    return Role.objects.all()


@pytest.mark.django_db
def test_list_etag_changes_with_any_row():
    first = make_role({}, "A")
    before = conditional.list_etag(roles(), model_etag)
    assert conditional.list_etag(roles(), model_etag) == before

    second = make_role({}, "A")
    after_create = conditional.list_etag(roles(), model_etag)
    assert after_create != before

    second.rbac_context = "B"
    second.save()
    after_update = conditional.list_etag(roles(), model_etag)
    assert after_update != after_create

    first.delete()
    assert conditional.list_etag(roles(), model_etag) not in (
        before,
        after_create,
        after_update,
    )


@pytest.mark.django_db
def test_list_etag_ignores_the_order_and_counts_the_rows():
    make_role({}, "A")
    make_role({}, "B")

    etag = conditional.list_etag(roles().order_by("-pk"), model_etag)
    assert etag == conditional.list_etag(roles().order_by("pk"), model_etag)
    assert etag.startswith("2-")


@pytest.mark.django_db
def test_list_etag_of_an_empty_list_is_a_value():
    etag = conditional.list_etag(roles(), model_etag)
    assert etag.startswith("0-")


def test_list_etag_none_without_etag_func():
    assert conditional.list_etag(Role.objects.none(), None) is None


@pytest.mark.django_db
def test_list_etag_custom_etag_func_is_called_per_row():
    a, b = make_role({}, "A"), make_role({}, "B")
    seen = []

    def etag_func(obj):
        seen.append(obj.pk)
        return f"v{obj.pk}"

    etag = conditional.list_etag(roles(), etag_func)
    assert sorted(seen) == sorted([a.pk, b.pk])
    assert etag != conditional.list_etag(roles(), model_etag)


@pytest.mark.django_db
def test_list_etag_of_select_related_queryset(user):
    grant(user, {"http.GET": [ROLE]}, "A")
    rows = RoleAssignment.objects.select_related("user")

    assert conditional.list_etag(rows, model_etag).startswith("1-")


@pytest.mark.django_db
def test_list_last_modified_is_newest():
    old = make_role({}, "A")
    new = make_role({}, "B")
    Role.objects.filter(pk=old.pk).update(
        modified_at=new.modified_at - datetime.timedelta(days=1)
    )

    assert conditional.list_last_modified(roles(), model_modified_at) == (
        new.modified_at
    )
    assert conditional.list_last_modified(roles(), lambda obj: obj.modified_at) == (
        new.modified_at
    )


@pytest.mark.django_db
def test_list_last_modified_empty_is_none():
    assert conditional.list_last_modified(roles(), model_modified_at) is None
    assert conditional.list_last_modified(roles(), None) is None


@pytest.mark.django_db
def test_visible_rows_are_those_a_get_of_the_list_shows(user, rf):
    shown = make_role({}, "A")
    make_role({}, "B")
    grant(user, {"http.GET": [f"{ROLE}/list"]}, "A")
    request = rf.post("/")
    request.user = user

    rows = conditional.visible_rows(
        request, Role.objects.exclude(rbac_context=""), ROLE
    )

    assert list(rows) == [shown]


@pytest.mark.django_db
def test_visible_rows_without_a_list_grant_are_none(user, rf):
    make_role({}, "A")
    grant(user, {"http.POST": [ROLE]}, "A")
    request = rf.post("/")
    request.user = user

    assert list(conditional.visible_rows(request, Role.objects.all(), ROLE)) == []


# The collection lock (owner decision 3: a lock-row model).


# Outside the test transaction pytest-django wraps a test in.
@pytest.mark.django_db(transaction=True)
def test_lock_collection_needs_a_transaction():
    from django.db.transaction import TransactionManagementError

    with pytest.raises(TransactionManagementError):
        conditional.lock_collection(Role, "default")


@pytest.mark.django_db
def test_lock_collection_creates_one_row_per_model():
    from django.db import transaction

    from scoped_rbac.models import CollectionLock

    with transaction.atomic():
        conditional.lock_collection(Role, "default")
        conditional.lock_collection(Role, "default")
        conditional.lock_collection(RoleAssignment, "default")

    assert {lock.label: lock.holds for lock in CollectionLock.objects.all()} == {
        "scoped_rbac.role": 2,
        "scoped_rbac.roleassignment": 1,
    }


@pytest.mark.django_db
def test_lock_collection_issues_an_update_first():
    from django.db import connection, transaction
    from django.test.utils import CaptureQueriesContext

    with transaction.atomic():
        conditional.lock_collection(Role, "default")
        with CaptureQueriesContext(connection) as queries:
            conditional.lock_collection(Role, "default")

    assert len(queries.captured_queries) == 1
    assert queries.captured_queries[0]["sql"].startswith("UPDATE")


# Validators that are not columns (review of !11): read from each row.


@pytest.mark.django_db
def test_a_property_etag_and_modified_at_are_read_per_row(monkeypatch):
    from .models import ExampleAccessControlledModel as Model

    # No etag / modified_at column: properties, as an adopter's model may have.
    monkeypatch.setattr(Model, "etag", property(lambda obj: f"e{obj.name}"), False)
    stamp = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    monkeypatch.setattr(Model, "modified_at", property(lambda obj: stamp), False)
    Model.objects.create(name="a", rbac_context="A")
    Model.objects.create(name="b", rbac_context="A")

    etag = conditional.list_etag(Model.objects.all(), model_etag)
    assert etag.startswith("2-")
    assert conditional.list_last_modified(Model.objects.all(), model_modified_at) == (
        stamp
    )


@pytest.mark.django_db
def test_a_list_with_a_row_without_a_modification_time_has_none():
    a, b = make_role({}, "A"), make_role({}, "B")
    times = {a.pk: a.modified_at, b.pk: None}

    def last_modified(obj):
        return times[obj.pk]

    assert conditional.list_last_modified(roles(), last_modified) is None
    times[b.pk] = b.modified_at
    assert conditional.list_last_modified(roles(), last_modified) is not None


@pytest.mark.django_db
def test_lock_collection_refuses_mysql_at_repeatable_read(monkeypatch):
    from django.core.exceptions import ImproperlyConfigured
    from django.db import connection, transaction

    monkeypatch.setattr(connection, "vendor", "mysql")
    monkeypatch.setitem(
        connection.settings_dict, "OPTIONS", {"isolation_level": "repeatable read"}
    )
    with transaction.atomic():
        with pytest.raises(ImproperlyConfigured, match="READ COMMITTED"):
            conditional.lock_collection(Role, "default")

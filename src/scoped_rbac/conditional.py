"""
The list validators a create's preconditions are evaluated against (#62).

scrudful (0.9+) evaluates a POST's ``If-Match``, ``If-None-Match`` and
``If-Unmodified-Since`` against the collection it creates in (RFC 9110 §13.1),
with the list validators each front end gives it: DRF's ``Meta.list_etag_func``
/ ``list_last_modified_func``, ninja's ``scrudful_list`` / ``scrudful_create``
ones. This module is their one definition, so both front ends send a list the
same ``ETag`` and ``Last-Modified`` and answer a conditional create alike, and
the collection lock that makes the check and the create atomic with
respect to other conditional creates (:func:`lock_collection`).

The validators are the requester's: computed from the rows a GET of the list
shows them (:func:`visible_rows`), never from rows they can't see (hidden ==
missing). No web framework is imported here.
"""

import hashlib
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from django.core.exceptions import FieldDoesNotExist, ImproperlyConfigured
from django.db import connections, models
from django.db.models import F, Max, QuerySet
from django.db.transaction import TransactionManagementError
from scrudful.conditional import parse_etag_list, parse_http_date

from . import access
from .models import model_etag, model_modified_at
from .policy import Permission

__all__ = [
    "LIST_PRECONDITIONS",
    "has_create_preconditions",
    "list_validators_needed",
    "visible_rows",
    "list_etag",
    "list_last_modified",
    "lock_collection",
]

#: The request headers a create's preconditions are read from (scrudful
#: ignores ``If-Modified-Since`` on a POST).
LIST_PRECONDITIONS = ("If-Match", "If-None-Match", "If-Unmodified-Since")

_MALFORMED = object()


def _lowered(headers: Mapping[str, str]) -> dict[str, str]:
    return {name.lower(): value for name, value in headers.items()}


def has_create_preconditions(headers: Mapping[str, str]) -> bool:
    """Whether `headers` (any case) carry one of :data:`LIST_PRECONDITIONS`
    with a value: what makes scrudful call the list validators for a POST."""
    lowered = _lowered(headers)
    return any((lowered.get(name.lower()) or "").strip() for name in LIST_PRECONDITIONS)


def _tags(lowered: Mapping[str, str], name: str):
    value = lowered.get(name)
    if value is None or not value.strip():
        return []
    tags = parse_etag_list(value)
    return _MALFORMED if tags is None else tags


def list_validators_needed(headers: Mapping[str, str]) -> bool:
    """Whether a POST's preconditions in `headers` (any case) are decided by the
    list's validators: an ``If-Match`` or ``If-None-Match`` naming entity-tags,
    or a valid ``If-Unmodified-Since`` without ``If-Match``. ``*`` needs none
    (the collection always exists), nor does a malformed ``If-Match`` or
    ``If-None-Match`` (a 400 whatever the list), so no row is read and no lock
    taken for them."""
    lowered = _lowered(headers)
    if_match = _tags(lowered, "if-match")
    if_none_match = _tags(lowered, "if-none-match")
    if if_match is _MALFORMED or if_none_match is _MALFORMED:
        return False
    if if_match and if_match != ["*"]:
        return True
    if if_none_match and if_none_match != ["*"]:
        return True
    if not if_match:
        return parse_http_date(lowered.get("if-unmodified-since")) is not None
    return False


def visible_rows(
    request,
    queryset: QuerySet,
    iri: str,
    *,
    contexts_for: Callable[[models.Model], Any] | None = None,
) -> QuerySet:
    """The rows of `queryset` a GET of the list of `iri` shows the requester:
    those the ``http.GET`` grant of ``"<iri>/list"`` allows, filtered as the
    list is (:func:`access.filter_authorized`), without the request-level
    check. A requester who may not list anywhere gets none, never a 403."""
    permission = Permission(access.action_iri_for("GET"), f"{iri}/list")
    return access.filter_authorized(
        queryset,
        access.policy_for(request),
        permission,
        request=request,
        contexts_for=contexts_for,
    )


def _column(model: type[models.Model], name: str):
    """The concrete column field `name` of `model`, or ``None`` (a property, a
    reverse relation, nothing): a default validator reads the attribute, and
    only a column can be read in the query."""
    try:
        field = model._meta.get_field(name)
    except FieldDoesNotExist:
        return None
    return field if getattr(field, "concrete", False) and field.column else None


def list_etag(rows: QuerySet, etag_func: Callable[[Any], Any] | None) -> str | None:
    """The entity-tag of the list `rows` (every row, not a page), or ``None``
    without `etag_func`: ``"<count>-<sha256>"`` of each row's primary key and
    ``etag_func(row)``, in primary key order, so the same rows give the same
    tag whatever the list's order and front end. With :func:`model_etag` and an
    ``etag`` column, one two-column query; otherwise each row is read."""
    if etag_func is None:
        return None
    ordered = rows.order_by("pk")
    if etag_func is model_etag and _column(rows.model, "etag") is not None:
        pairs = ordered.values_list("pk", "etag").iterator()
    else:
        pairs = ((obj.pk, etag_func(obj)) for obj in ordered.iterator())
    digest = hashlib.sha256()
    count = 0
    for pk, etag in pairs:
        digest.update(f"{pk}:{etag}\n".encode())
        count += 1
    return f"{count}-{digest.hexdigest()}"


def list_last_modified(
    rows: QuerySet, last_modified_func: Callable[[Any], Any] | None
) -> datetime | None:
    """The newest ``last_modified_func(row)`` of `rows`, or ``None``: without
    the function, without rows, or when a row has no modification time (the
    list then has none: RFC 9110 §13.1.4 has ``If-Unmodified-Since`` ignored,
    where the newest of the others would let a newer row without one pass it).
    With :func:`model_modified_at` and a ``modified_at`` column, one aggregate
    query (two for a nullable column); otherwise each row is read. A deleted
    row doesn't make the list newer: compare entity-tags to see a deletion."""
    if last_modified_func is None:
        return None
    field = _column(rows.model, "modified_at")
    if last_modified_func is model_modified_at and field is not None:
        unordered = rows.order_by()
        if field.null and unordered.filter(modified_at__isnull=True).exists():
            return None
        return unordered.aggregate(newest=Max("modified_at"))["newest"]
    times = [last_modified_func(obj) for obj in rows.iterator()]
    if not times or any(time is None for time in times):
        return None
    return max(times)


def lock_collection(model: type[models.Model], using: str) -> None:
    """Lock the collection of `model` on database `using` until the enclosing
    transaction ends: an ``UPDATE`` of its :class:`~scoped_rbac.models.CollectionLock`
    row (created on first use), a row lock on PostgreSQL and MySQL, SQLite's
    write lock. Conditional creates of `model` then serialize under READ
    COMMITTED, Django's default: the second, blocked, reads the first's row
    once it commits. Call it inside ``transaction.atomic(using=using)``
    (``TransactionManagementError`` otherwise: the lock would end at once).

    Raises ``ImproperlyConfigured`` for MySQL at REPEATABLE READ, whose blocked
    create would read a snapshot from before the first one committed, so both
    would pass the same ``If-Match``. (PostgreSQL at REPEATABLE READ or
    SERIALIZABLE raises a serialization error for it, a 500; on SQLite a create
    blocked longer than the connection's ``timeout`` fails with "database is
    locked", a 500.) The table must exist on `using`: migrate ``scoped_rbac``
    on every database that stores an access-controlled model."""
    from .models import CollectionLock

    connection = connections[using]
    if not connection.in_atomic_block:
        raise TransactionManagementError(
            "lock_collection must run inside transaction.atomic(using="
            f"{using!r}), which holds the lock until the create commits"
        )
    level = (connection.settings_dict.get("OPTIONS") or {}).get("isolation_level")
    if connection.vendor == "mysql" and str(level).lower() == "repeatable read":
        raise ImproperlyConfigured(
            f"Database {using!r} is MySQL at REPEATABLE READ: conditional creates "
            "(scoped_rbac.conditional.lock_collection) need READ COMMITTED, "
            "Django's default, to see what the create they waited for wrote."
        )
    label = model._meta.label_lower
    locks = CollectionLock.objects.using(using).filter(label=label)
    if not locks.update(holds=F("holds") + 1):
        CollectionLock.objects.using(using).get_or_create(label=label)
        if not locks.update(holds=F("holds") + 1):
            raise RuntimeError(
                f"The collection lock of {label} on {using!r} was deleted while "
                "being taken: the create is refused rather than run unlocked."
            )

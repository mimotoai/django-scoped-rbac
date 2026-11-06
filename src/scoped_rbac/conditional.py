"""
The list validators a create's preconditions are evaluated against (#62).

scrudful (0.9+) evaluates a POST's ``If-Match``, ``If-None-Match`` and
``If-Unmodified-Since`` against the collection it creates in (RFC 9110 §13.1),
with the list validators each front end gives it: DRF's ``Meta.list_etag_func``
/ ``list_last_modified_func``, ninja's ``scrudful_list`` / ``scrudful_create``
ones. This module is their one definition, so both front ends send a list the
same ``ETag`` and ``Last-Modified`` and answer a conditional create alike, and
the collection lock that makes the check and the create atomic
(:func:`collection_locked`).

The validators are the requester's: computed from the rows a GET of the list
shows them (:func:`visible_rows`), never from rows they can't see (hidden ==
missing). No web framework is imported here.
"""

import contextlib
import hashlib
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime
from typing import Any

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
    "collection_locked",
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


def list_etag(rows: QuerySet, etag_func: Callable[[Any], Any] | None) -> str | None:
    """The entity-tag of the list `rows` (every row, not a page), or ``None``
    without `etag_func`: ``"<count>-<sha256>"`` of each row's primary key and
    ``etag_func(row)``, in primary key order, so the same rows give the same
    tag whatever the list's order and front end. With :func:`model_etag`, one
    two-column query."""
    if etag_func is None:
        return None
    ordered = rows.order_by("pk")
    if etag_func is model_etag:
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
    """The newest ``last_modified_func(row)`` of `rows`, or ``None`` without
    the function or without rows. With :func:`model_modified_at`, one
    aggregate query. (A deleted row doesn't make the list newer: compare
    entity-tags to see a deletion.)"""
    if last_modified_func is None:
        return None
    if last_modified_func is model_modified_at:
        return rows.order_by().aggregate(newest=Max("modified_at"))["newest"]
    times = [last_modified_func(obj) for obj in rows.iterator()]
    times = [time for time in times if time is not None]
    return max(times) if times else None


@contextlib.contextmanager
def collection_locked(model: type[models.Model], using: str) -> Iterator[None]:
    """Lock the collection of `model` on database `using` until the enclosing
    transaction ends: an ``UPDATE`` of its :class:`~scoped_rbac.models.CollectionLock`
    row (created on first use), which is a row lock on PostgreSQL and MySQL and
    takes SQLite's write lock, so conditional creates of `model` are serialized
    on every backend. Enter it inside ``transaction.atomic(using=using)``
    (``TransactionManagementError`` otherwise: the lock would end at once)."""
    from .models import CollectionLock

    if not connections[using].in_atomic_block:
        raise TransactionManagementError(
            "collection_locked must run inside transaction.atomic(using="
            f"{using!r}), which holds the lock until the create commits"
        )
    label = model._meta.label_lower
    locks = CollectionLock.objects.using(using).filter(label=label)
    if not locks.update(holds=F("holds") + 1):
        CollectionLock.objects.using(using).get_or_create(label=label)
        locks.update(holds=F("holds") + 1)
    yield

"""
The schemas and JSON-LD contexts that responses link to, shared by every front end.

Both the DRF and the ninja front end link each response to a JSON Schema and a
JSON-LD context, and both link to the same documents, which :mod:`semantic_urls`
serves once. A document is named by the IRI of the resource type it describes
(``"rbac.Role"``, ``"rbac.Policy"``, a list variant ``"rbac.Role.list"``).

Adopters register documents for their own resources with :func:`register_schema`
and :func:`register_context`. The list variant ``"<iri>.list"`` of a resource
that registers none is derived from the item's (:func:`schema_for`,
:func:`context_for`). This module needs neither Django REST framework nor
django-ninja.
"""

from __future__ import annotations

import copy
import functools
import json
from collections.abc import Callable, Mapping
from pathlib import Path

from django.urls import reverse
from scrudful.collection import collection_context, collection_schema

#: The base of the vocabulary IRIs of the shipped contexts: a placeholder that is
#: changed here, in one place.
VOCABULARY = "https://w3id.org/scoped-rbac/0.1#"

FRONT_ENDS = ("drf", "ninja")

_DATA = Path(__file__).parent / "semantic_data"

# Explicit schemas always win; generated ones are a front end's own fallback.
_explicit_schemas: dict[str, Mapping | Callable[[], Mapping]] = {}
_generated_schemas: dict[str, dict[str, Mapping | Callable[[], Mapping]]] = {}
_contexts: dict[str, Mapping | str | Callable[[], Mapping]] = {}

#: iri -> the front ends that serve that resource, filled by the front ends'
#: calls of :func:`link_options`, which must happen when the URLconf is imported
#: (building the router or API), for the system check ``scoped_rbac.E001`` to see
#: them.
served_by: dict[str, set[str]] = {}

#: The vocabulary type of each shipped resource.
_TYPES = {
    "rbac.Role": VOCABULARY + "Role",
    "rbac.RoleAssignment": VOCABULARY + "RoleAssignment",
    "rbac.Policy": VOCABULARY + "Policy",
}


def register_schema(
    iri: str,
    schema: Mapping | Callable[[], Mapping],
    *,
    front_end: str | None = None,
) -> None:
    """Register the JSON Schema of resource type `iri`: a mapping, or a callable
    returning one. With ``front_end=None`` it is explicit, and an explicit schema
    always wins over one a front end generates (``front_end="drf"`` or
    ``"ninja"``). `iri` must not contain ``/``: it is a path segment of the views.
    """
    _check_iri(iri)
    if front_end is not None and front_end not in FRONT_ENDS:
        raise ValueError(f"front_end must be one of {FRONT_ENDS}, not {front_end!r}")
    if front_end is None:
        _explicit_schemas[iri] = schema
    else:
        _generated_schemas.setdefault(iri, {})[front_end] = schema


def _check_iri(iri):
    if "/" in iri:
        raise ValueError(f"IRI {iri!r} must not contain '/'")


def register_context(iri: str, context: Mapping | str | Callable[[], Mapping]) -> None:
    """Register the JSON-LD context of `iri`: a mapping (the whole
    ``{"@context": ...}`` document) that is served, or a ``str``, the absolute URL
    of a context the adopter hosts, which is linked instead of served. `iri` must
    not contain ``/``. A callable returning the mapping is called per request."""
    _check_iri(iri)
    _contexts[iri] = context


def _resolve(value):
    """A registered document (or a callable's result) as a copy: a caller that
    changes it does not change what is served next."""
    return copy.deepcopy(value() if callable(value) else value)


LIST_SUFFIX = ".list"


def _list_item(iri: str) -> str | None:
    """The item IRI of a list IRI ``"<item>.list"`` (not itself a list), else
    ``None``."""
    if not iri.endswith(LIST_SUFFIX):
        return None
    item = iri.removesuffix(LIST_SUFFIX)
    if not item or item.endswith(LIST_SUFFIX):
        return None
    return item


def _registered_schema(iri: str) -> Mapping:
    if iri in _explicit_schemas:
        return _resolve(_explicit_schemas[iri])
    generated = _generated_schemas.get(iri)
    if generated:
        for front_end in sorted(generated):
            return _resolve(generated[front_end])
    raise KeyError(iri)


def _has_registered_schema(iri: str) -> bool:
    return iri in _explicit_schemas or bool(_generated_schemas.get(iri))


def schema_for(iri: str) -> Mapping:
    """The schema of `iri` (a copy, which the caller may change): the explicit
    one, else a generated one (the first front end's, in ``drf``, ``ninja``
    order). For a list ``"<item>.list"`` with
    neither, the list envelope's schema derived from the item's when `item` has
    a schema (``scrudful.collection.collection_schema``, each entry's content a
    ``$ref`` to ``"<item>.json"``, titled ``"<item> list"``: the shape of the
    shipped ``rbac.Role.list``). Raises ``KeyError`` if none."""
    if _has_registered_schema(iri):
        return _registered_schema(iri)
    item = _list_item(iri)
    if item is not None and _has_registered_schema(item):
        return collection_schema(f"{item}.json", title=f"{item} list")
    raise KeyError(iri)


def has_explicit_schema(iri: str) -> bool:
    """Whether `iri` has an explicit schema, or is a list whose schema is derived
    from an explicit item schema (which both front ends then serve alike)."""
    if iri in _explicit_schemas:
        return True
    item = _list_item(iri)
    return (
        item is not None
        and not _generated_schemas.get(iri)
        and item in _explicit_schemas
    )


def context_for(iri: str) -> Mapping | str:
    """The context of `iri`: a mapping (a copy), or the URL ``str`` it was
    registered as. For a list ``"<item>.list"`` without one, the list envelope's context
    derived from the item's when `item` has a context
    (``scrudful.collection.collection_context`` with :data:`VOCABULARY`, each
    entry's content read with ``"<item>.jsonld"``, or with the URL the item's
    context was registered as: the shape of the shipped ``rbac.Role.list``).
    Raises ``KeyError`` if none."""
    if iri in _contexts:
        return _resolve(_contexts[iri])
    item = _list_item(iri)
    if item is not None and item in _contexts:
        registered = _contexts[item]
        item_context = registered if isinstance(registered, str) else f"{item}.jsonld"
        return collection_context(item_context, vocabulary=VOCABULARY)
    raise KeyError(iri)


def type_for(iri: str) -> str | None:
    """The vocabulary type IRI of a shipped resource (a JSON-LD context cannot
    assert a ``@type``, so a response that wants one adds it), or ``None``."""
    return _TYPES.get(iri)


def schema_path(iri: str) -> str:
    """The path of the schema of `iri`, served by :mod:`semantic_urls` (no
    request needed)."""
    return reverse("scoped-rbac-schema", kwargs={"iri": iri})


def context_target(iri: str) -> str:
    """The context of `iri` as a link target, without a request: the URL it was
    registered as, else the path of the view serving it."""
    registered = _contexts.get(iri)
    if isinstance(registered, str):
        return registered
    return reverse("scoped-rbac-context", kwargs={"iri": iri})


def schema_link(request, iri: str) -> str:
    """The absolute URL of the schema of `iri`, served by :mod:`semantic_urls`."""
    return request.build_absolute_uri(schema_path(iri))


def context_link(request, iri: str) -> str:
    """The absolute URL of the context of `iri`: the URL it was registered as, or
    that of the view serving it."""
    return request.build_absolute_uri(context_target(iri))


def link_options(iri: str, *, front_end: str) -> dict:
    """The ``schema_link_or_func`` and ``context_link_or_func`` options for
    scrudful, linking to the documents of `iri`, for `front_end` (``"drf"`` or
    ``"ninja"``, required). Calling it records that the front end serves `iri` in
    :data:`served_by`, which the system check ``scoped_rbac.E001`` reads, so call
    it when the URLconf is imported (when building the router or API). Ninja
    calls the callables with ``(request, obj)``, DRF with
    ``(view, request, **kwargs)``; scrudful (0.10) also calls them without a
    request, to build the HTTP Schema Resource. They return the same target
    either way, a path (or a registered context URL), which scrudful resolves
    against ``SCRUDFUL["BASE_URL"]`` (on a response without one, against the
    request)."""
    if front_end not in FRONT_ENDS:
        raise ValueError(f"front_end must be one of {FRONT_ENDS}, not {front_end!r}")
    served_by.setdefault(iri, set()).add(front_end)

    if front_end == "ninja":

        def schema(request, obj=None):
            return schema_path(iri)

        def context(request, obj=None):
            return context_target(iri)

    else:

        def schema(view, request, **kwargs):
            return schema_path(iri)

        def context(view, request, **kwargs):
            return context_target(iri)

    return {"schema_link_or_func": schema, "context_link_or_func": context}


@functools.cache
def _parsed(path: Path, vocabulary: str | None):
    """The JSON of the data file `path`, read and parsed once (per `vocabulary`,
    which replaces ``{VOCAB}`` unless ``None``). Shared: never mutate it."""
    text = path.read_text()
    if vocabulary is not None:
        text = text.replace("{VOCAB}", vocabulary)
    return json.loads(text)


def _load(path: Path):
    """A shipped document: a copy, which the caller may change."""
    return copy.deepcopy(_parsed(path, None))


def cached_schema(compute: Callable[[], Mapping]) -> Callable[[], Mapping]:
    """`compute` (a callable returning a schema, e.g. a generated one) computed
    once, on the first call, and shared: :func:`schema_for` returns copies."""
    return functools.cache(compute)


def shipped_schema(iri: str) -> Mapping:
    """The JSON Schema scoped-rbac ships for `iri` (e.g. ``"rbac.Role"``), as read
    from its data file. Raises ``FileNotFoundError`` if there is none."""
    return _load(_DATA / f"{iri}.schema.json")


def _register_shipped():
    for iri in (
        "rbac.Role",
        "rbac.RoleAssignment",
        "rbac.Policy",
        "rbac.Role.list",
        "rbac.RoleAssignment.list",
    ):
        schema_path = _DATA / f"{iri}.schema.json"
        context_path = _DATA / f"{iri}.context.jsonld"
        # Parsed once; schema_for and context_for return copies.
        register_schema(iri, lambda p=schema_path: _parsed(p, None))
        register_context(iri, lambda p=context_path: _parsed(p, VOCABULARY))


_register_shipped()

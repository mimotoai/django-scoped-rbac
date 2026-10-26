"""
The schemas and JSON-LD contexts that responses link to, shared by every front end.

Both the DRF and the ninja front end link each response to a JSON Schema and a
JSON-LD context, and both link to the same documents, which :mod:`semantic_urls`
serves once. A document is named by the IRI of the resource type it describes
(``"rbac.Role"``, ``"rbac.Policy"``, a list variant ``"rbac.Role.list"``).

Adopters register documents for their own resources with :func:`register_schema`
and :func:`register_context`. This module needs neither Django REST framework nor
django-ninja.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path

from django.urls import reverse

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
    return value() if callable(value) else value


def schema_for(iri: str) -> Mapping:
    """The schema of `iri`: the explicit one, else a generated one (the first
    front end's, in ``drf``, ``ninja`` order). Raises ``KeyError`` if none."""
    if iri in _explicit_schemas:
        return _resolve(_explicit_schemas[iri])
    generated = _generated_schemas.get(iri)
    if generated:
        for front_end in sorted(generated):
            return _resolve(generated[front_end])
    raise KeyError(iri)


def has_explicit_schema(iri: str) -> bool:
    return iri in _explicit_schemas


def context_for(iri: str) -> Mapping | str:
    """The context of `iri`: a mapping, or the URL ``str`` it was registered as.
    Raises ``KeyError`` if none."""
    context = _contexts[iri]
    return context() if callable(context) else context


def type_for(iri: str) -> str | None:
    """The vocabulary type IRI of a shipped resource (a JSON-LD context cannot
    assert a ``@type``, so a response that wants one adds it), or ``None``."""
    return _TYPES.get(iri)


def schema_link(request, iri: str) -> str:
    """The absolute URL of the schema of `iri`, served by :mod:`semantic_urls`."""
    return request.build_absolute_uri(
        reverse("scoped-rbac-schema", kwargs={"iri": iri})
    )


def context_link(request, iri: str) -> str:
    """The absolute URL of the context of `iri`: the URL it was registered as, or
    that of the view serving it."""
    registered = _contexts.get(iri)
    if isinstance(registered, str):
        return registered
    return request.build_absolute_uri(
        reverse("scoped-rbac-context", kwargs={"iri": iri})
    )


def link_options(iri: str, *, front_end: str) -> dict:
    """The ``schema_link_or_func`` and ``context_link_or_func`` options for
    scrudful, linking to the documents of `iri`, for `front_end` (``"drf"`` or
    ``"ninja"``, required). Calling it records that the front end serves `iri` in
    :data:`served_by`, which the system check ``scoped_rbac.E001`` reads, so call
    it when the URLconf is imported (when building the router or API). Ninja
    calls the callables with ``(request, obj)``, DRF with
    ``(view, request, **kwargs)``."""
    if front_end not in FRONT_ENDS:
        raise ValueError(f"front_end must be one of {FRONT_ENDS}, not {front_end!r}")
    served_by.setdefault(iri, set()).add(front_end)

    if front_end == "ninja":

        def schema(request, obj=None):
            return schema_link(request, iri)

        def context(request, obj=None):
            return context_link(request, iri)

    else:

        def schema(view, request, **kwargs):
            return schema_link(request, iri)

        def context(view, request, **kwargs):
            return context_link(request, iri)

    return {"schema_link_or_func": schema, "context_link_or_func": context}


def _load(path: Path):
    return json.loads(path.read_text())


def _load_context(path: Path):
    """A shipped context, with ``{VOCAB}`` replaced by the current
    :data:`VOCABULARY`."""
    return json.loads(path.read_text().replace("{VOCAB}", VOCABULARY))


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
        register_schema(iri, lambda p=schema_path: _load(p))
        register_context(iri, lambda p=context_path: _load_context(p))


_register_shipped()

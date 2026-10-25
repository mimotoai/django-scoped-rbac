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

_DATA = Path(__file__).parent / "semantic"

# Explicit schemas always win; generated ones are a front end's own fallback.
_explicit_schemas: dict[str, Mapping | Callable[[], Mapping]] = {}
_generated_schemas: dict[str, dict[str, Mapping | Callable[[], Mapping]]] = {}
_contexts: dict[str, Mapping | str] = {}

#: iri -> the front ends that serve that resource, filled by the front ends.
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
    ``"ninja"``)."""
    if front_end is None:
        _explicit_schemas[iri] = schema
    else:
        _generated_schemas.setdefault(iri, {})[front_end] = schema


def register_context(iri: str, context: Mapping | str) -> None:
    """Register the JSON-LD context of `iri`: a mapping (the whole
    ``{"@context": ...}`` document) that is served, or a ``str``, the absolute URL
    of a context the adopter hosts, which is linked instead of served."""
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
    return _contexts[iri]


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


def _request_in(args):
    for arg in args:
        if hasattr(arg, "build_absolute_uri"):
            return arg
    raise TypeError("no request among the arguments of a link callable")


def link_options(iri: str, front_end: str | None = None) -> dict:
    """The ``schema_link_or_func`` and ``context_link_or_func`` options for
    scrudful, linking to the documents of `iri` and recording that `front_end`
    serves it. Ninja calls them with ``(request, obj)``, DRF with
    ``(view, request, **kwargs)``; without `front_end` they find the request."""
    if front_end is not None:
        served_by.setdefault(iri, set()).add(front_end)

    def schema(*args, **kwargs):
        return schema_link(_request_in(args), iri)

    def context(*args, **kwargs):
        return context_link(_request_in(args), iri)

    return {"schema_link_or_func": schema, "context_link_or_func": context}


def _load(path: Path):
    return json.loads(path.read_text())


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
        register_context(iri, _load(context_path))


_register_shipped()

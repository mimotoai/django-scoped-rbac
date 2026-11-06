"""
``crud_router``: the ninja counterpart of DRF's ``AccessControlledModelViewSet``, a
``ScrudfulRouter`` serving a model's list, create, retrieve, replace, update and
destroy with the building blocks, in the DRF front end's order of checks.
"""

import copy
import functools
import inspect
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import pydantic
from django.core.exceptions import PermissionDenied
from django.db import models, transaction
from django.db import router as db_router
from django.db.models import QuerySet
from django.http import HttpResponse
from ninja import Schema
from scrudful._adapter import reason_phrase
from scrudful.entity import Entity
from scrudful.ninja import ScrudfulRouter, scrudful, scrudful_create, scrudful_list

from .. import access, problems, semantic
from ..conditional import (
    has_create_preconditions,
    list_etag,
    list_last_modified,
    list_validators_needed,
    lock_collection,
    visible_rows,
)
from ..models import model_etag, model_modified_at
from .blocks import (
    _OPERATIONS_ATTR,
    DETAIL_MARK,
    authorize_write,
    checked_list,
    default_contexts_from,
    detail_iri,
    item_check,
    list_check,
    rbac_load,
    request_json,
    resolve_user,
    save_checked,
    validation_error,
)

__all__ = [
    "crud_router",
    "partial_schema",
    "validate_body",
    "serves_detail_of",
    "Problem",
]

_ITEM_PATH = "/{pk}/"
_LIST_PATH = "/"


class Problem(Schema):
    """An RFC 9457 problem details object, as :mod:`scoped_rbac.problems` makes
    them (for OpenAPI and the HTTP Schema Resource: errors are answered by the
    API's handlers)."""

    type: str
    title: str
    status: int
    detail: str
    code: str
    errors: dict[str, list[dict[str, str]]] | None = None


def partial_schema(schema: type[Schema]) -> type[Schema]:
    """`schema` with every field optional (a PATCH body): an omitted field is not
    written, and ``null`` is validated as in `schema`."""
    fields = {}
    for name, field in schema.model_fields.items():
        optional = copy.copy(field)
        optional.default = None
        optional.default_factory = None
        optional.json_schema_extra = _without_default(field.json_schema_extra)
        fields[name] = (field.annotation, optional)
    return pydantic.create_model(
        f"{schema.__name__}Patch",
        __base__=schema,
        __module__=schema.__module__,
        **fields,
    )


def _without_default(extra):
    """`extra` (a field's ``json_schema_extra``), also removing the ``None``
    default a PATCH field gets: ``null`` is not a value it takes."""

    def json_schema_extra(schema):
        if callable(extra):
            extra(schema)
        elif extra:
            schema.update(extra)
        schema.pop("default", None)

    return json_schema_extra


def validate_body(request, schema: type[Schema], content: Any) -> dict:
    """
    `content` (a parsed JSON body) validated by `schema`, as DRF's serializer
    validates ``request.data``: a body that is not an object is a ``""`` error
    (``null``: ``null``, else ``invalid``); the fields' errors are at their dotted
    paths. Returns the fields the body gives (``exclude_unset``), as DRF's
    ``validated_data``. Raises the ``ValidationError`` of
    :func:`scoped_rbac.ninja.validation_error`.
    """
    if not isinstance(content, dict):
        raise validation_error(body_code="null" if content is None else "invalid")
    try:
        payload = schema.model_validate(content, context={"request": request})
    except pydantic.ValidationError as exc:
        raise validation_error(exc) from None
    return payload.model_dump(exclude_unset=True)


def serves_detail_of(iri: str) -> Callable[[Any], bool]:
    """A predicate on a ``ResolverMatch``: whether its view is the detail route
    of a :func:`crud_router` for `iri` (for
    :func:`scoped_rbac.iris.register_role_detail_route`), as marked in an API
    set up with :func:`scoped_rbac.ninja.install_error_handlers`."""

    def is_detail(match) -> bool:
        return getattr(match.func, DETAIL_MARK, None) == iri

    return is_detail


def _problems(*statuses: int) -> dict:
    """The OpenAPI ``responses`` of the problem details `statuses`."""
    content = {
        problems.PROBLEM_JSON: {"schema": Problem.model_json_schema()},
    }
    return {
        str(status): {"description": reason_phrase(status), "content": content}
        for status in statuses
    }


def _openapi(schema: type[Schema] | None, *statuses: int) -> dict:
    """The OpenAPI ``requestBody`` of a body the handler validates itself (with
    `schema`) and the problem responses `statuses`."""
    extra = {"responses": _problems(*statuses)}
    if schema is not None:
        extra.update(_request_body(schema))
    return extra


def _request_body(schema: type[Schema]) -> dict:
    """The OpenAPI ``requestBody`` of a body the handler validates itself."""
    json_schema = schema.model_json_schema()
    if "$defs" in json_schema:
        # Its "#/$defs/..." references resolve within it, not the document.
        json_schema = {
            "$id": f"urn:scoped-rbac:schema:{schema.__name__}",
            **json_schema,
        }
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": json_schema}},
        }
    }


def _no_content() -> HttpResponse:
    """A 204 without a ``Content-Type`` (it has no content), as DRF sends it:
    ninja's would be ``application/json``."""
    response = HttpResponse(status=204)
    del response["Content-Type"]
    return response


def _updater(obj, values):
    """Save `values` on `obj`, as DRF's ``ModelSerializer.update`` does."""

    def save():
        for name, value in values.items():
            setattr(obj, name, value)
        obj.save()
        return obj

    return save


def _allowed_as_drf(list_before, create_before, load):
    """The ``allowed`` hook of a ``crud_router`` (scrudful 0.10's ``Allow`` of
    OPTIONS), deciding as the DRF front end does: each method by its own check,
    run on scrudful's copy of the request with that method, so a refusal
    (``PermissionDenied``, from :func:`_options_denials`) leaves the method
    out. On the item path that is `load`, ``rbac_load`` (the request-level
    check, the lookup and the object check, for that method): a missing or
    unreadable object is a ``Http404``, the OPTIONS's 404 whichever method
    passed its request-level check (hidden == missing does not depend on the
    method), as DRF loads it with the first method that does. Without the hook
    ninja loads it with GET's operation alone, so a requester who may only
    write got a 204 there. With the hook, scrudful's copy is authenticated by
    the operation's ``auth=`` but not refused by it: a method whose operation
    has ``auth=`` is refused here when it did not authenticate the requester,
    as its request would be (401). The path parameters and the operations are
    those of the URL pattern Django resolved (the operations as
    :func:`install_error_handlers` records them); a copy without them allows
    nothing (fail closed)."""

    def allowed(request, method, obj):
        match = getattr(request, "resolver_match", None)
        operations = getattr(getattr(match, "func", None), _OPERATIONS_ATTR, None)
        if match is None or operations is None:
            return False
        operation = next((op for op in operations if method in op.methods), None)
        if operation is None:
            return False
        if operation.auth_callbacks and getattr(request, "auth", None) is None:
            return False
        params = dict(match.kwargs)
        try:
            if "pk" in params:
                load(request, **params)
            elif method in ("GET", "HEAD"):
                list_before(request)
            elif method == "POST":
                create_before(request)
            else:
                return False
        except PermissionDenied:
            return False
        return True

    return allowed


#: A create's collection when its preconditions need no validator.
_NO_VALIDATORS = object()


def _unless_unneeded(func):
    """`func` (a list validator), ``None`` for :data:`_NO_VALIDATORS`."""

    def validator(collection):
        return None if collection is _NO_VALIDATORS else func(collection)

    return validator


def _conditional_create_atomic(model):
    """The operation decorator of a ``crud_router``: a POST carrying
    ``If-Match``, ``If-None-Match`` or ``If-Unmodified-Since`` runs in one
    transaction on `model`'s write database (#62), so that the collection lock
    its ``list_load`` takes is held until the create commits. Any other request
    (and an async operation) is left as it is."""

    def decorator(view_func):
        if inspect.iscoroutinefunction(view_func):
            return view_func

        @functools.wraps(view_func)
        def run(request, *args, **kwargs):
            if request.method == "POST" and has_create_preconditions(request.headers):
                with transaction.atomic(using=db_router.db_for_write(model)):
                    return view_func(request, *args, **kwargs)
            return view_func(request, *args, **kwargs)

        return run

    return decorator


def crud_router(
    *,
    model: type[models.Model],
    iri: str,
    schema_in: type[Schema],
    schema_out: type[Schema],
    schema_patch: type[Schema] | None = None,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
    contexts_from: Callable[[Mapping], Sequence[str]] | None = None,
    queryset: QuerySet | None = None,
    url_name: str,
    etag_func: Callable[[Any], Any] | None = None,
    last_modified_func: Callable[[Any], Any] | None = None,
    schema: Mapping | Callable[[], Mapping] | None = None,
) -> ScrudfulRouter:
    """
    A ``ScrudfulRouter`` serving `model` (resource type `iri`) as the DRF front
    end's ``AccessControlledModelViewSet`` serves it, with the same responses:

    - ``GET`` / ``HEAD ""``: the list (scrud envelope, ``page`` and ``page_size``,
      100 by default, at most 1000), filtered per object
      (:func:`scoped_rbac.ninja.authorized_list`);
    - ``POST ""``: the request-level check in ``contexts_from(body)`` (default:
      the body's ``rbac_context``, else ``""``) with the raw body as the resource,
      *then* the body validated by `schema_in`, then the create through
      :func:`scoped_rbac.ninja.save_checked`; 201 with ``Location``, validators
      and Links;
    - ``GET`` / ``HEAD``, ``PUT``, ``PATCH``, ``DELETE "/{pk}/"``: loaded by
      :func:`scoped_rbac.ninja.rbac_load` (the request-level check, in the
      body's contexts for a PUT; the lookup; the object check), preconditions
      (PUT, PATCH and DELETE need ``If-Match`` or ``If-Unmodified-Since``), then
      for PUT and PATCH the body validated by `schema_in` / `schema_patch`
      (default: :func:`partial_schema` of `schema_in`) and the update through
      ``save_checked`` (a move to a context where the method is not allowed is
      rolled back). Like DRF, a PATCH's destination is checked after the save,
      not before.

    Authorization comes before validation, as in DRF: the handlers read the JSON
    body themselves (a body that is not JSON is a 400 ``parse_error``, before
    the check for a POST or PUT), and OpenAPI documents `schema_in` as the request
    body. Validation errors are a 400 validation problem
    (:func:`validate_body`). Only the fields the body gives are written (as DRF's
    ``validated_data``): an omitted field keeps the model's default on create and
    its value on replace. The create is ``model._default_manager.create(**values)``
    and an update sets the values and calls ``save()``, as DRF's
    ``ModelSerializer`` does (no many-to-many fields).

    The detail routes are named `url_name` (the list's ``<url_name>``, with
    ``-detail`` replaced by ``-list``) in the API's URL namespace; `schema_out`
    renders every response (its resolvers get the request as
    ``context["request"]``; :func:`scoped_rbac.ninja.detail_iri` gives an IRI).
    The validators are `etag_func` / `last_modified_func`, by default the model's
    ``etag`` / ``modified_at`` when it has them. `queryset` (default: the model's
    default manager) is what is listed, looked up for the detail routes and
    read back after a write; an unordered one is ordered by primary key for the
    list. A row it leaves out is missing (404) to every route, as in DRF.

    Building it records that ninja serves `iri` and ``"<iri>.list"``
    (:data:`scoped_rbac.semantic.served_by`, for the system check
    ``scoped_rbac.E001``) and registers `schema` as the explicit schema of
    `iri`, or, without it, `schema_out`'s JSON schema as ninja's generated one.
    Mount the router in a ``NinjaAPI`` set up with
    :func:`scoped_rbac.ninja.install_error_handlers`.
    """
    if contexts_from is None:
        contexts_from = default_contexts_from
    if queryset is None:
        # Listed, looked up and read back alike, as DRF's queryset: the
        # building blocks' own default (the base manager) would reach rows the
        # default manager hides.
        queryset = model._default_manager.all()
    if schema_patch is None:
        schema_patch = partial_schema(schema_in)
    if etag_func is None and hasattr(model, "etag"):
        etag_func = model_etag
    if last_modified_func is None and hasattr(model, "modified_at"):
        last_modified_func = model_modified_at
    validators = {
        name: func
        for name, func in (
            ("etag_func", etag_func),
            ("last_modified_func", last_modified_func),
        )
        if func is not None
    }
    # The list's validators (#62), as the DRF front end computes them: of
    # every row the list shows the requester.
    list_validators = {}
    if etag_func is not None:
        list_validators["list_etag_func"] = lambda shown: list_etag(shown, etag_func)
    if last_modified_func is not None:
        list_validators["list_last_modified_func"] = lambda shown: list_last_modified(
            shown, last_modified_func
        )
    if schema is None:
        semantic.register_schema(
            iri, semantic.cached_schema(schema_out.model_json_schema), front_end="ninja"
        )
    else:
        semantic.register_schema(iri, schema)
    item_links = semantic.link_options(iri, front_end="ninja")
    list_links = semantic.link_options(f"{iri}.list", front_end="ninja")
    item = Entity(**item_links)
    # Read when the router is built, as install_error_handlers reads it: with
    # uniform errors off for ninja, scrudful's 400, 412 and 428 are its native
    # {"detail": ...} bodies (no error entity, no error_body_func).
    if problems.uniform_errors("ninja"):
        error = problems.problem_entity()
        conditional = {"error": error, "error_body_func": problems.conditional_problem}
        create_responses = {"responses": {400: error}}
    else:
        conditional = create_responses = {}
    base = url_name.removesuffix("-detail")
    list_url_name = f"{base}-list"
    operation_id = base.replace("-", "_")

    def href(request, obj):
        return detail_iri(request, url_name, obj.pk)

    def rows():
        found = queryset.all()
        return found if found.ordered else found.order_by("pk")

    load = rbac_load(
        model,
        iri,
        contexts_for=contexts_for,
        contexts_from=contexts_from,
        queryset=queryset,
        # Every write saves with save_checked (exclude_unset, the stored row):
        # a PUT without rbac_context keeps the object's, and a PATCH's
        # destination is checked after the body's validation, as in DRF.
        post_save_checked=True,
    )

    # The request-level check of the item and create operations, before the
    # throttles as in DRF (a PUT's or POST's body read first: one that is not
    # JSON is a 415 or 400 before the rest). load and authorize_write check
    # again (fail closed).
    check = item_check(iri, load=load)

    def save(request, obj, values):
        return save_checked(
            request,
            iri,
            instance=obj,
            save=_updater(obj, values),
            contexts_for=contexts_for,
            queryset=queryset,
        )

    def create_collection(request, **params):
        # A create's collection (scrudful's list_load, for a POST carrying a
        # precondition): the rows a GET of the list shows, read on the write
        # database once the collection is locked (held until the operation's
        # transaction commits), or no validator for a precondition needing
        # none (no row read, no lock). Not None: that would be no collection.
        if not list_validators_needed(request.headers):
            return _NO_VALIDATORS
        db = db_router.db_for_write(model)
        lock_collection(model, db)
        return visible_rows(request, rows().using(db), iri, contexts_for=contexts_for)

    create_validators = {
        name: _unless_unneeded(func) for name, func in list_validators.items()
    }

    listing = list_check(
        iri, lambda request, **path_params: rows(), contexts_for=contexts_for
    )
    router = ScrudfulRouter(
        allowed=_allowed_as_drf(listing["before"], check["before"], load)
    )
    router.add_decorator(_conditional_create_atomic(model), mode="operation")

    @router.api_operation(
        ["GET", "HEAD"],
        _LIST_PATH,
        response=list[schema_out],
        url_name=list_url_name,
        operation_id=f"{operation_id}_list",
        openapi_extra=_openapi(None, 400, 403, 404),
    )
    @scrudful_list(
        href_func=href,
        **validators,
        **item_links,
        list_schema_link_or_func=list_links["schema_link_or_func"],
        list_context_link_or_func=list_links["context_link_or_func"],
        **list_validators,
        page_size=100,
        max_page_size=1000,
        # In DRF's order: the request-level check before the throttles, the
        # per-object filter (and its conditional-list limit) after them and
        # before the page parameters.
        **listing,
        **conditional,
    )
    def list_items(request):
        return checked_list(request)

    @router.post(
        _LIST_PATH,
        response={201: schema_out, 400: Problem},
        url_name=list_url_name,
        operation_id=f"{operation_id}_create",
        openapi_extra=_openapi(schema_in, 400, 403, 415),
    )
    # DRF's HTTP Schema Resource describes the 400 of a create's validation too.
    @scrudful_create(
        location_func=href,
        **create_responses,
        **validators,
        **item_links,
        **check,
        **(
            {"list_load": create_collection, **create_validators}
            if create_validators
            else {}
        ),
        **conditional,
    )
    def create_item(request):
        resolve_user(request)
        content = request_json(request)
        # As item_check's before: contexts_from gets a list body as it is (a
        # list writes its objects' contexts), conditions read {} for it.
        contexts = access.call_contexts_from(
            contexts_from, access.contexts_body(content), where=f"create of {iri}"
        )
        authorize_write(request, iri, contexts, access.body_mapping(content))
        values = validate_body(request, schema_in, content)
        return save_checked(
            request,
            iri,
            instance=None,
            model=model,
            save=lambda: model._default_manager.create(**values),
            contexts_for=contexts_for,
            queryset=queryset,
        )

    @router.api_operation(
        ["GET", "HEAD"],
        _ITEM_PATH,
        response=schema_out,
        url_name=url_name,
        operation_id=f"{operation_id}_retrieve",
        openapi_extra=_openapi(None, 403, 404),
    )
    @scrudful(load=load, **validators, **item_links, **conditional, **check)
    def retrieve_item(request, pk: str, obj):
        return obj

    @router.put(
        _ITEM_PATH,
        response=schema_out,
        url_name=url_name,
        operation_id=f"{operation_id}_replace",
        openapi_extra=_openapi(schema_in, 400, 403, 404, 412, 415, 428),
    )
    @scrudful(
        load=load, request=item, **validators, **item_links, **conditional, **check
    )
    def replace_item(request, pk: str, obj):
        values = validate_body(request, schema_in, request_json(request))
        return save(request, obj, values)

    @router.patch(
        _ITEM_PATH,
        response=schema_out,
        url_name=url_name,
        operation_id=f"{operation_id}_update",
        openapi_extra=_openapi(schema_patch, 400, 403, 404, 412, 415, 428),
    )
    @scrudful(
        load=load, request=item, **validators, **item_links, **conditional, **check
    )
    def update_item(request, pk: str, obj):
        values = validate_body(request, schema_patch, request_json(request))
        return save(request, obj, values)

    @router.delete(
        _ITEM_PATH,
        response={204: None},
        url_name=url_name,
        operation_id=f"{operation_id}_destroy",
        openapi_extra=_openapi(None, 403, 404, 412, 428),
    )
    @scrudful(load=load, **validators, **item_links, **conditional, **check)
    def destroy_item(request, pk: str, obj):
        obj.delete()
        return _no_content()

    for operation in router.path_operations[_ITEM_PATH].operations:
        setattr(operation.view_func, DETAIL_MARK, iri)
    return router

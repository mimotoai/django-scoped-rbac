"""
Framework-neutral authorization: the effective policy for a request's user, the
checks made against it, and the save/re-check sequence. It imports no web
framework, so the DRF classes and other front ends can share it.
"""

import functools
import logging
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from django.core.exceptions import FieldDoesNotExist, ImproperlyConfigured
from django.db import models, transaction
from django.db.models import Q, QuerySet
from django.utils.functional import LazyObject, Promise

from . import bodies, iris, policy
from .conf import (
    conditional_list_max_rows,
    policy_for_authenticated,
    policy_for_staff,
    policy_for_unauthenticated,
    request_fields_hook,
    request_fields_setting,
)
from .models import RoleAssignment, _cel_iri_cache, checked_policy
from .policy import Permission, RootPolicy
from .rbac_contexts import DEFAULT_CONTEXT, SOME_CONTEXT

logger = logging.getLogger(__name__)


#: A refusal's reasons: the messages themselves, or a function of no
#: arguments computing them, called only when they are read.
Reasons = Sequence[str] | Callable[[], Sequence[str]]


def _deferred(reasons: Reasons) -> tuple[str, ...] | Callable[[], Sequence[str]]:
    """`reasons` as held until read: a function as it is, messages as a
    tuple."""
    return reasons if callable(reasons) else tuple(reasons)


def _resolved(reasons) -> tuple[str, ...]:
    """The messages of `reasons` as `_deferred` holds them."""
    return tuple(reasons()) if callable(reasons) else reasons


class AccessError(Exception):
    code: str = "permission_denied"
    default_message: str = "You do not have permission to perform this action."

    def __init__(self, message: str | None = None, *, reasons: Reasons = ()):
        self.message = message if message is not None else self.default_message
        self._reasons = _deferred(reasons)
        super().__init__(self.message)

    def __getattr__(self, name: str):
        # A subclass whose __init__ skips ours and sets no `message` reads the
        # class's default: the front ends read `message` of every error.
        if name == "message":
            return self.default_message
        raise AttributeError(name)

    @property
    def reasons(self) -> tuple[str, ...]:
        """Why it was refused: see `AccessDenied`. Empty for any other
        error. Given as a function, they are computed when first read, then
        kept."""
        # A subclass whose __init__ skips ours has none.
        reasons = getattr(self, "_reasons", ())
        if callable(reasons):
            reasons = self._reasons = _resolved(reasons)
        return reasons


class AccessDenied(AccessError):
    """A refusal (403, or 401 for the anonymous user). One made on a policy
    decision carries its `reasons` (:func:`refusal_reasons`): the messages of
    the requester's conditions that did not allow it, empty when there are
    none.

    `reasons` may be given as a function of no arguments, as every refusal
    of a policy decision gives them: they are computed (each condition
    evaluated again, by :meth:`~scoped_rbac.policy.RootPolicy.explain`) only
    when read, as an error answer reads them. A refusal that something else
    overrules, so that the request is allowed (a DRF permission composed
    with ``|``, a method scrudful checks for an OPTIONS's ``Allow``), never
    computes them."""

    code = "permission_denied"
    default_message = "You do not have permission to perform this action."


class ObjectNotFound(AccessError):
    code = "not_found"
    default_message = "Not found."


RESERVED_CONTEXT_PREFIX = "__"
# The key that matches any context in a policy (scoped_rbac.policy.ANY).
_ANY_CONTEXT = policy.ANY


class ReservedContext(AccessError):
    code = "reserved_rbac_context"
    default_message = (
        f"rbac contexts starting with {RESERVED_CONTEXT_PREFIX!r} (such as "
        f"{SOME_CONTEXT!r}) and the context {_ANY_CONTEXT!r} are reserved and "
        "cannot be assigned to an object."
    )


class InvalidContext(AccessError):
    """A body's list ``rbac_context`` holding an array or object: a context is a
    string, and an array or object in the list names none. A 400 naming the
    field, before any grant is evaluated."""

    code = "invalid"
    field = "rbac_context"
    default_message = "A context is a string, not an array or object."


class PrimaryKeyChanged(AccessError):
    code = "primary_key_changed"
    default_message = "The primary key cannot be changed by an update."


class ConditionalListTooLarge(AccessError):
    """A list that would be checked object by object (a conditional grant's
    candidates, or every object of a list filtered per object) on more objects
    than ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` (a 400 in both front
    ends)."""

    code = "conditional_list_too_large"
    default_message = (
        "This list needs checking object by object on more objects than the "
        "configured limit; narrow it or ask for an unconditional grant."
    )


NOT_ALLOWED = policy.RootPolicy().add_policy(policy.POLICY_FALSE)
ALLOWED = policy.RootPolicy().add_policy(policy.POLICY_TRUE)


def _default_policies(default_policy):
    """The policies a settings default adds: itself, and the grants under each of
    its contexts (including "*", any context) in `SOME_CONTEXT`, as 0.9.2 did. A
    top-level condition or allow-all is not copied: it already applies there."""
    yield default_policy
    for p in policy.as_node(default_policy).children.values():
        yield policy.PolicyNode(children={SOME_CONTEXT: p})


def _assignment_policies(role_policy, context):
    """The policies a role assignment adds: the role's in its context and in
    `SOME_CONTEXT`."""
    yield policy.PolicyNode(children={context: role_policy})
    yield policy.PolicyNode(children={SOME_CONTEXT: role_policy})


def sum_policies(total_policy, additional_policy):
    """Add the `additional_policy` to the `total_policy` and also cache the permissions
    granted by `additional_policy` as also granted in `SOME_CONTEXT`.
    """
    total_policy.add_policies(_default_policies(additional_policy))


def build_policy(defaults, assignments):
    """The `RootPolicy` of settings `defaults` (as :func:`sum_policies` adds them)
    and role `assignments` ((role policy, context) pairs, each also granted in
    `SOME_CONTEXT`), merged in that order in one pass."""
    policies = []
    for default_policy in defaults:
        policies.extend(_default_policies(default_policy))
    for role_policy, context in assignments:
        policies.extend(_assignment_policies(role_policy, context))
    return policy.RootPolicy().add_policies(policies)


_POLICY_CACHE_ATTR = "_scoped_rbac_policy"


def default_request_fields(request, *, permission, context, resource) -> dict:
    """The default ``SCOPED_RBAC["REQUEST_FIELDS"]`` hook: ``requester``, the
    requester's IRI (the ``USER_IRI`` setting's) as ``{"iri": ...}``, or
    ``None`` for an anonymous request (or one without a user). The IRI is
    computed once per user in a request, as ``RoleAssignment.cel_resource``
    computes it. An application's hook calls this and extends what it
    returns."""
    user = request_user(request)
    if user is None or user.is_anonymous:
        return {"requester": None}
    cache = _cel_iri_cache(request)
    key = ("user", user.pk)
    if key not in cache:
        cache[key] = iris.user_iri(request, user)
    return {"requester": {"iri": cache[key]}}


_UNCOMPUTED = object()


class RequestFieldsResource(policy.RequestResource):
    """
    `resource` as a condition evaluated for `request` reads it: its fields (its
    ``to_cel()``, the resource itself when it is a mapping, else none) with the
    ``REQUEST_FIELDS`` hook's over them, so that neither the resource nor a
    request body can set a hook field. They are computed when a condition first
    reads them, so the hook is called only when a condition reads a field, and
    at most once for this object. It is not a cache across evaluations: each
    evaluation builds its own, and calls the hook again. An operator still gets
    the object itself (`instance`).

    When the hook raises or returns something other than a mapping, or the
    setting does not resolve to a callable (None, a path that does not import),
    the failure is logged and the fields are ``None``, and with them the whole
    activation: every condition reading a variable (a request field or a member
    of the resource) is then undetermined, while one reading none (``true``, an
    operator) still decides.
    """

    __slots__ = ("request", "permission", "context", "resource", "_fields")

    def __init__(self, request, permission, context, resource):
        self.instance = (
            resource.instance
            if isinstance(resource, policy.RequestResource)
            else resource
        )
        self.request = request
        self.permission = permission
        self.context = context
        self.resource = resource
        self._fields = _UNCOMPUTED

    @property
    def fields(self):
        if self._fields is _UNCOMPUTED:
            self._fields = self._computed_fields()
        return self._fields

    def _computed_fields(self):
        try:
            hook = request_fields_hook()
        except Exception:
            logger.exception(
                "SCOPED_RBAC[\"REQUEST_FIELDS\"] = %r does not resolve to a hook "
                "for %s in %r; conditions reading fields are undetermined.",
                request_fields_setting(),
                self.permission,
                self.context,
            )
            return None
        try:
            request_fields = hook(
                self.request,
                permission=self.permission,
                context=self.context,
                resource=self.resource,
            )
        except Exception:
            logger.exception(
                "The REQUEST_FIELDS hook %r failed for %s in %r; conditions reading "
                "fields are undetermined.",
                hook,
                self.permission,
                self.context,
            )
            return None
        if not isinstance(request_fields, Mapping):
            logger.error(
                "The REQUEST_FIELDS hook %r returned %s, not a mapping, for %s in "
                "%r; conditions reading fields are undetermined.",
                hook,
                type(request_fields).__name__,
                self.permission,
                self.context,
            )
            return None
        resource = self.resource
        if hasattr(resource, "to_cel"):
            base = resource.to_cel()
        elif isinstance(resource, Mapping):
            base = resource
        else:
            base = {}
        if base is None:  # No fields of its own, as CEL reads ``None``.
            base = {}
        return {**base, **request_fields}


class RequestPolicy(RootPolicy):
    """
    A `RootPolicy` bound to the request it was computed for (what
    :func:`policy_for` returns): it shares `root`'s node, and its conditions
    read each resource with the ``REQUEST_FIELDS`` hook's fields
    (:class:`RequestFieldsResource`).
    """

    __slots__ = ("request",)

    def __init__(self, root: RootPolicy, request):
        self.policy = root.policy
        self.request = request

    def __copy__(self):
        return type(self)(self, self.request)

    def __deepcopy__(self, memo):
        # The nodes are immutable and a request is not copied: a deep copy is
        # bound to the same request.
        result = memo[id(self)] = type(self)(self, self.request)
        return result

    def __reduce__(self):
        # A request does not pickle: the pickle is the policy, read back as a
        # `RootPolicy` of the same node, evaluated without request fields.
        return _root_policy, (self.policy,)

    @classmethod
    def from_json(cls, wire):
        """:meth:`RootPolicy.from_json`: a `RootPolicy`, bound to no
        request."""
        return RootPolicy.from_json(wire)

    def _resource(self, permission, context_id, resource):
        return RequestFieldsResource(self.request, permission, context_id, resource)

    def evaluate(self, permission, context_id, resource=None):
        return super().evaluate(
            permission, context_id, self._resource(permission, context_id, resource)
        )

    def should_allow(self, permission, context_id, resource=None):
        # Through `evaluate`, which binds `resource`: once.
        return (
            self.evaluate(permission, context_id, resource) is policy.Decision.ALLOWED
        )

    def explain(self, permission, context_id, resource=None):
        return super().explain(
            permission, context_id, self._resource(permission, context_id, resource)
        )


def _root_policy(node) -> RootPolicy:
    """The `RootPolicy` of `node` (how a `RequestPolicy` is unpickled)."""
    root = RootPolicy()
    root.policy = node
    return root


def policy_for(request):
    """
    Return the effective policy for `request.user`: a :class:`RequestPolicy`,
    whose conditions also read the ``REQUEST_FIELDS`` hook's fields for
    `request`.

    It is computed once per request and cached on the request, so every check made
    while handling a request uses the grants the user had when it was first
    computed. In particular, the checks `AccessControlledModelViewSet` makes after
    saving an update are not affected by changes the update itself made to the
    user's role assignments (`RoleAssignment`).
    """
    user = request_user(request)
    cached = getattr(request, _POLICY_CACHE_ATTR, None)
    if cached is not None and cached[0] is user:
        return cached[1]
    effective_policy = RequestPolicy(_build_policy_for(request), request)
    try:
        setattr(request, _POLICY_CACHE_ATTR, (user, effective_policy))
    except AttributeError:
        pass
    return effective_policy


def request_user(request):
    """`request.user`, or ``None`` when the request has none (e.g. an API mounted
    without Django's authentication middleware): a ``None`` user is the anonymous
    user to every check."""
    return getattr(request, "user", None)


def _build_policy_for(request):
    user = request_user(request)
    if user is None or user.is_anonymous:
        return build_policy([policy_for_unauthenticated()], [])
    if user.is_superuser:
        return ALLOWED
    defaults = [policy_for_authenticated()]
    if user.is_staff:
        defaults.append(policy_for_staff())
    # In role order (then assignment order), not the database's unspecified one:
    # so the same roles reach each context in the same order, and are merged once.
    role_assignments = (
        RoleAssignment.objects.filter(user=user)
        .order_by("role_id", "pk")
        .prefetch_related("role")
    )
    policy_by_role = dict()
    assignments = []
    for role_assignment in role_assignments.all():
        role = role_assignment.role
        if role not in policy_by_role:
            policy_by_role[role] = _role_policy(role)
        if policy_by_role[role] is not None:
            assignments.append((policy_by_role[role], role_assignment.rbac_context))
    return build_policy(defaults, assignments)


def _role_policy(role):
    """`role`'s policy, or ``None`` (logged) when its definition fails the check
    of the front ends' writes (:func:`scoped_rbac.models.checked_policy`): a role
    saved before definitions were checked grants nothing (fail closed), rather
    than failing the requests of its holders."""
    checked = checked_policy(role.definition)
    if checked is None:
        logger.error(
            "Role %s has a definition that is not a policy whose conditions can be "
            "evaluated; its assignments grant nothing until it is fixed.",
            role.pk,
        )
    return checked


def action_iri_for(method):
    if method == "HEAD":
        method = "GET"
    return f"http.{method}"


def object_contexts(obj):
    """
    Return the rbac contexts of `obj`: its `rbac_contexts` if it defines them (which
    may be empty, granting nothing; read by :func:`as_contexts`: a ``str`` is
    one context), else `[obj.rbac_context]`.
    """
    contexts = getattr(obj, "rbac_contexts", None)
    if contexts is None:
        return [obj.rbac_context]
    return as_contexts(contexts)


# Characters that render as nothing but are not in the removed categories.
_INVISIBLE_FILLERS = frozenset("\u115f\u1160\u3164\uffa0\u2800")
_INVISIBLE_CATEGORIES = frozenset({"Cf", "Cc", "Mn", "Me"})


class _Unnamed:
    """A context that is not a ``str`` (a lazy string, a ``UserString``, an
    object passing as a ``str``, ``bytes``, a number, a value of your own): it
    names no context of a policy, so only a grant in every context (``"*"``)
    reaches it. One per value, equal only to itself. Its ``value`` is the
    value given, never read."""

    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __repr__(self):
        kind = type(self.value)
        return f"<not a context name: a {kind.__module__}.{kind.__qualname__}>"


def context_name(context):
    """
    `context` in the one shape the checks read, the name a policy is looked
    up by. A context name is a ``str`` and nothing else: a ``str`` is the
    exact ``str`` of its characters (a subclass, such as a ``StrEnum`` member,
    as its value; one hashing or comparing as another name as its own
    characters). Any other value names no context (`_Unnamed`), which only a
    grant in every context (``"*"``) reaches: a lazy string
    (``gettext_lazy``, ``lazystr``), a ``collections.UserString``, an object
    passing as a ``str`` (a ``SimpleLazyObject``), ``bytes``, a number, a
    value of your own. Such a value is never read (no ``str()``, and a lazy
    one's function is not called). The first value of each type read so is
    logged at WARNING, once per process, naming its type (never its value):
    the log stays bounded whatever a request sends. Most come from Python
    code of your own (a ``contexts_for``, a ``contexts_from``, an
    ``rbac_context`` set in memory), which should give ``str`` contexts; a
    number a request body names is logged too. ``None`` (a JSON ``null``, a
    column without a value) names no context either, and is not logged. So
    no value can find a policy's context by hashing and comparing as its
    name (``"__SOME_CONTEXT__"`` included) without being that name.
    """
    kind = type(context)
    if kind is str or kind is _Unnamed:
        return context
    if issubclass(kind, str):
        return str.__str__(context)
    if context is not None:
        _log_unnamed(context)
    return _Unnamed(context)


def _exact_str(value):
    """The exact ``str`` of the characters of `value`, a ``str`` (subclasses
    included), or ``None`` for any other value. ``str.__str__`` reads the
    characters, not a subclass's ``__str__``, ``__hash__`` or ``__eq__``. Only
    `value`'s type is looked at (``isinstance`` would ask an object passing as
    a ``str``, a ``SimpleLazyObject``, for its ``__class__``, calling its
    function)."""
    kind = type(value)
    if kind is str:
        return value
    if issubclass(kind, str):
        return str.__str__(value)
    return None


#: The types of context already logged as naming no context, by name
#: (module, qualified name): each is logged once per process. By name, not the
#: type itself, so a type made again and again (``lazy()`` makes a
#: ``__proxy__`` class per call) is logged once and not kept alive; names are
#: fixed by code, not by requests, so the set stays small.
_LOGGED_TYPES: set[tuple[str, str]] = set()


def _log_unnamed(context):
    """Log that `context`, not a ``str``, names no context, if no value of
    its type was logged before: by its type, as its value is your data (and
    reading it could call a lazy function)."""
    kind = type(context)
    name = (kind.__module__, kind.__qualname__)
    if name in _LOGGED_TYPES:
        return
    _LOGGED_TYPES.add(name)
    logger.warning(
        'A context of type %s.%s is not a str: it names no context, so only a '
        'grant in every context ("*") reaches it. Give contexts as str (e.g. '
        'from contexts_for or contexts_from).',
        *name,
    )


def is_reserved_context(context):
    """
    True if `context` is in the reserved namespace: after NFKC normalisation,
    removing invisible characters (Unicode categories Cf, Cc, Mn and Me, and the
    filler characters in `_INVISIBLE_FILLERS`) and stripping whitespace, it starts
    with `RESERVED_CONTEXT_PREFIX` or is `_ANY_CONTEXT` ("*"). It is read as
    :func:`context_name` reads it, without logging: a ``str`` (subclasses
    included) by its characters. A context that is not a ``str`` (a lazy
    string, a ``UserString``, ``bytes``, a number, a value of your own) is
    never reserved: it names no context, so only a grant in every context
    (``"*"``) reaches it.
    """
    context = _exact_str(context)
    if context is None:
        return False
    normalized = unicodedata.normalize("NFKC", context)
    visible = "".join(
        c
        for c in normalized
        if c not in _INVISIBLE_FILLERS
        and unicodedata.category(c) not in _INVISIBLE_CATEGORIES
    )
    visible = visible.strip()
    return visible.startswith(RESERVED_CONTEXT_PREFIX) or visible == _ANY_CONTEXT


def created_items(result):
    """The items of a `serializer.save()` result: the instance itself, or each
    element of a `many=True` result (a list, QuerySet or other iterable)."""
    if result is None or isinstance(result, models.Model):
        return [result]
    try:
        return list(result)
    except TypeError:  # neither a model nor iterable: itself
        return [result]


def is_saved_instance(instance):
    return (
        isinstance(instance, models.Model)
        and instance.pk is not None
        and not instance._state.adding
    )


_NO_RBAC_CONTEXT = object()


def _stored_column(instance: models.Model, db: str):
    """`instance`'s ``rbac_context`` as stored in `db` (the row's), when it is a
    model field; else the instance's (e.g. a property), or `_NO_RBAC_CONTEXT`
    when it has none."""
    field = _context_column(instance)
    if field is not None:
        stored = (
            type(instance)
            ._base_manager.using(db)
            .filter(pk=instance.pk)
            .values_list(field.attname, flat=True)
        )
        for value in stored:
            return value
    return getattr(instance, "rbac_context", _NO_RBAC_CONTEXT)


def may_act_in(request, permission: Permission, context: str, resource=None) -> bool:
    """Whether `permission` is allowed in `context` (read as
    :func:`context_name` reads it) on `resource`."""
    return policy_for(request).should_allow(
        permission, context_name(context), cel_resource(request, resource)
    )


def cel_resource(request, resource):
    """
    What a condition reads for `resource`: an object's ``cel_resource(request)``
    when it has one (the fields it gives with request-dependent values, e.g. a
    RoleAssignment's ``user`` and ``role`` IRIs, as the API's bodies carry
    them), else `resource` itself (a mapping, or an object whose ``to_cel()``
    the policy reads).
    """
    if request is not None and hasattr(resource, "cel_resource"):
        # CEL reads the fields; operator functions still get the object.
        return policy.RequestResource(resource, resource.cel_resource(request))
    return resource


def refusal_reasons(
    request, permission: Permission, contexts: Iterable, resource
) -> tuple[str, ...]:
    """
    Why `permission` is refused in `contexts` on `resource`: the message of
    each condition the requester's policy (:func:`policy_for`) evaluates
    there (:meth:`RootPolicy.explain`, context by context, each read as
    :func:`context_name` reads it) that did not allow, in that order, each
    message once. Conditions without a message add nothing. `resource` is
    what the refused check read (:func:`cel_resource` for an object's).

    It evaluates every condition again, so the checks' refusals defer it:
    they give a function calling it as the `reasons` of their
    `AccessDenied` (or to :func:`record_reasons`), called only when an error
    answer reads them. An allowed request never calls it.
    """
    return _reasons(request, permission, ((c, resource) for c in contexts))


def _reasons(request, permission, decided: Iterable[tuple]) -> tuple[str, ...]:
    """:func:`refusal_reasons` of each (context, resource) of `decided`. Like
    the checks, each ``str`` name is explained once, and of the names of no
    context (`_Unnamed`, decided alike) only the first."""
    effective_policy = policy_for(request)
    reasons = {}  # Insertion-ordered: each message once, where first seen.
    unnamed_read = False
    read = set()
    for context, resource in decided:
        name = context_name(context)
        if type(name) is _Unnamed:
            if unnamed_read:
                continue
            unnamed_read = True
        elif name in read:
            continue
        else:
            read.add(name)
        explanation = effective_policy.explain(permission, name, resource)
        for result in explanation.conditions:
            if (
                result.decision is not policy.Decision.ALLOWED
                and result.message is not None
            ):
                reasons.setdefault(result.message, None)
    return tuple(reasons)


#: The `HttpRequest` attribute holding the reasons of its last refusal.
_RECORDED_REASONS = "_scoped_rbac_refusal_reasons"


def _http_request(request):
    """`request`'s ``HttpRequest``: the one a DRF ``Request`` wraps, else
    `request` itself."""
    return getattr(request, "_request", request)


def record_reasons(request, reasons: Reasons) -> None:
    """Record `reasons` as those of `request`'s last refusal (``()``: clear
    them), for a check that answers with a ``bool`` rather than raising
    `AccessDenied` (DRF's permission classes). As `AccessDenied`'s, they may
    be a function of no arguments, called only when
    :func:`recorded_reasons` reads them. It is held on the ``HttpRequest``,
    so a DRF ``Request`` and its ``HttpRequest`` read the same record."""
    setattr(_http_request(request), _RECORDED_REASONS, _deferred(reasons))


def recorded_reasons(request) -> tuple[str, ...]:
    """The reasons :func:`record_reasons` last recorded for `request`, else
    ``()``; recorded as a function, computed now (once: then kept)."""
    reasons = _recorded(request)
    if callable(reasons):
        reasons = _resolved(reasons)
        setattr(_http_request(request), _RECORDED_REASONS, reasons)
    return reasons


def _recorded(request):
    """What :func:`record_reasons` last recorded for `request`, as it holds
    it (a function not yet called), else ``()``."""
    return getattr(_http_request(request), _RECORDED_REASONS, ())


def _union_of_reasons(recorded: Iterable) -> tuple[str, ...]:
    """The messages of each of `recorded` (as :func:`record_reasons` holds
    them), in order, each once."""
    reasons = {}  # Insertion-ordered: each message once, where first seen.
    for each in recorded:
        reasons.update(dict.fromkeys(_resolved(each)))
    return tuple(reasons)


def _object_refusal(request, permission: Permission, obj, contexts) -> AccessDenied:
    """The `AccessDenied` of `permission` refused on `obj` in `contexts` (as
    :func:`may_act_on` reads them), with its reasons, deferred."""
    return AccessDenied(
        reasons=lambda: refusal_reasons(
            request, permission, usable_contexts(contexts), cel_resource(request, obj)
        )
    )


def cel_mapping(request, obj) -> Mapping:
    """The fields a condition reads for `obj` (:func:`cel_resource`), as a
    mapping: ``{}`` for an object that gives none."""
    resource = cel_resource(request, obj)
    if hasattr(resource, "to_cel"):
        resource = resource.to_cel()
    return resource if isinstance(resource, Mapping) else {}


def body_contexts(content) -> list | None:
    """
    The contexts a request body writes, the default ``contexts_from``
    (``IsAuthorized.contexts_from`` without a serializer ``contexts_from``, and
    the ninja ``default_contexts_from``): its ``rbac_context`` column, each
    value of an array (any sequence but a string,
    :func:`scoped_rbac.bodies.is_array`; e.g. a JSON array or a list ``Form``
    field, each value of which :func:`authorize_request` then requires), or
    ``None``
    when the body has none (it writes no context; :func:`request_contexts`
    then decides by method). A body's ``rbac_contexts`` is not among them: a
    model that writes several contexts names them in a ``contexts_from`` of
    its own (any one allowed suffices there).

    The ``contexts_from`` contract, for every front end and building block:
    given the body as a mapping (``{}`` for a body that is not a JSON object,
    see :func:`body_mapping`; the array of a list body, see
    :func:`contexts_body`), return the contexts it writes (any sequence; a
    string, :func:`scoped_rbac.bodies.is_array`, is one context), or ``None``
    when it writes none. The body is the very one the view then saves: a
    ``contexts_from`` reads it and must not change it (``body.get("x")``,
    never ``body.pop("x")``); one that does is a bug in it, and what it
    changed is saved.
    """
    if not isinstance(content, Mapping) or "rbac_context" not in content:
        return None
    return _listed(content["rbac_context"])


def body_mapping(content) -> Mapping:
    """`content` (a parsed body) as conditions read it: itself when it is a
    mapping, else ``{}`` (a JSON list, string, number or null has no
    fields)."""
    return content if isinstance(content, Mapping) else {}


def contexts_body(content):
    """`content` (a parsed body) as a ``contexts_from`` gets it, on both front
    ends: a mapping or an array (:func:`scoped_rbac.bodies.is_array`, e.g. the
    list of a bulk create) as it is, ``{}`` for a JSON string, number or
    null."""
    return content if isinstance(content, Mapping) or bodies.is_array(content) else {}


def contexts_of_each(item_contexts: Callable[[Mapping], Sequence[str] | None]):
    """
    A ``contexts_from`` built from `item_contexts`, the contexts one object
    body writes (or ``None``), that also takes a list body (a bulk create):
    the union of what its object items write; an item that is not an object
    writes none. A list body is any array
    (:func:`scoped_rbac.bodies.is_array`). ``None`` when nothing writes a
    context. Each ``str`` is kept once, in order, told by its characters
    (:func:`context_name`); a context that is not a ``str`` is kept as it is,
    every time, without comparing it (it names no context, and a comparison
    could evaluate it, or let it pass as a reserved name)::

        @access.contexts_of_each
        def contexts_from(item):
            if "rbac_context" not in item:
                return None
            return [item["rbac_context"]]
    """

    @functools.wraps(item_contexts)
    def contexts_from(body):
        items = body if bodies.is_array(body) else [body]
        written, names, writes = [], set(), False
        for item in items:
            if not isinstance(item, Mapping):
                continue
            contexts = item_contexts(item)
            if contexts is None:
                continue
            writes = True
            for context in as_contexts(contexts):
                name = _exact_str(context)
                if name is None:
                    written.append(context)
                elif name not in names:
                    names.add(name)
                    written.append(context)
        return written if writes else None

    return contexts_from


def as_contexts(value):
    """`value`, contexts as a ``contexts_from`` or a caller gives them, in the
    one shape every check reads: ``None`` stays ``None`` (no context
    written); an array (:func:`scoped_rbac.bodies.is_array`) or any other
    iterable (a set, a generator, a ``QuerySet``, an iterable of your own) is
    a list of its items; a string is one context, not its characters: a
    sequence that is not an array (a ``str``, ``bytes``, ``UserString``,
    ...); so is a lazy value, never evaluated (a
    ``django.utils.functional.Promise``, e.g. ``gettext_lazy``, or a
    ``LazyObject``, e.g. a ``SimpleLazyObject``, even one standing for a
    list), and any value that cannot be iterated (a number, an object). It is
    told by `value`'s type. A context that is not a ``str`` then names no
    context (:func:`context_name`)."""
    if value is None:
        return None
    kind = type(value)
    if issubclass(kind, Promise | LazyObject):
        return [value]
    if bodies.is_array(value):
        return list(value)
    if issubclass(kind, Sequence):
        return [value]
    try:
        items = iter(value)
    except TypeError:  # not iterable: one value
        return [value]
    return list(items)


def call_contexts_from(contexts_from, body, *, where: str | None = None):
    """``contexts_from(body)``, failing closed: one that raises on a body
    shape it does not expect (an ``AttributeError``, ``TypeError``,
    ``KeyError`` or ``ValueError``, e.g. ``body.get`` on a list), or returns
    contexts that cannot be read (a sequence of your own raising when read),
    names no context that could be allowed (``[]``: the request is refused,
    403), on both front ends, rather than a 500. It is most likely a bug in
    the ``contexts_from``: the error is logged at ERROR with its traceback,
    naming `where` (the view or operation) and the ``contexts_from``. A
    ``TimeoutError`` (e.g. a deadline) is raised."""
    where = f" ({where})" if where else ""
    try:
        contexts = contexts_from(body)
    except (AttributeError, TypeError, KeyError, ValueError):
        logger.exception(
            "contexts_from %r%s raised on a %s body; the request is refused "
            "(403). Fix it to take every body shape (see "
            "access.contexts_of_each).",
            contexts_from,
            where,
            type(body).__name__,
        )
        return []
    try:
        return as_contexts(contexts)
    except TimeoutError:
        raise
    except Exception:
        logger.exception(
            "contexts_from %r%s returned contexts that cannot be read; the "
            "request is refused (403).",
            contexts_from,
            where,
        )
        return []


def checks_allow(request) -> bool:
    """Whether `request` is the copy of an OPTIONS on which scrudful (0.10)
    checks one method for ``Allow``: its ``request.method`` is that method, its
    ``META["REQUEST_METHOD"]`` stays ``"OPTIONS"``. It has no body, so both
    front ends check a PUT or POST on it as any other method, in
    ``SOME_CONTEXT`` without a resource: whether the requester may write in some
    context, whatever the conditions on the body's fields
    (:func:`authorize_request`).

    Only scrudful makes such copies, inside the OPTIONS it answers: a request
    that *arrives* like this (middleware rewriting ``request.method`` of an
    OPTIONS, say from ``X-HTTP-Method-Override``) would be dispatched as that
    method with those relaxed checks, so each front end refuses it where it
    enters (:func:`refuse_rewritten_options`)."""
    meta = getattr(request, "META", None) or {}
    return getattr(request, "method", None) != "OPTIONS" and (
        meta.get("REQUEST_METHOD") == "OPTIONS"
    )


def refuse_rewritten_options(request) -> None:
    """Raise `AccessDenied` for a request that arrives as one :func:`checks_allow`
    reads as scrudful's copy of an OPTIONS: its request line said ``OPTIONS``
    and its ``request.method`` says otherwise. Called where a request enters a
    front end (DRF's ``AccessControlledAPIView.initial``, the URL patterns'
    views :func:`scoped_rbac.ninja.install_error_handlers` wraps), before any
    check, so it fails closed."""
    if checks_allow(request):
        raise AccessDenied(
            "The request's method differs from its request line's OPTIONS."
        )


def request_contexts(method: str, content, contexts, *, put_keeps_context: bool):
    """
    The contexts, resource and provenance (``written``: the contexts come from
    the body, so a reserved one is refused; ``False`` for the library's own
    default) of a PUT's or POST's request-level check, from
    `contexts`, what ``contexts_from`` says the body writes (a list, or
    ``None`` for no context), with the body as the resource:

    - the contexts the body writes, when it writes any (an empty list writes
      none that could be allowed: refused);
    - for a POST that writes none, the default column ``""``;
    - for a PUT that writes none: with `put_keeps_context` (the write is
      checked after the save: DRF's ``ModelSerializer`` update, ninja's
      ``crud_router`` with ``save_checked``) it keeps the object's context and
      is checked as a PATCH, in ``SOME_CONTEXT`` without a resource, then on
      the object's current contexts; without it (ninja's ``rbac_load`` alone,
      whose handler may write a schema default), in ``""``;
    - for a PATCH that writes none, as for any PATCH: in ``SOME_CONTEXT``.
    """
    resource = body_mapping(content)
    contexts = as_contexts(contexts)
    if contexts is None:
        if method == "PATCH" or (method == "PUT" and put_keeps_context):
            return [SOME_CONTEXT], None, False
        return [DEFAULT_CONTEXT], resource, False
    return contexts, resource, True


def _listed(value) -> list:
    """`value`, a body's column, as its values: each item of an array
    (:func:`scoped_rbac.bodies.is_array`), else itself (a string is one
    value)."""
    return list(value) if bodies.is_array(value) else [value]


def may_request(
    request,
    permission: Permission,
    contexts: Sequence,
    resource=None,
    *,
    allow_undetermined: bool = False,
) -> bool:
    """True if `permission` is allowed in any of `contexts` for `resource`. A
    context that is an array (:func:`scoped_rbac.bodies.is_array`: a list, a
    tuple or any other sequence but a string, e.g. a repeated form field's
    values, from a ``contexts_from`` of your own) stands for each of its
    contexts, any one of which suffices too.

    With `allow_undetermined`, an ``UNDETERMINED`` decision also passes: only
    ``DENIED`` fails. It is for a gate with no resource (e.g. a GET list) whose
    every later check is per object and fails closed, so that a grant conditional
    on the objects' fields can reach those checks."""
    return _may_request_in(
        request,
        permission,
        _flattened(contexts),
        resource,
        allow_undetermined=allow_undetermined,
    )


def _may_request_in(
    request, permission, names: Iterable, resource, *, allow_undetermined: bool
) -> bool:
    """:func:`may_request` in `names`, contexts already read
    (:func:`_flattened`). Every name of no context (`_Unnamed`) is decided
    alike (only a grant in every context reaches it): the first is
    evaluated, the others skipped; each ``str`` name is evaluated once."""
    effective_policy = policy_for(request)
    unnamed_read = False
    read = set()
    for context in names:
        if type(context) is _Unnamed:
            if unnamed_read:
                continue
            unnamed_read = True
        elif context in read:
            continue
        else:
            read.add(context)
        if allow_undetermined:
            decision = effective_policy.evaluate(permission, context, resource)
            if decision is not policy.Decision.DENIED:
                return True
        elif effective_policy.should_allow(permission, context, resource):
            return True
    return False


#: The deepest arrays of contexts are read to (``json.loads`` reads a body
#: nested about 10 000 deep, not 20 000): deeper, they are refused, as a cycle
#: is.
_MAX_CONTEXTS_DEPTH = 100_000

_END = object()


def _flattened(contexts):
    """
    Each context of `contexts`, each of whose arrays
    (:func:`scoped_rbac.bodies.is_array`) stands for each of its own: read
    with a stack of iterators, so contexts nested to any depth are read once
    each where they appear (no recursion), each as :func:`context_name`
    reads it: linear in the size of a JSON body, whose arrays are never
    shared. An array of your own shared at several places is read at each
    (contexts sharing a sub-array at every level, ``a = [b, b]``, ``b = [c,
    c]``, ..., cost reads exponential in their depth).
    Contexts that cannot be read to their end name no context that could be
    allowed: refused (`AccessDenied`), rather than read without end or
    answered with a 500. That is an array holding itself at any depth (a
    cycle) and an array that raises when it is read (only a ``contexts_from``
    or a parser of your own can give them: logged at ERROR), and arrays
    nested deeper than ``_MAX_CONTEXTS_DEPTH`` (e.g. a sequence of your own
    making a new, deeper one each time it is read, or a JSON body on a Python
    whose ``json.loads`` reads that deep, 3.14: logged at WARNING). A
    ``TimeoutError`` (e.g. a deadline) is not a refusal: it is raised.
    """
    pending = [(iter(contexts), contexts)]
    # The arrays being read, by id; each is kept alive on `pending`.
    reading = {id(contexts)}
    while pending:
        try:
            context = next(pending[-1][0], _END)
            nested = context is not _END and bodies.is_array(context)
            if nested:
                if id(context) in reading:
                    _refuse_contexts("nested in a cycle (an array holding itself)")
                if len(pending) > _MAX_CONTEXTS_DEPTH:
                    _refuse_contexts(
                        f"nested over {_MAX_CONTEXTS_DEPTH} deep",
                        level=logging.WARNING,
                    )
                items = iter(context)
        except (AccessDenied, TimeoutError):
            raise
        except Exception:
            logger.exception(
                "Contexts that cannot be read (an array raised when read); the "
                "request is refused (403)."
            )
            raise AccessDenied() from None
        if context is _END:
            reading.discard(id(pending.pop()[1]))
        elif nested:
            reading.add(id(context))
            pending.append((items, context))
        else:
            yield context_name(context)


def _refuse_contexts(why: str, level: int = logging.ERROR):
    logger.log(level, "Contexts %s; the request is refused (403).", why)
    raise AccessDenied()


def usable_contexts(contexts: Iterable[str]) -> list[str]:
    """`contexts` as given, without the reserved ones
    (:func:`is_reserved_context`, which reads each as :func:`context_name`
    does): an object's context of ``__SOME_CONTEXT__`` (where every grant is
    also held), ``"*"`` or ``__x`` grants nothing. Every object check and the
    per-object list path read an object's contexts through it; the policy is
    then looked up by each one's :func:`context_name`. An object's contexts
    are not flattened: an array among them names no context (only ``"*"``
    reaches it), as before."""
    return [c for c in as_contexts(contexts) or () if not is_reserved_context(c)]


def may_act_on(request, permission: Permission, obj, contexts: Sequence[str]) -> bool:
    """True if `permission` is allowed on `obj` in any of `contexts` that is not
    reserved (:func:`usable_contexts`). An object with no (usable) contexts is
    granted by no role; only superusers may act on it."""
    contexts = usable_contexts(contexts)
    if not contexts:
        user = request_user(request)
        return bool(user is not None and user.is_superuser)
    return any(may_act_in(request, permission, c, obj) for c in contexts)


def may_read(request, resource_type: str, obj, contexts: Sequence[str]) -> bool:
    """True if ``http.GET`` on `resource_type` is allowed on `obj` in any of
    `contexts`: whether a denial of `obj` is a 403 (readable) or a 404 (hidden)."""
    return may_act_on(request, Permission("http.GET", resource_type), obj, contexts)


def check_object_access(
    request, permission: Permission, obj, contexts: Sequence[str]
) -> None:
    """Return if `permission` is allowed on `obj` in any of `contexts`. Otherwise
    raise `AccessDenied` if the user may read (``http.GET``) `obj` there, else
    `ObjectNotFound`: an object the user cannot read is hidden, whatever the
    method, rather than revealed by a 403."""
    if may_act_on(request, permission, obj, contexts):
        return
    if may_read(request, permission.resource_type, obj, contexts):
        raise _object_refusal(request, permission, obj, contexts)
    raise ObjectNotFound()


# The order of checks, shared by the front ends: the DRF classes call these
# helpers (IsAuthorized, RbacFilter, AccessControlledAPIView) at the points DRF
# gives them; the ninja building blocks call them in one go.


def authorize_request(
    request,
    permission: Permission,
    contexts: Sequence[str],
    resource=None,
    *,
    list_request: bool,
    written: bool = True,
) -> None:
    """
    The request-level check, made before any object is looked up: raise
    `AccessDenied` unless `permission` is allowed in one of `contexts` (for
    `resource`, the request body of a POST or PUT; ``None`` otherwise).

    A list request (`list_request`), whose objects are then filtered per object
    and fail closed, also passes on an undetermined decision, so that a grant
    conditional on the objects' fields reaches that filtering (#5). Any other
    request, a request for one object included, is denied by it: a
    conditional-only grantee gets 403 on detail requests.

    For a PUT or POST, `contexts` are those the body writes (by default
    :func:`body_contexts`: its ``rbac_context``), so a write without a
    post-save check (``rbac_load`` alone, no ``save_checked``) lands only in a
    context the user may write it in. A body whose ``rbac_context`` is a list
    (a JSON array, a list ``Form`` field; e.g. a bulk create writing an
    object in each) needs `permission` in each of its values, each checked as
    the object written there: `resource` with that value as its
    ``rbac_context``, which its conditions read (a negated one, ``rbac_context
    != 'x'``, is true of the list ``["x"]``, not of ``"x"``; a positive one,
    ``rbac_context == 'x'``, of ``"x"``, not of ``["x"]``). A ``str`` value
    is read as the exact ``str`` of its characters; a number, bool or
    ``null`` names no context (only ``"*"`` reaches it); an array or object
    in the list is refused (`InvalidContext`, 400, naming the field) before
    any grant, as a context is a string. Each of `contexts` that is a
    ``str`` value of the list is read with that value too; any other (one a
    ``contexts_from`` names from elsewhere, or one that is not a ``str``) is
    checked with `resource` as it is. When every one of `contexts` is a
    ``str`` value of the list (as by default), every value allowing the
    request, one does. Each distinct value is checked once: a ``str`` by its
    characters, a number, bool or ``null`` by its type and value (a float by
    its exact bits), any other value (from Python code of your own) each
    time; and `resource` is copied only for a value whose check evaluates a
    condition.

    Before any grant is evaluated, in this order (each a 400):

    1. `contexts` that are `written` (the default: the contexts a body
       writes, or any a caller names) are refused if one is reserved
       (``__``-prefixed, ``__SOME_CONTEXT__`` included, under which every
       grant is also held, or ``"*"``: `ReservedContext`), whatever the
       user's grants, as the post-save check refuses an object saved in one.
       Only the library's own ``SOME_CONTEXT``, standing for "any context"
       where nothing is written (a list, a GET, a PATCH or PUT writing no
       context: ``written=False``), is not;
    2. a list ``rbac_context`` in `resource` holding an array or object
       (`InvalidContext`);
    3. a reserved ``rbac_context`` in `resource` (a ``str``, or a value of a
       list: `ReservedContext`), whatever ``contexts_from`` names (``None``
       included, ``written=False``): a body's column is what a write writes.
       Only a write has a body as `resource` here (a read's is ``None``).

    Every call evaluates the check (a write's hooks may make it two or three
    times, each seeing the body as it is then). The contexts are read
    (:func:`_flattened`) once, for both checks.

    On scrudful's copy of an OPTIONS checking a PUT or POST for ``Allow``
    (:func:`checks_allow`), which has no body, an undetermined decision passes
    too: the conditions of a write read its body, so they decide the write,
    not whether the method is allowed. Its object checks still apply.
    """
    if checks_allow(request) and request.method in ("PUT", "POST"):
        list_request = True
    names = list(_flattened(contexts))
    if written:
        check_not_reserved(names)
    column = resource.get("rbac_context") if isinstance(resource, Mapping) else None
    # The body's column is what a write writes, whatever contexts_from names
    # (None included: written=False, the body as the resource); a read has no
    # body here (its resource is None).
    if not bodies.is_array(column):
        if is_reserved_context(column):
            raise ReservedContext()
        if not _may_request_in(
            request, permission, names, resource, allow_undetermined=list_request
        ):
            raise AccessDenied(
                reasons=lambda: refusal_reasons(request, permission, names, resource)
            )
        return
    # By type: isinstance would read a lazy object's __class__, evaluating it.
    if any(
        bodies.is_array(value) or issubclass(type(value), Mapping) for value in column
    ):
        raise InvalidContext()
    if any(is_reserved_context(value) for value in column):
        raise ReservedContext()
    value_resources = _check_each_value(request, permission, column, resource)
    if names and all(type(name) is str and name in value_resources for name in names):
        return  # Each is a value of the column, every one of which allows it.
    effective_policy = policy_for(request)

    def whole():
        return resource

    unnamed_read = False
    read = set()
    decided = []
    for name in names:
        if type(name) is _Unnamed:
            if unnamed_read:
                continue
            unnamed_read = True
            name_resource = whole
        else:
            if name in read:
                continue
            read.add(name)
            name_resource = value_resources.get(name, whole)
        if _decided(
            effective_policy,
            permission,
            name,
            name_resource,
            allow_undetermined=list_request,
        ):
            return
        decided.append((name, name_resource))
    raise AccessDenied(
        reasons=lambda: _reasons(request, permission, ((n, r()) for n, r in decided))
    )


def check_column_not_reserved(content) -> None:
    """Raise `ReservedContext` if the body `content` (a mapping) has a reserved
    ``rbac_context`` (a ``str``, or a value of a list): what a write writes,
    whatever its ``contexts_from`` names."""
    column = body_mapping(content).get("rbac_context")
    values = column if bodies.is_array(column) else (column,)
    if any(is_reserved_context(value) for value in values):
        raise ReservedContext()


def _check_each_value(request, permission, column, resource) -> dict:
    """
    Raise `AccessDenied` unless `permission` is allowed in each value of
    `column`, a body's list ``rbac_context`` of values that are not arrays or
    objects, each checked as the object written there: `resource` with that
    value as its ``rbac_context`` (a ``str`` as the exact ``str`` of its
    characters; built only if a condition is evaluated). A value that is not
    a ``str`` names no context (:func:`context_name`). Each distinct value is
    checked once: a ``str`` by its characters; a number, bool or ``null`` by
    its type and value (a float by its exact bits, so ``-0.0`` is not
    ``0.0``); any other value (from Python code of your own) each time. Return
    the resource of each ``str`` value, by its name.
    """
    if not column:
        raise AccessDenied()
    effective_policy = policy_for(request)
    resources = {}
    checked = set()
    for value in column:
        name = _exact_str(value)
        key = (str, name) if name is not None else _scalar_key(value)
        if key is not None:
            if key in checked:
                continue
            checked.add(key)
        if name is not None:
            value_resource = resources[name] = _with_rbac_context(resource, name)
        else:
            name = context_name(value)
            value_resource = _with_rbac_context(resource, value)
        if not _decided(
            effective_policy,
            permission,
            name,
            value_resource,
            allow_undetermined=False,
        ):
            raise AccessDenied(
                reasons=functools.partial(
                    _value_reasons, request, permission, name, value_resource
                )
            )
    return resources


def _value_reasons(request, permission, name, value_resource) -> tuple[str, ...]:
    """The reasons of `permission` refused in the value `name` of a list
    column, on the object written there (`value_resource()`)."""
    return refusal_reasons(request, permission, [name], value_resource())


#: The JSON scalars that are not strings: one of each value is checked.
_SCALAR_KEYS = frozenset({int, float, bool, type(None)})


def _scalar_key(value):
    """`value`'s key among the values checked, for a JSON scalar that is not
    a string (by type, so ``True`` is not ``1``; a float by its exact bits,
    so ``-0.0``, which CEL tells from ``0.0``, is not ``0.0``), else
    ``None``."""
    kind = type(value)
    if kind is float:
        return (float, value.hex())
    return (kind, value) if kind in _SCALAR_KEYS else None


def _with_rbac_context(resource, value):
    """A function giving `resource` with `value` as its ``rbac_context`` (a
    shallow copy, made once, when first asked for)."""
    made = []

    def made_resource():
        if not made:
            made.append({**resource, "rbac_context": value})
        return made[0]

    return made_resource


def _decided(effective_policy, permission, name, resource, *, allow_undetermined):
    """Whether `permission` is allowed in `name` (``UNDETERMINED`` too with
    `allow_undetermined`). `resource` is a function giving the resource, asked
    for only if a condition must be evaluated: a grant allowing in `name`
    whatever the resource, or none that could, decides without it."""
    keys = (name, *permission)
    node = effective_policy.policy
    if node._grants_outright(keys):
        return True
    if not node._may_grant(keys):
        return False
    decision = effective_policy.evaluate(permission, name, resource())
    if allow_undetermined:
        return decision is not policy.Decision.DENIED
    return decision is policy.Decision.ALLOWED


def scope_queryset(
    queryset: QuerySet,
    policy: RootPolicy,
    permission: Permission,
    *,
    one_object: bool,
    request=None,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
) -> QuerySet:
    """
    `queryset` restricted for a GET or HEAD request: by context only
    (`scope_by_context`) when looking up one object whose condition an object
    check then decides (`one_object`), else per object (`filter_authorized`).
    A custom `contexts_for` (:func:`non_default_contexts_for`), or a model
    listed per object (:func:`listed_per_object`): the lookup is then not
    narrowed by the ``rbac_context`` column, and a list is filtered per object.
    """
    if one_object:
        return scope_by_context(
            queryset,
            policy,
            permission,
            per_object=non_default_contexts_for(contexts_for) is not None,
        )
    return filter_authorized(
        queryset, policy, permission, request=request, contexts_for=contexts_for
    )


def authorized_list(
    request,
    queryset: QuerySet,
    permission: Permission,
    *,
    contexts_for: Callable[[models.Model], Sequence[str]] | None = None,
) -> QuerySet:
    """`authorize_request` for a list (`SOME_CONTEXT`, ``list_request=True``),
    then `queryset` filtered (`filter_authorized`; a custom `contexts_for`
    lists per object)."""
    authorize_request(
        request, permission, [SOME_CONTEXT], list_request=True, written=False
    )
    return filter_authorized(
        queryset,
        policy_for(request),
        permission,
        request=request,
        contexts_for=contexts_for,
    )


def authorized_object(
    request,
    permission: Permission,
    load: Callable[[], models.Model | None],
    contexts_for: Callable[[models.Model], Sequence[str]],
    *,
    contexts: Sequence[str] | None = None,
    resource=None,
    written: bool | None = None,
) -> models.Model:
    """
    The object `load()` returns, if `permission` is allowed on it, in this order:

    1. `authorize_request` (``list_request=False``) in `contexts` (default
       `SOME_CONTEXT`; a POST or PUT passes the body's contexts and the body as
       `resource`, as ``IsAuthorized.has_permission`` does). A user without the
       method anywhere gets 403 before any lookup;
    2. ``load()``, which raises `ObjectNotFound` for a missing object (a
       ``None`` result is missing too);
    3. `check_object_access` in ``contexts_for(obj)``: 403 if the user may read
       the object, else 404.
    """
    authorize_request(
        request,
        permission,
        [SOME_CONTEXT] if contexts is None else contexts,
        resource,
        list_request=False,
        # Contexts given are those a body writes unless said otherwise.
        written=(contexts is not None) if written is None else written,
    )
    obj = load()
    if obj is None:
        raise ObjectNotFound()
    check_object_access(request, permission, obj, contexts_for(obj))
    return obj


def has_contexts(obj) -> bool:
    """Whether `obj` has RBAC contexts (an ``rbac_context`` or
    ``rbac_contexts``): a model without them (e.g. a ``User``, #15) is not
    checked after a create."""
    return hasattr(obj, "rbac_context") or hasattr(obj, "rbac_contexts")


def recheck_saved(
    request,
    permission: Permission,
    obj,
    contexts: Sequence[str],
    new_rbac_context: str | None,
) -> None:
    """
    The post-save check of one RBAC permission (``SaveCheck``'s ``recheck``):
    raise `AccessDenied` unless `permission` is allowed on the saved `obj` in one
    of `contexts` and, when the save changed its ``rbac_context`` to
    `new_rbac_context`, also in that context (objects are listed by
    ``rbac_context``, whatever `contexts` says).
    """
    if not may_act_on(request, permission, obj, contexts):
        raise _object_refusal(request, permission, obj, contexts)
    if new_rbac_context is not None and not may_act_in(
        request, permission, new_rbac_context, obj
    ):
        raise AccessDenied(
            reasons=lambda: refusal_reasons(
                request, permission, [new_rbac_context], cel_resource(request, obj)
            )
        )


_CANDIDATE_CHUNK_SIZE = 2000
"""Rows fetched per chunk when `filter_authorized` evaluates objects one by one;
required by ``QuerySet.iterator()`` after ``prefetch_related()``."""


class AnyOf:
    """Alternatives, any one of which allowing an object suffices (DRF's
    ``|``): one entry of a list filter's sequence of ``contexts_for``, each of
    which must allow an object. Each option is a ``contexts_for``, or a
    sequence of entries (``contexts_for`` or ``AnyOf``) that must all allow
    it."""

    def __init__(self, options: Iterable):
        self.options = list(options)


def non_default_contexts_for(contexts_for):
    """`contexts_for` as the list filters take it: ``None`` for the default
    contexts (``None`` or :func:`object_contexts` itself, the column or the
    model's ``rbac_contexts``), else a list of one or more ``contexts_for``,
    every one of which must allow an object (DRF's ``&``-ed permissions)."""
    if contexts_for is None or contexts_for is object_contexts:
        return None
    if callable(contexts_for) or isinstance(contexts_for, AnyOf):
        return [contexts_for]
    return list(contexts_for)


def listed_per_object(queryset: QuerySet) -> bool:
    """Whether `queryset`'s model is listed per object with the default
    contexts: it has no ``rbac_context`` column, or it defines its own
    ``rbac_contexts`` (a class attribute such as a property, or an annotation
    of `queryset`), which :func:`object_contexts` then reads instead of the
    column, so no query on the column can tell what a detail request shows."""
    model = queryset.model
    return (
        not has_context_column(model)
        or getattr(model, "rbac_contexts", None) is not None
        or "rbac_contexts" in getattr(queryset.query, "annotations", {})
    )


def filter_authorized(
    queryset: QuerySet,
    policy: RootPolicy,
    permission: Permission,
    *,
    request=None,
    contexts_for: Callable[[models.Model], Sequence[str]]
    | Sequence[Callable[[models.Model], Sequence[str]]]
    | None = None,
) -> QuerySet:
    """
    `queryset` restricted to the objects `policy` may grant `permission` on (#5):
    those in the contexts that grant it outright, and those in a context that may
    grant it by a condition for which the condition holds, evaluated per object
    with the object as the resource (as object checks do). It stays one queryset,
    so pagination and ``count()`` see only the authorized objects.

    With the default contexts (`contexts_for` ``None`` or
    :func:`object_contexts`) a model with an ``rbac_context`` column and no
    ``rbac_contexts`` of its own is filtered by the column in SQL. Any other
    (a custom `contexts_for`, the same an object check uses, or several, each
    of which must allow an object; a model :func:`listed_per_object`) is
    filtered per object (:func:`_filter_per_object`), so that a list shows
    what a detail request shows.

    At most ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` objects are checked
    one by one (:func:`scoped_rbac.conf.conditional_list_max_rows`): with more
    it raises `ConditionalListTooLarge`. Filtered in SQL, only the candidates of
    a conditional grant count (those granted outright do not); filtered per
    object, every object examined does, unless the user is a superuser (whose
    list is not filtered). Such large lists need an ``rbac_context`` column and
    the default contexts.
    """
    scope = policy.list_scope(permission, exclude=(SOME_CONTEXT,))
    contexts_fors = non_default_contexts_for(contexts_for)
    per_object = contexts_fors is not None or listed_per_object(queryset)
    if scope.unrestricted and (not per_object or _is_superuser(request)):
        return exclude_reserved(queryset)
    if not (
        scope.unrestricted
        or scope.outright
        or scope.conditional
        or scope.conditional_anywhere
    ):
        return queryset.none()
    if per_object:
        return _filter_per_object(
            exclude_reserved(queryset),
            policy,
            permission,
            request,
            contexts_fors or [object_contexts],
            scope,
        )
    # Objects stored in a reserved context are never listed.
    queryset = exclude_reserved(queryset)
    allowed_pks = []
    if scope.conditional or scope.conditional_anywhere:
        candidates = queryset
        if not scope.conditional_anywhere:
            candidates = candidates.filter(rbac_context__in=scope.conditional)
        candidates = candidates.exclude(rbac_context__in=scope.outright)
        max_rows = conditional_list_max_rows()
        # One more than the limit tells a list over it, without reading the rest.
        bounded = candidates[: max_rows + 1]
        for count, obj in enumerate(
            bounded.iterator(chunk_size=_CANDIDATE_CHUNK_SIZE), start=1
        ):
            if count > max_rows:
                raise ConditionalListTooLarge()
            resource = cel_resource(request, obj)
            if policy.should_allow(
                permission, context_name(obj.rbac_context), resource
            ):
                allowed_pks.append(obj.pk)
    if not scope.outright and not allowed_pks:
        return queryset.none()
    return queryset.filter(Q(rbac_context__in=scope.outright) | Q(pk__in=allowed_pks))


def _is_superuser(request) -> bool:
    user = request_user(request)
    return bool(user is not None and user.is_superuser)


def _filter_per_object(queryset, policy, permission, request, contexts_fors, scope):
    """
    `queryset` restricted to the objects `permission` is allowed on, for each
    of `contexts_fors` (or, for an `AnyOf`, for any one of its), in any one of
    the usable contexts it gives
    (:func:`usable_contexts`): an object with none is not listed, as its
    detail is a 404. Every object examined counts against
    ``CONDITIONAL_LIST_MAX_ROWS`` (`ConditionalListTooLarge` past it); one in
    a context granting it outright is kept without evaluation, the others
    evaluated with the object as the resource of their conditions. Each
    ``contexts_for`` is called once per object: a ``get_queryset`` should
    prefetch the relations it reads.
    """

    def allowed(obj, contexts, resource):
        contexts = [context_name(c) for c in usable_contexts(contexts)]
        if not contexts:
            return False
        if scope.unrestricted or any(c in scope.outright for c in contexts):
            return True
        conditional = [
            c for c in contexts if scope.conditional_anywhere or c in scope.conditional
        ]
        if not conditional:
            return False
        if not resource:
            resource.append(cel_resource(request, obj))
        return any(policy.should_allow(permission, c, resource[0]) for c in conditional)

    max_rows = conditional_list_max_rows()
    allowed_pks = []
    # One more than the limit tells a list over it, without reading the rest.
    bounded = queryset[: max_rows + 1]
    for count, obj in enumerate(
        bounded.iterator(chunk_size=_CANDIDATE_CHUNK_SIZE), start=1
    ):
        if count > max_rows:
            raise ConditionalListTooLarge()
        resource = []  # the object's CEL resource, built once if needed

        def allows(contexts_for, obj=obj, resource=resource):
            if isinstance(contexts_for, AnyOf):
                return any(
                    all(map(allows, option))
                    if isinstance(option, (list, tuple))
                    else allows(option)
                    for option in contexts_for.options
                )
            return allowed(obj, contexts_for(obj), resource)

        if all(map(allows, contexts_fors)):
            allowed_pks.append(obj.pk)
    return queryset.filter(pk__in=allowed_pks)


def scope_by_context(
    queryset: QuerySet,
    policy: RootPolicy,
    permission: Permission,
    *,
    per_object: bool = False,
) -> QuerySet:
    """
    `queryset` restricted, by context only, to the objects `policy` may grant
    `permission` on: for a request for one object, whose condition (if any) is then
    decided by the object check, so no condition is evaluated per row. With
    `per_object` (a custom ``contexts_for``) or a model
    :func:`listed_per_object`, it is not narrowed by context: the object check
    decides. Objects
    stored in a reserved context (`SOME_CONTEXT`, any ``__``-prefixed one, ``*``)
    are always excluded. With a grant or a condition that applies in every
    context nothing else is; otherwise only the contexts that grant `permission`
    outright or may grant it by a condition are kept (none if there are none).
    """
    if per_object or listed_per_object(queryset):
        # Without a column, or with a custom contexts_for, the lookup is not
        # narrowed by context: the object check decides that one object in its
        # contexts (contexts_for). Reserved column rows stay missing.
        return exclude_reserved(queryset)
    scope = policy.list_scope(permission, exclude=(SOME_CONTEXT,))
    if scope.unrestricted or scope.conditional_anywhere:
        return exclude_reserved(queryset)
    contexts = {
        c for c in scope.outright | scope.conditional if not is_reserved_context(c)
    }
    if not contexts:
        return queryset.none()
    return queryset.filter(rbac_context__in=contexts)


def has_context_column(model) -> bool:
    """Whether `model` stores its context in a concrete ``rbac_context`` field
    (a column, which querysets can filter on); a model with only
    ``rbac_contexts`` (e.g. from relations) is scoped per object."""
    return _context_column(model) is not None


def _context_column(model):
    """`model`'s (or an instance's) ``rbac_context`` field if it is concrete (a
    column), else ``None`` (none, or e.g. a relation of that name)."""
    try:
        field = model._meta.get_field("rbac_context")
    except FieldDoesNotExist:
        return None
    return field if getattr(field, "concrete", False) else None


def stored_in_reserved_context(obj) -> bool:
    """Whether `obj`'s ``rbac_context`` column is a reserved context, normalised
    (:func:`is_reserved_context`): such an object, which only a write that
    bypassed both front ends can store, is missing (404) to every detail
    request, for every method. No query: the fetched object's column."""
    return is_reserved_context(getattr(obj, "rbac_context", None))


def exclude_reserved(queryset: QuerySet) -> QuerySet:
    """
    `queryset` without the objects stored in a reserved context, as a filter of
    its own query (no query of its own): an ``rbac_context`` starting with
    ``__`` or equal to ``"*"``. A context reserved only once normalised (see
    :func:`is_reserved_context`, e.g. ``"\\u200b__x"`` or ``"\\uff0a"``) is not
    matched here: both front ends refuse to write one (before and after the
    save), so it is stored only by writes that bypass them (the ORM, the admin,
    fixtures).
    """
    if not has_context_column(queryset.model):
        # Contexts not stored in a column (e.g. from relations) cannot be
        # filtered here; writes into reserved contexts are refused anyway.
        return queryset
    return queryset.exclude(rbac_context__startswith=RESERVED_CONTEXT_PREFIX).exclude(
        rbac_context=_ANY_CONTEXT
    )


def written_contexts(
    instance,
    extra_contexts_for: Iterable[Callable[[models.Model], Iterable[str]]] = (),
) -> list[str]:
    """The rbac contexts `instance` is stored in, whichever it has (annotations
    included): its ``rbac_context`` and its ``rbac_contexts``, plus those each
    of `extra_contexts_for` gives (a front end's custom ``contexts_for``),
    read as the request-level check reads a body's (:func:`_flattened`: an
    array stands for each of its contexts, each named by
    :func:`context_name`)."""
    contexts = []
    if hasattr(instance, "rbac_context"):
        contexts.append(instance.rbac_context)
    contexts.extend(as_contexts(getattr(instance, "rbac_contexts", None)) or ())
    for contexts_for in extra_contexts_for:
        contexts.extend(as_contexts(contexts_for(instance)) or ())
    return list(_flattened(contexts))


def check_not_reserved(contexts: Iterable[str]) -> None:
    """Raise `ReservedContext` if any of `contexts` is reserved
    (:func:`is_reserved_context`)."""
    if any(type(c) is not _Unnamed and is_reserved_context(c) for c in contexts):
        raise ReservedContext()


def persisted_copy(
    instance: models.Model, db: str, queryset: QuerySet | None = None
) -> models.Model:
    """
    Read the saved `instance`'s row from `db` once, through `queryset` (if it
    is of `instance`'s model), so annotations are present, else (or if it left
    the queryset) the base manager; refresh `instance` from it (for the
    response) and return it (for the checks). ``ImproperlyConfigured`` if
    `instance` was saved to another database than `db` (the save could not be
    checked or rolled back).
    """
    if instance._state.db != db:
        raise ImproperlyConfigured(
            f"{type(instance).__name__} was saved to database "
            f"{instance._state.db!r}, but its write database is {db!r}; the save "
            "cannot be checked or rolled back."
        )
    model = type(instance)
    fresh = None
    if queryset is not None and queryset.model is model:
        fresh = queryset.using(db).filter(pk=instance.pk).first()
    if fresh is None:
        fresh = model._base_manager.using(db).get(pk=instance.pk)
    _refresh_from(instance, fresh)
    return fresh


def _refresh_from(instance: models.Model, fresh: models.Model) -> None:
    """`instance` refreshed from `fresh`, a copy of its row just read (as
    ``refresh_from_db`` would, without a query of its own): its concrete
    fields' values, and no cached relation or prefetch that may be stale."""
    for field in instance._meta.concrete_fields:
        setattr(instance, field.attname, getattr(fresh, field.attname))
    instance._state.fields_cache.clear()
    instance.__dict__.pop("_prefetched_objects_cache", None)
    instance._state.adding = False
    instance._state.db = fresh._state.db


def _moved(before, after) -> bool:
    """Whether an object's ``rbac_context`` moved from `before` to `after`:
    told by their characters when both are a ``str``; any other value (one
    that is not a column, e.g. a property, giving a lazy value) is taken as
    moved, so it is checked (and names no context), never compared (which
    could evaluate it)."""
    if before is _NO_RBAC_CONTEXT:
        return True
    before_name, after_name = _exact_str(before), _exact_str(after)
    if before_name is None or after_name is None:
        return True
    return before_name != after_name


class SaveCheck:
    """
    The save/re-check sequence shared by the front ends: save in a transaction on
    the write database, check the persisted copy, and roll back by raising.
    """

    def __init__(
        self,
        request,
        *,
        written_contexts: Callable[[models.Model], Iterable[str]],
        recheck: Callable[[models.Model, str | None], None],
        queryset: QuerySet | None = None,
        persisted: Callable[[models.Model, str], models.Model] | None = None,
        check_reserved: Callable[[models.Model], None] | None = None,
    ):
        self.request = request
        self.written_contexts = written_contexts
        self.recheck = recheck
        self.queryset = queryset
        # Hooks for front ends: how the saved copy is read, and how a reserved
        # context is rejected. Defaults: `self.persisted` / `ReservedContext`.
        self._persisted = persisted or self.persisted
        self._check_reserved = check_reserved or self.check_not_reserved_context
        # Build (and cache) the request's policy before any save. Not redundant:
        # with e.g. `X | IsAuthorized`, DRF's OR short-circuits at X before the
        # save (and ninja's save_checked may run without an earlier check), so
        # the first policy_for call would otherwise be the post-save check's,
        # and it would see grants the write itself made (a RoleAssignment the
        # user creates for themself, or their own one moved to another context).
        policy_for(request)

    def check_not_reserved_context(self, instance):
        check_not_reserved(self.written_contexts(instance))

    def create(self, save: Callable[[], Any], *, db: str) -> Any:
        """
        Run `save`, which must return what it created: the saved instance, or
        a non-empty list, tuple or ``QuerySet`` of them (``many=True``).
        Anything else (``None``, e.g. ``save=obj.save``; an empty result; a
        str, bytes, mapping, iterator or other type; an item that is not a
        saved instance) cannot be checked: the save is rolled back and
        ``TypeError`` raised. Returns what was checked: each created object as
        read back after the save (through the queryset, annotations included),
        the instance, or a list of them.
        """
        with transaction.atomic(using=db):
            result = save()
            if isinstance(result, models.Model):
                created = [result]
            elif isinstance(result, (list, tuple, QuerySet)):
                created = list(result)
            else:
                created = []
            if not created or not all(map(is_saved_instance, created)):
                raise TypeError(
                    "A create's save must return the created instance (or, for "
                    "many, a non-empty list, tuple or QuerySet of them), not "
                    f"{result!r}: what it saved cannot be checked (save_checked "
                    "/ SaveCheck.create)."
                )
            checked = []
            for instance in created:
                persisted = self._persisted(instance, db)
                checked.append(persisted)
                # The same order as an update's: a reserved context (400)
                # first, then the post-save permission check (403).
                self._check_reserved(persisted)
                if has_contexts(persisted):
                    # As an update's: the object as saved, in any one of
                    # the contexts it ends up in (contexts_for), and in its
                    # rbac_context column (written by the create, as by an
                    # update that moves it), which objects are listed by.
                    column = getattr(persisted, "rbac_context", None)
                    self._recheck(persisted, column)
        return checked[0] if isinstance(result, models.Model) else checked

    def update(
        self,
        instance: models.Model,
        save: Callable[[], models.Model | None],
        *,
        db: str,
    ) -> models.Model:
        """
        Run `save` (which saves `instance` and returns the saved instance, or
        ``None`` for `instance` itself, e.g. ``instance.save``) and check the
        persisted copy. A move of the ``rbac_context`` column is told from the
        stored row, read on `db` before the save, so a change made to
        `instance` before this call is checked as a move too.
        """
        pk_before = instance.pk
        with transaction.atomic(using=db):
            column_before = _stored_column(instance, db)
            saved = save()
            if saved is None:
                saved = instance
            if saved.pk != pk_before:
                raise PrimaryKeyChanged()
            persisted = self._persisted(saved, db)
            column_after = getattr(persisted, "rbac_context", _NO_RBAC_CONTEXT)
            moved_column = column_after is not _NO_RBAC_CONTEXT and _moved(
                column_before, column_after
            )
            self._check_reserved(persisted)
            self._recheck(persisted, column_after if moved_column else None)
        return persisted

    def _recheck(self, persisted: models.Model, column) -> None:
        """`recheck`, whose refusal reads its reasons at once: in the
        transaction, so they are those of the object as saved, not as the
        rollback leaves the database."""
        try:
            self.recheck(persisted, column)
        except AccessDenied as exc:
            exc.reasons  # noqa: B018 (computed and kept)
            raise

    def persisted(self, instance: models.Model, db: str) -> models.Model:
        """:func:`persisted_copy` of `instance` through `queryset`."""
        return persisted_copy(instance, db, self.queryset)

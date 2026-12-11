"""The check of a Role ``definition``: whether it is a policy whose conditions can
be evaluated, kept per content until the configuration changes. Reads
:mod:`scoped_rbac.config`; imports no framework."""

import json
import threading
from collections import OrderedDict

from . import config
from .config import operators
from .policy import Expression, Operator, as_node, policy_from_json

#: The message of the validation error of a Role ``definition`` that is a JSON
#: object but not a policy (both front ends answer it the same).
INVALID_DEFINITION_MESSAGE = "Not a valid policy definition."


class InvalidDefinition(ValueError):
    """A Role definition that is policy JSON whose conditions cannot be
    evaluated."""


def _check(definition):
    """
    The policy node of `definition`, checked: :func:`policy_from_json` reads it
    (``TypeError`` or ``ValueError`` otherwise), every condition is valid (issue
    #17), every CEL expression compiles in the settings' environment (it is kept
    compiled, for evaluation; ``cel.InvalidExpression``, a ``ValueError``,
    otherwise) and every operator is registered (``InvalidDefinition``
    otherwise). Configuration errors (``ConfigurationError``, ``ImportError``)
    propagate.
    """
    node = as_node(policy_from_json(definition))
    for condition in _conditions(node):
        if not condition.is_valid:
            raise InvalidDefinition(f"The condition {condition!r} is invalid")
        if isinstance(condition, Expression):
            condition.compiled_expression  # noqa: B018
        elif isinstance(condition, Operator):
            if condition.operator_name not in operators():
                raise InvalidDefinition(
                    f"The operator {condition.operator_name!r} is not registered"
                )
    return node


#: The most checked definitions kept (:func:`checked_policy`).
CHECKED_POLICIES_SIZE = 1024

_checked_policies: OrderedDict = OrderedDict()
#: ``(settings, registry generation)`` the cached checks were made under.
_checked_policies_config = None
_checked_policies_lock = threading.Lock()


def clear_checked_policies() -> None:
    """Forget every checked definition (tests; the cache clears itself when
    ``config.current()`` or ``config.registry_generation()`` changes)."""
    with _checked_policies_lock:
        _checked_policies.clear()


def checked_policies_size() -> int:
    return len(_checked_policies)


#: The types a cache key is made of: exactly these (not subclasses, such as
#: ``SafeString``, which the check rejects where it wants a ``str``).
_JSON_TYPES = (str, int, float, bool, type(None))
#: Deeper than this, a definition is not a policy (nor a key): checked, not kept.
_KEY_DEPTH = 80


def _cache_key(definition) -> str | None:
    """`definition`'s canonical JSON when it is made only of exactly JSON types
    (dicts with exactly-``str`` keys, lists, ``str``, ``int``, ``float``,
    ``bool``, ``None``), so that equal keys are equal definitions to the check;
    else (or nested too deeply) ``None``, and it is checked but not kept. Keys
    keep their order (the node's JSON is sorted anyway)."""
    stack = [(definition, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > _KEY_DEPTH:
            return None
        kind = type(value)
        if kind is dict:
            for key, item in value.items():
                if type(key) is not str:
                    return None
                stack.append((item, depth + 1))
        elif kind is list:
            stack.extend((item, depth + 1) for item in value)
        elif kind not in _JSON_TYPES:
            return None
    return json.dumps(definition, ensure_ascii=False)


def _check_reason(definition):
    """``(node, None)``, or ``(None, reason)`` with the reason as text (a cached
    rejection keeps no exception, and so no traceback)."""
    try:
        return _check(definition), None
    except (TypeError, ValueError) as error:
        return None, f"{type(error).__name__}: {error}"


def _same(checked_under, other):
    """Whether `checked_under` and `other`, ``(settings, generation)`` pairs (or
    ``None``), are the same settings object at the same registry generation."""
    return (
        checked_under is not None
        and checked_under[0] is other[0]
        and checked_under[1] == other[1]
    )


def _checked(definition):
    """``(node, None)`` or ``(None, reason)`` for `definition`, from the cache when
    it was checked under the current settings."""
    global _checked_policies_config
    # The cache holds the checks made under these settings and registries: a
    # register_operator or register_cel_function since may make a rejected
    # definition valid. The generation is read before the check: a registration
    # during the check leaves what it keeps out of date at once.
    checked_under = (config.current(), config.registry_generation())
    current = checked_under[0]
    # Resolved outside the check: a broken CEL_FUNCTIONS or OPERATORS setting is a
    # configuration error, not a definition rejected (or a role skipped).
    current.cel_environment  # noqa: B018
    operators()
    key = _cache_key(definition)
    if key is None:
        return _check_reason(definition)
    with _checked_policies_lock:
        if not _same(_checked_policies_config, checked_under):
            _checked_policies.clear()
            _checked_policies_config = checked_under
        found = _checked_policies.get(key)
        if found is not None:
            _checked_policies.move_to_end(key)
            return found
    found = _check_reason(definition)
    with _checked_policies_lock:
        if _same(_checked_policies_config, checked_under):
            _checked_policies[key] = found
            _checked_policies.move_to_end(key)
            while len(_checked_policies) > CHECKED_POLICIES_SIZE:
                _checked_policies.popitem(last=False)
    return found


def checked_policy(definition):
    """
    The policy of `definition` (a Role's), or ``None`` when it is not a policy
    whose conditions can be evaluated (see :func:`_check`): policy JSON that
    :func:`~scoped_rbac.policy.policy_from_json` cannot read, an invalid
    condition (issue #17), a CEL expression that does not compile in the
    settings' environment, or an operator that is not registered
    (:func:`scoped_rbac.config.operators`). The one check of both front ends'
    writes, of the roles a user's policy is built from and of
    :attr:`Role.as_policy`.

    Checked once per content (its canonical JSON, see :func:`_cache_key`) and
    kept, at most :data:`CHECKED_POLICIES_SIZE` definitions, least recently used
    first out, until the settings change or an operator or CEL function is
    registered (:func:`scoped_rbac.config.registry_generation`). The node is
    shared: policies are immutable. A configuration error
    (``ConfigurationError``) propagates.
    """
    return _checked(definition)[0]


def _conditions(node):
    """Every condition of `node` and of the nodes below it."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield from current.conditions
        stack.extend(as_node(child) for child in current.children.values())


def is_valid_definition(definition) -> bool:
    """Whether `definition` is a policy whose conditions can be evaluated
    (:func:`checked_policy`)."""
    return checked_policy(definition) is not None

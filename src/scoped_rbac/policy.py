"""
RBAC policies.

A policy is a tree of :class:`PolicyNode` objects. Each node may allow everything
below it (``allow_all``), has named ``children`` that are followed by the keys of a
request (context, then action IRI, then resource type IRI), and has ``conditions``
(:class:`Expression` or :class:`Operator`) that are evaluated against the resource.
Policies are immutable; merging two (:meth:`Policy.sum_with`) is a logical OR that
returns a new policy.
"""

import enum
import functools
import json
import logging
import math
import reprlib
import warnings
from collections import namedtuple
from dataclasses import dataclass
from types import MappingProxyType

from . import config
from .cel import compile_expression
from .cel import evaluate as evaluate_cel
from .config import operators

logger = logging.getLogger(__name__)


class _ShortRepr(reprlib.Repr):
    def repr_int(self, value, level):
        if value.bit_length() > 256:  # Also beyond what Python writes as text.
            return f"<int of {value.bit_length()} bits>"
        return super().repr_int(value, level)


_SHORT = _ShortRepr()
_SHORT.maxlevel = 3
_SHORT.maxstring = 80
_SHORT.maxother = 80


def _short(value):
    """A repr of `value` short enough for an error message, however large or deep
    it is."""
    return _SHORT.repr(value)


Permission = namedtuple("Permission", "action, resource_type")

ANY = "*"
"""The key that matches any key at its level of a policy: any context, action IRI
or resource type IRI."""


class Decision(enum.Enum):
    """The outcome of evaluating a policy. ``UNDETERMINED`` means that a condition
    could not be decided, e.g. because the resource lacks a value it refers to.
    Only ``ALLOWED`` allows a request.
    """

    ALLOWED = "allowed"
    DENIED = "denied"
    UNDETERMINED = "undetermined"


def _decision(value):
    """The :class:`Decision` for ``True``, ``False`` or ``None`` (undetermined)."""
    if value is None:
        return Decision.UNDETERMINED
    return Decision.ALLOWED if value else Decision.DENIED


@dataclass(frozen=True)
class ConditionResult:
    """A condition evaluated by :meth:`Policy.explain`: the `condition` as policy
    JSON (``{"condition": ..., "message": ...}``), its `decision`, and its
    `message` (or ``None``)."""

    condition: dict
    decision: Decision
    message: str | None = None

    def to_json(self):
        return {**self.condition, "decision": self.decision.value}


@dataclass(frozen=True)
class Explanation:
    """The result of :meth:`Policy.explain`: the `decision` and the `conditions`
    (:class:`ConditionResult`) evaluated to reach it, in the order evaluated, each
    distinct condition once."""

    decision: Decision
    conditions: tuple = ()

    def to_json(self):
        return {
            "decision": self.decision.value,
            "conditions": [c.to_json() for c in self.conditions],
        }


@dataclass(frozen=True)
class ListScope:
    """Where a permission may be granted, as :meth:`RootPolicy.list_scope` finds
    from the shape of a policy, e.g. to filter a list.

    - `unrestricted`: it is granted outright in any context (:data:`ANY`), or the
      root allows all.
    - `outright`: the named contexts in which it is granted outright.
    - `conditional`: the named contexts in which a condition may grant it, but
      which do not grant it outright.
    - `conditional_anywhere`: a condition that applies in every context may grant
      it: one on the root, or a grant through the :data:`ANY` context that is not
      outright. ``False`` if `unrestricted`.
    """

    unrestricted: bool
    outright: frozenset[str]
    conditional: frozenset[str]
    conditional_anywhere: bool


class PolicyJSONError(ValueError):
    """Policy JSON that is not a policy (a ``ValueError``; an ``Exception`` before
    0.11.1, which callers catching ``Exception`` still catch)."""


class _NotAResourceCondition(PolicyJSONError, NotImplementedError):
    """An item of a list two levels down that is neither a resource name nor an
    operator configuration: a ``NotImplementedError`` too, as in 0.9.2."""


class Policy:
    """Base class of policies: :class:`PolicyNode` and the conditions
    :class:`Expression` and :class:`Operator`."""

    __slots__ = ("__weakref__",)  # Weak references, as before slots.

    def _check_unmade(self, slot):
        """Raise if `self` has been made (its `slot` is set): ``__init__`` cannot
        change a policy."""
        try:
            object.__getattribute__(self, slot)
        except AttributeError:
            return
        raise AttributeError(f"{type(self).__name__} is immutable")

    def evaluate(self, *keys, resource=None):
        """The :class:`Decision` for a request named by `keys` (context, action IRI,
        resource type IRI) on `resource`."""
        raise NotImplementedError()

    def should_allow(self, *keys, resource=None):
        """``True`` if, and only if, :meth:`evaluate` is ``ALLOWED``."""
        return self.evaluate(*keys, resource=resource) is Decision.ALLOWED

    def explain(self, *keys, resource=None):
        """The :class:`Explanation` of :meth:`evaluate`'s decision."""
        return as_node(self).explain(*keys, resource=resource)

    def sum_with(self, other_policy):
        """A new policy allowing what either this or `other_policy` allows."""
        return as_node(self).sum_with(other_policy)

    def __repr__(self):
        raise NotImplementedError()

    def to_json(self):
        raise NotImplementedError()


class Condition(Policy):
    """A condition on the resource: an :class:`Expression` or an :class:`Operator`,
    with an optional `message` describing it (e.g. for a client to show when it
    is not met). As a policy it applies whatever the keys of the request.

    A subclass of :class:`Expression` or :class:`Operator` is a host
    implementation: the wire format carries only its base condition, so a client
    evaluates that, not the subclass's own behaviour. Its class is part of its
    :attr:`identity`.
    """

    __slots__ = ("_text", "_identity", "message")

    def evaluate(self, *keys, resource=None):
        return self.evaluate_condition(resource)

    def evaluate_condition(self, resource):
        raise NotImplementedError()

    @property
    def is_valid(self):
        """False for a condition the policy JSON grammar does not allow (issue #17),
        which raises when it is evaluated: a CEL expression that is a JSON value
        but not a string, or an operator configuration whose ``"operator"`` is not
        a string."""
        raise NotImplementedError()

    def to_json(self):
        """The condition as in policy JSON: ``{"condition": ...}``, with its
        ``"message"`` if it has one. An invalid condition (see :attr:`is_valid`) is
        ``{"invalid": <its value>, "kind": "cel" | "operator"}`` instead."""
        if self.is_valid:
            json_condition = {"condition": self.condition_json()}
        else:
            json_condition = {"invalid": self.condition_json(), "kind": self.kind}
        if self.message is not None:
            json_condition["message"] = self.message
        return json_condition

    def _store(self, value, message):
        """Keep `value` (as made by :func:`_json_value`) and `message`: the
        condition cannot be changed afterwards, and readers get fresh copies."""
        object.__setattr__(self, "_text", json.dumps(value, allow_nan=False))
        object.__setattr__(self, "message", _message(message))
        object.__setattr__(
            self,
            "_identity",
            (type(self), self.kind, _canonical_json(value), self.message),
        )

    def _value(self):
        """A fresh copy of the condition's value."""
        return json.loads(self._text)

    def condition_json(self):
        """A copy of the value of the ``"condition"`` key of :meth:`to_json`."""
        return self._value()

    @property
    def identity(self):
        """What makes two conditions the same condition: their class and kind, the
        canonical JSON of their value (with sorted keys, so operators must not
        depend on the order of their configuration's keys; numbers by value, so
        ``1`` and ``1.0`` are the same, but ``true`` is not ``1``) and their
        message."""
        return self._identity

    def __setattr__(self, name, value):
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __delattr__(self, name):
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __eq__(self, other):
        if not isinstance(other, Condition):
            return NotImplemented
        return self.identity == other.identity

    def __hash__(self):
        return hash(self.identity)

    def __copy__(self):
        return self  # Immutable.

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        # Made again from its JSON value, so checked again.
        return (type(self), (self.condition_json(), self.message))


def _message(message):
    if message is not None and type(message) is not str:
        raise TypeError(
            f"A condition's message must be a string, not {_short(message)}"
        )
    if message is not None and _has_surrogate(message):
        raise ValueError(f"The message {_short(message)} has a lone surrogate")
    return message


def _has_surrogate(text):
    """True if the str `text` has a surrogate code point (U+D800 to U+DFFF),
    which JSON text cannot carry (I-JSON)."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


MAX_SAFE_INTEGER = 2**53 - 1
"""The largest integer a condition may hold: JavaScript numbers are exact only up
to it (I-JSON, RFC 7493)."""

MAX_DEPTH = 64
"""The most levels of lists and objects a condition's value may have (an operator
configuration being the first)."""


def _key_error(where, key):
    """The error for a `key` (of what is called `where`) that is not a str, or
    has a lone surrogate: ``TypeError`` or ``ValueError``."""
    if type(key) is str:
        return ValueError(
            f"{where} has the key {_short(key)}, which has a lone surrogate"
        )
    name = type(key).__name__
    article = "an" if name[:1].lower() in "aeiou" else "a"
    return TypeError(
        f"{where} has the key {_short(key)}, {article} {name}, which is not a str"
    )


def _key_is_valid(key):
    return type(key) is str and not _has_surrogate(key)


def _path_text(path):
    """The text of a `path`: a name, then keys and indexes."""
    return path[0] + "".join(f"[{_short(key)}]" for key in path[1:])


def _json_value(value, name):
    """A copy of `value` (called `name` in errors) made only of JSON values: dicts
    with string keys, lists, strings, ints, finite floats, booleans and None, with
    tuples made lists and numbers as I-JSON (RFC 7493) has them: an int must be
    within ±(2**53 - 1), and an integral float within that range is stored as an
    int (1.0 as 1, -0.0 as 0). Raises ``TypeError`` for any other type (exact
    types: e.g. neither a str subclass nor a lazy translation string is a string)
    and ``ValueError`` for a float that is not finite, a number out of range, lists
    and objects nested more than :data:`MAX_DEPTH` levels deep, or a value that
    contains itself. A value shared on several paths is checked once."""
    copied, _ = _json_copy(value, (name,), 0, {}, set())
    return copied


def _json_copy(item, path, depth, copies, enclosing):
    """(copy, height) of `item` at `depth` (0 for the value itself). `copies`
    holds each list or dict copied so far by id, with its height (levels of lists
    and dicts), so that a value shared on several paths is checked and copied
    once; `enclosing` holds the ids of the lists and dicts `item` is in."""
    kind = type(item)
    if kind is str:
        if _has_surrogate(item):
            raise ValueError(
                f"{_path_text(path)} has a lone surrogate, which is not JSON"
            )
        return item, 0
    if item is None or kind is bool:
        return item, 0
    if kind is int:
        if not -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
            raise ValueError(
                f"{_path_text(path)} is outside the I-JSON range of integers, "
                "±(2**53 - 1)"
            )
        return item, 0
    if kind is float:
        if not math.isfinite(item):
            raise ValueError(f"{_path_text(path)} is {item}, which is not JSON")
        if not -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
            # Integral, and not exactly an integer in JavaScript.
            raise ValueError(
                f"{_path_text(path)} is outside the I-JSON range of integers, "
                "±(2**53 - 1)"
            )
        if item.is_integer():
            return int(item), 0  # As JavaScript reads it: 1.0 is 1, -0.0 is 0.
        return item, 0
    if kind is list or kind is tuple or kind is dict:
        if id(item) in enclosing:
            raise ValueError(f"{_path_text(path)} contains itself")
        if depth == MAX_DEPTH:
            raise ValueError(
                f"{_path_text(path)} is nested more than {MAX_DEPTH} levels deep"
            )
        if id(item) in copies:
            copied, height = copies[id(item)]
            if depth + height > MAX_DEPTH:
                raise ValueError(
                    f"{_path_text(path)} is nested more than {MAX_DEPTH} levels deep"
                )
            return copied, height
        enclosing.add(id(item))
        height = 0
        if kind is not dict:
            copied = []
            for index, v in enumerate(item):
                value, child_height = _json_copy(
                    v, (*path, index), depth + 1, copies, enclosing
                )
                copied.append(value)
                height = max(height, child_height)
        else:
            for k in item:
                if not _key_is_valid(k):
                    raise _key_error(_path_text(path), k)

            copied = {}
            for k, v in item.items():
                copied[k], child_height = _json_copy(
                    v, (*path, k), depth + 1, copies, enclosing
                )
                height = max(height, child_height)
        enclosing.discard(id(item))
        copies[id(item)] = copied, height + 1
        return copied, height + 1
    raise TypeError(
        f"{_path_text(path)} is a {kind.__name__}, which is not a JSON value"
    )


def _canonical_json(value):
    """The JSON text of `value` (as made by :func:`_json_value`), with sorted keys,
    no spaces and only ASCII characters."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _condition_parts(json_condition, value_type):
    """`json_condition` as (value, message): either a bare value of `value_type` or
    a condition dict ``{"condition": value, "message": ...}``."""
    if isinstance(json_condition, dict) and "condition" in json_condition:
        return json_condition["condition"], json_condition.get("message")
    if isinstance(json_condition, value_type):
        return json_condition, None
    raise ValueError(f"Invalid condition {_short(json_condition)}")


class Expression(Condition):
    """A CEL expression condition (see :mod:`scoped_rbac.cel`). It is allowed when
    the expression is ``true`` for the resource, denied when ``false``, and
    undetermined when it cannot be evaluated (such as a missing value) or is not a
    boolean.
    """

    __slots__ = ("_is_text", "_compiled")
    kind = "cel"

    def __init__(self, expression, message=None):
        """`expression` is a CEL string; any other JSON value is kept as an invalid
        condition, which raises when evaluated (issue #17). Raises ``TypeError`` or
        ``ValueError`` (see :func:`_json_value`) for a value that is not JSON, and
        ``TypeError`` for a `message` that is not a string."""
        self._check_unmade("_text")
        is_text = type(expression) is str
        if is_text and _has_surrogate(expression):
            raise ValueError(
                f"The expression {_short(expression)} has a lone surrogate"
            )
        object.__setattr__(self, "_is_text", is_text)
        object.__setattr__(self, "_compiled", None)
        self._store(
            expression if is_text else _json_value(expression, "expression"), message
        )

    @property
    def expression(self):
        """The CEL expression (a copy, if it is not a string)."""
        return self._value()

    @property
    def compiled_expression(self):
        """The expression compiled in the current CEL environment
        (:func:`scoped_rbac.config.cel_environment`), and compiled again when that
        is another: settings configured or provided since, or an operator or CEL
        function registered since (an expression compiled before would not see
        it). ``cel.InvalidExpression`` if it does not compile."""
        environment = config.cel_environment()
        compiled = self._compiled
        if compiled is None or compiled[0] is not environment:
            # (environment, compiled) assigned whole: readers see a pair.
            compiled = (environment, compile_expression(self.expression, environment))
            object.__setattr__(self, "_compiled", compiled)
        return compiled[1]

    @property
    def compiled_expression_(self):
        """The expression as last compiled (perhaps in an environment no longer
        current), or ``None`` before; :attr:`compiled_expression` compiles it."""
        compiled = self._compiled
        return None if compiled is None else compiled[1]

    def evaluate_condition(self, resource):
        """Expects `resource` to be a mapping, ``None``, or have a ``to_cel()``
        method returning a mapping."""
        if hasattr(resource, "to_cel"):
            resource = resource.to_cel()
        return _decision(evaluate_cel(self.compiled_expression, resource))

    @property
    def is_valid(self):
        return self._is_text

    def __repr__(self):
        if self.message is None:
            return f"Expression {self.expression!r}"
        return f"Expression {self.expression!r} message={self.message!r}"

    @classmethod
    def from_json(cls, json_policy):
        """An Expression from a CEL string or a condition dict."""
        return cls(*_condition_parts(json_policy, str))


class RequestResource:
    """
    An object as the conditions of one request read it: a CEL expression reads
    `fields` (its ``to_cel()``, which may hold request-dependent values such as
    a RoleAssignment's ``user`` and ``role`` IRIs), an operator function gets
    `instance`, the object itself (as it always did).
    """

    __slots__ = ("instance", "fields")

    def __init__(self, instance, fields):
        self.instance = instance
        self.fields = fields

    def to_cel(self):
        return self.fields


class Operator(Condition):
    """A condition evaluated by a registered operator function (see
    :func:`scoped_rbac.config.operators`), configured by a dict whose ``"operator"``
    key names it. The function is called as ``function(resource, configuration)``:
    a result of ``None`` is undetermined, otherwise a truthy result allows and a
    falsy one denies.
    """

    __slots__ = ("operator_name", "operator")
    kind = "operator"

    def __init__(self, configuration, message=None):
        """`configuration` is a JSON object (a dict) and is copied (tuples become
        lists). Raises ``TypeError`` or ``ValueError`` (see :func:`_json_value`)
        if it is not JSON, and ``TypeError`` for a `message` that is not a
        string."""
        self._check_unmade("_text")
        if type(configuration) is not dict:
            raise TypeError(
                "An operator configuration must be a dict, not a "
                f"{type(configuration).__name__}"
            )
        configuration = _json_value(configuration, "configuration")
        object.__setattr__(self, "operator_name", configuration.get("operator"))
        object.__setattr__(self, "operator", None)
        self._store(configuration, message)

    @property
    def configuration(self):
        """A copy of the operator's configuration."""
        return self._value()

    @property
    def resolved_operator(self):
        return operators().get(self.operator_name)

    def evaluate_condition(self, resource):
        # The operator gets the object itself (not the fields CEL reads), and a
        # copy of the configuration, so that it cannot change the condition.
        if isinstance(resource, RequestResource):
            resource = resource.instance
        return _decision(self.resolved_operator(resource, self.configuration))

    @property
    def is_valid(self):
        return type(self.operator_name) is str

    def __repr__(self):
        if self.message is None:
            return json.dumps(self.configuration)
        return f"{json.dumps(self.configuration)} message={self.message!r}"

    @classmethod
    def from_json(cls, json_policy):
        """An Operator from its configuration dict or a condition dict."""
        return cls(*_condition_parts(json_policy, dict))


def _without_duplicates(conditions, seen=frozenset()):
    """The `conditions` whose identities are not in `seen`, without duplicates,
    and the identities of `seen` and of those conditions."""
    unique, added = [], set()
    for condition in conditions:
        if not isinstance(condition, Condition):
            raise TypeError(f"Not a condition: {_short(condition)}")
        identity = condition.identity
        if identity not in seen and identity not in added:
            added.add(identity)
            unique.append(condition)
    return tuple(unique), (seen | added if added else seen)


class PolicyNode(Policy):
    """The policy node. Immutable.

    - `allow_all`: allow every request that reaches this node. Such a node has no
      children or conditions (they would allow nothing more).
    - `children`: a read-only mapping of key to the node for requests whose next
      key it is.
    - `conditions`: a tuple of distinct conditions, any one of which allows.

    Evaluating a node for `keys` and a resource (Kleene OR, in this order, stopping
    at the first ``ALLOWED``): ``ALLOWED`` if `allow_all`; then the child for
    ``keys[0]`` and then the child for :data:`ANY` (``"*"``), each evaluated for the
    remaining keys; then each condition. Otherwise ``UNDETERMINED`` if any of
    those was, else ``DENIED``.
    """

    __slots__ = ("allow_all", "children", "conditions", "_condition_identities")

    def __init__(self, allow_all=False, children=None, conditions=()):
        self._check_unmade("_condition_identities")
        # Checked and kept from one copy, which no mapping can make differ.
        items = list((children or {}).items())
        for key, _ in items:
            if not _key_is_valid(key):
                raise _key_error("The policy", key)
        allow_all = bool(allow_all)
        if allow_all:
            items, conditions = [], ()
        children = {key: as_node(child) for key, child in items}
        self._set(allow_all, children, *_without_duplicates(conditions))

    def _set(self, allow_all, children, conditions, identities):
        object.__setattr__(self, "allow_all", allow_all)
        object.__setattr__(self, "children", MappingProxyType(children))
        object.__setattr__(self, "conditions", conditions)
        object.__setattr__(self, "_condition_identities", identities)

    @classmethod
    def _make(cls, children, conditions, identities):
        """A node that does not allow all, from children that are nodes and
        distinct conditions with their identities, which are not checked."""
        node = cls.__new__(cls)
        node._set(False, children, conditions, identities)
        return node

    def __copy__(self):
        return self  # Immutable.

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        return (type(self), (self.allow_all, dict(self.children), self.conditions))

    def __setattr__(self, name, value):
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __delattr__(self, name):
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __eq__(self, other):
        if not isinstance(other, PolicyNode):
            return NotImplemented
        return (
            self.allow_all == other.allow_all
            and dict(self.children) == dict(other.children)
            and self.conditions == other.conditions
        )

    def __hash__(self):
        return hash((self.allow_all, frozenset(self.children.items()), self.conditions))

    @property
    def is_empty(self):
        """True if this node has nothing: it allows nothing and evaluates
        nothing."""
        return not (self.allow_all or self.children or self.conditions)

    def evaluate(self, *keys, resource=None):
        return self._evaluate(keys, resource, None)

    def explain(self, *keys, resource=None):
        evaluated = []
        decision = self._evaluate(keys, resource, evaluated)
        results = []
        seen = set()
        for condition, condition_decision in evaluated:
            if condition.identity not in seen:
                seen.add(condition.identity)
                results.append(
                    ConditionResult(
                        condition.to_json(), condition_decision, condition.message
                    )
                )
        return Explanation(decision, tuple(results))

    def _children_for(self, key):
        """The children that match `key`: its own, then the one for any key. An
        unhashable key (e.g. a JSON object or list that a request body gives as
        its context) has no child of its own: only the one for any key."""
        try:
            hash(key)
        except TypeError:
            keys = (ANY,)
        else:
            keys = (key,) if key == ANY else (key, ANY)
        return tuple(self.children[k] for k in keys if k in self.children)

    def _evaluate(self, keys, resource, evaluated):
        """Evaluate, appending each (condition, decision) to `evaluated` unless it
        is None."""
        if self.allow_all:
            return Decision.ALLOWED
        undetermined = False
        if keys:
            for child in self._children_for(keys[0]):
                decision = child._evaluate(keys[1:], resource, evaluated)
                if decision is Decision.ALLOWED:
                    return decision
                undetermined = undetermined or decision is Decision.UNDETERMINED
        for condition in self.conditions:
            decision = condition.evaluate_condition(resource)
            if evaluated is not None:
                evaluated.append((condition, decision))
            if decision is Decision.ALLOWED:
                return decision
            undetermined = undetermined or decision is Decision.UNDETERMINED
        return Decision.UNDETERMINED if undetermined else Decision.DENIED

    def _grants_outright(self, keys):
        """True if `keys` reach an allow-all node through the children for them
        (named or :data:`ANY`), whatever the resource: no condition is
        evaluated."""
        if self.allow_all:
            return True
        return bool(keys) and any(
            child._grants_outright(keys[1:]) for child in self._children_for(keys[0])
        )

    def _may_grant(self, keys):
        """True if `keys` reach, through the children for them (named or
        :data:`ANY`), a node that allows all or has conditions, this node and the
        intermediate ones included: conditions at every level apply to the resource,
        as :meth:`_evaluate` evaluates them. No condition is evaluated."""
        if self.allow_all or self.conditions:
            return True
        return bool(keys) and any(
            child._may_grant(keys[1:]) for child in self._children_for(keys[0])
        )

    def sum_with(self, other_policy):
        other = as_node(other_policy)
        if other is self:  # Merging a node with itself adds nothing.
            return self
        if self.allow_all or other.is_empty:
            return self
        if other.allow_all or self.is_empty:
            return other
        children = self.children.copy()  # a dict: the mapping proxy's copy
        for key, child in other.children.items():
            mine = children.get(key)
            children[key] = child if mine is None else mine.sum_with(child)
        conditions, identities = self.conditions, self._condition_identities
        if other.conditions:
            added, identities = _without_duplicates(other.conditions, identities)
            conditions = conditions + added
        return PolicyNode._make(children, conditions, identities)

    def __repr__(self):
        return f"PolicyNode {self.to_json()!r}"

    def to_json(self):
        """The node as JSON: ``true`` if it allows all, ``false`` if it is empty,
        otherwise an object with ``"children"`` (keys sorted) and ``"conditions"``,
        each present only if non-empty."""
        if self.allow_all:
            return True
        if self.is_empty:
            return False
        node_json = {}
        if self.children:
            node_json["children"] = {
                key: self.children[key].to_json() for key in sorted(self.children)
            }
        if self.conditions:
            node_json["conditions"] = [c.to_json() for c in self.conditions]
        return node_json

    @classmethod
    def from_json(cls, node_json):
        """The node for :meth:`to_json`'s output."""
        if node_json is True:
            return POLICY_TRUE
        if node_json is False:
            return POLICY_FALSE
        children = {
            key: cls.from_json(child)
            for key, child in node_json.get("children", {}).items()
        }
        conditions = [condition_from_json(c) for c in node_json.get("conditions", [])]
        return cls(False, children, conditions)


POLICY_TRUE = PolicyNode(allow_all=True)
POLICY_FALSE = PolicyNode()


def as_node(policy):
    """`policy` as a :class:`PolicyNode`: a condition becomes a node with that one
    condition. Raises ``NotImplementedError`` for anything else."""
    if isinstance(policy, PolicyNode):
        return policy
    if isinstance(policy, Condition):
        return PolicyNode(conditions=(policy,))
    raise NotImplementedError(f"Unsupported type {type(policy)}")


def condition_from_json(json_condition):
    """The condition for a condition dict ``{"condition": <CEL string or operator
    configuration>, "message": <string>}`` (the message is optional), or for an
    invalid condition's ``{"invalid": ..., "kind": ..., "message": ...}`` (see
    :meth:`Condition.to_json`). Raises ``ValueError`` for anything else."""
    try:
        condition = _condition_from_json(json_condition)
    except (TypeError, ValueError):  # A value that is not JSON.
        condition = None
    if condition is None:
        raise ValueError(f"Invalid condition {_short(json_condition)}")
    return condition


def _condition_from_json(json_condition):
    if (
        type(json_condition) is not dict
        or type(json_condition.get("message", "")) is not str
    ):
        return None
    message = json_condition.get("message")
    keys = set(json_condition) - {"message"}
    if keys == {"condition"}:
        value = json_condition["condition"]
        if type(value) is str:
            return Expression(value, message)
        if type(value) is dict and type(value.get("operator")) is str:
            return Operator(value, message)
    if keys == {"invalid", "kind"}:
        value, kind = json_condition["invalid"], json_condition["kind"]
        if kind == Expression.kind and type(kind) is str:
            condition = Expression(value, message)
        elif kind == Operator.kind and type(kind) is str and type(value) is dict:
            condition = Operator(value, message)
        else:
            return None
        if not condition.is_valid:
            return condition
    return None


# Deprecated constructors of the node classes before 0.10. Each returns the
# equivalent PolicyNode.


def _warn_deprecated(name):
    warnings.warn(
        f"{name} is deprecated and returns a PolicyNode; build policies with "
        "policy_from_json or PolicyNode.",
        DeprecationWarning,
        stacklevel=3,
    )


def _merged(policies, merges=None):
    """The merge of `policies`, in order: the same as merging them one by one,
    but in one pass. `merges` holds the merges made so far in this pass, by the
    ids of their nodes in order, so that the same nodes merged in the same order
    under many keys are merged once: e.g. the same roles assigned in many
    contexts, which ``policy_for`` puts in role order. (The order matters, since
    it is the order of the conditions. So the same nodes in a different order
    under each key, as ``build_policy`` may be given, are merged once per order:
    an accepted cost.)"""
    if merges is None:
        merges = {}
    nodes = [as_node(p) for p in policies]
    nodes = [node for node in nodes if not node.is_empty]
    # A node merged again adds nothing (OR is idempotent), so each is read once,
    # e.g. a role assigned in many contexts.
    seen = set()
    nodes = [node for node in nodes if not (id(node) in seen or seen.add(id(node)))]
    key = tuple(map(id, nodes))
    if key not in merges:
        # The nodes are kept with their merge, so that their ids stay theirs.
        merges[key] = _merged_nodes(nodes, merges), nodes
    return merges[key][0]


def _merged_nodes(nodes, merges):
    if not nodes:
        return POLICY_FALSE
    for node in nodes:
        if node.allow_all:
            return node
    if len(nodes) == 1:
        return nodes[0]
    grouped = {}
    for node in nodes:
        for key, child in node.children.items():
            grouped.setdefault(key, []).append(child)
    conditions, identities = _without_duplicates(
        condition for node in nodes for condition in node.conditions
    )
    return PolicyNode._make(
        {key: _merged(children, merges) for key, children in grouped.items()},
        conditions,
        identities,
    )


def PolicyTrue():
    """Deprecated: use :data:`POLICY_TRUE`."""
    _warn_deprecated("PolicyTrue")
    return POLICY_TRUE


def PolicyFalse():
    """Deprecated: use :data:`POLICY_FALSE`."""
    _warn_deprecated("PolicyFalse")
    return POLICY_FALSE


def PolicySet(*args):
    """Deprecated: a :class:`PolicyNode` allowing everything under each key."""
    _warn_deprecated("PolicySet")
    for key in args:  # Each, before a dict can merge keys equal to it.
        if not _key_is_valid(key):
            raise _key_error("The policy", key)
    return PolicyNode(children={key: POLICY_TRUE for key in args})


def PolicyDict(policy_dict):
    """Deprecated: a :class:`PolicyNode` with `policy_dict` as its children."""
    _warn_deprecated("PolicyDict")
    return PolicyNode(children=policy_dict)


def ExpressionList(*args):
    """Deprecated: a :class:`PolicyNode` merging the given policies (usually
    conditions)."""
    _warn_deprecated("ExpressionList")
    return _merged(args)


def CompoundPolicy(policy_dict=None, policy_set=None, expressions=None):
    """Deprecated: a :class:`PolicyNode` merging the given policies."""
    _warn_deprecated("CompoundPolicy")
    return _merged(p for p in (policy_dict, policy_set, expressions) if p is not None)


def _set(*keys):
    for key in keys:  # Each, before a dict can merge keys equal to it.
        _check_key(key)
    return PolicyNode(children={key: POLICY_TRUE for key in keys})


def _dict(policy_dict):
    return PolicyNode(children=policy_dict)


class _InvalidPolicyKey(Exception):
    """Internal to the parser: a key of policy JSON that is not valid (see
    :func:`_key_error`), with its path, filled in as the error leaves each level.
    :func:`policy_from_json` raises it as ``TypeError`` or ``ValueError``."""

    def __init__(self, key):
        super().__init__(key)
        self.key = key
        self.path = []  # From the innermost level out.


def _check_key(key):
    if not _key_is_valid(key):
        raise _InvalidPolicyKey(key)


def _parsed(items, parse):
    """{key: parse(value)} for the (key, value) `items` of policy JSON, checking
    each key."""
    parsed = {}
    for key, value in items:
        _check_key(key)
        try:
            parsed[key] = parse(value)
        except _InvalidPolicyKey as e:
            e.path.append(key)
            raise
    return parsed


def _parsed_list(items, parse):
    """The merge of parse(item) for the `items` of a list in policy JSON."""
    parsed = []
    for index, item in enumerate(items):
        try:
            parsed.append(parse(item))
        except _InvalidPolicyKey as e:
            e.path.append(index)
            raise
    return _merged(parsed)


def _policy_from_json(json_policy):
    """Build a complete policy for a RBAC context (``Policy`` in the grammar of
    :func:`_action_policy_from_json`). Raises ``TypeError`` for a key that is not
    a str, and ``ValueError`` for one with a lone surrogate, naming its place."""
    if isinstance(json_policy, bool):
        return policy_from_bool(json_policy)
    elif isinstance(json_policy, str):
        return _set(json_policy)
    elif isinstance(json_policy, list):
        return _policy_from_action_policy_list(json_policy)
    elif isinstance(json_policy, dict) and "condition" in json_policy:
        return as_node(_policy_from_condition(json_policy))
    elif isinstance(json_policy, dict):
        return _dict(_parsed(json_policy.items(), _action_policy_from_json))
    else:
        raise PolicyJSONError(f"Invalid policy content {_short(json_policy)}")


def _action_policy_from_json(json_policy):
    """The structure of policy JSON in something like BNF, as the parser reads
    it (the names are those of a settings default, whose top keys are contexts;
    a role definition's are actions, one level up):
    ```
    Policy: Bool | Condition | String::Key | ActionPolicyList |
    { (String::Key: ActionPolicy)* }
    ActionPolicy: Bool | String::ActionName | ActionPolicyList | ActionPolicyDict
    ActionPolicyList: [ (String::ActionName | ActionCondition)* ]
    ActionCondition: { (String::ActionName: ConditionObject | Expr)* }
    ActionPolicyDict: { (String::ActionName: (Bool | Condition |
    String::ResourceName | ResourcePolicyList | ResourcePolicyDict))* }
    ResourcePolicyList: [ (String::ResourceName | ResourceCondition)* ]
    ResourcePolicyDict: { (String::ResourceName: (Bool | Expr))* }
    ResourceCondition: OperatorConfig |
    { (String::ResourceName: ConditionObject | OperatorConfig | Expr)* },
    without a 'condition' key
    Condition: { 'condition': Expr | OperatorConfig, ['message': String], ... }
    ConditionObject: { 'condition': Expr | OperatorConfig, ['message': String] }
    OperatorConfig: { 'operator': String::OperatorName, additionalProperties... }
    Expr: String::CEL
    ```
    A ``Policy``, ``ActionPolicyDict`` or ``Condition`` object with a
    ``'condition'`` key is a ``Condition`` (whatever its other keys); an
    ``ActionPolicy`` object is an ``ActionPolicyDict`` even with one (its key
    ``'condition'`` names an action). Where the grammar wants an ``Expr``,
    another JSON value is kept as an invalid condition, which raises when it is
    evaluated (issue #17); so is a ``'condition'`` value that is neither.
    """
    if isinstance(json_policy, bool):
        return policy_from_bool(json_policy)
    elif isinstance(json_policy, str):
        return _set(json_policy)
    elif isinstance(json_policy, list):
        return _policy_from_action_policy_list(json_policy)
    elif isinstance(json_policy, dict):
        return _policy_from_action_policy_dict(json_policy)
    else:
        raise PolicyJSONError(f"Invalid policy content {_short(json_policy)}")


def _policy_from_action_policy_list(policy_list):
    """
    ```
    ActionPolicyList: [ (String::ActionName | ActionCondition)* ]
    ```
    """

    def as_policy(x):
        if isinstance(x, str):
            return _set(x)
        else:
            return _policy_from_action_condition(x)

    return _parsed_list(policy_list, as_policy)


def _policy_from_action_policy_dict(policy_dict):
    """
    ```
    ActionPolicyDict: { (String::ActionName: (Bool | Condition |
    String::ResourceName | ResourcePolicyList | ResourcePolicyDict))* }
    ```
    """

    def as_policy(x):
        if isinstance(x, bool):
            return policy_from_bool(x)
        elif isinstance(x, str):
            return _set(x)
        elif isinstance(x, dict) and "condition" in x:
            return _policy_from_condition(x)
        elif isinstance(x, list):
            return _policy_from_resource_policy_list(x)
        elif isinstance(x, dict):
            return _policy_from_resource_policy_dict(x)
        else:
            raise PolicyJSONError(f"Invalid action policy dictionary value {_short(x)}")

    return _dict(_parsed(policy_dict.items(), as_policy))


def _policy_from_action_condition(action_condition):
    """
    ```
    ActionCondition: { (String::ActionName: ConditionObject | Expr)* }
    ```
    """

    def as_condition(value):
        if _is_condition_object(value):
            return _policy_from_condition(value)
        return Expression(value)

    if not isinstance(action_condition, dict):
        raise TypeError(
            "An action list item must be an action name or an object, not "
            f"{_short(action_condition)}"
        )
    return _dict(_parsed(action_condition.items(), as_condition))


def _policy_from_resource_policy_list(policy_list):
    """
    ```
    ResourcePolicyList: [ (String::ResourceName | ResourceCondition)* ]
    ```
    """

    def as_policy(x):
        if isinstance(x, str):
            return _set(x)
        else:
            return _policy_from_resource_condition(x)

    return _parsed_list(policy_list, as_policy)


def _policy_from_resource_policy_dict(policy_dict):
    """
    ```
    ResourcePolicyDict: { (String::ResourceName: (Bool | Expr))* }
    ```
    """

    def as_policy(x):
        if isinstance(x, bool):
            return policy_from_bool(x)
        else:
            return Expression(x)

    return _dict(_parsed(policy_dict.items(), as_policy))


def _policy_from_resource_condition(resource_condition):
    """
    ```
    ResourceCondition: OperatorConfig |
    { (String::ResourceName: ConditionObject | OperatorConfig | Expr)* },
    without a 'condition' key
    ```
    An object with ``"operator"`` is an operator configuration (a condition);
    an object with ``"condition"`` (a condition object, whose keys would
    otherwise name resource types ``"condition"`` and ``"message"``) is not a
    ``ResourceCondition``; any other object maps resource names (checked as
    every key is) to their condition: a condition object, an operator
    configuration, or else an expression (a CEL string; another value is an
    invalid condition, issue #17). What is not a ``ResourceCondition`` raises a
    ``PolicyJSONError`` that is also a ``NotImplementedError``, as in 0.9.2.
    """

    def as_condition(value):
        if isinstance(value, dict) and "operator" in value:
            return Operator(value)
        if _is_condition_object(value):
            return _policy_from_condition(value)
        return Expression(value)

    if isinstance(resource_condition, dict) and "operator" in resource_condition:
        return Operator(resource_condition)
    if isinstance(resource_condition, dict) and "condition" not in resource_condition:
        return _dict(_parsed(resource_condition.items(), as_condition))
    raise _NotAResourceCondition(
        "A resource list item must be a resource name, an object mapping resource "
        "names to conditions (without a 'condition' key) or an operator "
        f"configuration, not {_short(resource_condition)}"
    )


def _policy_from_condition(condition):
    """
    ```
    Condition: { 'condition': Expr | OperatorConfig, ['message': String], ... }
    ```
    A value that is neither (which the grammar does not allow, issue #17) is kept
    as an Expression, which fails when it is evaluated.
    """
    condition_value = condition.get("condition")
    message = condition.get("message")
    if type(message) is not str or _has_surrogate(message):
        message = None  # As before messages, a message that is not a string is ignored.
    if isinstance(condition_value, dict) and "operator" in condition_value:
        return Operator(condition_value, message)
    return Expression(condition_value, message)


def _is_condition_object(value):
    """True for exactly ``{"condition": ...}``, optionally with ``"message"``."""
    return (
        isinstance(value, dict)
        and "condition" in value
        and set(value) <= {"condition", "message"}
    )


def _entry_point(parse):
    """The public `parse`: with a key error raised as ``TypeError`` or
    ``ValueError``, naming its place in the policy JSON given."""

    @functools.wraps(parse)  # Also its signature, which the call passes on.
    def parse_policy_json(*args, **kwargs):
        try:
            return parse(*args, **kwargs)
        except _InvalidPolicyKey as e:
            where = _path_text(("policy JSON", *reversed(e.path)))
            raise _key_error(where, e.key) from None

    parse_policy_json.__name__ = parse_policy_json.__qualname__ = parse.__name__[1:]
    return parse_policy_json


policy_from_json = _entry_point(_policy_from_json)
action_policy_from_json = _entry_point(_action_policy_from_json)
policy_from_action_policy_list = _entry_point(_policy_from_action_policy_list)
policy_from_action_policy_dict = _entry_point(_policy_from_action_policy_dict)
policy_from_action_condition = _entry_point(_policy_from_action_condition)
policy_from_resource_policy_list = _entry_point(_policy_from_resource_policy_list)
policy_from_resource_policy_dict = _entry_point(_policy_from_resource_policy_dict)
policy_from_resource_condition = _entry_point(_policy_from_resource_condition)
policy_from_condition = _entry_point(_policy_from_condition)


def policy_from_bool(b):
    if b:
        return POLICY_TRUE
    else:
        return POLICY_FALSE


class RootPolicy:
    """A user's effective policy: :attr:`policy` is a node whose keys are contexts,
    then action IRIs, then resource type IRIs."""

    __slots__ = ("policy", "__weakref__")

    def __init__(self):
        self.policy = POLICY_FALSE

    def evaluate(self, permission, context_id, resource=None):
        """The :class:`Decision` for `permission` in `context_id` on `resource`."""
        return self.policy.evaluate(context_id, *permission, resource=resource)

    def should_allow(self, permission, context_id, resource=None):
        """``True`` if, and only if, :meth:`evaluate` is ``ALLOWED``."""
        return self.evaluate(permission, context_id, resource) is Decision.ALLOWED

    def explain(self, permission, context_id, resource=None):
        """The :class:`Explanation` of :meth:`evaluate`'s decision: it and every
        condition evaluated to reach it, with its decision and message."""
        return self.policy.explain(context_id, *permission, resource=resource)

    def add_json_policy_for_context(self, json_policy, context):
        return self.add_policy_for_context(policy_from_json(json_policy), context)

    def add_policy_for_context(self, policy, context):
        self.add_policy(PolicyNode(children={context: policy}))
        return self

    def add_policy(self, policy):
        self.policy = self.policy.sum_with(policy)
        return self

    def add_policies(self, policies):
        """Add each of `policies`, in order, in one pass: the same as
        :meth:`add_policy` for each, but in time linear in their size."""
        self.policy = _merged([self.policy, *policies])
        return self

    def __repr__(self):
        return f"RootPolicy {repr(self.policy)}"

    def to_json(self):
        """The policy in the wire format, e.g. for a client to evaluate it.

        An object keyed by context, whose values are objects keyed by action IRI,
        whose values are objects keyed by resource type IRI, whose values (leaves)
        are ``true`` (allowed) or ``{"conditions": [<condition>, ...]}`` (allowed
        if any condition is). A condition is as in policy JSON:
        ``{"condition": <CEL string or operator configuration>}``, with an optional
        ``"message"``. At each level the key :data:`ANY` (``"*"``) applies to every
        name, in addition to the name's own key: a grant or condition that applies
        whatever the remaining keys is under a chain of ``"*"`` keys. Leaves that
        grant nothing, and then empty objects, are left out; keys are sorted.

        For example, a superuser's policy is ``{"*": {"*": {"*": true}}}``.
        """
        return _wire_json(_wire_node(self.policy, 0), 0)

    @classmethod
    def from_json(cls, wire):
        """The RootPolicy for :meth:`to_json`'s wire format, for clients and tests.
        For a policy whose conditions are plain :class:`Expression` and
        :class:`Operator` instances, it evaluates and explains every request as the
        original did, and :meth:`to_json` is a fixpoint (a subclass of either is
        read back as its base condition). Its :meth:`list_scope` and
        :meth:`get_contexts_for` may differ in one way: contexts whose entries
        grant nothing are left out of the wire format, so they are no longer
        listed as conditional where a condition applies in every context. Raises
        ``ValueError`` if `wire` is not in that format."""
        root = cls()
        root.policy = _node_from_wire(wire, ())
        return root

    def list_scope(self, permission, *, exclude=()):
        """The :class:`ListScope` of `permission`: where it may be granted, from the
        shape of the policy alone (no condition is evaluated). Each named context
        is classified as :meth:`should_allow` matches it: through its own entry,
        the :data:`ANY` context's, and the conditions of the root. Contexts in
        `exclude` (e.g. ``SOME_CONTEXT``) are left out of both sets; a single
        string is one context."""
        if isinstance(exclude, str):
            exclude = (exclude,)
        root = self.policy
        keys = tuple(permission)
        unrestricted = root._grants_outright((ANY, *keys))
        outright, conditional = set(), set()
        for context in root.children:
            if context == ANY or context in exclude:
                continue
            if root._grants_outright((context, *keys)):
                outright.add(context)
            elif root._may_grant((context, *keys)):
                conditional.add(context)
        return ListScope(
            unrestricted=unrestricted,
            outright=frozenset(outright),
            conditional=frozenset(conditional),
            conditional_anywhere=not unrestricted and root._may_grant((ANY, *keys)),
        )

    def get_contexts_for(self, permission):
        """The contexts a GET list for `permission` is restricted to, or ``None``
        for no restriction (issue #5).

        - ``None`` if the policy allows everything or grants `permission` in any
          context (:data:`ANY`) without conditions.
        - Otherwise, sorted, the named contexts (including ``__SOME_CONTEXT__``)
          in which `permission` may be granted, outright or by a condition (see
          :meth:`list_scope`), which may be none. A condition that applies in
          every context (top-level, or in :data:`ANY`) does not leave the list
          unrestricted, so filtering fails closed.

        With such a condition, objects in contexts not named in the policy are
        not in the returned list, though the condition may grant the permission
        on them: use :meth:`list_scope` (its ``conditional_anywhere``) to find
        them.
        """
        scope = self.list_scope(permission)
        if scope.unrestricted:
            return None
        return sorted(scope.outright | scope.conditional)


WIRE_DEPTH = 3
"""The keys of a request in the wire format: context, action IRI, resource type
IRI."""


def _any_chain(leaf, depth):
    """A node at `depth` whose chain of :data:`ANY` keys leads to `leaf` at
    :data:`WIRE_DEPTH`."""
    if depth == WIRE_DEPTH:
        return leaf
    return PolicyNode(children={ANY: _any_chain(leaf, depth + 1)})


def _wire_node(node, depth, made=None):
    """`node` at `depth` with what the wire format holds: allow-all and conditions
    only at :data:`WIRE_DEPTH`, those of a node above it moved down the
    :data:`ANY` chain (after the grants of its :data:`ANY` child, so that the order
    of evaluation is kept), no children below it, and no empty nodes. `made` holds
    the nodes made so far in this pass, by the id of the node and depth they are
    for, so that a node in many places (e.g. a role assigned in many contexts) is
    made once."""
    if made is None:
        made = {}
    key = (id(node), depth)
    if key not in made:
        # The node is kept with what was made for it, so that its id stays its.
        made[key] = _wire_node_for(node, depth, made), node
    return made[key][0]


def _wire_node_for(node, depth, made):
    if depth == WIRE_DEPTH:
        return PolicyNode(node.allow_all, {}, node.conditions)
    children = {
        key: _wire_node(child, depth + 1, made) for key, child in node.children.items()
    }
    own = PolicyNode(node.allow_all, {}, node.conditions)
    if not own.is_empty:
        chain = _any_chain(own, depth + 1)
        children[ANY] = children[ANY].sum_with(chain) if ANY in children else chain
    return PolicyNode(
        children={key: child for key, child in children.items() if not child.is_empty}
    )


def _wire_json(node, depth):
    if depth == WIRE_DEPTH:
        if node.allow_all:
            return True
        return {"conditions": [condition.to_json() for condition in node.conditions]}
    return {
        key: _wire_json(node.children[key], depth + 1) for key in sorted(node.children)
    }


def _node_from_wire(wire, path):
    def invalid(reason):
        raise ValueError(
            f"Invalid policy wire format at {_short(list(path))}: {reason}"
        )

    if len(path) == WIRE_DEPTH:
        if wire is True:
            return POLICY_TRUE
        if not (type(wire) is dict and set(wire) == {"conditions"}):
            invalid('a leaf must be true or {"conditions": [...]}')
        if type(wire["conditions"]) is not list:
            invalid("conditions must be a list")
        try:
            return PolicyNode(
                conditions=[condition_from_json(c) for c in wire["conditions"]]
            )
        except ValueError as e:
            invalid(str(e))
    if type(wire) is not dict:
        invalid("expected an object")
    if not all(type(key) is str and not _has_surrogate(key) for key in wire):
        invalid("keys must be strings, without lone surrogates")
    return PolicyNode(
        children={
            key: _node_from_wire(value, (*path, key)) for key, value in wire.items()
        }
    )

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
import json
import logging
import math
import warnings
from collections import namedtuple
from dataclasses import dataclass
from types import MappingProxyType

from .cel import compile_expression
from .cel import evaluate as evaluate_cel
from .conf import operators

logger = logging.getLogger(__name__)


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


class Policy:
    """Base class of policies: :class:`PolicyNode` and the conditions
    :class:`Expression` and :class:`Operator`."""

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
    """

    message = None

    def evaluate(self, *keys, resource=None):
        return self.evaluate_condition(resource)

    def evaluate_condition(self, resource):
        raise NotImplementedError()

    def condition_json(self):
        """The value of the ``"condition"`` key of :meth:`to_json`."""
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

    @property
    def identity(self):
        """What makes two conditions the same condition: their class and kind, the
        canonical JSON of their value (so JSON types count: ``1``, ``1.0`` and
        ``true`` differ) and their message. Computed once: conditions are not to be
        changed once made. The keys of an operator configuration are sorted, so
        operators must not depend on their order."""
        identity = self.__dict__.get("_identity")
        if identity is None:
            identity = (
                type(self),
                self.kind,
                _canonical_json(self.condition_json()),
                self.message,
            )
            self.__dict__["_identity"] = identity
        return identity

    def __eq__(self, other):
        if not isinstance(other, Condition):
            return NotImplemented
        return self.identity == other.identity

    def __hash__(self):
        return hash(self.identity)

    def __copy__(self):
        return self  # Conditions are not to be changed once made.

    def __deepcopy__(self, memo):
        return self

    def __getstate__(self):
        # Without what is computed from the rest: the compiled expression and
        # the identity.
        state = dict(self.__dict__)
        state.pop("compiled_expression_", None)
        state.pop("_identity", None)
        return state


def _message(message):
    if message is not None and type(message) is not str:
        raise TypeError(f"A condition's message must be a string, not {message!r}")
    return message


_DONE = object()

MAX_SAFE_INTEGER = 2**53 - 1
"""The largest integer a condition may hold: JavaScript numbers are exact only up
to it (I-JSON, RFC 7493)."""


def _path_text(path):
    """The text of a `path` built by :func:`_json_value`: (parent, key) pairs."""
    keys = []
    while isinstance(path, tuple):
        path, key = path
        keys.append(f"[{key!r}]")
    return path + "".join(reversed(keys))


def _json_value(value, name):
    """A copy of `value` (called `name` in errors) made only of JSON values: dicts
    with string keys, lists, strings, ints, finite floats, booleans and None, with
    tuples made lists and numbers as I-JSON (RFC 7493) has them: an int must be
    within ±(2**53 - 1), and an integral float within that range is stored as an
    int (1.0 as 1, -0.0 as 0). Raises ``TypeError`` for any other type (exact
    types: e.g. neither a str subclass nor a lazy translation string is a string)
    and ``ValueError`` for a float that is not finite, an int out of range or a
    value that contains itself. Iterative, so a deep value does not overflow the
    stack."""
    result = [None]
    enclosing = set()  # The ids of the lists and dicts being copied.
    pending = [(value, name, result, 0)]
    while pending:
        item, path, target, key = pending.pop()
        if item is _DONE:
            enclosing.discard(path)
            continue
        kind = type(item)
        if item is None or kind is bool or kind is str:
            target[key] = item
        elif kind is int:
            if not -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
                raise ValueError(
                    f"{_path_text(path)} is outside the I-JSON range of integers, "
                    "±(2**53 - 1)"
                )
            target[key] = item
        elif kind is float:
            if not math.isfinite(item):
                raise ValueError(f"{_path_text(path)} is {item}, which is not JSON")
            if item.is_integer() and -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
                item = int(item)  # As JavaScript reads it: 1.0 is 1, -0.0 is 0.
            target[key] = item
        elif kind is list or kind is tuple or kind is dict:
            if id(item) in enclosing:
                raise ValueError(f"{_path_text(path)} contains itself")
            enclosing.add(id(item))
            pending.append((_DONE, id(item), None, None))
            if kind is dict:
                copied = {}
                for k, v in item.items():
                    if type(k) is not str:
                        raise TypeError(
                            f"{_path_text(path)} has the key {k!r}, a "
                            f"{type(k).__name__}, which is not a str"
                        )
                    copied[k] = None
                    pending.append((v, (path, k), copied, k))
            else:
                copied = [None] * len(item)
                for index, v in enumerate(item):
                    pending.append((v, (path, index), copied, index))
            target[key] = copied
        else:
            raise TypeError(
                f"{_path_text(path)} is a {kind.__name__}, which is not a JSON value"
            )
    return result[0]


def _canonical_json(value):
    """The JSON text of `value` (as made by :func:`_json_value`) with sorted keys
    and no spaces, as ``json.dumps(value, sort_keys=True, separators=(",", ":"))``
    writes it. Iterative, so a deep value does not overflow the stack."""
    parts = []
    pending = [(False, value)]
    while pending:
        is_text, item = pending.pop()
        if is_text:
            parts.append(item)
        elif type(item) is list:
            parts.append("[")
            pending.append((True, "]"))
            for index in range(len(item) - 1, -1, -1):
                pending.append((False, item[index]))
                if index:
                    pending.append((True, ","))
        elif type(item) is dict:
            parts.append("{")
            pending.append((True, "}"))
            keys = sorted(item)
            for position in range(len(keys) - 1, -1, -1):
                pending.append((False, item[keys[position]]))
                pending.append((True, json.dumps(keys[position]) + ":"))
                if position:
                    pending.append((True, ","))
        else:
            parts.append(json.dumps(item))
    return "".join(parts)


def _condition_parts(json_condition, value_type):
    """`json_condition` as (value, message): either a bare value of `value_type` or
    a condition dict ``{"condition": value, "message": ...}``."""
    if isinstance(json_condition, dict) and "condition" in json_condition:
        return json_condition["condition"], json_condition.get("message")
    if isinstance(json_condition, value_type):
        return json_condition, None
    raise ValueError(f"Invalid condition {json_condition!r}")


class Expression(Condition):
    """A CEL expression condition (see :mod:`scoped_rbac.cel`). It is allowed when
    the expression is ``true`` for the resource, denied when ``false``, and
    undetermined when it cannot be evaluated (such as a missing value) or is not a
    boolean.
    """

    kind = "cel"
    compiled_expression_ = None

    def __init__(self, expression, message=None):
        """`expression` is a CEL string; any other JSON value is kept as an invalid
        condition, which raises when evaluated (issue #17). Raises ``TypeError`` or
        ``ValueError`` (see :func:`_json_value`) for a value that is not JSON, and
        ``TypeError`` for a `message` that is not a string."""
        self.expression = (
            expression
            if type(expression) is str
            else _json_value(expression, "expression")
        )
        self.message = _message(message)
        self.compiled_expression_ = None

    @property
    def compiled_expression(self):
        if self.compiled_expression_ is None:
            self.compiled_expression_ = compile_expression(self.expression)
        return self.compiled_expression_

    def evaluate_condition(self, resource):
        """Expects `resource` to be a mapping, ``None``, or have a ``to_cel()``
        method returning a mapping."""
        if hasattr(resource, "to_cel"):
            resource = resource.to_cel()
        return _decision(evaluate_cel(self.compiled_expression, resource))

    def condition_json(self):
        return self.expression

    @property
    def is_valid(self):
        return type(self.expression) is str

    def __repr__(self):
        if self.message is None:
            return f"Expression {self.expression!r}"
        return f"Expression {self.expression!r} message={self.message!r}"

    @classmethod
    def from_json(cls, json_policy):
        """An Expression from a CEL string or a condition dict."""
        return cls(*_condition_parts(json_policy, str))


class Operator(Condition):
    """A condition evaluated by a registered operator function (see
    :func:`scoped_rbac.conf.operators`), configured by a dict whose ``"operator"``
    key names it. The function is called as ``function(resource, configuration)``:
    a result of ``None`` is undetermined, otherwise a truthy result allows and a
    falsy one denies.
    """

    kind = "operator"

    def __init__(self, configuration, message=None):
        """`configuration` is a JSON object (a dict) and is copied (tuples become
        lists). Raises ``TypeError`` or ``ValueError`` (see :func:`_json_value`)
        if it is not JSON, and ``TypeError`` for a `message` that is not a
        string."""
        if type(configuration) is not dict:
            raise TypeError(
                f"An operator configuration must be a dict, not {configuration!r}"
            )
        self.configuration = _json_value(configuration, "configuration")
        self.message = _message(message)
        self.operator_name = configuration.get("operator", None)
        self.operator = None

    @property
    def resolved_operator(self):
        return operators().get(self.operator_name)

    def evaluate_condition(self, resource):
        return _decision(self.resolved_operator(resource, self.configuration))

    def condition_json(self):
        return self.configuration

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
            raise TypeError(f"Not a condition: {condition!r}")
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
        allow_all = bool(allow_all)
        if allow_all:
            children, conditions = {}, ()
        children = {key: as_node(child) for key, child in (children or {}).items()}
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
        """The children that match `key`: its own, then the one for any key."""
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

    def sum_with(self, other_policy):
        other = as_node(other_policy)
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
    if isinstance(json_condition, dict) and isinstance(
        json_condition.get("message", ""), str
    ):
        message = json_condition.get("message")
        keys = set(json_condition) - {"message"}
        if keys == {"condition"}:
            value = json_condition["condition"]
            if isinstance(value, str):
                return Expression(value, message)
            if isinstance(value, dict) and isinstance(value.get("operator"), str):
                return Operator(value, message)
        if keys == {"invalid", "kind"}:
            value, kind = json_condition["invalid"], json_condition["kind"]
            if kind == Expression.kind:
                condition = Expression(value, message)
            elif kind == Operator.kind and isinstance(value, dict):
                condition = Operator(value, message)
            else:
                condition = None
            if condition is not None and not condition.is_valid:
                return condition
    raise ValueError(f"Invalid condition {json_condition!r}")


# Deprecated constructors of the node classes before 0.10. Each returns the
# equivalent PolicyNode.


def _warn_deprecated(name):
    warnings.warn(
        f"{name} is deprecated and returns a PolicyNode; build policies with "
        "policy_from_json or PolicyNode.",
        DeprecationWarning,
        stacklevel=3,
    )


def _merged(policies):
    """The merge of `policies`, in order: the same as merging them one by one,
    but in one pass."""
    nodes = [as_node(p) for p in policies]
    nodes = [node for node in nodes if not node.is_empty]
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
        {key: _merged(children) for key, children in grouped.items()},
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
    return _set(*args)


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
    return PolicyNode(children={key: POLICY_TRUE for key in keys})


def _dict(policy_dict):
    return PolicyNode(children=policy_dict)


def policy_from_json(json_policy):
    """Build a complete policy for a RBAC context"""
    if isinstance(json_policy, bool):
        return policy_from_bool(json_policy)
    elif isinstance(json_policy, str):
        return _set(json_policy)
    elif isinstance(json_policy, list):
        return policy_from_action_policy_list(json_policy)
    elif isinstance(json_policy, dict) and "condition" in json_policy:
        return as_node(policy_from_condition(json_policy))
    elif isinstance(json_policy, dict):
        return _dict(
            {key: action_policy_from_json(value) for key, value in json_policy.items()}
        )
    else:
        raise Exception(f"Invalid policy content {json_policy}")


def action_policy_from_json(json_policy):
    """The structure of an RBAC action policy in something like BNF:
    ```
    ActionPolicy: Bool | Condition | String::ActionName | ActionPolicyList | ActionPolicyDict
    ActionPolicyList: [ (String::ActionName | ActionCondition)+ ]
    ActionPolicyDict: { (String::ActionName: (Bool | Condition | String::ResourceName | ResourcePolicyList | ResourcePolicyDict))+ }
    ActionCondition: { String::ActionName: String::Expr | Condition }
    ResourcePolicyList: [ (String::ResourceName | ResourceCondition)+ ]
    ResourcePolicyDict: { (String::ResourceName: (Bool | String::Expr))+ }
    ResourceCondition: { String::ResourceName: String::Expr | OperatorConfig }
    Condition: { 'condition': String::Expr | OperatorConfig, ['message': String] }
    OperatorConfig: { 'operator': String::OperatorName, additionalProperties... }
    ```
    """
    if isinstance(json_policy, bool):
        return policy_from_bool(json_policy)
    elif isinstance(json_policy, str):
        return _set(json_policy)
    elif isinstance(json_policy, list):
        return policy_from_action_policy_list(json_policy)
    elif isinstance(json_policy, dict):
        return policy_from_action_policy_dict(json_policy)
    else:
        raise Exception(f"Invalid policy content {json_policy}")


def policy_from_action_policy_list(policy_list):
    """
    ```
    ActionPolicyList: [ (String::ActionName | ActionCondition)+ ]
    ```
    """

    def as_policy(x):
        if isinstance(x, str):
            return _set(x)
        else:
            return policy_from_action_condition(x)

    return _merged([as_policy(p) for p in policy_list])


def policy_from_action_policy_dict(policy_dict):
    """
    ```
    ActionPolicyDict: { (String::ActionName: (Bool | Condition | String::ResourceName | ResourcePolicyList | ResourcePolicyDict))+ }
    ```
    """

    def as_policy(x):
        if isinstance(x, bool):
            return policy_from_bool(x)
        elif isinstance(x, str):
            return _set(x)
        elif isinstance(x, dict) and "condition" in x:
            return policy_from_condition(x)
        elif isinstance(x, list):
            return policy_from_resource_policy_list(x)
        elif isinstance(x, dict):
            return policy_from_resource_policy_dict(x)
        else:
            raise Exception(f"Invalid action policy dictionary value {x}")

    return _dict({key: as_policy(value) for key, value in policy_dict.items()})


def policy_from_action_condition(action_condition):
    """
    ```
    ActionCondition: { String::ActionName: String::Expr | Condition }
    ```
    """

    def as_condition(value):
        if _is_condition_object(value):
            return policy_from_condition(value)
        return Expression(value)

    return _dict({key: as_condition(value) for key, value in action_condition.items()})


def policy_from_resource_policy_list(policy_list):
    """
    ```
    ResourcePolicyList: [ (String::ResourceName | ResourceCondition)+ ]
    ```
    """

    def as_policy(x):
        if isinstance(x, str):
            return _set(x)
        else:
            return policy_from_resource_condition(x)

    return _merged([as_policy(p) for p in policy_list])


def policy_from_resource_policy_dict(policy_dict):
    """
    ```
    ResourcePolicyDict: { (String::ResourceName: (Bool | String::Expr))+ }
    ```
    """

    def as_policy(x):
        if isinstance(x, bool):
            return policy_from_bool(x)
        else:
            return Expression(x)

    return _dict({key: as_policy(value) for key, value in policy_dict.items()})


def policy_from_resource_condition(resource_condition):
    """
    ```
    ResourceCondition: { String::ResourceName: String::Expr | OperatorConfig }
    ```
    """
    if isinstance(resource_condition, str):
        return _dict(
            {key: Expression(value) for key, value in resource_condition.items()}
        )
    elif isinstance(resource_condition, dict) and "operator" in resource_condition:
        return Operator(resource_condition)


def policy_from_condition(condition):
    """
    ```
    Condition: { 'condition': String::Expr | OperatorConfig, ['message': String] }
    ```
    A value that is neither (which the grammar does not allow, issue #17) is kept
    as an Expression, which fails when it is evaluated.
    """
    condition_value = condition.get("condition")
    message = condition.get("message")
    if not isinstance(message, str):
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


def policy_from_bool(b):
    if b:
        return POLICY_TRUE
    else:
        return POLICY_FALSE


class RootPolicy:
    """A user's effective policy: :attr:`policy` is a node whose keys are contexts,
    then action IRIs, then resource type IRIs."""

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
        """The RootPolicy for :meth:`to_json`'s wire format, for clients and tests:
        it evaluates and explains every request as the original policy did. Its
        :meth:`get_contexts_for` may differ, either way: top-level conditions are
        under :data:`ANY` in the wire format (so a policy of only those is no
        longer unrestricted), and contexts whose entries grant nothing are left out
        (so a policy naming only those becomes unrestricted). Raises
        ``ValueError`` if `wire` is not in that format."""
        root = cls()
        root.policy = _node_from_wire(wire, ())
        return root

    def get_contexts_for(self, permission):
        """The contexts a GET list for `permission` is restricted to, or ``None``
        for no restriction.

        - ``None`` if the policy allows everything, has no context grants at all
          (e.g. only top-level conditions; issue #5), or grants `permission` in
          any context (:data:`ANY`) without conditions.
        - Otherwise the named contexts (including ``__SOME_CONTEXT__``), which may
          be none. Top-level conditions and conditional or other grants in any
          context are ignored, so filtering fails closed.
        """
        # FIXME Named contexts are not filtered by `permission` (issue #5).
        root = self.policy
        if root.allow_all or not root.children:
            return None
        any_context = root.children.get(ANY)
        if any_context is not None and any_context._grants_outright(tuple(permission)):
            return None
        return [context for context in root.children if context != ANY]


WIRE_DEPTH = 3
"""The keys of a request in the wire format: context, action IRI, resource type
IRI."""


def _any_chain(leaf, depth):
    """A node at `depth` whose chain of :data:`ANY` keys leads to `leaf` at
    :data:`WIRE_DEPTH`."""
    if depth == WIRE_DEPTH:
        return leaf
    return PolicyNode(children={ANY: _any_chain(leaf, depth + 1)})


def _wire_node(node, depth):
    """`node` at `depth` with what the wire format holds: allow-all and conditions
    only at :data:`WIRE_DEPTH`, those of a node above it moved down the
    :data:`ANY` chain (after the grants of its :data:`ANY` child, so that the order
    of evaluation is kept), no children below it, and no empty nodes."""
    if depth == WIRE_DEPTH:
        return PolicyNode(node.allow_all, {}, node.conditions)
    children = {
        key: _wire_node(child, depth + 1) for key, child in node.children.items()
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
        raise ValueError(f"Invalid policy wire format at {list(path)}: {reason}")

    if len(path) == WIRE_DEPTH:
        if wire is True:
            return POLICY_TRUE
        if not (isinstance(wire, dict) and set(wire) == {"conditions"}):
            invalid('a leaf must be true or {"conditions": [...]}')
        if not isinstance(wire["conditions"], list):
            invalid("conditions must be a list")
        try:
            return PolicyNode(
                conditions=[condition_from_json(c) for c in wire["conditions"]]
            )
        except ValueError as e:
            invalid(str(e))
    if not isinstance(wire, dict):
        invalid("expected an object")
    if not all(isinstance(key, str) for key in wire):
        invalid("keys must be strings")
    return PolicyNode(
        children={
            key: _node_from_wire(value, (*path, key)) for key, value in wire.items()
        }
    )

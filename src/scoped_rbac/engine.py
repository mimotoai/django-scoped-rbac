"""Building the effective policy from defaults and role assignments, and the two
constant policies."""

from collections.abc import Iterable

from . import policy
from .rbac_contexts import SOME_CONTEXT

#: Shared instance that denies everything; returned as it is: never add policies
#: to it.
NOT_ALLOWED = policy.RootPolicy().add_policy(policy.POLICY_FALSE)
#: Shared instance that allows everything; returned as it is: never add policies
#: to it.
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


def sum_policies(total_policy: policy.RootPolicy, additional_policy) -> None:
    """Add `additional_policy` to `total_policy`, in place, and each of its
    contexts' grants also under `SOME_CONTEXT` (so that "allowed in any context"
    questions work). Returns ``None``; `total_policy` must not be one of the
    shared :data:`ALLOWED` or :data:`NOT_ALLOWED`."""
    total_policy.add_policies(_default_policies(additional_policy))


def build_policy(
    defaults: Iterable[policy.Policy],
    assignments: Iterable[tuple[policy.Policy, str]],
) -> policy.RootPolicy:
    """The `RootPolicy` of settings `defaults` (as :func:`sum_policies` adds them)
    and role `assignments` ((role policy, context) pairs, each also granted in
    `SOME_CONTEXT`), merged in that order in one pass.

    The inputs are policy nodes or conditions (for a ``RootPolicy``, pass its
    ``.policy``); the contexts are ``str``. A reserved context (``"*"`` or one
    starting ``__``) grants everywhere, or in a reserved slot: callers pass only
    usable contexts (:func:`scoped_rbac.contexts.usable_contexts`)."""
    policies = []
    for default_policy in defaults:
        policies.extend(_default_policies(default_policy))
    for role_policy, context in assignments:
        policies.extend(_assignment_policies(role_policy, context))
    return policy.RootPolicy().add_policies(policies)

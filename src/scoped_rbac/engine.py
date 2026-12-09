"""Building the effective policy from defaults and role assignments, and the two
constant policies."""

from . import policy
from .rbac_contexts import SOME_CONTEXT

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

"""`RootPolicy.list_scope`: the contexts, and the per-object scope, in which a
specific permission may be granted (issue #5)."""

import pytest

from scoped_rbac.permissions import ALLOWED, build_policy
from scoped_rbac.policy import (
    Expression,
    ListScope,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)
from scoped_rbac.rbac_contexts import SOME_CONTEXT

P = Permission("http.GET", "T/list")


def built(defaults=(), roles=()):
    """A root as `permissions.build_policy` builds it, from JSON `defaults` and
    (role JSON, context) `roles`. Role JSON is read as `Role.policy` reads it, so
    a resource type's condition is a condition object."""
    return build_policy(
        [policy_from_json(d) for d in defaults],
        [(policy_from_json(role), context) for role, context in roles],
    )


def scope(root):
    return root.list_scope(P, exclude=(SOME_CONTEXT,))


def test_only_the_contexts_granting_the_permission():
    root = built(
        roles=[({"http.GET": ["T/list"]}, "c1"), ({"http.GET": ["Other"]}, "c2")]
    )

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset({"c1"}),
        conditional=frozenset(),
        conditional_anywhere=False,
    )


def test_a_conditional_grant_in_a_context():
    root = built(roles=[({"http.GET": {"T/list": {"condition": "name == 'a'"}}}, "c1")])

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset(),
        conditional=frozenset({"c1"}),
        conditional_anywhere=False,
    )


def test_an_outright_grant_beside_a_conditional_one_is_outright():
    root = built(
        roles=[
            ({"http.GET": ["T/list"]}, "c1"),
            ({"http.GET": {"T/list": {"condition": "x"}}}, "c1"),
        ]
    )

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset({"c1"}),
        conditional=frozenset(),
        conditional_anywhere=False,
    )


def test_an_outright_grant_in_any_context_is_unrestricted():
    root = built(defaults=[{"*": {"http.GET": ["T/list"]}}])

    assert scope(root).unrestricted is True


def test_a_conditional_grant_in_any_context_applies_anywhere():
    root = built(defaults=[{"*": {"http.GET": {"T/list": "true"}}}])

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset(),
        conditional=frozenset(),
        conditional_anywhere=True,
    )


def test_another_grant_in_any_context_does_not_widen_the_scope():
    root = built(
        defaults=[{"*": {"http.GET": ["Other"]}}],
        roles=[({"http.GET": ["T/list"]}, "c1")],
    )

    result = scope(root)

    assert result.outright == frozenset({"c1"})
    assert result.unrestricted is False
    assert result.conditional == frozenset()
    assert result.conditional_anywhere is False


def test_a_superuser_is_unrestricted():
    assert scope(ALLOWED).unrestricted is True


def test_top_level_conditions_only_apply_anywhere_and_list_no_contexts():
    """#5 item 2: no longer unrestricted (fail closed)."""
    root = RootPolicy().add_policy(Expression("a == 1"))

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset(),
        conditional=frozenset(),
        conditional_anywhere=True,
    )
    assert root.get_contexts_for(P) == []


def test_nothing_granted_lists_nothing():
    assert scope(RootPolicy()) == ListScope(False, frozenset(), frozenset(), False)
    assert RootPolicy().get_contexts_for(P) == []


def test_some_context_is_listed_only_unless_excluded():
    root = built(roles=[({"http.GET": ["T/list"]}, "c1")])

    assert root.list_scope(P).outright == frozenset({"c1", SOME_CONTEXT})
    assert scope(root).outright == frozenset({"c1"})


@pytest.mark.parametrize(
    "role",
    [
        # A condition on the context, on the action, and on the resource type.
        PolicyNode(conditions=[Expression("a == 1")]),
        PolicyNode(children={"http.GET": Expression("a == 1")}),
        {"http.GET": {"T/list": {"condition": "a == 1"}}},
        # Through "*" at the action level and at the resource type level.
        {"*": {"T/list": {"condition": "a == 1"}}},
        {"http.GET": {"*": {"condition": "a == 1"}}},
    ],
    ids=["context", "action", "resource-type", "any-action", "any-resource-type"],
)
def test_a_condition_at_any_level_is_conditional(role):
    role = role if isinstance(role, PolicyNode) else policy_from_json(role)
    root = build_policy([], [(role, "c1")])

    assert scope(root).conditional == frozenset({"c1"})
    assert scope(root).outright == frozenset()


def test_conditions_on_other_branches_are_not_conditional():
    root = built(
        roles=[
            (
                {
                    "http.GET": {"Other": {"condition": "a == 1"}},
                    "http.PUT": {"T/list": {"condition": "a"}},
                },
                "c1",
            )
        ]
    )

    assert scope(root) == ListScope(False, frozenset(), frozenset(), False)


def test_a_condition_anywhere_makes_every_named_context_conditional():
    """As `should_allow` matches: a condition applying in every context may grant
    in each named one."""
    root = built(
        defaults=[{"*": {"http.GET": {"T/list": "a == 1"}}}],
        roles=[({"http.PUT": ["T/list"]}, "c1"), ({"http.GET": ["T/list"]}, "c2")],
    )

    assert scope(root) == ListScope(
        unrestricted=False,
        outright=frozenset({"c2"}),
        conditional=frozenset({"c1"}),
        conditional_anywhere=True,
    )


def test_list_scope_evaluates_no_condition():
    root = built(defaults=[{"*": {"http.GET": [{"operator": "unregistered"}]}}])

    assert scope(root).conditional_anywhere is True


def test_get_contexts_for_is_filtered_by_permission():
    root = built(
        roles=[({"http.GET": ["T/list"]}, "c1"), ({"http.GET": ["Other"]}, "c2")]
    )

    contexts = root.get_contexts_for(P)

    assert "c2" not in contexts
    assert contexts == sorted(["c1", SOME_CONTEXT])


def test_get_contexts_for_lists_conditional_contexts():
    root = built(
        roles=[
            ({"http.GET": {"T/list": {"condition": "a == 1"}}}, "c2"),
            ({"http.GET": ["T/list"]}, "c1"),
        ]
    )

    assert root.get_contexts_for(P) == sorted(["c1", "c2", SOME_CONTEXT])


def test_a_round_trip_drops_contexts_granting_nothing():
    """As `RootPolicy.from_json` documents: the one way the scope may differ."""
    root = RootPolicy()
    root.add_policy(policy_from_json({"*": {"http.GET": {"T/list": "a == 1"}}}))
    root.add_policy(policy_from_json({"c1": {"http.PUT": True}, "c2": False}))

    copy = RootPolicy.from_json(root.to_json())

    assert root.get_contexts_for(P) == ["c1", "c2"]
    assert copy.get_contexts_for(P) == ["c1"]


def test_a_string_exclude_is_one_context_not_its_substrings():
    root = built(
        roles=[({"http.GET": ["T/list"]}, "a"), ({"http.GET": ["T/list"]}, "ab")]
    )

    scope = root.list_scope(P, exclude="ab")

    assert scope.outright == frozenset({"a", SOME_CONTEXT})

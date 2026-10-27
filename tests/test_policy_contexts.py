"""The contexts a GET list is filtered to (`RootPolicy.get_contexts_for`) and the
grants `permissions.sum_policies` copies under `SOME_CONTEXT`, for every shape of
root policy."""

import pytest

from scoped_rbac.permissions import sum_policies
from scoped_rbac.policy import (
    POLICY_FALSE,
    POLICY_TRUE,
    Expression,
    Operator,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)
from scoped_rbac.rbac_contexts import SOME_CONTEXT

GET_THING = Permission("GET", "Thing")
CONDITION = {"condition": "a == 1"}


def root_of(*json_policies):
    root = RootPolicy()
    for json_policy in json_policies:
        root.add_policy(policy_from_json(json_policy))
    return root


@pytest.mark.parametrize(
    "json_policies, contexts",
    [
        # No restriction for allow-all.
        ([True], None),
        ([True, {"ctx1": True}], None),
        # Nothing granted, or only top-level conditions, lists no contexts (#5;
        # 0.9.2 and 0.10 left these unrestricted).
        ([], set()),
        ([False], set()),
        ([{}], set()),
        ([{}, {}], set()),
        ([CONDITION], set()),
        ([CONDITION, {"condition": {"operator": "istrue"}}], set()),
        # A root with context grants is restricted to the contexts that grant the
        # permission (#5), whatever its top-level conditions.
        ([{"ctx1": {"GET": ["Thing"]}, "ctx2": False}], {"ctx1"}),
        ([CONDITION, {"ctx1": True}], {"ctx1"}),
        ([{"ctx1": True}, CONDITION, ["ctx2"]], {"ctx1", "ctx2"}),
        # 0.9.2 left a root that was only a set of contexts unrestricted.
        (["ctx1"], {"ctx1"}),
        ([["ctx1", "ctx2"]], {"ctx1", "ctx2"}),
    ],
    ids=repr,
)
def test_get_contexts_for(json_policies, contexts):
    result = root_of(*json_policies).get_contexts_for(GET_THING)

    assert result == contexts if contexts is None else set(result) == contexts


def test_get_contexts_for_a_deprecated_empty_policy_dict():
    from scoped_rbac.policy import PolicyDict

    with pytest.deprecated_call():
        empty = PolicyDict({})

    assert RootPolicy().add_policy(empty).get_contexts_for(GET_THING) == []


def test_a_deprecated_policy_set_default_is_a_context_grant():
    from scoped_rbac.permissions import build_policy
    from scoped_rbac.policy import PolicySet

    with pytest.deprecated_call():
        default = PolicySet("ctx1")
    built = build_policy([default], [])

    assert set(built.get_contexts_for(GET_THING)) == {"ctx1", SOME_CONTEXT}
    assert built.should_allow(GET_THING, SOME_CONTEXT)


@pytest.mark.parametrize("lone", [Expression("a == 1"), Operator({"operator": "x"})])
def test_get_contexts_for_a_lone_condition_root(lone):
    assert RootPolicy().add_policy(lone).get_contexts_for(GET_THING) == []


def test_sum_policies_copies_context_grants_to_some_context():
    total = RootPolicy()
    additional = policy_from_json(
        {"ctx1": {"GET": ["Thing"]}, "ctx2": {"PUT": {"Thing": "a == 1"}}}
    )

    sum_policies(total, additional)

    assert total.policy.children[SOME_CONTEXT] == policy_from_json(
        {"GET": ["Thing"], "PUT": {"Thing": CONDITION}}
    )
    assert total.should_allow(GET_THING, SOME_CONTEXT) is True
    assert total.should_allow(Permission("PUT", "Thing"), SOME_CONTEXT, {"a": 1})


def test_sum_policies_does_not_copy_top_level_conditions():
    total = RootPolicy()
    additional = policy_from_json(CONDITION).sum_with(policy_from_json({"ctx1": True}))

    sum_policies(total, additional)

    assert total.policy == PolicyNode(
        children={"ctx1": POLICY_TRUE, SOME_CONTEXT: POLICY_TRUE},
        conditions=[Expression("a == 1")],
    )


@pytest.mark.parametrize("additional", [POLICY_TRUE, POLICY_FALSE, Expression("true")])
def test_sum_policies_without_context_grants_copies_nothing(additional):
    total = RootPolicy()

    sum_policies(total, additional)

    assert SOME_CONTEXT not in total.policy.children
    assert total.policy == POLICY_FALSE.sum_with(additional)


def test_sum_policies_copies_a_set_of_contexts():
    """0.9.2 copied nothing for a default that was only a set of contexts, so it
    granted nothing in SOME_CONTEXT (e.g. for list requests)."""
    total = RootPolicy()

    sum_policies(total, policy_from_json(["ctx1"]))

    assert total.should_allow(GET_THING, SOME_CONTEXT) is True
    assert total.should_allow(GET_THING, "ctx2") is False


def test_get_contexts_for_any_context_is_unrestricted():
    root = root_of({"ctx1": True}, {"*": {"GET": ["Thing"]}})

    assert root.get_contexts_for(GET_THING) is None


def test_sum_policies_copies_any_context_too():
    """As 0.9.2 did, so that, e.g., a default allowing everything in "*" allows
    in SOME_CONTEXT before any other grant there is evaluated."""
    total = RootPolicy()

    sum_policies(
        total, policy_from_json({"*": {"GET": ["Thing"]}, "ctx1": {"PUT": ["Thing"]}})
    )

    assert set(total.policy.children) == {"*", "ctx1", SOME_CONTEXT}
    assert total.policy.children[SOME_CONTEXT] == policy_from_json(
        {"GET": ["Thing"], "PUT": ["Thing"]}
    )
    assert total.should_allow(GET_THING, SOME_CONTEXT) is True


@pytest.mark.parametrize(
    "any_context",
    [
        {"GET": ["Thing"]},
        {"GET": True},
        {"GET": {"*": True}},
        {"*": ["Thing"]},
        {"*": {"*": True}},
        True,
        ["GET"],
        # A conditional entry for the name beside an outright "*" entry, at the
        # action level and at the resource type level; and the other way round.
        {"GET": {"Thing": "a == 1"}, "*": True},
        {"GET": {"Thing": "a == 1", "*": True}},
        {"GET": {"Thing": True}, "*": {"Thing": "a == 1"}},
        {"GET": {"Thing": True, "*": "a == 1"}},
    ],
    ids=repr,
)
def test_get_contexts_for_a_permission_granted_in_any_context(any_context):
    """Unrestricted, like allow-all, when "*" grants the permission outright."""
    root = root_of({"ctx1": {"PUT": True}, "*": any_context})

    assert root.get_contexts_for(GET_THING) is None


@pytest.mark.parametrize(
    "default",
    [
        {"*": {"GET": {"Thing": "a == 1"}, "*": True}},
        {"*": {"GET": {"Thing": "a == 1", "*": True}}},
        {"*": {"GET": {"Thing": True}, "*": {"Thing": "a == 1"}}},
        {"*": {"GET": {"Thing": True, "*": "a == 1"}}},
    ],
    ids=[
        "any-outright-action-level",
        "any-outright-resource-type-level",
        "name-outright-action-level",
        "name-outright-resource-type-level",
    ],
)
def test_get_contexts_for_an_outright_entry_beside_a_conditional_one(default):
    """Through build_policy, with a role in a named context too: the "*" context
    grants outright through whichever entry does, the named one or the "*" one,
    whatever the other."""
    from scoped_rbac.permissions import build_policy

    root = build_policy(
        [policy_from_json(default)], [(policy_from_json({"GET": True}), "c1")]
    )

    assert root.get_contexts_for(GET_THING) is None
    assert root.should_allow(GET_THING, "c2", {"a": 2})


@pytest.mark.parametrize(
    "any_context, contexts",
    [
        ({"GET": ["Other"]}, []),
        ({"PUT": True}, []),
        # An operator that raises if it is called.
        ({"GET": [{"operator": "unregistered"}]}, ["ctx1"]),
        ({"GET": {"Thing": {"condition": "true"}}}, ["ctx1"]),
        ([{"GET": "true"}], ["ctx1"]),
        # In a context's entry this names an action "condition": not a condition.
        (CONDITION, []),
        ({"*": {"Other": True}}, []),
    ],
    ids=repr,
)
def test_get_contexts_for_ignores_other_or_conditional_any_context_grants(
    any_context, contexts
):
    """Otherwise "*" does not leave lists unrestricted, as top-level conditions do
    not (filtering fails closed), and no condition is evaluated. A named context is
    listed only if the permission may be granted in it (#5), here only by a
    conditional grant in "*"."""
    with_context = root_of({"ctx1": {"PUT": True}, "*": any_context})
    alone = root_of({"*": any_context})

    assert with_context.get_contexts_for(GET_THING) == contexts
    assert alone.get_contexts_for(GET_THING) == []


@pytest.mark.parametrize("with_role", [False, True], ids=["alone", "with-role"])
def test_get_contexts_for_ignores_conditions_of_any_context_itself(with_role):
    """Conditions directly on the "*" context (from a Python settings default)
    are conditional grants too."""
    from scoped_rbac.permissions import build_policy

    default = PolicyNode(children={"*": Expression("x == 1")})
    role = [(policy_from_json({"GET": ["Thing"]}), "c1")] if with_role else []

    contexts = build_policy([default], role).get_contexts_for(GET_THING)

    assert set(contexts) == ({"c1"} if with_role else set()) | {SOME_CONTEXT}


@pytest.mark.django_db
def test_get_contexts_for_a_condition_role_assigned_in_any_context(user, rf):
    """A role that is only a top-level condition, assigned in "*" (possible through
    the ORM, not the API), does not leave lists unfiltered."""
    from scoped_rbac.permissions import policy_for

    from .helpers import assign, make_role

    assign(user, make_role({"condition": "owner == 'me'"}), "*")
    assign(user, make_role({"GET": ["Thing"]}), "c1")
    request = rf.get("/")
    request.user = user

    assert set(policy_for(request).get_contexts_for(GET_THING)) == {"c1", SOME_CONTEXT}


def test_get_contexts_for_lists_every_named_context():
    from .sizes import WIDE

    root = RootPolicy()
    contexts = {f"c{i}": True if i % 2 else {"GET": ["Thing"]} for i in range(WIDE)}
    sum_policies(root, policy_from_json(contexts))

    assert root.get_contexts_for(GET_THING) == sorted([*contexts, SOME_CONTEXT])


def test_get_contexts_for_a_round_tripped_policy_with_top_level_conditions():
    """In the wire format top-level conditions are under "*": as strict (#5)."""
    root = root_of(CONDITION)

    copy = RootPolicy.from_json(root.to_json())

    assert root.get_contexts_for(GET_THING) == []
    assert copy.get_contexts_for(GET_THING) == []


def test_sum_policies_adds_to_what_is_there():
    root = RootPolicy()

    sum_policies(root, policy_from_json({"c1": {"GET": ["T"]}}))
    sum_policies(root, policy_from_json({"c2": {"PUT": ["T"]}}))

    assert root.should_allow(Permission("GET", "T"), "c1")
    assert root.should_allow(Permission("PUT", "T"), "c2")
    assert root.should_allow(Permission("GET", "T"), SOME_CONTEXT)
    assert root.should_allow(Permission("PUT", "T"), SOME_CONTEXT)

"""Which conditions are the same condition (and so merged into one): only those with
the same kind, the same JSON (including JSON types) and the same message."""

import pytest

from scoped_rbac import policy
from scoped_rbac.policy import (
    Expression,
    Operator,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)


@pytest.fixture
def typed_operator(monkeypatch):
    """`typed` allows only when its configuration's "v" is the JSON boolean true."""
    registered = {"typed": lambda resource, configuration: configuration["v"] is True}
    monkeypatch.setattr(policy, "operators", lambda: registered)


def typed(v, **extra):
    return {"operator": "typed", "v": v, **extra}


@pytest.mark.parametrize(
    "a, b",
    [
        (Operator(typed(1)), Operator(typed(True))),
        (Operator(typed(1)), Operator(typed(1.0))),
        (Operator(typed(0)), Operator(typed(False))),
        (Operator(typed("1")), Operator(typed(1))),
        (Operator(typed(1), "m1"), Operator(typed(1), "m2")),
        (Operator(typed(1), "m1"), Operator(typed(1))),
        (Expression("a == 1", "m"), Expression("a == 1")),
        (Expression("a == 1"), Operator({"operator": "a == 1"})),
    ],
    ids=repr,
)
def test_conditions_that_differ(a, b):
    assert a != b
    assert len(PolicyNode(conditions=[a, b]).conditions) == 2
    assert PolicyNode(conditions=[a]).sum_with(b).conditions == (a, b)


@pytest.mark.parametrize(
    "a, b",
    [
        (
            Operator(typed(1, w=[1, {"x": True}])),
            Operator(typed(1, w=[1, {"x": True}])),
        ),
        (
            Operator({"operator": "o", "a": 1, "b": 2}),
            Operator({"b": 2, "a": 1, "operator": "o"}),
        ),
        (Expression("a == 1", "m"), Expression("a == 1", "m")),
    ],
    ids=repr,
)
def test_conditions_that_are_the_same(a, b):
    assert a == b
    assert hash(a) == hash(b)
    assert PolicyNode(conditions=[a, b]).conditions == (a,)


@pytest.mark.parametrize("values", [(1, True), (True, 1), (1.0, True), (True, 1.0)])
def test_operator_configurations_of_other_json_types_both_apply(typed_operator, values):
    root = RootPolicy()
    for v in values:
        root.add_json_policy_for_context(
            {"http.GET": {"doc": {"condition": typed(v)}}}, "A"
        )

    assert (
        len(root.policy.children["A"].children["http.GET"].children["doc"].conditions)
        == 2
    )
    assert root.should_allow(Permission("http.GET", "doc"), "A", {}) is True


def test_merged_role_conditions_of_other_json_types_both_apply(typed_operator):
    for first, second in [(1, True), (True, 1)]:
        merged = policy_from_json({"condition": typed(first)}).sum_with(
            policy_from_json({"condition": typed(second)})
        )

        assert merged.should_allow(resource={}) is True

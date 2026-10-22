"""Merging and parsing policies with many conditions takes time linear in what is
merged: a condition's identity is computed once, and conditions are never compared
pairwise. (0.10.0's first draft compared them pairwise on every merge, so a role
with a few hundred conditions slowed every request of a user assigned it.)"""

import itertools
import time

import pytest

from scoped_rbac import policy
from scoped_rbac.policy import Condition, RootPolicy, policy_from_json
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from .test_policy_merge_properties import POLICIES as POOL
from .test_policy_merge_properties import TRIPLE_POLICIES


@pytest.fixture
def counted(monkeypatch):
    """Counts of canonical JSON computations and of condition comparisons."""
    counts = {"identity": 0, "eq": 0}
    canonical_json, eq = policy._canonical_json, Condition.__eq__

    def counting_canonical_json(value):
        counts["identity"] += 1
        return canonical_json(value)

    def counting_eq(self, other):
        counts["eq"] += 1
        return eq(self, other)

    monkeypatch.setattr(policy, "_canonical_json", counting_canonical_json)
    monkeypatch.setattr(Condition, "__eq__", counting_eq)
    return counts


def assign_distinct_conditions(n, contexts):
    root = RootPolicy()
    for i in range(n):
        role = policy_from_json({"http.PUT": {"app.A": {"condition": f"owner == {i}"}}})
        root.add_policy_for_context(role, contexts(i))
        root.add_policy_for_context(role, SOME_CONTEXT)
    return root


def leaf(root, context):
    return root.policy.children[context].children["http.PUT"].children["app.A"]


@pytest.mark.parametrize("contexts", [lambda i: f"ctx{i}", lambda i: "ctx"])
def test_merging_computes_each_identity_once(counted, contexts):
    n = 300

    root = assign_distinct_conditions(n, contexts)

    assert len(leaf(root, SOME_CONTEXT).conditions) == n
    assert counted["eq"] == 0
    assert counted["identity"] <= 2 * n


def test_parsing_a_list_computes_each_identity_once(counted):
    n = 300
    definition = [{"http.GET": f"a == {i}"} for i in range(n)] + [
        {"http.GET": "a == 0"}
    ]

    parsed = policy_from_json(definition)

    assert len(parsed.children["http.GET"].conditions) == n
    assert counted["eq"] == 0
    assert counted["identity"] <= 2 * (n + 1)


def test_many_conditions_merge_quickly():
    # A generous bound: this takes about 0.3s on 0.9.2 and 0.5s now, and minutes
    # with pairwise comparisons.
    start = time.perf_counter()
    root = assign_distinct_conditions(5000, lambda i: f"ctx{i}")
    policy_from_json([{"http.GET": f"a == {i}"} for i in range(5000)])
    elapsed = time.perf_counter() - start

    assert len(leaf(root, SOME_CONTEXT).conditions) == 5000
    assert elapsed < 2


def test_one_pass_merge_is_merging_one_by_one():
    for names in itertools.permutations(TRIPLE_POLICIES, 3):
        nodes = [POOL[name][0]() for name in names]
        one_by_one = nodes[0].sum_with(nodes[1]).sum_with(nodes[2])

        assert policy._merged(nodes) == one_by_one, names
        assert policy._merged(nodes).to_json() == one_by_one.to_json(), names

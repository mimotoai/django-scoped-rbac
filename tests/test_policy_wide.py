"""Policies with many entries at each level keep every one of them: more than the
few that most tests use, so that code keeping only the first few entries fails
(e.g. a copy of the first 8 children or conditions)."""

import pytest

from scoped_rbac import policy
from scoped_rbac.permissions import build_policy
from scoped_rbac.policy import (
    POLICY_TRUE,
    Expression,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)

# More than 8, 16, 32 and 64 entries.
N = 70
LAST = N - 1


def allowed(root, context, action="http.GET", resource_type="T", resource=None):
    return root.should_allow(Permission(action, resource_type), context, resource)


def assigned(role_json, context="c"):
    return build_policy([], [(policy_from_json(role_json), context)])


def wire_copy(root):
    return RootPolicy.from_json(root.to_json())


@pytest.mark.parametrize("copy", [lambda root: root, wire_copy], ids=["", "wire"])
class TestEveryKeyIsKept:
    def test_actions(self, copy):
        root = copy(assigned({f"A{i}": ["T"] for i in range(N)}))

        assert all(allowed(root, "c", action=f"A{i}") for i in range(N))
        assert not allowed(root, "c", action=f"A{N}")

    @pytest.mark.parametrize(
        "resource_types",
        [
            lambda: {f"T{i}": True for i in range(N)},
            lambda: [f"T{i}" for i in range(N)],
        ],
        ids=["dict", "list"],
    )
    def test_resource_types(self, copy, resource_types):
        root = copy(assigned({"http.GET": resource_types()}))

        assert all(allowed(root, "c", resource_type=f"T{i}") for i in range(N))
        assert not allowed(root, "c", resource_type=f"T{N}")

    def test_contexts_of_assignments(self, copy):
        role = policy_from_json({"http.GET": ["T"]})
        root = copy(build_policy([], [(role, f"c{i}") for i in range(N)]))

        assert all(allowed(root, f"c{i}") for i in range(N))
        assert not allowed(root, f"c{N}")

    def test_contexts_of_defaults(self, copy):
        root = copy(
            build_policy(
                [policy_from_json({f"c{i}": {"http.GET": ["T"]} for i in range(N)})], []
            )
        )

        assert all(allowed(root, f"c{i}") for i in range(N))
        assert not allowed(root, f"c{N}")

    def test_conditions(self, copy):
        root = copy(assigned({"http.GET": [{"T": f"x == {i}"} for i in range(N)]}))

        assert all(allowed(root, "c", resource={"x": i}) for i in range(N))
        assert not allowed(root, "c", resource={"x": N})


def test_the_wire_format_names_every_context_and_condition():
    role = policy_from_json({"http.GET": [{"T": f"x == {i}"} for i in range(N)]})
    wire = build_policy([], [(role, f"c{i}") for i in range(N)]).to_json()

    assert set(wire) == {f"c{i}" for i in range(N)} | {"__SOME_CONTEXT__"}
    conditions = wire[f"c{LAST}"]["http.GET"]["T"]["conditions"]
    assert [c["condition"] for c in conditions] == [f"x == {i}" for i in range(N)]
    assert RootPolicy.from_json(wire).to_json() == wire


def test_a_node_keeps_every_child_and_condition():
    conditions = [Expression(f"x == {i}") for i in range(N)]
    node = PolicyNode(children={f"k{i}": POLICY_TRUE for i in range(N)})
    leaf = PolicyNode(conditions=conditions)

    assert list(node.children) == [f"k{i}" for i in range(N)]
    assert leaf.conditions == tuple(conditions)


def test_a_sum_keeps_every_child_and_condition_of_both():
    def node(prefix):
        return PolicyNode(
            children={f"{prefix}{i}": POLICY_TRUE for i in range(N)},
            conditions=[Expression(f"{prefix} == {i}") for i in range(N)],
        )

    total = node("a").sum_with(node("b"))

    assert list(total.children) == [f"{p}{i}" for p in "ab" for i in range(N)]
    assert [c.to_json()["condition"] for c in total.conditions] == [
        f"{p} == {i}" for p in "ab" for i in range(N)
    ]


def test_a_sum_merges_every_shared_child():
    def node(condition):
        return PolicyNode(
            children={
                f"k{i}": PolicyNode(conditions=[Expression(condition)])
                for i in range(N)
            }
        )

    total = node("a").sum_with(node("b"))

    assert [
        [c.to_json()["condition"] for c in child.conditions]
        for child in total.children.values()
    ] == [["a", "b"]] * N


def test_an_operator_receives_its_whole_configuration(monkeypatch):
    received = []

    def seen(resource, configuration):
        received.append(configuration)
        return True

    monkeypatch.setattr(policy, "operators", lambda: {"seen": seen})
    configuration = {
        "operator": "seen",
        **{f"k{i}": i for i in range(N)},
        "v": list(range(N)),
        "nested": {"w": [{f"j{i}": [i] * N} for i in range(N)]},
    }

    for root in (
        (r := assigned({"http.GET": {"T": {"condition": configuration}}})),
        wire_copy(r),
    ):
        received.clear()
        assert allowed(root, "c")
        assert received == [configuration]


@pytest.mark.parametrize("copy", [lambda root: root, wire_copy], ids=["", "wire"])
def test_roles_in_one_context_keep_every_condition_of_each(copy):
    def role(name):
        return policy_from_json(
            {"http.GET": [{"T": f"{name} == {i}"} for i in range(N)]}
        )

    root = copy(build_policy([], [(role("x"), "c"), (role("y"), "c")]))

    for name in "xy":
        assert all(allowed(root, "c", resource={name: i}) for i in range(N))
        assert not allowed(root, "c", resource={name: N})

"""Policies with many entries at each level keep every one of them: more than the
few that most tests use, so that code keeping only the first few entries fails
(e.g. a copy of the first 8 children or conditions)."""

import pytest

from scoped_rbac import policy
from scoped_rbac.engine import build_policy
from scoped_rbac.policy import (
    POLICY_TRUE,
    Expression,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)

from ..sizes import WIDE

LAST = WIDE - 1


def allowed(root, context, action="http.GET", resource_type="T", resource=None):
    return root.should_allow(Permission(action, resource_type), context, resource)


def assigned(role_json, context="c"):
    return build_policy([], [(policy_from_json(role_json), context)])


def wire_copy(root):
    return RootPolicy.from_json(root.to_json())


@pytest.mark.parametrize("copy", [lambda root: root, wire_copy], ids=["", "wire"])
class TestEveryKeyIsKept:
    def test_actions(self, copy):
        root = copy(assigned({f"A{i}": ["T"] for i in range(WIDE)}))

        assert all(allowed(root, "c", action=f"A{i}") for i in range(WIDE))
        assert not allowed(root, "c", action=f"A{WIDE}")

    @pytest.mark.parametrize(
        "resource_types",
        [
            lambda: {f"T{i}": True for i in range(WIDE)},
            lambda: [f"T{i}" for i in range(WIDE)],
        ],
        ids=["dict", "list"],
    )
    def test_resource_types(self, copy, resource_types):
        root = copy(assigned({"http.GET": resource_types()}))

        assert all(allowed(root, "c", resource_type=f"T{i}") for i in range(WIDE))
        assert not allowed(root, "c", resource_type=f"T{WIDE}")

    def test_contexts_of_assignments(self, copy):
        role = policy_from_json({"http.GET": ["T"]})
        root = copy(build_policy([], [(role, f"c{i}") for i in range(WIDE)]))

        assert all(allowed(root, f"c{i}") for i in range(WIDE))
        assert not allowed(root, f"c{WIDE}")

    def test_contexts_of_defaults(self, copy):
        root = copy(
            build_policy(
                [policy_from_json({f"c{i}": {"http.GET": ["T"]} for i in range(WIDE)})],
                [],
            )
        )

        assert all(allowed(root, f"c{i}") for i in range(WIDE))
        assert not allowed(root, f"c{WIDE}")

    def test_conditions(self, copy):
        root = copy(assigned({"http.GET": [{"T": f"x == {i}"} for i in range(WIDE)]}))

        assert all(allowed(root, "c", resource={"x": i}) for i in range(WIDE))
        assert not allowed(root, "c", resource={"x": WIDE})


def test_the_wire_format_names_every_context_and_condition():
    role = policy_from_json({"http.GET": [{"T": f"x == {i}"} for i in range(WIDE)]})
    wire = build_policy([], [(role, f"c{i}") for i in range(WIDE)]).to_json()

    assert set(wire) == {f"c{i}" for i in range(WIDE)} | {"__SOME_CONTEXT__"}
    conditions = wire[f"c{LAST}"]["http.GET"]["T"]["conditions"]
    assert [c["condition"] for c in conditions] == [f"x == {i}" for i in range(WIDE)]
    assert RootPolicy.from_json(wire).to_json() == wire


def test_a_node_keeps_every_child_and_condition():
    conditions = [Expression(f"x == {i}") for i in range(WIDE)]
    node = PolicyNode(children={f"k{i}": POLICY_TRUE for i in range(WIDE)})
    leaf = PolicyNode(conditions=conditions)

    assert list(node.children) == [f"k{i}" for i in range(WIDE)]
    assert leaf.conditions == tuple(conditions)


def test_a_sum_keeps_every_child_and_condition_of_both():
    def node(prefix):
        return PolicyNode(
            children={f"{prefix}{i}": POLICY_TRUE for i in range(WIDE)},
            conditions=[Expression(f"{prefix} == {i}") for i in range(WIDE)],
        )

    total = node("a").sum_with(node("b"))

    assert list(total.children) == [f"{p}{i}" for p in "ab" for i in range(WIDE)]
    assert [c.to_json()["condition"] for c in total.conditions] == [
        f"{p} == {i}" for p in "ab" for i in range(WIDE)
    ]


def test_a_sum_merges_every_shared_child():
    def node(condition):
        return PolicyNode(
            children={
                f"k{i}": PolicyNode(conditions=[Expression(condition)])
                for i in range(WIDE)
            }
        )

    total = node("a").sum_with(node("b"))

    assert [
        [c.to_json()["condition"] for c in child.conditions]
        for child in total.children.values()
    ] == [["a", "b"]] * WIDE


def test_an_operator_receives_its_whole_configuration(monkeypatch):
    received = []

    def seen(resource, configuration):
        received.append(configuration)
        return True

    monkeypatch.setattr(policy, "operators", lambda: {"seen": seen})
    configuration = {
        "operator": "seen",
        **{f"k{i}": i for i in range(WIDE)},
        "v": list(range(WIDE)),
        "nested": {"w": [{f"j{i}": [i] * WIDE} for i in range(WIDE)]},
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
            {"http.GET": [{"T": f"{name} == {i}"} for i in range(WIDE)]}
        )

    root = copy(build_policy([], [(role("x"), "c"), (role("y"), "c")]))

    for name in "xy":
        assert all(allowed(root, "c", resource={name: i}) for i in range(WIDE))
        assert not allowed(root, "c", resource={name: WIDE})


def condition_role(i):
    return policy_from_json({"GET": {"T": {"condition": f"a == {i}"}}})


DELETE, PUT, GET = (
    Permission("DELETE", "T"),
    Permission("PUT", "T"),
    Permission("GET", "T"),
)


@pytest.mark.parametrize("at", ["end", "start", "middle"])
def test_many_shared_roles_and_one_different_one_are_merged_apart(at):
    """The same WIDE role objects in two contexts, with a different role in each
    (at the end, the start or the middle): each context keeps its own."""
    shared = [condition_role(i) for i in range(WIDE)]
    where = {"end": WIDE, "start": 0, "middle": WIDE // 2}[at]

    def roles(own):
        return shared[:where] + [own] + shared[where:]

    x, y = (
        roles(policy_from_json({"DELETE": ["T"]})),
        roles(policy_from_json({"PUT": ["T"]})),
    )
    built = build_policy([], [(r, "x") for r in x] + [(r, "y") for r in y])

    assert built.should_allow(DELETE, "x") and not built.should_allow(PUT, "x")
    assert built.should_allow(PUT, "y") and not built.should_allow(DELETE, "y")


def test_an_allow_all_role_after_many_conditional_ones_allows():
    roles = [condition_role(i) for i in range(WIDE)]
    roles.append(policy_from_json({"GET": {"T": True}}))
    built = build_policy([], [(r, "c") for r in roles])

    assert built.should_allow(GET, "c", {"a": -1})  # No condition allows it.
    assert built.policy.children["c"].children["GET"].children["T"].allow_all


def test_a_default_naming_many_contexts_grants_each_in_some_context():
    from scoped_rbac.rbac_contexts import SOME_CONTEXT

    default = policy_from_json({f"c{i}": {"GET": [f"T{i}"]} for i in range(WIDE)})
    built = build_policy([default], [])

    for i in range(WIDE):
        assert allowed(built, SOME_CONTEXT, "GET", f"T{i}"), i


def test_a_node_with_many_children_and_conditions_pickles_whole():
    import pickle

    node = PolicyNode(
        children={f"k{i}": condition_role(i) for i in range(WIDE)},
        conditions=[Expression(f"a == {i}") for i in range(WIDE)],
    )

    copy = pickle.loads(pickle.dumps(node))

    assert copy == node
    assert list(copy.children) == list(node.children)
    assert copy.conditions == node.conditions


def safe_string(text):
    pytest.importorskip("django")
    from django.utils.safestring import SafeString

    return SafeString(text)


@pytest.mark.parametrize(
    "key, error",
    [(lambda: "\ud800", ValueError), (lambda: safe_string("k"), TypeError)],
    ids=["lone-surrogate", "str-subclass"],
)
@pytest.mark.parametrize(
    "make",
    [
        lambda configuration: policy.Operator(configuration),
        lambda configuration: Expression(configuration),
        lambda configuration: policy_from_json(
            {"GET": {"T": {"condition": configuration}}}
        ),
    ],
    ids=["operator", "invalid-expression", "policy-json"],
)
def test_a_bad_key_after_many_good_ones_in_a_condition_is_rejected(make, key, error):
    configuration = {"operator": "o", **{f"k{i}": i for i in range(WIDE)}, key(): 1}

    with pytest.raises(error, match="key"):
        make(configuration)


@pytest.mark.parametrize(
    "make",
    [
        lambda children: PolicyNode(children=children),
        lambda children: policy.PolicyDict(children),
        lambda children: policy_from_json(
            {"ctx": {"GET": {key: True for key in children}}}
        ),
    ],
    ids=["node", "policy-dict", "settings-default"],
)
def test_a_key_that_is_not_a_str_after_many_good_ones_is_rejected(make):
    import warnings

    children = {**{f"k{i}": POLICY_TRUE for i in range(WIDE)}, 5: POLICY_TRUE}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(TypeError, match="key"):
            make(children)


def test_the_wire_format_rejects_a_key_that_is_not_a_str_after_many_good_ones():
    wire = {f"c{i}": {"GET": {"T": True}} for i in range(WIDE)}
    wire[5] = {"GET": {"T": True}}

    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(wire)

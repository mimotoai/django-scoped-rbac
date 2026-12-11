"""Which conditions are the same condition (and so merged into one): only those with
the same kind, the same JSON (including JSON types) and the same message."""

import json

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
        (Operator(typed(0)), Operator(typed(False))),
        (Operator(typed("1")), Operator(typed(1))),
        (Operator(typed(1), "m1"), Operator(typed(1), "m2")),
        (Operator(typed(1), "m1"), Operator(typed(1))),
        (Expression("a == 1", "m"), Expression("a == 1")),
        (Expression("a == 1"), Operator({"operator": "a == 1"})),
        (Expression(1), Expression(True)),
        (Expression(1), Expression(1.5)),
        # The same JSON value as a CEL expression (invalid) and as an operator.
        (Expression({"operator": "istrue"}), Operator({"operator": "istrue"})),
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
        # JSON numbers are the same by value, as in JavaScript.
        (Operator(typed(1)), Operator(typed(1.0))),
        (Operator(typed([0, {"x": -0.0}])), Operator(typed([0.0, {"x": 0}]))),
        (Expression(1), Expression(1.0)),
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


class TestConditionObjects:
    """`{"condition": ..., "message": ...}` in policy JSON."""

    @pytest.mark.parametrize(
        "json_policy, path",
        [
            ({"condition": "true", "message": 5}, ()),
            ({"GET": {"T": {"condition": "true", "message": ["m"]}}}, ("GET", "T")),
            ([{"GET": {"condition": "true", "message": None}}], ("GET",)),
            ([{"GET": {"condition": "true", "message": {"m": 1}}}], ("GET",)),
        ],
        ids=repr,
    )
    def test_a_message_that_is_not_a_string_is_ignored(self, json_policy, path):
        node = policy_from_json(json_policy)
        for key in path:
            node = node.children[key]

        assert node.conditions == (Expression("true"),)
        root = RootPolicy().add_policy_for_context(node, "c")
        assert RootPolicy.from_json(root.to_json()).to_json() == root.to_json()
        assert "message" not in json.dumps(root.to_json())

    @pytest.mark.parametrize("message", [5, ["m"], {"m": 1}, b"m"])
    def test_conditions_have_string_messages(self, message):
        with pytest.raises(TypeError, match="message"):
            Expression("true", message)
        with pytest.raises(TypeError, match="message"):
            Operator({"operator": "o"}, message)

    @pytest.mark.parametrize(
        "value",
        [
            {"condition": "true", "r": False},
            {"condition": "true", "message": "m", "x": 1},
            {"operator": "istrue"},
            {"conditions": "true"},
            {"message": "m"},
            {},
        ],
        ids=repr,
    )
    def test_only_an_exact_condition_object_is_a_condition_in_the_list_form(
        self, value
    ):
        """As in 0.9.2, anything else is taken as a CEL expression, which fails
        when it is evaluated."""
        node = policy_from_json([{"a": value}])

        assert node == PolicyNode(
            children={"a": PolicyNode(conditions=[Expression(value)])}
        )
        with pytest.raises(TypeError):
            node.evaluate("a", "r", resource={})

    def test_extra_keys_are_ignored_elsewhere_as_before(self):
        """At the top level and under a resource type, a dict with "condition" is
        a condition whatever its other keys (0.9.2 behaviour; issue #17)."""
        top = policy_from_json({"condition": "true", "DELETE": True, "x": 1})
        under_type = policy_from_json({"GET": {"T": {"condition": "true", "r": False}}})

        assert top == PolicyNode(conditions=[Expression("true")])
        assert under_type == policy_from_json({"GET": {"T": {"condition": "true"}}})


@pytest.mark.parametrize("reverse", [False, True])
def test_the_same_value_as_an_expression_and_as_an_operator_are_both_kept(
    reverse, monkeypatch
):
    monkeypatch.setattr(policy, "operators", lambda: {"istrue": lambda r, c: False})
    # The list form takes an object as a CEL expression (invalid; issue #17).
    as_expression = {"GET": [{"Thing": {"operator": "istrue"}}]}
    as_operator = {"GET": {"Thing": [{"operator": "istrue"}]}}
    roles = [as_operator, as_expression]
    if reverse:
        roles.reverse()
    root = RootPolicy()
    for role in roles:
        root.add_json_policy_for_context(role, "c")

    leaf = root.to_json()["c"]["GET"]["Thing"]["conditions"]

    assert sorted(leaf, key=json.dumps) == [
        {"condition": {"operator": "istrue"}},
        {"invalid": {"operator": "istrue"}, "kind": "cel"},
    ]
    # As in 0.9.2, the invalid expression raises when it is evaluated.
    with pytest.raises(TypeError):
        root.evaluate(Permission("GET", "Thing"), "c", {})


class Negated(Expression):
    """A subclass that evaluates differently from Expression."""

    def evaluate_condition(self, resource):
        decision = super().evaluate_condition(resource)
        return {
            policy.Decision.ALLOWED: policy.Decision.DENIED,
            policy.Decision.DENIED: policy.Decision.ALLOWED,
        }.get(decision, decision)


class TestIdentityOfPythonValues:
    """Conditions built in Python (e.g. in settings) are the same condition only if
    they are of the same class and have the same JSON value (see also
    test_policy_portability.py)."""

    def test_a_subclass_is_not_its_base(self):
        base, subclass = Expression("false"), Negated("false")

        merged = PolicyNode(conditions=[base]).sum_with(subclass)

        assert base != subclass
        assert merged.conditions == (base, subclass)
        assert merged.evaluate() is policy.Decision.ALLOWED

    def test_a_tuple_is_the_same_as_a_list(self):
        """They are the same in JSON."""
        assert Operator({"operator": "o", "v": (1, 2)}) == Operator(
            {"operator": "o", "v": [1, 2]}
        )


def test_a_subclass_beside_its_base_is_kept_on_the_server_and_read_back_as_one():
    """Subclasses are host implementations: the wire format carries only their
    base condition, so the round trip of a policy holding a subclass next to its
    own base condition is not a fixpoint (the contract covers plain Expression
    and Operator conditions)."""
    base, subclass = Expression("false"), Negated("false")
    root = RootPolicy().add_policy_for_context(
        PolicyNode(
            children={
                "a": PolicyNode(children={"r": PolicyNode(conditions=[base, subclass])})
            }
        ),
        "c",
    )
    leaf = root.policy.children["c"].children["a"].children["r"]

    wire = root.to_json()
    copied = RootPolicy.from_json(json.loads(json.dumps(wire)))

    assert leaf.conditions == (base, subclass)
    assert wire["c"]["a"]["r"]["conditions"] == [{"condition": "false"}] * 2
    assert copied.policy.children["c"].children["a"].children["r"].conditions == (base,)
    assert root.should_allow(Permission("a", "r"), "c", {}) is True
    assert copied.should_allow(Permission("a", "r"), "c", {}) is False
    for merged in (
        PolicyNode(conditions=[base]).sum_with(PolicyNode(conditions=[subclass])),
        PolicyNode(conditions=[subclass]).sum_with(PolicyNode(conditions=[base])),
        policy._merged(
            [PolicyNode(conditions=[base]), PolicyNode(conditions=[subclass])]
        ),
    ):
        assert subclass in merged.conditions and len(merged.conditions) == 2


def test_an_operator_gets_an_empty_resource_as_it_is(monkeypatch):
    """`{}` is a resource (with no fields), not the absence of one (`None`)."""
    received = []

    def records(resource, configuration):
        received.append(resource)
        return resource is not None

    monkeypatch.setattr(policy, "operators", lambda: {"records": records})
    root = RootPolicy().add_json_policy_for_context(
        {"GET": {"Thing": {"condition": {"operator": "records"}}}}, "c"
    )
    get = Permission("GET", "Thing")

    assert root.should_allow(get, "c", {}) is True
    assert root.explain(get, "c", {}).decision is policy.Decision.ALLOWED
    assert root.should_allow(get, "c") is False
    assert [type(r) for r in received] == [dict, dict, type(None)]


@pytest.mark.parametrize(
    "condition, text",
    [
        (Expression("a == 1", "Only a"), "Expression 'a == 1' message='Only a'"),
        (
            Operator({"operator": "o"}, "Only o"),
            '{"operator": "o"} message=\'Only o\'',
        ),
    ],
    ids=["expression", "operator"],
)
def test_a_conditions_repr_shows_its_message(condition, text):
    assert repr(condition) == text
    assert text in repr(PolicyNode(conditions=[condition]).conditions)


def test_an_expression_is_compiled_once(monkeypatch):
    compiled = []
    compile_expression = policy.compile_expression

    def counting(expression, *args, **kwargs):
        compiled.append(expression)
        return compile_expression(expression, *args, **kwargs)

    monkeypatch.setattr(policy, "compile_expression", counting)
    expression = Expression("a == 1")
    root = RootPolicy().add_policy_for_context(
        PolicyNode(children={"GET": PolicyNode(children={"T": expression})}), "c"
    )

    for a in range(5):
        assert expression.evaluate_condition({"a": a}) is not None
        root.should_allow(Permission("GET", "T"), "c", {"a": a})

    assert compiled == ["a == 1"]


def test_a_subclass_survives_a_pickle_round_trip():
    import pickle

    condition = Negated("false", "m")

    copy = pickle.loads(pickle.dumps(condition))

    assert type(copy) is Negated
    assert copy == condition and copy.message == "m"
    assert copy.evaluate_condition({}) is policy.Decision.ALLOWED  # Negated.
    node = pickle.loads(
        pickle.dumps(PolicyNode(conditions=[Expression("false"), condition]))
    )
    assert [type(c) for c in node.conditions] == [Expression, Negated]


@pytest.mark.parametrize(
    "make",
    [Expression, lambda v, m=None: Operator({"operator": v}, m)],
    ids=["expression", "operator"],
)
def test_an_empty_message_is_a_message(make):
    """A condition with the message "" is not the same as one without a message."""
    without, empty = make("a == 1"), make("a == 1", "")

    merged = PolicyNode(conditions=[without]).sum_with(empty)

    assert without != empty
    assert merged.conditions == (without, empty)
    assert [c.to_json().get("message") for c in merged.conditions] == [None, ""]


def test_a_condition_moved_down_the_any_chain_is_not_listed_twice():
    """A condition on an action, moved down to the "*" resource type, where the
    same condition already is, is listed once, and the wire format is a
    fixpoint."""
    condition = Expression("a == 1")
    action = PolicyNode(
        children={"*": PolicyNode(conditions=[condition])}, conditions=[condition]
    )
    root = RootPolicy().add_policy(
        PolicyNode(children={"c1": PolicyNode(children={"GET": action})})
    )

    wire = root.to_json()

    assert wire == {"c1": {"GET": {"*": {"conditions": [{"condition": "a == 1"}]}}}}
    assert RootPolicy.from_json(wire).to_json() == wire

"""Policies are portable, and JSON is their serialisation format: a condition's
values (a CEL expression that is not a string, an operator configuration, a
message) must be plain JSON values, checked when the condition is made."""

import collections
import copy
import datetime
import enum
import json
import pickle
import time
from decimal import Decimal

import pytest
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy

from scoped_rbac import conf, policy
from scoped_rbac.policy import (
    Decision,
    Expression,
    Operator,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)

from .deadline import deadline


class Color(enum.IntEnum):
    ONE = 1


class Text(str):
    pass


class Float(float):
    pass


class List(list):
    pass


def cyclic_list():
    value = []
    value.append(value)
    return value


def cyclic_dict():
    value = {}
    value["self"] = value
    return value


NOT_JSON = {
    "lazy string": (gettext_lazy("x"), TypeError),
    "bytes": (b"x", TypeError),
    "bytearray": (bytearray(b"x"), TypeError),
    "set": ({1}, TypeError),
    "frozenset": (frozenset({1}), TypeError),
    "Decimal": (Decimal(1), TypeError),
    "datetime": (datetime.datetime(2026, 1, 1), TypeError),
    "IntEnum": (Color.ONE, TypeError),
    "str subclass": (Text("x"), TypeError),
    "float subclass": (Float(1.5), TypeError),
    "list subclass": (List([1]), TypeError),
    "dict subclass": (type("Dict", (dict,), {})(a=1), TypeError),
    "SafeString": (SafeString("x"), TypeError),
    "namedtuple": (collections.namedtuple("Pair", "a b")(1, 2), TypeError),
    "OrderedDict": (collections.OrderedDict(a=1), TypeError),
    "object": (object(), TypeError),
    "NaN": (float("nan"), ValueError),
    "Infinity": (float("inf"), ValueError),
    "-Infinity": (float("-inf"), ValueError),
    "huge int": (10**5000, ValueError),
    "cyclic list": (cyclic_list(), ValueError),
    "cyclic dict": (cyclic_dict(), ValueError),
}


@pytest.mark.parametrize("name", NOT_JSON)
def test_an_operator_configuration_must_be_json(name):
    value, error = NOT_JSON[name]

    for configuration in (
        {"operator": "o", "v": value},
        {"operator": "o", "v": [1, {"w": value}]},
    ):
        with pytest.raises(error, match=r"configuration\['v'\]"):
            Operator(configuration)


@pytest.mark.parametrize(
    "key", [gettext_lazy("k"), 1, None, Text("k"), ("k",)], ids=repr
)
def test_operator_configuration_keys_must_be_strings(key):
    with pytest.raises(TypeError, match="key"):
        Operator({"operator": "o", "v": {key: 1}})


def test_an_operator_configuration_must_be_an_object():
    for configuration in (
        [("operator", "o")],
        "o",
        collections.OrderedDict(operator="o"),
    ):
        with pytest.raises(TypeError, match="configuration"):
            Operator(configuration)


@pytest.mark.parametrize("name", NOT_JSON)
def test_a_cel_expression_must_be_json(name):
    value, error = NOT_JSON[name]

    with pytest.raises(error, match="expression"):
        Expression(value)


@pytest.mark.parametrize("message", [gettext_lazy("m"), SafeString("m"), b"m", 1])
def test_a_message_must_be_a_string(message):
    with pytest.raises(TypeError, match="message"):
        Expression("true", message)
    with pytest.raises(TypeError, match="message"):
        Operator({"operator": "o"}, message)


def test_policy_json_ignores_a_message_that_is_not_a_string():
    """As 0.9.2 ignored messages."""
    assert policy_from_json(
        {"condition": "true", "message": gettext_lazy("m")}
    ) == PolicyNode(conditions=[Expression("true")])


@pytest.mark.parametrize("value", [42, None, True, [1], {"a": 1}], ids=repr)
def test_a_cel_expression_that_is_json_but_not_a_string_is_invalid(value):
    condition = Expression(value)

    assert not condition.is_valid
    assert condition.to_json() == {"invalid": value, "kind": "cel"}
    with pytest.raises(TypeError):
        condition.evaluate(resource={})


def test_tuples_are_stored_as_lists():
    condition = Operator({"operator": "o", "v": (1, (2, {"w": (3,)}))})

    assert condition.configuration == {"operator": "o", "v": [1, [2, {"w": [3]}]]}
    assert type(condition.configuration["v"][1]) is list
    assert condition == Operator({"operator": "o", "v": [1, [2, {"w": [3]}]]})


def test_the_configuration_is_copied():
    configuration = {"operator": "o", "v": [1]}
    condition = Operator(configuration)

    configuration["v"].append(2)

    assert condition.configuration == {"operator": "o", "v": [1]}


def nested(levels):
    """`levels` lists, one in another."""
    value = []
    for _ in range(levels - 1):
        value = [value]
    return value


def test_values_are_nested_at_most_64_deep():
    # The configuration is the first level.
    assert Operator({"operator": "o", "v": nested(63)}).configuration["v"] == nested(63)
    assert Expression(nested(64)).expression == nested(64)
    with pytest.raises(
        ValueError, match=r"configuration\['v'\](\[0\]){63} is nested more"
    ):
        Operator({"operator": "o", "v": nested(64)})
    with pytest.raises(ValueError, match="more than 64 levels"):
        Expression(nested(65))


def test_a_very_deep_value_is_rejected_quickly():
    start = time.process_time()

    with pytest.raises(ValueError, match="more than 64 levels"):
        Operator({"operator": "o", "v": nested(200_000)})

    assert time.process_time() - start < 1


IDENTITY_VALUES = [
    [1, 23],
    [12, 3],
    {"x": 1, "y": 2},
    {"x:1,y": 2},
    {"b": [1.5, None, True, 'é"\\\n\u2028', {}], "a": {"z": [], "a": 0}},
]


@pytest.mark.parametrize("value", IDENTITY_VALUES, ids=repr)
def test_identity_text_is_compact_sorted_json(value):
    configuration = {"operator": "o", "v": value}

    assert Operator(configuration).identity[2] == json.dumps(
        configuration, sort_keys=True, separators=(",", ":")
    )


@pytest.mark.parametrize(
    "a, b", [([1, 23], [12, 3]), ({"x": 1, "y": 2}, {"x:1,y": 2})], ids=repr
)
def test_values_that_print_alike_without_delimiters_are_different_conditions(a, b):
    first = Operator({"operator": "o", "v": a})
    second = Operator({"operator": "o", "v": b})

    merged = PolicyNode(conditions=[first]).sum_with(PolicyNode(conditions=[second]))

    assert first != second
    assert merged.conditions == (first, second)


def test_identity_is_the_json_value_not_the_object():
    a = Operator({"operator": "o", "v": {"b": [1.5, None, True], "a": "x"}})
    b = Operator({"operator": "o", "v": {"a": "x", "b": [1.5, None, True]}})

    assert a == b and hash(a) == hash(b)
    assert isinstance(a.identity[2], str)
    copied = pickle.loads(pickle.dumps(a))
    assert copied == a
    assert copied.identity == a.identity


VALID = [
    Expression("a == 1"),
    Expression("a == 1", message="m"),
    Operator({"operator": "record"}),
    Operator(
        {
            "operator": "record",
            "v": [1, 1.0, -0.0, 1.5e15, True, False, None, "é ", {"x": [[]]}],
            "t": (1, 2),
            "nested": {"z": {}, "a": [{"b": (None,)}]},
        },
        message="n",
    ),
]


@pytest.mark.parametrize("condition", VALID, ids=repr)
def test_the_wire_carries_what_the_server_evaluates(condition, monkeypatch):
    seen = []

    def record(resource, configuration):
        seen.append(configuration)
        return False

    monkeypatch.setattr(policy, "operators", lambda: {"record": record})
    server = RootPolicy().add_policy_for_context(
        PolicyNode(conditions=[condition]), "c"
    )
    client = RootPolicy.from_json(json.loads(json.dumps(server.to_json())))
    probe = (Permission("a", "r"), "c", {"a": 2})

    assert client.evaluate(*probe) is server.evaluate(*probe) is Decision.DENIED
    assert client.to_json() == server.to_json()
    (copied,) = client.policy.children["c"].children["*"].children["*"].conditions
    assert copied == condition
    if isinstance(condition, Operator):
        server_seen, client_seen = seen
        assert json.dumps(client_seen) == json.dumps(server_seen)
        assert client_seen == server_seen
    else:
        assert copied.expression == condition.expression


def test_a_settings_default_with_a_value_that_is_not_json_fails_when_resolved(
    monkeypatch,
):
    def default():
        return Operator({"operator": "min_amount", "min": Decimal(100)})

    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"POLICY_FOR_STAFF": default}])
    )

    with pytest.raises(TypeError, match=r"configuration\['min'\] is a Decimal"):
        conf.policy_for_staff()


def test_a_json_settings_default_with_a_value_that_is_not_json_fails_when_resolved(
    monkeypatch,
):
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"POLICY_FOR_STAFF": {"ctx": {"GET": {"T": Decimal(1)}}}}]),
    )

    with pytest.raises(TypeError, match="Decimal"):
        conf.policy_for_staff()


def test_conditions_still_copy_as_themselves():
    condition = Operator({"operator": "o", "v": [1]})

    assert copy.copy(condition) is condition
    assert copy.deepcopy(condition) is condition


SAFE = 2**53 - 1


@pytest.mark.parametrize("value", [SAFE + 1, -SAFE - 1, 2**64, -(10**20)], ids=repr)
def test_an_int_must_be_within_the_i_json_range(value):
    """JavaScript numbers are exact only up to 2**53 - 1 (I-JSON, RFC 7493)."""
    with pytest.raises(ValueError, match=r"configuration\['v'\]\[0\] is .*2\*\*53"):
        Operator({"operator": "o", "v": [value]})
    with pytest.raises(ValueError, match="2\\*\\*53"):
        Expression(value)


@pytest.mark.parametrize(
    "value, stored",
    [
        (SAFE, SAFE),
        (-SAFE, -SAFE),
        (1.0, 1),
        (-0.0, 0),
        (0.0, 0),
        (-3.0, -3),
        (float(SAFE), SAFE),
        (1.5, 1.5),
        (1.5e15, 1_500_000_000_000_000),
        (0.1, 0.1),
        (-2.5, -2.5),
        (2.0**52 - 0.5, 2.0**52 - 0.5),
    ],
    ids=repr,
)
def test_numbers_are_stored_as_javascript_reads_them(value, stored):
    """An integral float within the I-JSON range is stored as an int (so 1.0 is
    1, and -0.0 is 0); other floats as they are."""
    condition = Operator({"operator": "o", "v": [value]})

    (kept,) = condition.configuration["v"]
    assert kept == stored and type(kept) is type(stored)
    assert condition == Operator({"operator": "o", "v": [stored]})
    assert not (stored == 0 and str(kept).startswith("-"))


def test_true_is_not_the_number_one():
    assert Operator({"operator": "o", "v": True}) != Operator({"operator": "o", "v": 1})
    assert type(Operator({"operator": "o", "v": True}).configuration["v"]) is bool


class Text2(str):
    """A str subclass that equals every string."""

    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("b")


@pytest.mark.parametrize("key", [7, None, True, 2.0, Text("x"), Text2("x")], ids=repr)
def test_policy_keys_must_be_strings(key):
    with pytest.raises(TypeError, match="key"):
        PolicyNode(children={key: policy.POLICY_TRUE})
    with pytest.raises(TypeError, match="key"):
        RootPolicy().add_policy_for_context(policy.POLICY_TRUE, key)


@pytest.mark.parametrize(
    "json_policy, path",
    [
        ({7: True}, r"policy JSON has the key 7"),
        ({"c": {None: True}}, r"policy JSON\['c'\] has the key None"),
        ({"c": {"a": {True: True}}}, r"policy JSON\['c'\]\['a'\] has the key True"),
        (["c", Text("a")], r"policy JSON\[1\] has the key 'a', a Text"),
        (
            {"c": {"a": ["r", Text("x")]}},
            r"policy JSON\['c'\]\['a'\]\[1\] has the key 'x', a Text",
        ),
        # A condition's value is checked as a value.
        ([{"c": {Text("a"): "true"}}], r"expression has the key 'a', a Text"),
    ],
    ids=repr,
)
def test_policy_json_keys_must_be_strings(json_policy, path):
    with pytest.raises(TypeError, match=path):
        policy_from_json(json_policy)


def test_deprecated_constructors_take_string_keys_only():
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(TypeError, match="key"):
            policy.PolicySet(1)
        with pytest.raises(TypeError, match="key"):
            policy.PolicyDict({1: policy.POLICY_TRUE})


@pytest.mark.parametrize(
    "wire",
    [
        {Text("c"): {"a": {"r": True}}},
        {"c": {Text2("a"): {"r": True}}},
        {"c": {"a": {"r": {"conditions": [{"condition": Text("true")}]}}}},
        {
            "c": {
                "a": {
                    "r": {"conditions": [{"condition": "true", "message": Text("m")}]}
                }
            }
        },
        {"c": {"a": {"r": {"conditions": [{"condition": {"operator": Text("o")}}]}}}},
        {
            "c": {
                "a": {"r": {"conditions": [{"condition": {"operator": "o", "v": {1}}}]}}
            }
        },
        {"c": {"a": {"r": {"conditions": [{"invalid": [{1}], "kind": "cel"}]}}}},
        {"c": {"a": {"r": {"conditions": ({"condition": "true"},)}}}},
        {"c": {"a": {"r": collections.OrderedDict(conditions=[])}}},
        collections.OrderedDict(c={"a": {"r": True}}),
        {
            "c": {
                "a": {"r": {"conditions": [{"invalid": 1, "kind": SafeString("cel")}]}}
            }
        },
        {"c": {"a": {"r": {"conditions": [{"invalid": 1, "kind": Text("cel")}]}}}},
        {
            "c": {
                "a": {
                    "r": {
                        "conditions": [
                            {"invalid": {"operator": 1}, "kind": SafeString("operator")}
                        ]
                    }
                }
            }
        },
        {
            "c": {
                "a": {"r": {"conditions": [collections.OrderedDict(condition="true")]}}
            }
        },
    ],
    ids=repr,
)
def test_from_json_rejects_python_values_json_never_produces(wire):
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(wire)


def test_a_value_shared_without_a_cycle_is_json():
    shared = [1, {"k": "v"}]

    condition = Operator({"operator": "o", "a": shared, "b": [shared, shared]})

    assert condition.configuration == {
        "operator": "o",
        "a": [1, {"k": "v"}],
        "b": [[1, {"k": "v"}], [1, {"k": "v"}]],
    }


def test_a_settings_default_that_fails_to_resolve_fails_every_time(monkeypatch):
    def default():
        return Operator({"operator": "min_amount", "min": Decimal(100)})

    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"POLICY_FOR_STAFF": default}])
    )
    for _ in range(2):
        with pytest.raises(TypeError, match="Decimal"):
            conf.policy_for_staff()


def test_a_key_error_names_its_place():
    with pytest.raises(TypeError, match=r"configuration\['v'\]\[0\] has the key 1"):
        Operator({"operator": "o", "v": [{1: "x"}]})


def test_a_cel_value_that_is_not_a_string_is_copied():
    value = [1, {"a": 2}]
    condition = Expression(value)

    value[1]["a"] = 3

    assert condition.expression == [1, {"a": 2}]


def test_a_configuration_of_another_type_is_named():
    with pytest.raises(TypeError, match="must be a dict, not a OrderedDict"):
        Operator(collections.OrderedDict(operator="o"))


@pytest.mark.parametrize(
    "message", [SafeString("m"), gettext_lazy("m"), Text("m"), 5, None], ids=repr
)
@pytest.mark.parametrize(
    "json_policy",
    [
        lambda m: {"condition": "true", "message": m},
        lambda m: [{"GET": {"condition": "true", "message": m}}],
        lambda m: {"GET": {"T": {"condition": "true", "message": m}}},
    ],
    ids=["top", "list", "resource"],
)
def test_policy_json_drops_a_message_that_is_not_a_str(json_policy, message):
    """Exactly a str, as for other values; 0.9.2 ignored messages."""
    parsed = policy_from_json(json_policy(message))

    conditions = []
    pending = [parsed]
    while pending:
        node = pending.pop()
        conditions.extend(node.conditions)
        pending.extend(node.children.values())
    assert conditions == [Expression("true")]


def cyclic_condition():
    value = []
    value.append(value)
    return value


def cyclic_structure():
    structure = {}
    structure["A"] = structure
    return structure


@pytest.mark.parametrize(
    "json_policy",
    [
        lambda: {"c1": {"a": {"r": {"condition": cyclic_condition()}}}},
        lambda: {"a": {"r": {"condition": {"operator": "o", "v": cyclic_condition()}}}},
        lambda: [{"a": cyclic_condition()}],
        cyclic_structure,
    ],
    ids=["condition", "operator", "list-form", "structure"],
)
def test_a_cyclic_policy_json_raises_quickly(json_policy):
    with deadline(5), pytest.raises(ValueError, match="contains itself"):
        policy_from_json(json_policy())


@pytest.mark.parametrize(
    "default",
    [
        {"c1": {"a": {"r": cyclic_condition()}}},
        lambda: {"c1": {"a": {"r": cyclic_condition()}}},
    ],
    ids=["dict", "callable"],
)
def test_a_cyclic_settings_default_raises_when_resolved(monkeypatch, default):
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"POLICY_FOR_STAFF": default}])
    )

    with deadline(5), pytest.raises(ValueError, match="contains itself"):
        conf.policy_for_staff()


LONE = "\ud800"
PAIR_AS_CODE_POINTS = chr(0xD83D) + chr(0xDE00)  # Two code points, not U+1F600.


@pytest.mark.parametrize("text", [LONE, "a" + "\udfff", PAIR_AS_CODE_POINTS], ids=repr)
def test_strings_with_surrogates_are_not_json(text):
    """JSON text cannot carry a lone surrogate (I-JSON), and its UTF-8 cannot
    either."""
    with pytest.raises(ValueError, match=r"configuration\['v'\]\[0\] .*surrogate"):
        Operator({"operator": "o", "v": [text]})
    with pytest.raises(ValueError, match=r"configuration has the key .*surrogate"):
        Operator({"operator": "o", text: 1})
    with pytest.raises(ValueError, match="expression .*surrogate"):
        Expression(f"x == '{text}'")
    with pytest.raises(ValueError, match="message .*surrogate"):
        Expression("true", text)
    with pytest.raises(ValueError, match="key .*surrogate"):
        PolicyNode(children={text: policy.POLICY_TRUE})
    with pytest.raises(ValueError, match=r"policy JSON\['c'\] has the key .*surrogate"):
        policy_from_json({"c": {text: True}})
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json({"c": {"a": {text: True}}})
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(
            {
                "c": {
                    "a": {"r": {"conditions": [{"condition": "true", "message": text}]}}
                }
            }
        )


def test_policy_json_drops_a_message_with_a_surrogate():
    assert policy_from_json({"condition": "true", "message": LONE}) == PolicyNode(
        conditions=[Expression("true")]
    )


def test_characters_beyond_the_basic_plane_are_json():
    condition = Expression("x == '\U0001f600'", "\U0001f600")

    assert condition.message == "\U0001f600"
    assert PolicyNode(children={"\U0001f600": policy.POLICY_TRUE})


@pytest.mark.parametrize(
    "value",
    [float(2**53), -float(2**53), 1e16, 1e300, -1e300, 2.0**60],
    ids=repr,
)
def test_a_number_outside_the_i_json_range_is_rejected_however_written(value):
    """Every float of that size is integral, and JavaScript cannot tell it from
    an int."""
    with pytest.raises(ValueError, match=r"configuration\['v'\]\[0\] is .*2\*\*53"):
        Operator({"operator": "o", "v": [value]})
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(
            {
                "c": {
                    "a": {
                        "r": {
                            "conditions": [{"condition": {"operator": "o", "v": value}}]
                        }
                    }
                }
            }
        )


def shared_levels(levels):
    """`levels` lists, each holding the next one twice: `levels` distinct lists,
    but 2**levels paths to the innermost."""
    value = [0]
    for _ in range(levels):
        value = [value, value]
    return value


def test_a_shared_value_is_checked_once():
    """The check does not walk a shared value again on each path to it."""
    from .test_policy_merge_cost import bytecodes

    def work(levels):
        value = shared_levels(levels)
        return bytecodes(lambda: Operator({"operator": "o", "v": value}))

    bytecodes(lambda: None)
    small, large = work(8), work(16)

    assert large <= 4 * small, (small, large)
    value = shared_levels(18)
    assert Operator({"operator": "o", "v": value}).configuration["v"] == value


def test_a_cycle_beside_a_shared_value_raises_at_once():
    configuration = {"operator": "o", "a": shared_levels(30)}
    configuration["b"] = configuration

    with deadline(5, cpu=True), pytest.raises(ValueError, match="contains itself"):
        Operator(configuration)


def test_a_shared_value_counts_its_depth_wherever_it_is():
    deep = nested(60)
    with pytest.raises(ValueError, match="more than 64 levels"):
        Operator({"operator": "o", "a": deep, "b": [[[[[deep]]]]]})


@pytest.mark.parametrize(
    "condition",
    [
        lambda deep: {"condition": {"operator": "x", "v": deep}},
        lambda deep: {"invalid": deep, "kind": "cel"},
        lambda deep: {"condition": deep},
    ],
    ids=["operator", "invalid", "condition"],
)
def test_from_json_of_a_very_deep_condition_raises_a_short_value_error(condition):
    deep = 0
    for _ in range(50_000):
        deep = [deep]
    wire = {"c": {"a": {"t": {"conditions": [condition(deep)]}}}}

    with pytest.raises(ValueError, match="Invalid policy wire format") as raised:
        RootPolicy.from_json(wire)

    assert len(str(raised.value)) < 1000


LONG = "x" * 100_000

SHORTENED = {
    "message type": lambda: Expression("true", [LONG]),
    "message surrogate": lambda: Expression("true", LONG + "\ud800"),
    "expression surrogate": lambda: Expression(LONG + "\ud800"),
    "key type": lambda: PolicyNode(children={LONG.encode(): policy.POLICY_TRUE}),
    "key surrogate": lambda: PolicyNode(children={LONG + "\ud800": policy.POLICY_TRUE}),
    "not a condition": lambda: PolicyNode(conditions=[[LONG]]),
    "value path": lambda: Operator({"operator": "o", LONG: {1: 2}}),
    "condition parts": lambda: Expression.from_json([LONG]),
    "wire condition": lambda: RootPolicy.from_json(
        {"c": {"a": {"r": {"conditions": [[LONG]]}}}}
    ),
    "wire path": lambda: RootPolicy.from_json({LONG: {"a": {"r": False}}}),
}


@pytest.mark.parametrize("name", SHORTENED)
def test_errors_show_long_values_shortened(name):
    with pytest.raises((TypeError, ValueError)) as raised:
        SHORTENED[name]()

    assert len(str(raised.value)) < 1000


@pytest.mark.parametrize(
    "make, error, message",
    [
        (
            lambda: PolicyNode(children={1: policy.POLICY_TRUE}),
            TypeError,
            "The policy has the key 1, an int, which is not a str",
        ),
        (
            lambda: policy.PolicySet("a", 1),
            TypeError,
            "The policy has the key 1, an int, which is not a str",
        ),
        (
            lambda: PolicyNode(children={LONE: policy.POLICY_TRUE}),
            ValueError,
            "The policy has the key '\\ud800', which has a lone surrogate",
        ),
        (
            lambda: policy.PolicySet(LONE),
            ValueError,
            "The policy has the key '\\ud800', which has a lone surrogate",
        ),
        (
            lambda: policy_from_json({1: True}),
            TypeError,
            "policy JSON has the key 1, an int, which is not a str",
        ),
        (
            lambda: policy_from_json({"c": ["a", LONE]}),
            ValueError,
            "policy JSON['c'][1] has the key '\\ud800', which has a lone surrogate",
        ),
        (
            lambda: Operator({"operator": "o", 1: 2}),
            TypeError,
            "configuration has the key 1, an int, which is not a str",
        ),
        (
            lambda: Operator({"operator": "o", "v": {LONE: 2}}),
            ValueError,
            "configuration['v'] has the key '\\ud800', which has a lone surrogate",
        ),
    ],
    ids=range(8),
)
def test_key_errors_are_plain_and_worded_alike(make, error, message):
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(error) as raised:
            make()

    assert type(raised.value) is error
    assert str(raised.value) == message


DEEP_AT = {
    # Where the deeper item is among shallower ones, so that a list's or dict's
    # height is neither its first item's nor its last's, nor one of its first 8.
    "deep-last": lambda deep, shallow: [shallow, deep],
    "deep-first": lambda deep, shallow: [deep, shallow],
    "deep-at-9": lambda deep, shallow: [shallow] * 9 + [deep, shallow],
}


def chain(kind, levels, deep_at="deep-last"):
    """`levels` lists or dicts, one in another, each also holding shallower items
    (see `DEEP_AT`)."""
    value = [0] if kind == "list" else {"a": 0}
    for _ in range(levels - 1):
        shallow = [0] if kind == "list" else {"x": 0}
        items = DEEP_AT[deep_at](value, shallow)
        value = items if kind == "list" else {f"k{i}": v for i, v in enumerate(items)}
    return value


def wrapped(kind, value, levels):
    for _ in range(levels):
        value = [value] if kind == "list" else {"w": value}
    return value


LAYOUTS = {
    # The shared value is met shallow, then deep.
    "shallow-then-deep": lambda kind, shared, extra: {
        "a": shared,
        "b": wrapped(kind, shared, extra),
    },
    # Deep, then shallow.
    "deep-then-shallow": lambda kind, shared, extra: {
        "a": wrapped(kind, shared, extra),
        "b": shared,
    },
    # At several levels, the deepest last.
    "several-levels": lambda kind, shared, extra: {
        "a": [shared, wrapped(kind, shared, extra // 2), wrapped(kind, shared, extra)]
    },
}


@pytest.mark.parametrize("total, accepted", [(64, True), (65, False)])
@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("deep_at", DEEP_AT)
@pytest.mark.parametrize("kind", ["list", "dict"])
def test_a_shared_value_counts_its_depth_where_it_is_deepest(
    kind, deep_at, layout, total, accepted
):
    """The configuration is level 1; its deepest use of the shared value decides."""
    shared_levels_, extra = 20, total - 1 - 20
    if layout == "several-levels":
        extra -= 1  # Within the list "a".
    configuration = {"operator": "o"} | LAYOUTS[layout](
        kind, chain(kind, shared_levels_, deep_at), extra
    )

    if accepted:
        assert Operator(configuration).configuration == configuration
    else:
        with pytest.raises(ValueError, match="more than 64 levels"):
            Operator(configuration)


ENTRY_POINTS = {
    "policy_from_json": (policy.policy_from_json, {1: True}),
    "action_policy_from_json": (policy.action_policy_from_json, {1: True}),
    "policy_from_action_policy_list": (
        policy.policy_from_action_policy_list,
        ["a", Text("b")],
    ),
    "policy_from_action_policy_dict": (
        policy.policy_from_action_policy_dict,
        {1: True},
    ),
    "policy_from_action_condition": (policy.policy_from_action_condition, {1: "true"}),
    "policy_from_resource_policy_list": (
        policy.policy_from_resource_policy_list,
        ["a", Text("b")],
    ),
    "policy_from_resource_policy_dict": (
        policy.policy_from_resource_policy_dict,
        {1: True},
    ),
}


@pytest.mark.parametrize("name", ENTRY_POINTS)
def test_every_public_parser_raises_plain_key_errors(name):
    parse, json_policy = ENTRY_POINTS[name]

    with pytest.raises(TypeError) as raised:
        parse(json_policy)

    assert type(raised.value) is TypeError
    assert str(raised.value).startswith("policy JSON")


@pytest.mark.parametrize("name", ENTRY_POINTS)
def test_every_public_parser_has_its_public_name(name):
    parse, _ = ENTRY_POINTS[name]

    assert parse is getattr(policy, name)
    assert parse.__name__ == parse.__qualname__ == name


# Each public parser, with its parameter's name in 0.9.2 and a value it parses.
KEYWORD_CALLS = {
    "policy_from_json": ("json_policy", {"GET": ["T"]}),
    "action_policy_from_json": ("json_policy", {"T": True}),
    "policy_from_action_policy_list": ("policy_list", ["GET"]),
    "policy_from_action_policy_dict": ("policy_dict", {"GET": True}),
    "policy_from_action_condition": ("action_condition", {"GET": "a == 1"}),
    "policy_from_resource_policy_list": ("policy_list", ["T"]),
    "policy_from_resource_policy_dict": ("policy_dict", {"T": True}),
    "policy_from_resource_condition": ("resource_condition", {"operator": "o"}),
    "policy_from_condition": ("condition", {"condition": "a == 1"}),
}


@pytest.mark.parametrize("name", KEYWORD_CALLS)
def test_every_public_parser_takes_its_argument_by_keyword(name):
    import inspect

    parse = getattr(policy, name)
    keyword, value = KEYWORD_CALLS[name]

    assert list(inspect.signature(parse).parameters) == [keyword]
    assert parse(**{keyword: value}) == parse(value)


def test_an_error_about_a_huge_int_is_short():
    """Python cannot write an int of more than 4300 digits as text."""
    huge = 10**5000

    with pytest.raises(
        TypeError, match="has the key <int of 16610 bits>, an int"
    ) as raised:
        PolicyNode(children={huge: policy.POLICY_TRUE})
    assert len(str(raised.value)) < 1000
    with pytest.raises(TypeError, match="Not a condition") as raised:
        PolicyNode(conditions=[[huge]])
    assert len(str(raised.value)) < 1000

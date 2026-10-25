"""Generate the conformance fixtures in ``fixtures/`` with the Python policy engine.

Run from the repository root after changing a case or the engine:

    uv run python tests/conformance/generate.py

``tests/test_conformance.py`` fails if the checked-in fixtures differ from what this
generates. See README.md for the fixture format.
"""

import itertools
import json
import sys
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
SOME_CONTEXT = "__SOME_CONTEXT__"

A1 = {"condition": "a == 1"}
A2 = {"condition": "a == 2"}
ISTRUE = {"condition": {"operator": "istrue"}}

# The policy pool of tests/test_policy_merge_properties.py, as the JSON policies
# merged (in order) to build each.
POOL = {
    "true": [True],
    "false": [False],
    "condition_a1": [A1],
    "condition_a2": [A2],
    "operator": [ISTRUE],
    "set_empty": [[]],
    "set_x": ["x"],
    "set_yz": [["y", "z"]],
    "dict_empty": [{}],
    "dict_true_and_set": [{"x": True, "z": ["y"]}],
    "dict_false_and_empty": [{"x": False, "y": []}],
    "dict_x_condition": [[{"x": "a == 1"}]],
    "dict_x_set": [{"x": ["y"]}],
    "dict_xy_condition": [{"x": [{"y": "a == 1"}]}],
    "nested_3_levels": [
        {"x": {"y": "z", "z": {"x": "a == 2", "y": True}}, "y": ["x", "z"]}
    ],
    "nested_operator": [{"y": {"x": [{"operator": "istrue"}], "z": True}}],
    "conditions_2": [A1, A2],
    "condition_and_operator": [A2, ISTRUE],
    "condition_or_dict": [A2, {"x": {"y": "x"}}],
    "operator_or_set": [ISTRUE, ["y"]],
    "nested_condition_or_set": [{"x": {"y": A1}}, {"x": {"y": ["z"]}}],
    "nested_conditions": [{"y": {"x": A1}}, {"y": {"x": ISTRUE}}],
    "operator_and_conditions": [ISTRUE, A1, A2],
    "ternary_condition": [{"condition": "a > 1 ? a == 3 : false"}],
    "action_condition_or_set": [[{"x": "a == 1"}], {"x": ["y"]}],
    "resource_operator": [{"x": {"y": ISTRUE}, "y": {"x": True}}],
    "resource_condition_and_operator": [{"x": {"y": A2}}, {"x": {"y": ISTRUE}}],
    "resource_operator_or_set": [{"x": {"y": ISTRUE}}, {"x": {"y": ["z"]}}],
}

RESOURCES = [{"a": 1}, {"a": 2}, {"a": 3}, {}, None]


def grid(contexts, actions, resource_types, resources=RESOURCES):
    """Probes for every combination: (context, action, resource type, resource)."""
    return list(itertools.product(contexts, actions, resource_types, resources))


POOL_KEYS = ["x", "y", "z"]
POOL_RESOURCES = [{"a": 1}, {"a": 2}, {"a": 3}, {}]


def pool_cases():
    for name, json_policies in POOL.items():
        yield {
            "name": f"default_{name}",
            "defaults": json_policies,
            "probes": grid(
                ["x", "y", SOME_CONTEXT], POOL_KEYS, POOL_KEYS, POOL_RESOURCES
            ),
        }
        yield {
            "name": f"role_{name}",
            "assignments": [{"definition": d, "context": "x"} for d in json_policies],
            "probes": grid(["x", SOME_CONTEXT], POOL_KEYS, POOL_KEYS, POOL_RESOURCES),
        }


def role(definition, context):
    return {"definition": definition, "context": context}


GET, PUT, DELETE = "http.GET", "http.PUT", "http.DELETE"
THING, OTHER = "app.Thing", "app.Other"
THING_PROBES = grid(["c1", "c2", SOME_CONTEXT], [GET, DELETE], [THING, OTHER])

GRAMMAR_CASES = [
    {"name": "nothing", "assignments": [], "probes": THING_PROBES[:5]},
    {
        "name": "role_true",
        "description": "A role that allows everything in its context.",
        "assignments": [role(True, "c1")],
        "probes": THING_PROBES,
    },
    {
        "name": "role_action_names",
        "assignments": [role(GET, "c1"), role([PUT, DELETE], "c2")],
        "probes": grid(["c1", "c2"], [GET, PUT, DELETE], [THING], [{}]),
    },
    {
        "name": "role_action_and_resource_types",
        "assignments": [
            role({GET: True, PUT: [THING, OTHER], DELETE: THING}, "c1"),
        ],
        "probes": grid(["c1", "c2"], [GET, PUT, DELETE], [THING, OTHER], [{}]),
    },
    {
        "name": "role_conditions_at_each_level",
        "assignments": [
            role({"condition": "a == 1"}, "c1"),
            role([{DELETE: "a == 2"}, GET], "c2"),
            role({PUT: [{THING: "a == 3"}]}, "c2"),
            role({GET: {OTHER: {"condition": "a > 1"}}}, "c3"),
        ],
        "probes": grid(["c1", "c2", "c3"], [GET, PUT, DELETE], [THING, OTHER]),
    },
    {
        "name": "role_resource_type_dict",
        "assignments": [role({GET: {THING: {"x": True, "y": "a == 1"}}}, "c1")],
        "probes": grid(["c1"], [GET], [THING, OTHER]),
    },
    {
        "name": "defaults_name_contexts",
        "description": "Settings defaults start at the context level.",
        "defaults": [{"c1": {GET: [THING]}, "c2": True}, "c3"],
        "probes": grid(["c1", "c2", "c3", "c4", SOME_CONTEXT], [GET], [THING, OTHER]),
    },
    {
        "name": "defaults_and_roles",
        "defaults": [{"condition": "a == 1"}, {"c1": {GET: [OTHER]}}],
        "assignments": [role({DELETE: [THING]}, "c2")],
        "probes": THING_PROBES,
    },
    {
        "name": "allow_all_default",
        "description": "As for a superuser.",
        "defaults": [True],
        "assignments": [role({GET: [THING]}, "c1")],
        "probes": THING_PROBES[:10],
    },
]

INVALID_CASES = [
    {
        "name": "invalid_conditions_are_kept",
        "description": "Conditions the grammar does not allow are kept, marked "
        "invalid; evaluating one is an error, so no probe reaches one.",
        "assignments": [
            role({GET: [THING]}, "c1"),
            role({"condition": {"operator": 5}}, "c1"),
            role([{DELETE: {"operator": "istrue"}}], "c2"),
            role({PUT: {THING: {"condition": 42, "message": "m"}}}, "c2"),
        ],
        "probes": grid(["c1", SOME_CONTEXT], [GET], [THING], [{}])
        + grid(["c2", "c3"], [GET], [THING, OTHER], [{}]),
    },
]

WILDCARD_CASES = [
    {
        "name": "any_action",
        "assignments": [role(["*"], "c1"), role({"*": [THING]}, "c2")],
        "probes": THING_PROBES,
    },
    {
        "name": "any_resource_type",
        "assignments": [role({GET: {"*": True}}, "c1"), role({DELETE: ["*"]}, "c2")],
        "probes": THING_PROBES,
    },
    {
        "name": "any_context_default",
        "description": 'A default\'s "*" context is copied to __SOME_CONTEXT__ like '
        "any other.",
        "defaults": [{"*": {GET: [THING]}, "c1": {DELETE: [THING]}}],
        "probes": THING_PROBES + grid(["*"], [GET, DELETE], [THING], [{}]),
    },
    {
        "name": "specific_key_then_any",
        "description": 'The specific key is evaluated before "*", at each level.',
        "assignments": [
            role(
                {GET: {THING: {"condition": "a == 1"}, "*": {"condition": "a == 2"}}},
                "c1",
            ),
            role([{"*": "a == 3"}], "c1"),
        ],
        "probes": grid(["c1"], [GET, DELETE], [THING, OTHER]),
    },
    {
        "name": "own_conditions_after_the_any_chain",
        "description": 'A top-level condition goes down the "*" chain after the '
        'conditions already at its end, as it is evaluated after the "*" entry.',
        "defaults": [{"condition": "a == 1"}, {"*": {"*": {"*": "a == 2"}}}],
        "probes": grid(["c1"], [GET], [THING], [{"a": 1}, {"a": 2}]),
    },
    {
        "name": "moved_condition_already_under_any",
        "description": 'A condition on an action, moved down to the "*" resource '
        "type, where the same condition is, is listed once.",
        "assignments": [
            role([{GET: "a == 1"}], "c1"),
            role({GET: {"*": {"condition": "a == 1"}}}, "c1"),
        ],
        "probes": grid(["c1"], [GET], [THING], [{"a": 1}, {"a": 2}]),
    },
    {
        "name": "literal_star_keys",
        "description": 'A request whose key is "*" matches the "*" key once.',
        "assignments": [role({"*": {"*": {"condition": "a == 1"}}}, "*")],
        "probes": grid(["*", "c1"], ["*", GET], ["*", THING], [{"a": 1}, {}]),
    },
]

MESSAGE = "a must be 1"
MESSAGE_CASES = [
    {
        "name": "messages_at_each_level",
        "assignments": [
            role({"condition": "a == 1", "message": MESSAGE}, "c1"),
            role([{DELETE: {"condition": "a == 2", "message": "a must be 2"}}], "c2"),
            role(
                {GET: {THING: {"condition": "a == 3", "message": "a must be 3"}}},
                "c2",
            ),
            role(
                {
                    GET: {
                        OTHER: {
                            "condition": {"operator": "a_at_least", "min": 2},
                            "message": "a must be at least 2",
                        }
                    }
                },
                "c3",
            ),
        ],
        "probes": grid(["c1", "c2", "c3"], [GET, DELETE], [THING, OTHER]),
    },
    {
        "name": "same_condition_other_message",
        "description": "The same condition with different messages is kept for each.",
        "assignments": [
            role([{DELETE: {"condition": "a == 1", "message": MESSAGE}}], "c1"),
            role([{DELETE: {"condition": "a == 1", "message": "other"}}], "c1"),
            role([{DELETE: "a == 1"}], "c1"),
            role([{DELETE: {"condition": "a == 1", "message": MESSAGE}}], "c1"),
        ],
        "probes": grid(["c1"], [DELETE], [THING]),
    },
]

OPERATOR_CASES = [
    {
        "name": "istrue",
        "assignments": [role({GET: {THING: ISTRUE}}, "c1")],
        "probes": grid(["c1"], [GET], [THING], [{"a": 3}, {"a": 1}, {}, None, True]),
    },
    {
        "name": "a_at_least",
        "assignments": [
            role(
                {GET: {THING: {"condition": {"operator": "a_at_least", "min": 2}}}},
                "c1",
            ),
            role({PUT: {THING: [{"operator": "a_at_least", "min": 3}]}}, "c1"),
        ],
        "probes": grid(
            ["c1"],
            [GET, PUT],
            [THING],
            [{"a": 1}, {"a": 2}, {"a": 3}, {"a": "x"}, {}, None],
        ),
    },
    {
        "name": "operator_and_cel",
        "assignments": [
            role(
                {GET: {THING: {"condition": {"operator": "a_at_least", "min": 3}}}},
                "c1",
            ),
            role({GET: {THING: {"condition": "a == 1"}}}, "c1"),
        ],
        "probes": grid(
            ["c1"], [GET], [THING], [{"a": 1}, {"a": 2}, {"a": 3}, {}, None]
        ),
    },
]

UNDETERMINED_CASES = [
    {
        "name": "missing_variable_or_resource",
        "assignments": [role({GET: {THING: {"condition": "a == 1"}}}, "c1")],
        "probes": grid(
            ["c1"], [GET], [THING], [{"a": 1}, {"a": 2}, {"b": 1}, {}, None]
        ),
    },
    {
        "name": "missing_field",
        "assignments": [role({GET: {THING: {"condition": "b.c == 'x'"}}}, "c1")],
        "probes": grid(
            ["c1"], [GET], [THING], [{"b": {"c": "x"}}, {"b": {"c": "y"}}, {"b": {}}]
        ),
    },
    {
        "name": "constant_conditions_need_no_resource",
        "assignments": [
            role({GET: {THING: {"condition": "true"}}}, "c1"),
            role({GET: {THING: {"condition": "false"}}}, "c2"),
        ],
        "probes": grid(["c1", "c2"], [GET], [THING], [None, {}]),
    },
    {
        "name": "non_boolean_result",
        "assignments": [role({GET: {THING: {"condition": "1 + 1"}}}, "c1")],
        "probes": grid(["c1"], [GET], [THING], [None, {}]),
    },
    {
        "name": "kleene_or",
        "description": "Undetermined or denied is undetermined; anything or "
        "allowed is allowed.",
        "assignments": [
            role({GET: {THING: {"condition": "a == 1"}}}, "c1"),
            role({GET: {THING: {"condition": "b == 1"}}}, "c1"),
            role(
                {GET: {"*": {"condition": {"operator": "a_at_least", "min": 5}}}}, "c1"
            ),
        ],
        "probes": grid(
            ["c1"], [GET], [THING, OTHER], [{"a": 1}, {"a": 2}, {"b": 1}, {"a": 6}, {}]
        ),
    },
]

MERGING_CASES = [
    {
        "name": "duplicate_conditions",
        "description": "A condition granted twice at one place is kept once; at "
        "different places it is in each, and listed once when evaluated.",
        "defaults": [A1],
        "assignments": [
            role([{DELETE: "a == 1"}], "c1"),
            role([{DELETE: "a == 1"}, {DELETE: "a == 2"}], "c1"),
            role(A1, "c1"),
        ],
        "probes": grid(["c1", "c2"], [DELETE, GET], [THING]),
    },
    {
        "name": "conditions_keep_assignment_order",
        "assignments": [
            role([{DELETE: "a == 2"}], "c1"),
            role([{DELETE: "a == 1"}], "c1"),
        ],
        "probes": grid(["c1"], [DELETE], [THING]),
    },
    {
        "name": "role_in_two_contexts",
        "assignments": [role({GET: [THING]}, "c1"), role({GET: [THING]}, "c2")],
        "probes": THING_PROBES,
    },
    {
        "name": "some_context_copies_context_grants_only",
        "description": "A default's top-level condition is not copied to "
        "__SOME_CONTEXT__ (it applies there already); its context grants are.",
        "defaults": [{"condition": "a == 3"}, {"c1": {GET: {THING: "a == 1"}}}],
        "probes": THING_PROBES,
    },
    {
        "name": "set_of_contexts_default",
        "defaults": [["c1", "c2"]],
        "probes": THING_PROBES[:10],
    },
]

WIRE_CASES = [
    {
        "name": "wire_any_then_specific",
        "wire_input": {"*": {GET: {THING: True}}, "c1": {"*": {OTHER: True}}},
        "probes": THING_PROBES,
    },
    {
        "name": "wire_conditions",
        "wire_input": {
            "*": {"*": {"*": {"conditions": [A1]}}},
            "c1": {
                GET: {
                    THING: {
                        "conditions": [
                            {"condition": "a == 2", "message": "a must be 2"},
                            {"condition": {"operator": "a_at_least", "min": 3}},
                        ]
                    },
                    "*": {"conditions": [ISTRUE]},
                }
            },
        },
        "probes": grid(["c1", "c2"], [GET], [THING, OTHER]),
    },
    {
        "name": "wire_duplicate_conditions",
        "description": "Exact duplicates in a leaf are read as one (the same "
        "condition with a message is another).",
        "wire_input": {
            "c1": {
                GET: {
                    THING: {
                        "conditions": [
                            A1,
                            {"condition": "a == 1", "message": "m"},
                            A1,
                            {"condition": "a == 1", "message": "m"},
                        ]
                    }
                }
            }
        },
        "probes": grid(["c1"], [GET], [THING], [{"a": 1}, {"a": 2}]),
    },
    {
        "name": "wire_canonical_form",
        "description": "Empty objects and leaves that grant nothing are left out, "
        "and a condition repeated in a leaf is kept once.",
        "wire_input": {
            "c1": {GET: {}},
            "c2": {PUT: {THING: {"conditions": []}}},
            "c3": {GET: {THING: {"conditions": [A1, A2, A1]}}},
        },
        "probes": grid(["c1", "c2", "c3"], [GET, PUT], [THING], [{"a": 1}, {}]),
    },
    {
        "name": "wire_invalid_conditions",
        "description": "Invalid conditions, which no probe reaches.",
        "wire_input": {
            "c1": {
                GET: {THING: True},
                "*": {"*": {"conditions": [{"invalid": None, "kind": "cel"}]}},
            },
            "c2": {
                PUT: {
                    THING: {
                        "conditions": [
                            {"invalid": {"operator": 5}, "kind": "operator"},
                            {"invalid": [1], "kind": "cel", "message": "m"},
                        ]
                    }
                }
            },
        },
        "probes": grid(["c1"], [GET], [THING], [{}])
        + grid(["c2"], [GET], [THING], [{}]),
    },
]


def leaf(value):
    """A wire document with `value` as its only leaf."""
    return {"c1": {GET: {THING: value}}}


def nested_lists(levels):
    """`levels` lists, one in another."""
    value = []
    for _ in range(levels - 1):
        value = [value]
    return value


def with_condition(condition):
    return leaf({"conditions": [condition]})


# Wire documents that RootPolicy.from_json must reject, by name.
REJECTED = {
    # The document is not an object.
    "document_true": True,
    "document_list": [],
    "document_string": "c1",
    "document_null": None,
    # Leaves at the wrong depth.
    "true_at_context_level": {"c1": True},
    "true_at_action_level": {"c1": {GET: True}},
    "object_below_leaf_level": leaf({"x": True}),
    "leaf_object_at_root": {"conditions": [A1]},
    "leaf_object_at_context_level": {"c1": {"conditions": [A1]}},
    "leaf_object_at_action_level": {"c1": {GET: {"conditions": [A1]}}},
    # Leaves that are neither true nor a conditions object.
    "leaf_false": leaf(False),
    "leaf_one": leaf(1),
    "leaf_one_point_zero": leaf(1.0),
    "leaf_zero": leaf(0),
    "leaf_string_true": leaf("true"),
    "leaf_null": leaf(None),
    "leaf_list": leaf([A1]),
    "leaf_empty_object": leaf({}),
    "leaf_extra_key": leaf({"conditions": [A1], "x": 1}),
    # "conditions" that is not a list.
    "conditions_object": leaf({"conditions": {}}),
    "conditions_string": leaf({"conditions": ""}),
    "conditions_null": leaf({"conditions": None}),
    "conditions_one_condition": leaf({"conditions": A1}),
    # Conditions of the wrong shape.
    "condition_string": with_condition("a == 1"),
    # Not conditions, however truthy (a leaf of true is allowed, a condition not).
    "condition_true": with_condition(True),
    "condition_one": with_condition(1),
    "condition_null": with_condition(None),
    "condition_empty": with_condition({}),
    "condition_number": with_condition({"condition": 1}),
    "condition_null_value": with_condition({"condition": None}),
    "condition_object_without_operator": with_condition({"condition": {"x": 1}}),
    "condition_operator_not_string": with_condition({"condition": {"operator": 5}}),
    "condition_extra_key": with_condition({"condition": "a == 1", "x": 1}),
    "condition_message_number": with_condition({"condition": "a == 1", "message": 5}),
    "condition_message_null": with_condition({"condition": "a == 1", "message": None}),
    "condition_and_invalid": with_condition(
        {"condition": "a == 1", "invalid": 1, "kind": "cel"}
    ),
    # Invalid markers that are malformed or hold a valid condition.
    "invalid_valid_cel": with_condition({"invalid": "a == 1", "kind": "cel"}),
    "invalid_valid_operator": with_condition(
        {"invalid": {"operator": "istrue"}, "kind": "operator"}
    ),
    "invalid_operator_not_object": with_condition({"invalid": 5, "kind": "operator"}),
    "invalid_unknown_kind": with_condition({"invalid": 1, "kind": "bogus"}),
    "invalid_unknown_kind_object": with_condition(
        {"invalid": {"operator": 5}, "kind": "bogus"}
    ),
    "invalid_without_kind": with_condition({"invalid": 1}),
    "invalid_extra_key": with_condition({"invalid": 1, "kind": "cel", "x": 1}),
    "invalid_message_number": with_condition(
        {"invalid": 1, "kind": "cel", "message": 5}
    ),
    # Values outside I-JSON (RFC 7493).
    "int_above_range": with_condition({"condition": {"operator": "o", "v": 2**53}}),
    "int_below_range": with_condition({"condition": {"operator": "o", "v": -(2**53)}}),
    "invalid_int_out_of_range": with_condition({"invalid": 2**53, "kind": "cel"}),
    "nested_65_levels": with_condition(
        {"condition": {"operator": "o", "v": nested_lists(64)}}
    ),
    "invalid_nested_65_levels": with_condition(
        {"invalid": nested_lists(65), "kind": "cel"}
    ),
    "lone_surrogate_in_key": {"c1": {GET: {"\ud800": True}}},
    "lone_surrogate_in_expression": with_condition({"condition": "x == '\udfff'"}),
    "lone_surrogate_in_configuration": with_condition(
        {"condition": {"operator": "o", "v": ["\ud800"]}}
    ),
    "lone_surrogate_in_configuration_key": with_condition(
        {"condition": {"operator": "o", "\ud800": 1}}
    ),
    "lone_surrogate_in_message": with_condition(
        {"condition": "a == 1", "message": "\ud800"}
    ),
}


PAIR = "\U0001f600"  # A character outside the BMP: a surrogate pair in UTF-16.

# For the reject cases at a limit, a positive control: the same document with the
# value just inside the limit, which must be accepted.
CONTROLS = {
    "int_above_range": with_condition({"condition": {"operator": "o", "v": 2**53 - 1}}),
    "int_below_range": with_condition(
        {"condition": {"operator": "o", "v": -(2**53 - 1)}}
    ),
    "invalid_int_out_of_range": with_condition({"invalid": 2**53 - 1, "kind": "cel"}),
    "nested_65_levels": with_condition(
        {"condition": {"operator": "o", "v": nested_lists(63)}}
    ),
    "invalid_nested_65_levels": with_condition(
        {"invalid": nested_lists(64), "kind": "cel"}
    ),
    "lone_surrogate_in_key": {"c1": {GET: {PAIR: True}}},
    "lone_surrogate_in_expression": with_condition({"condition": f"x == '{PAIR}'"}),
    "lone_surrogate_in_configuration": with_condition(
        {"condition": {"operator": "o", "v": [PAIR]}}
    ),
    "lone_surrogate_in_configuration_key": with_condition(
        {"condition": {"operator": "o", PAIR: 1}}
    ),
    "lone_surrogate_in_message": with_condition(
        {"condition": "a == 1", "message": PAIR}
    ),
}


def numbers_text(*numbers):
    """A wire document whose only leaf has an a_at_least condition for each of
    `numbers` (JSON text) as its "min"."""
    conditions = ", ".join(
        '{"condition": {"operator": "a_at_least", "min": ' + n + "}}" for n in numbers
    )
    return '{"c1": {"http.GET": {"app.Thing": {"conditions": [' + conditions + "]}}}}"


NUMBER_CASES = [
    {
        "name": "integral_float_is_the_integer",
        "description": "1.0 is read as 1, and is the same condition as 1.",
        "wire_text": numbers_text("1.0", "1"),
        "probes": grid(["c1"], [GET], [THING], [{"a": 0}, {"a": 1}]),
    },
    {
        "name": "exponent_is_the_integer",
        "wire_text": numbers_text("1e0"),
        "probes": grid(["c1"], [GET], [THING], [{"a": 0}, {"a": 1}]),
    },
    {
        "name": "negative_zero_is_zero",
        "wire_text": numbers_text("-0.0"),
        "probes": grid(["c1"], [GET], [THING], [{"a": -1}, {"a": 0}]),
    },
    {
        "name": "fraction_is_kept",
        "wire_text": numbers_text("0.5"),
        "probes": grid(["c1"], [GET], [THING], [{"a": 0}, {"a": 1}]),
    },
    {
        "name": "largest_integral_float_is_the_integer",
        "description": "9007199254740991.0, the largest in range, is read as an "
        "integer.",
        "wire_text": numbers_text("9007199254740991.0"),
        "probes": grid(["c1"], [GET], [THING], [{"a": 2**53 - 2}, {"a": 2**53 - 1}]),
    },
    {
        "name": "large_integral_float_is_the_integer",
        "description": "An integral float beyond 32 bits is read as an integer too.",
        "wire_text": numbers_text("4294967296.0"),
        "probes": grid(["c1"], [GET], [THING], [{"a": 2**32 - 1}, {"a": 2**32}]),
    },
]


FIXTURE_FILES = {
    "pool.json": (
        "The merge property tests' policy pool, as settings defaults and as roles "
        "in context x.",
        list(pool_cases()),
    ),
    "grammar.json": ("The policy JSON grammar.", GRAMMAR_CASES),
    "wildcards.json": ('The "*" key.', WILDCARD_CASES),
    "invalid.json": ("Conditions the grammar does not allow.", INVALID_CASES),
    "messages.json": ("Condition messages.", MESSAGE_CASES),
    "operators.json": ("The fixture operators istrue and a_at_least.", OPERATOR_CASES),
    "undetermined.json": ("Conditions that cannot be decided.", UNDETERMINED_CASES),
    "merging.json": (
        "Merging a user's defaults and roles, and the __SOME_CONTEXT__ copies.",
        MERGING_CASES,
    ),
    "wire.json": ("Policies given in the wire format.", WIRE_CASES),
    "numbers.json": (
        "Numbers in wire documents given as JSON text, read by their value.",
        NUMBER_CASES,
    ),
}


def policy_for(case):
    """The policy of a user with the case's settings defaults and role assignments
    (as `permissions.policy_for` builds it), or of its wire input."""
    from scoped_rbac.permissions import sum_policies
    from scoped_rbac.policy import RootPolicy, policy_from_json

    if "wire_input" in case:
        return RootPolicy.from_json(case["wire_input"])
    if "wire_text" in case:
        return RootPolicy.from_json(json.loads(case["wire_text"]))
    policy = RootPolicy()
    for default in case.get("defaults", []):
        sum_policies(policy, policy_from_json(default))
    for assignment in case.get("assignments", []):
        definition = policy_from_json(assignment["definition"])
        policy.add_policy_for_context(definition, assignment["context"])
        policy.add_policy_for_context(definition, SOME_CONTEXT)
    return policy


def build_case(spec):
    from scoped_rbac.policy import Permission

    policy = policy_for(spec)
    case = {key: value for key, value in spec.items() if key != "probes"}
    case["wire"] = policy.to_json()
    case["probes"] = []
    for context, action, resource_type, resource in spec["probes"]:
        explanation = policy.explain(
            Permission(action, resource_type), context, resource
        ).to_json()
        case["probes"].append(
            {
                "context": context,
                "action": action,
                "resource_type": resource_type,
                "resource": resource,
                "expected": explanation["decision"],
                "conditions": explanation["conditions"],
            }
        )
    return case


def dumps(value, indent=""):
    """JSON with one probe per line."""
    inner = indent + "  "
    if isinstance(value, dict) and value:
        items = []
        for key, item in value.items():
            if key == "probes":
                rendered = (
                    "[\n"
                    + ",\n".join(inner + "  " + json.dumps(p) for p in item)
                    + f"\n{inner}]"
                    if item
                    else "[]"
                )
            else:
                rendered = dumps(item, inner)
            items.append(f"{inner}{json.dumps(key)}: {rendered}")
        return "{\n" + ",\n".join(items) + f"\n{indent}}}"
    if isinstance(value, list) and value:
        return (
            "[\n"
            + ",\n".join(inner + dumps(item, inner) for item in value)
            + f"\n{indent}]"
        )
    return json.dumps(value)


def render():
    """The fixture files: {file name: content}."""
    return {
        file_name: dumps(
            {
                "description": description,
                "cases": [build_case(spec) for spec in specs],
            }
        )
        + "\n"
        for file_name, (description, specs) in FIXTURE_FILES.items()
    } | {"reject.json": dumps(rejected()) + "\n"}


def rejected():
    """The reject.json fixture: wire documents that must be rejected, checked
    here with the Python engine."""
    from scoped_rbac.policy import RootPolicy

    cases = [{"name": name, "wire_input": wire} for name, wire in REJECTED.items()]
    for case in cases:
        if case["name"] in CONTROLS:
            valid = case["valid_input"] = CONTROLS[case["name"]]
            assert RootPolicy.from_json(valid).to_json() == valid, case["name"]
    for name, number in REJECTED_NUMBERS.items():
        cases.append(
            {
                "name": name,
                "number": number,
                "wire_text": number_text(number),
                # A positive control: the document with a valid number instead.
                "valid_number": valid_number(number),
                "valid_text": number_text(valid_number(number)),
            }
        )
        RootPolicy.from_json(json.loads(number_text(valid_number(number))))
    for case in cases:
        wire = case.get("wire_input")
        if "wire_text" in case:
            wire = json.loads(case["wire_text"])
        try:
            RootPolicy.from_json(wire)
        except ValueError:
            continue
        raise AssertionError(f"{case['name']} is not rejected")
    return {
        "description": "Wire documents that must be rejected as malformed.",
        "cases": cases,
    }


def number_text(number):
    """A wire document whose only condition's operator configuration holds the
    number written as `number`."""
    return (
        '{"c1": {"http.GET": {"app.Thing": {"conditions": [{"condition": '
        '{"operator": "o", "v": ' + number + "}}]}}}}"
    )


# Numbers to reject, written in wire documents as JSON text (for numbers a JSON
# value in the fixture file would not keep as written): integral numbers outside
# the I-JSON range however written, and numbers that are not finite doubles.
REJECTED_NUMBERS = {
    "integer_above_range": "9007199254740992",
    "integer_below_range": "-9007199254740992",
    "integral_float_above_range": "9007199254740992.0",
    "exponent_above_range": "1e16",
    "negative_exponent_below_range": "-1e16",
    "large_exponent": "1e300",
    "exponent_beyond_double": "1e400",
}
VALID_NUMBER = "9007199254740991"


def valid_number(number):
    """The number of a reject case's positive control: the limit of its sign."""
    return "-" + VALID_NUMBER if number.startswith("-") else VALID_NUMBER


def configure_django():
    """Settings for running the engine outside the test suite, with the fixture
    operators."""
    import django
    from django.conf import settings

    from tests.conformance.operators import OPERATORS

    settings.configure(
        INSTALLED_APPS=[
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "rest_framework",
            "scoped_rbac",
        ],
        SCOPED_RBAC={"OPERATORS": OPERATORS},
    )
    django.setup()


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    configure_django()
    FIXTURES.mkdir(exist_ok=True)
    rendered = render()
    for stale in set(p.name for p in FIXTURES.glob("*.json")) - set(rendered):
        (FIXTURES / stale).unlink()
    for file_name, content in rendered.items():
        (FIXTURES / file_name).write_text(content)
        print(f"wrote {FIXTURES / file_name}")


if __name__ == "__main__":
    main()

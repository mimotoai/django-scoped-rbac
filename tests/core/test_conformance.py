"""The conformance fixtures in tests/conformance (see its README.md), which other
implementations of the policy engine run too: the Python engine matches every
fixture, and the checked-in fixtures are those the generator makes."""

import json
from pathlib import Path

import pytest

from scoped_rbac.engine import sum_policies
from scoped_rbac.policy import Decision, Permission, RootPolicy, policy_from_json
from scoped_rbac.rbac_contexts import SOME_CONTEXT

from ..conformance import generate
from .test_policy_merge_properties import POLICIES as MERGE_POOL

FIXTURES = Path(__file__).parent.parent / "conformance" / "fixtures"


REJECT_FILE = FIXTURES / "reject.json"


def load_cases():
    for path in sorted(FIXTURES.glob("*.json")):
        if path == REJECT_FILE:
            continue
        for case in json.loads(path.read_text())["cases"]:
            yield f"{path.stem}/{case['name']}", case


CASES = dict(load_cases())


def policy_from_authoring(case):
    """The policy of a user with the case's settings defaults and role assignments,
    built as `permissions.policy_for` builds it."""
    policy = RootPolicy()
    for default in case.get("defaults", []):
        sum_policies(policy, policy_from_json(default))
    for assignment in case.get("assignments", []):
        role = policy_from_json(assignment["definition"])
        policy.add_policy_for_context(role, assignment["context"])
        policy.add_policy_for_context(role, SOME_CONTEXT)
    return policy


def policies_of(case):
    """(description, policy) for each way the case gives its policy, and for its
    expected wire format."""
    if "wire_input" in case:
        yield "wire_input", RootPolicy.from_json(case["wire_input"])
    if "wire_text" in case:
        yield "wire_text", RootPolicy.from_json(json.loads(case["wire_text"]))
    if "defaults" in case or "assignments" in case:
        yield "authoring", policy_from_authoring(case)
    yield "wire", RootPolicy.from_json(case["wire"])


def test_fixture_files_are_those_generated():
    assert generate.render() == {
        path.name: path.read_text() for path in FIXTURES.glob("*.json")
    }


def test_fixtures_cover_every_decision():
    expected = {
        probe["expected"] for case in CASES.values() for probe in case["probes"]
    }

    assert expected == {decision.value for decision in Decision}
    assert len(CASES) > 50


@pytest.mark.parametrize("name", generate.POOL)
def test_pool_is_the_merge_property_pool(name):
    """The fixtures' pool is the merge property tests' pool."""
    total = policy_from_json(generate.POOL[name][0])
    for json_policy in generate.POOL[name][1:]:
        total = total.sum_with(policy_from_json(json_policy))

    assert total == MERGE_POOL[name][0]()
    assert set(generate.POOL) == set(MERGE_POOL)


@pytest.mark.parametrize("name", CASES)
def test_engine_matches_fixture(name):
    case = CASES[name]
    inputs = [key in case for key in ("wire_input", "wire_text")]
    inputs.append("defaults" in case or "assignments" in case)
    assert inputs.count(True) == 1

    for source, policy in policies_of(case):
        assert policy.to_json() == case["wire"], source
        # Exactly, as JSON text: an integral number is written as an integer.
        assert canonical(policy.to_json()) == canonical(case["wire"]), source
        for probe in case["probes"]:
            permission = Permission(probe["action"], probe["resource_type"])
            context, resource = probe["context"], probe["resource"]

            explanation = policy.explain(permission, context, resource)

            assert explanation.decision.value == probe["expected"], (source, probe)
            assert [c.to_json() for c in explanation.conditions] == probe[
                "conditions"
            ], (source, probe)
            assert (
                policy.evaluate(permission, context, resource).value
                == (probe["expected"])
            )
            assert policy.should_allow(permission, context, resource) is (
                probe["expected"] == "allowed"
            )


REJECTED = {case["name"]: case for case in json.loads(REJECT_FILE.read_text())["cases"]}


def wire_of(case):
    """A reject case's wire document: `wire_input`, or `wire_text` (JSON text, for
    numbers a JSON value in the fixture file would not keep as written)."""
    if "wire_text" in case:
        return json.loads(case["wire_text"])
    return case["wire_input"]


def test_there_are_documents_to_reject():
    assert len(REJECTED) > 30
    texts = [case["wire_text"] for case in REJECTED.values() if "wire_text" in case]
    for number in ("9007199254740992.0", "1e16", "1e300", "1e400"):
        assert any(number in text for text in texts), number


@pytest.mark.parametrize("name", REJECTED)
def test_engine_rejects_malformed_wire_documents(name):
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(wire_of(REJECTED[name]))


def canonical(wire):
    return json.dumps(wire, sort_keys=True)


@pytest.mark.parametrize(
    "name, written, read",
    [
        ("largest_integral_float_is_the_integer", "9007199254740991.0", 2**53 - 1),
        ("large_integral_float_is_the_integer", "4294967296.0", 2**32),
    ],
)
def test_integral_floats_at_any_size_in_range_are_integers(name, written, read):
    case = CASES[f"numbers/{name}"]
    assert written in case["wire_text"]
    leaf = case["wire"]["c1"]["http.GET"]["app.Thing"]
    assert leaf == {
        "conditions": [{"condition": {"operator": "a_at_least", "min": read}}]
    }
    assert type(leaf["conditions"][0]["condition"]["min"]) is int


def test_numbers_are_read_by_value_from_wire_text():
    """Integral numbers however written are read as integers, and conditions that
    differ only in how a number is written are one condition."""
    texts = [c["wire_text"] for c in CASES.values() if "wire_text" in c]
    for spelling in ('"min": 1.0', '"min": 1e0', '"min": -0.0'):
        assert any(spelling in text for text in texts), spelling
    duplicate = CASES["numbers/integral_float_is_the_integer"]
    assert duplicate["wire"]["c1"]["http.GET"]["app.Thing"] == {
        "conditions": [{"condition": {"operator": "a_at_least", "min": 1}}]
    }


BOUNDARY_CASES = {
    "int_above_range",
    "int_below_range",
    "invalid_int_out_of_range",
    "nested_65_levels",
    "invalid_nested_65_levels",
    "lone_surrogate_in_key",
    "lone_surrogate_in_expression",
    "lone_surrogate_in_configuration",
    "lone_surrogate_in_configuration_key",
    "lone_surrogate_in_message",
}


def test_each_boundary_reject_case_has_an_accepted_control():
    """A positive control: the same document with the value just inside the limit
    (2**53 - 1, 64 levels, a surrogate pair) is accepted and written back as it
    is."""
    controlled = {name for name, case in REJECTED.items() if "valid_input" in case}
    assert BOUNDARY_CASES <= controlled
    for name in controlled:
        valid = REJECTED[name]["valid_input"]
        assert valid != REJECTED[name]["wire_input"], name
        assert RootPolicy.from_json(valid).to_json() == valid, name


def levels(value):
    """The levels of arrays and objects in `value`."""
    if isinstance(value, (list, dict)):
        items = value.values() if isinstance(value, dict) else value
        return 1 + max(map(levels, items), default=0)
    return 0


def test_the_controls_are_at_the_limits():
    def condition(name):
        wire = REJECTED[name]["valid_input"]
        return wire["c1"]["http.GET"]["app.Thing"]["conditions"][0]

    largest = 2**53 - 1
    assert condition("int_above_range")["condition"]["v"] == largest
    assert condition("int_below_range")["condition"]["v"] == -largest
    assert condition("invalid_int_out_of_range")["invalid"] == largest
    assert levels(condition("nested_65_levels")["condition"]) == 64
    assert levels(condition("invalid_nested_65_levels")["invalid"]) == 64
    pair = "\U0001f600"  # Written in the fixture as the pair "\\ud83d\\ude00".
    assert pair in REJECTED["lone_surrogate_in_key"]["valid_input"]["c1"]["http.GET"]
    for name in BOUNDARY_CASES - {"lone_surrogate_in_key"}:
        if name.startswith("lone_surrogate"):
            assert pair in json.dumps(condition(name), ensure_ascii=False), name


def test_each_number_reject_case_is_rejected_for_its_number():
    """A positive control: the same document with a valid number (of the same
    sign, at the limit) is accepted."""
    cases = [case for case in REJECTED.values() if "number" in case]
    numbers = {case["number"] for case in cases}
    assert {"9007199254740992", "-9007199254740992", "1e16", "1e400"} <= numbers
    for case in cases:
        sign = "-" if case["number"].startswith("-") else ""
        assert case["valid_number"] == sign + "9007199254740991", case["name"]
    for case in cases:
        assert (
            case["wire_text"].replace(case["number"], case["valid_number"])
            == (case["valid_text"])
        )
        RootPolicy.from_json(json.loads(case["valid_text"]))
        with pytest.raises(ValueError):
            RootPolicy.from_json(json.loads(case["wire_text"]))

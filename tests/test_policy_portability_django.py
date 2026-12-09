"""The portability checks with the Django types the core tests stand in for:
``SafeString`` (a ``str`` subclass) and a lazy translation (a proxy)."""

import pytest
from django.utils.safestring import SafeString
from django.utils.translation import gettext_lazy

from scoped_rbac.policy import (
    Expression,
    Operator,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)

from .core.test_policy_portability import Text

DJANGO_NOT_JSON = {
    "lazy string": (gettext_lazy("x"), TypeError),
    "SafeString": (SafeString("x"), TypeError),
}


@pytest.mark.parametrize("name", DJANGO_NOT_JSON)
def test_an_operator_configuration_must_be_json(name):
    value, error = DJANGO_NOT_JSON[name]

    for configuration in (
        {"operator": "o", "v": value},
        {"operator": "o", "v": [1, {"w": value}]},
    ):
        with pytest.raises(error, match=r"configuration\['v'\]"):
            Operator(configuration)


@pytest.mark.parametrize("name", DJANGO_NOT_JSON)
def test_a_cel_expression_must_be_json(name):
    value, error = DJANGO_NOT_JSON[name]

    with pytest.raises(error, match="expression"):
        Expression(value)


@pytest.mark.parametrize("key", [gettext_lazy("k")], ids=repr)
def test_operator_configuration_keys_must_be_strings(key):
    with pytest.raises(TypeError, match="key"):
        Operator({"operator": "o", "v": {key: 1}})


@pytest.mark.parametrize("message", [gettext_lazy("m"), SafeString("m")])
def test_a_message_must_be_a_string(message):
    with pytest.raises(TypeError, match="message"):
        Expression("true", message)
    with pytest.raises(TypeError, match="message"):
        Operator({"operator": "o"}, message)


def test_policy_json_ignores_a_message_that_is_not_a_string():
    assert policy_from_json(
        {"condition": "true", "message": gettext_lazy("m")}
    ) == PolicyNode(conditions=[Expression("true")])


@pytest.mark.parametrize(
    "wire",
    [
        {
            "c": {
                "a": {"r": {"conditions": [{"invalid": 1, "kind": SafeString("cel")}]}}
            }
        },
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
    ],
    ids=repr,
)
def test_from_json_rejects_python_values_json_never_produces(wire):
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json(wire)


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
    parsed = policy_from_json(json_policy(message))

    conditions = []
    pending = [parsed]
    while pending:
        node = pending.pop()
        conditions.extend(node.conditions)
        pending.extend(node.children.values())
    assert conditions == [Expression("true")]

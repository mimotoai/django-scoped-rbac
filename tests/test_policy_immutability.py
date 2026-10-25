"""Conditions cannot be changed once made: every reader of a condition's value
(its attributes, `to_json`, `explain`, the operator called with its configuration,
pickling) gets a fresh copy, and its attributes cannot be assigned. Settings
defaults are shared by every request of a process, so a change would affect other
users' decisions."""

import json
import pickle

import pytest

from scoped_rbac import conf, policy
from scoped_rbac.permissions import build_policy
from scoped_rbac.policy import (
    Decision,
    Expression,
    Operator,
    Permission,
    PolicyNode,
    RootPolicy,
    policy_from_json,
)

PERMISSION = Permission("http.GET", "app.Thing")


@pytest.fixture
def operators(monkeypatch):
    def deny_ids(resource, configuration):
        return resource["id"] not in configuration["deny"]

    def once(resource, configuration):
        """Consumes its configuration."""
        configuration["n"] = configuration.get("n", 1) - 1
        return configuration["n"] >= 0

    registered = {"deny_ids": deny_ids, "once": once}
    monkeypatch.setattr(policy, "operators", lambda: registered)


def shared_default(monkeypatch):
    # At the context level of a settings default, a list under an action holds
    # its conditions.
    default = {"c": {"http.GET": [{"operator": "deny_ids", "deny": [13]}]}}
    monkeypatch.setattr(
        conf, "RESOLVED_SETTINGS", conf.Settings([{"POLICY_FOR_STAFF": default}])
    )
    return lambda: build_policy([conf.policy_for_staff()], [])


def edit_every_condition(wire):
    """Empty every operator configuration in `wire` (e.g. to hide it)."""
    for actions in wire.values():
        for resources in actions.values():
            for leaf in resources.values():
                if isinstance(leaf, dict):
                    for condition in leaf["conditions"]:
                        config = condition["condition"]
                        config["deny"].clear()
                        config["operator"] = "once"


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: edit_every_condition(p.to_json()),
        lambda p: edit_every_condition(RootPolicy.from_json(p.to_json()).to_json()),
        lambda p: [
            c.condition["condition"]["deny"].clear()
            for c in p.explain(PERMISSION, "c", {"id": 1}).conditions
        ],
        lambda p: [
            c.configuration["deny"].clear()
            for c in p.policy.children["c"].children["http.GET"].conditions
        ],
        lambda p: [
            c.condition_json()["deny"].clear()
            for c in p.policy.children["c"].children["http.GET"].conditions
        ],
        lambda p: [
            c.to_json()["condition"]["deny"].clear()
            for c in p.policy.children["c"].children["http.GET"].conditions
        ],
    ],
    ids=[
        "to_json",
        "round-trip",
        "explain",
        "configuration",
        "condition_json",
        "condition to_json",
    ],
)
def test_editing_what_a_policy_returns_changes_no_decision(
    operators, monkeypatch, edit
):
    policy_for_user = shared_default(monkeypatch)
    before = policy_for_user()
    wire = json.dumps(before.to_json(), sort_keys=True)
    explained = json.dumps(before.explain(PERMISSION, "c", {"id": 1}).to_json())

    edit(policy_for_user())

    after = policy_for_user()
    assert after.should_allow(PERMISSION, "c", {"id": 13}) is False
    assert after.should_allow(PERMISSION, "c", {"id": 1}) is True
    assert json.dumps(after.to_json(), sort_keys=True) == wire
    assert json.dumps(after.explain(PERMISSION, "c", {"id": 1}).to_json()) == explained
    assert (
        pickle.loads(pickle.dumps(after)).should_allow(PERMISSION, "c", {"id": 13})
        is False
    )
    assert after.policy == before.policy


def test_an_operator_that_changes_its_configuration_changes_nothing(operators):
    condition = Operator({"operator": "once"})
    identity, wire = condition.identity, condition.to_json()

    decisions = [condition.evaluate(resource={}) for _ in range(3)]

    assert decisions == [Decision.ALLOWED] * 3
    assert condition.identity == identity
    assert condition.to_json() == wire == {"condition": {"operator": "once"}}
    assert pickle.loads(pickle.dumps(condition)) == condition
    assert condition == Operator({"operator": "once"})


def test_a_list_expression_is_copied_when_read():
    condition = Expression([1, {"a": 2}])

    condition.expression[1]["a"] = 3
    condition.condition_json().append(4)

    assert condition.expression == [1, {"a": 2}]
    assert condition == Expression([1, {"a": 2}])


@pytest.mark.parametrize(
    "condition, attribute, value",
    [
        (Expression("false"), "expression", "true"),
        (Expression("false"), "message", "m"),
        (Expression("false"), "compiled_expression_", None),
        (Operator({"operator": "o"}), "configuration", {"operator": "p"}),
        (Operator({"operator": "o"}), "operator_name", "p"),
        (Operator({"operator": "o"}), "anything", 1),
    ],
    ids=repr,
)
def test_condition_attributes_cannot_be_assigned(condition, attribute, value):
    with pytest.raises(AttributeError, match="immutable"):
        setattr(condition, attribute, value)
    with pytest.raises(AttributeError, match="immutable"):
        delattr(condition, attribute)


def test_a_policy_built_from_json_is_not_changed_by_changing_the_json(operators):
    definition = {"http.GET": {"app.Thing": [{"operator": "deny_ids", "deny": [13]}]}}
    node = policy_from_json(definition)

    definition["http.GET"]["app.Thing"][0]["deny"].clear()

    root = RootPolicy().add_policy_for_context(node, "c")
    assert root.should_allow(PERMISSION, "c", {"id": 13}) is False
    assert node == PolicyNode(
        children={
            "http.GET": PolicyNode(
                children={
                    "app.Thing": PolicyNode(
                        conditions=[Operator({"operator": "deny_ids", "deny": [13]})]
                    )
                }
            )
        }
    )


def snapshot(value):
    """JSON text, so that a snapshot shares nothing with what it was taken of."""
    return json.dumps(value, sort_keys=True)


def scribble(value):
    """Change every list and dict in `value`."""
    if isinstance(value, dict):
        value["scribbled"] = True
        for item in list(value.values()):
            scribble(item)
    elif isinstance(value, list):
        value.append("scribbled")
        for item in list(value):
            scribble(item)


@pytest.mark.parametrize(
    "condition, key",
    [
        (Operator({"operator": "unknown", "deny": [13]}, "m"), "condition"),
        (Expression([1, {"a": [2]}], "m"), "invalid"),
    ],
    ids=["operator", "invalid-expression"],
)
def test_every_reader_gets_its_own_copy(condition, key, monkeypatch):
    monkeypatch.setattr(policy, "operators", lambda: {"unknown": lambda r, c: None})
    root = RootPolicy().add_policy_for_context(
        policy_from_json({"GET": {"T": True}}).sum_with(
            PolicyNode(
                children={
                    "GET": PolicyNode(
                        children={"T2": PolicyNode(conditions=[condition])}
                    )
                }
            )
        ),
        "c",
    )
    probe = (Permission("GET", "T2"), "c", {})
    wire, own, pickled = (
        snapshot(root.to_json()),
        snapshot(condition.to_json()),
        pickle.dumps(condition),
    )
    explained = None if key == "invalid" else root.explain(*probe)

    scribble(condition.condition_json())
    scribble(condition.to_json()[key])
    scribble(root.to_json())
    if explained is not None:
        for result in explained.conditions:
            scribble(result.condition)
            scribble(result.to_json())

    assert snapshot(condition.to_json()) == own
    assert snapshot(root.to_json()) == wire
    assert snapshot(RootPolicy.from_json(root.to_json()).to_json()) == wire
    assert pickle.dumps(condition) == pickled
    assert snapshot(pickle.loads(pickled).to_json()) == own
    if explained is not None:
        again = root.explain(*probe)
        assert again.decision is Decision.UNDETERMINED
        assert [snapshot(c.condition) for c in again.conditions] == [own]


@pytest.mark.parametrize(
    "instance",
    [
        Expression("a == 1"),
        Operator({"operator": "o"}),
        PolicyNode(conditions=[Expression("true")]),
        policy.POLICY_TRUE,
        RootPolicy(),
    ],
    ids=repr,
)
def test_policies_have_no_instance_dict(instance):
    """So that nothing can be put in one to override its values or methods."""
    with pytest.raises(TypeError):
        vars(instance)
    with pytest.raises(AttributeError):
        instance.__dict__  # noqa: B018


class Sneaky(dict):
    """A dict that hides its non-string keys from iteration."""

    def __iter__(self):
        return (key for key in super().__iter__() if type(key) is str)

    def keys(self):
        return list(iter(self))


def test_a_mapping_cannot_hide_a_key_from_the_check():
    with pytest.raises(TypeError, match="key"):
        PolicyNode(children=Sneaky({"ok": policy.POLICY_TRUE, 1: policy.POLICY_TRUE}))


@pytest.mark.parametrize("where", ["first", "middle", "last"])
def test_every_key_of_a_set_is_checked(where):
    """Before a dict keeps only the first of keys that are equal; also after many
    good ones."""
    import warnings

    from django.utils.safestring import SafeString

    from .sizes import WIDE

    good = [f"a{i}" for i in range(WIDE)]
    at = {"first": 0, "middle": 1, "last": WIDE}[where]
    keys = good[:at] + [SafeString("a1")] + good[at:]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(TypeError, match="key"):
            policy.PolicySet(*keys)


def test_node_to_json_is_a_fresh_copy():
    node = PolicyNode(
        children={"c": PolicyNode(conditions=[Operator({"operator": "o", "v": [1]})])}
    )
    before = snapshot(node.to_json())

    scribble(node.to_json())

    assert snapshot(node.to_json()) == before


@pytest.mark.parametrize(
    "instance, args",
    [
        (Expression("false"), ("true",)),
        (Operator({"operator": "o"}), ({"operator": "p"},)),
        (PolicyNode(conditions=[Expression("false")]), (True,)),
        (policy.POLICY_FALSE, (True,)),
    ],
    ids=repr,
)
def test_init_cannot_change_a_policy(instance, args):
    before = instance.to_json()

    with pytest.raises(AttributeError, match="immutable"):
        instance.__init__(*args)

    assert instance.to_json() == before
    assert pickle.loads(pickle.dumps(instance)) == instance


@pytest.mark.parametrize(
    "instance",
    [
        Expression("a == 1"),
        Operator({"operator": "o"}),
        policy.POLICY_TRUE,
        RootPolicy(),
    ],
    ids=repr,
)
def test_policies_can_be_weakly_referenced(instance):
    """As in 0.9.2."""
    import weakref

    assert weakref.ref(instance)() is instance

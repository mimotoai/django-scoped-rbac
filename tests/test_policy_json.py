import json

import pytest

from scoped_rbac.policy import Permission, PolicyDict, RootPolicy, policy_from_json

permission_one = Permission(action="GET", resource_type="One")
permission_two = Permission(action="GET", resource_type="Two")
permission_super_user_only = Permission(
    action="NEVER", resource_type="shouldn't matter"
)
permission_action_only = Permission(action="GET", resource_type=None)


def policy_for(context_id, json_policy):
    policy_dict = dict()
    if isinstance(json_policy, str):
        json_policy = json.loads(json_policy)
    return RootPolicy().add_json_policy_for_context(json_policy, context_id)


class TestJsonPolicy:
    def test_empty(self):
        policy = policy_for("a", "{}")
        assert policy.should_allow(permission_one, "a") is False
        assert policy.should_allow(permission_one, "b") is False
        assert policy.should_allow(permission_super_user_only, "a") is False
        policy = policy_for("a", "[]")
        assert policy.should_allow(permission_one, "a") is False
        assert policy.should_allow(permission_one, "b") is False
        assert policy.should_allow(permission_super_user_only, "a") is False

    def test_all_allowed(self):
        policy = policy_for("a", "true")
        assert policy.should_allow(permission_one, "a") is True
        assert policy.should_allow(permission_super_user_only, "a") is True
        assert policy.should_allow(permission_one, "b") is False
        assert policy.should_allow(permission_super_user_only, "b") is False

    def test_string_allowed(self):
        policy = policy_for("a", '"GET"')
        assert policy.should_allow(permission_one, "a") is True
        assert policy.should_allow(permission_super_user_only, "a") is False
        assert policy.should_allow(permission_one, "b") is False
        assert policy.should_allow(permission_super_user_only, "b") is False

    def test_list_allowed(self):
        policy = policy_for("a", '[ "GET", "POST" ]')
        assert policy.should_allow(Permission("GET", "doesn't matter"), "a") is True
        assert policy.should_allow(Permission("POST", "doesn't matter"), "a") is True
        assert policy.should_allow(Permission("DELETE", "doesn't matter"), "a") is False
        assert policy.should_allow(Permission("GET", "doesn't matter"), "b") is False
        assert policy.should_allow(Permission("POST", "doesn't matter"), "b") is False
        assert policy.should_allow(Permission("DELETE", "doesn't matter"), "b") is False

    def test_with_paths(self):
        policy = policy_for(
            "a",
            json.dumps(
                {"GET": True, "PUT": ["ThingOne", "ThingTwo"], "DELETE": "ThingOne"}
            ),
        )

        assert policy.should_allow(Permission("GET", "ThingOne"), "a") is True
        assert policy.should_allow(Permission("GET", "ThingTwo"), "a") is True
        assert policy.should_allow(Permission("GET", "ThingThree"), "a") is True
        assert policy.should_allow(Permission("PUT", "ThingOne"), "a") is True
        assert policy.should_allow(Permission("PUT", "ThingTwo"), "a") is True
        assert policy.should_allow(Permission("PUT", "ThingThree"), "a") is False
        assert policy.should_allow(Permission("DELETE", "ThingOne"), "a") is True
        assert policy.should_allow(Permission("DELETE", "ThingTwo"), "a") is False
        assert policy.should_allow(Permission("DELETE", "ThingThree"), "a") is False
        assert policy.should_allow(permission_super_user_only, "a") is False

        assert policy.should_allow(Permission("GET", "ThingOne"), "b") is False
        assert policy.should_allow(Permission("GET", "ThingTwo"), "b") is False
        assert policy.should_allow(Permission("GET", "ThingThree"), "b") is False
        assert policy.should_allow(Permission("PUT", "ThingOne"), "b") is False
        assert policy.should_allow(Permission("PUT", "ThingTwo"), "b") is False
        assert policy.should_allow(Permission("PUT", "ThingThree"), "b") is False
        assert policy.should_allow(Permission("DELETE", "ThingOne"), "b") is False
        assert policy.should_allow(Permission("DELETE", "ThingTwo"), "b") is False
        assert policy.should_allow(Permission("DELETE", "ThingThree"), "b") is False
        assert policy.should_allow(permission_super_user_only, "b") is False

    def test_expression(self):
        policy = policy_for(
            "a",
            json.dumps(
                {
                    "GET": [
                        {"ThingOne": "content.status == \"ok\""},
                        "ThingTwo",
                        "ThingThree",
                    ]
                }
            ),
        )

        from dataclasses import dataclass

        @dataclass
        class Res:
            id: int
            content: dict

            def to_cel(self):
                return {"id": self.id, "content": self.content}

        thingone = Res(1, {"status": "ok"})
        assert policy.should_allow(Permission("GET", "ThingOne"), "a", thingone) is True


def test_get_contexts_for_ignores_context_conditions():
    """Context-level conditions are ignored for list filtering (fail closed)."""
    policy = RootPolicy().add_policy(policy_from_json({"condition": "true"}))
    policy.add_json_policy_for_context({"GET": ["One"]}, "a")

    assert set(policy.get_contexts_for(permission_one)) == {"a"}


@pytest.mark.parametrize(
    "json_policy, path",
    [
        ({"condition": "a == 1", "x": {1}}, []),
        ({"G": {"T": {"condition": "a == 1", "x": {1}}}}, ["G", "T"]),
        # The same place in a settings default, which is one level higher.
        ({"c": {"G": {"condition": "a == 1", "x": {1}}}}, ["c", "G"]),
    ],
    ids=["top", "role-two-levels-down", "default-two-levels-down"],
)
def test_other_keys_of_a_condition_object_are_ignored_unchecked(json_policy, path):
    """As in 0.9.2 (issue #17): even a value that is not JSON."""
    from scoped_rbac.policy import Expression

    node = policy_from_json(json_policy)
    for key in path:
        node = node.children[key]

    assert node.conditions == (Expression("a == 1"),)


def test_a_resource_condition_in_a_list_two_levels_down_grants_per_condition():
    """The documented ``ResourceCondition: {ResourceName: Expr | OperatorConfig}``
    (it raised before 0.11.1): in a settings default, the list of an action's
    grant maps resource types to their condition."""
    default = policy_from_json(
        {
            "ctx": {
                "http.GET": [
                    "a",
                    {"app.Thing": "owner == 'me'"},
                    {"app.Other": {"condition": "owner == 'me'", "message": "m"}},
                    {"app.Op": {"operator": "istrue"}},
                ]
            }
        }
    )
    policy = RootPolicy().add_policy(default)

    def allows(resource_type, resource=None):
        return policy.should_allow(
            Permission("http.GET", resource_type), "ctx", resource
        )

    assert allows("a")
    assert allows("app.Thing", {"owner": "me"})
    assert not allows("app.Thing", {"owner": "you"})
    assert allows("app.Other", {"owner": "me"})
    assert not allows("app.Other", {"owner": "you"})
    assert allows("app.Op", True)
    assert not allows("app.Op", False)
    assert not allows("app.Nothing", {"owner": "me"})


def test_a_list_item_two_levels_down_that_is_no_resource_condition_still_raises():
    """As in 0.9.2 (issue #17): when the policy is read, not when evaluated. A
    condition object there is not a ResourceCondition (whose keys would name
    resource types "condition" and "message")."""
    for item in (
        5,
        None,
        [1],
        {"condition": "a == 1"},
        {"condition": "a == 1", "message": "m"},
        {"condition": {"operator": "istrue"}},
    ):
        with pytest.raises(NotImplementedError):
            policy_from_json({"G": {"T": [item]}})
        with pytest.raises(ValueError):
            policy_from_json({"ctx": {"G": ["a", item]}})


def test_the_wire_format_reads_a_tuple_in_a_condition_as_a_list():
    """As a condition made in Python does; a tuple in the structure is not the
    wire format."""
    condition = {"condition": {"operator": "o", "v": (1, 2)}}
    read = RootPolicy.from_json({"c": {"G": {"T": {"conditions": [condition]}}}})

    assert read.to_json() == {
        "c": {
            "G": {"T": {"conditions": [{"condition": {"operator": "o", "v": [1, 2]}}]}}
        }
    }
    with pytest.raises(ValueError, match="Invalid policy wire format"):
        RootPolicy.from_json({"c": {"G": {"T": {"conditions": (condition,)}}}})

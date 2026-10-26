import pytest
from django.contrib.auth.models import User
from django.test import TestCase
from faker import Faker

from scoped_rbac.models import Role, RoleAssignment
from scoped_rbac.registry import RbacRegistry
from tests.models import ExampleAccessControlledModel


class AccessControlledTestCase(TestCase):
    def test_registration_of_resource_types(self):
        for resource_type in (
            Role.resource_type,
            RoleAssignment.resource_type,
            ExampleAccessControlledModel.resource_type,
        ):
            assert resource_type in RbacRegistry.known_resource_types()


# The checked policy of a Role definition: shape errors only, cached by content.

import uuid  # noqa: E402

from django.core.exceptions import ImproperlyConfigured  # noqa: E402

from scoped_rbac import access, conf, models, policy  # noqa: E402
from scoped_rbac.policy import Permission, policy_from_json  # noqa: E402

SHAPE_ERRORS = [
    {"G": 5},
    {"G": None},
    {"G": 1.5},
    {"G": [5]},
    {"G": [None]},
    {"G": [[1]]},
    {"G": [True]},
    {"G": {"T": 5}},
    {"G": {"T": None}},
    {"G": {"T": [5]}},
    {"G": {"T": [None]}},
    {"a": {"b": [1, None]}},
    # A condition object in a list two levels down (not a ResourceCondition).
    {"G": {"T": [{"condition": "a == 1"}]}},
    {"http.GET": {"app.Thing": [{"condition": "a == 3"}]}},
    {"ctx": {"http.GET": [{"condition": "a == 3", "message": "m"}]}},
    {"G": {"T": ["a", {"condition": "a == 1", "x": "y"}]}},
    5,
    None,
]


@pytest.mark.parametrize("definition", SHAPE_ERRORS, ids=repr)
def test_policy_json_that_is_not_a_policy_raises_value_or_type_error(definition):
    with pytest.raises((TypeError, ValueError)):
        policy_from_json(definition)


def test_a_bad_list_item_two_levels_down_is_still_not_implemented():
    # As in 0.9.2 (issue #17), and now a ValueError too.
    with pytest.raises(NotImplementedError):
        policy_from_json({"G": {"T": [5]}})
    with pytest.raises(ValueError):
        policy_from_json({"G": {"T": [5]}})


def unique_condition():
    """A CEL condition no other test compiled (the cache is shared)."""
    return f"name != '{uuid.uuid4().hex}'"


def with_settings(monkeypatch, **entries):
    sources = conf.scoped_rbac_settings().sources
    monkeypatch.setattr(conf, "RESOLVED_SETTINGS", conf.Settings([*sources, entries]))


def test_a_bad_operators_setting_is_a_configuration_error(monkeypatch):
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"OPERATORS": "tests.no_such_module.OPERATORS"}]),
    )
    definition = {"G": {"T": {"condition": {"operator": "istrue"}}}}

    with pytest.raises(ImproperlyConfigured, match="OPERATORS"):
        models.checked_policy(definition)


@pytest.mark.django_db
def test_a_bad_operators_setting_is_not_a_400_or_a_skipped_role(
    monkeypatch, django_user_model
):
    from django.test import Client

    from tests.helpers import ROLE, grant

    user = django_user_model.objects.create(username="u")
    grant(user, {"http.POST": [ROLE]}, "A")
    grant(user, {"http.GET": {ROLE: {"condition": {"operator": "istrue"}}}}, "A")
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"OPERATORS": "tests.no_such_module.OPERATORS"}]),
    )
    client = Client()
    client.force_login(user)

    for mount in ("drf", "ninja"):
        with pytest.raises(ImproperlyConfigured):
            client.post(
                f"/{mount}/scoped-rbac/roles/",
                data='{"rbac_context": "A", "definition": {}}',
                content_type="application/json",
            )


@pytest.mark.django_db
def test_role_as_policy_raises_for_what_policy_for_skips():
    bad_shape = Role(pk=41, definition={"G": 5})
    bad_cel = Role(pk=42, definition={"G": {"T": {"condition": "name =="}}})
    unknown = Role(pk=43, definition={"G": {"T": {"condition": {"operator": "no"}}}})
    for role in (bad_shape, bad_cel, unknown):
        with pytest.raises(ValueError, match=f"Role {role.pk}"):
            role.as_policy  # noqa: B018
        assert models.checked_policy(role.definition) is None

    definition = {"G": {"T": {"condition": unique_condition()}}}
    assert Role(definition=definition).as_policy is models.checked_policy(
        dict(definition)
    )


class CountingCompile:
    def __init__(self, monkeypatch):
        self.calls = []
        compile_expression = policy.compile_expression

        def counting(expression, *args, **kwargs):
            self.calls.append(expression)
            return compile_expression(expression, *args, **kwargs)

        monkeypatch.setattr(policy, "compile_expression", counting)


@pytest.mark.django_db
def test_checked_policies_are_cached_across_requests(monkeypatch, django_user_model):
    from types import SimpleNamespace

    from tests.helpers import grant

    user = django_user_model.objects.create(username="u")
    expression = unique_condition()
    grant(user, {"G": {"T": {"condition": expression}}}, "A")
    compiled = CountingCompile(monkeypatch)

    def build():
        return access.policy_for(SimpleNamespace(user=user))

    first = build()
    assert compiled.calls == [expression]
    second = build()
    assert compiled.calls == [expression]
    assert second.to_json() == first.to_json()
    assert second.should_allow(Permission("G", "T"), "A", {"name": "x"})

    # Changed settings (operators, CEL functions, ...): checked again.
    with_settings(monkeypatch, CEL_FUNCTIONS={})
    build()
    assert compiled.calls == [expression, expression]


@pytest.mark.django_db
def test_override_settings_clears_the_checked_policies(monkeypatch, settings):
    expression = unique_condition()
    definition = {"G": {"T": {"condition": expression}}}
    compiled = CountingCompile(monkeypatch)
    models.checked_policy(definition)
    models.checked_policy(definition)
    assert compiled.calls == [expression]

    settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "CEL_FUNCTIONS": {}}
    models.checked_policy(definition)

    assert compiled.calls == [expression, expression]


def test_the_cache_tells_values_of_other_types_apart():
    # 1 and "1", True and 1 are other definitions (json.dumps would merge them).
    assert models.checked_policy({"G": {"1": True}}) is not None
    assert models.checked_policy({"G": {1: True}}) is None
    assert models.checked_policy({"G": {"T": True}}).to_json() != (
        models.checked_policy({"G": {"T": {"condition": "true"}}}).to_json()
    )


def test_the_cache_is_bounded():
    models.clear_checked_policies()
    for n in range(models.CHECKED_POLICIES_SIZE + 10):
        models.checked_policy({"G": [f"T{n}"]})

    assert models.checked_policies_size() == models.CHECKED_POLICIES_SIZE


# Fix round 3: a broken CEL_FUNCTIONS / OPERATORS setting is a configuration
# error, never a rejected (or skipped) definition.


@pytest.mark.parametrize(
    "entries, definition",
    [
        ({"CEL_FUNCTIONS": {"f": 42}}, {"G": {"T": {"condition": "name == 'x'"}}}),
        ({"CEL_FUNCTIONS": {"g": dict}}, {"G": {"T": {"condition": "name == 'x'"}}}),
        ({"OPERATORS": "os.path"}, {"G": {"T": {"condition": {"operator": "op"}}}}),
    ],
    ids=["function-not-callable", "function-without-signature", "operators-module"],
)
def test_a_broken_cel_or_operators_setting_is_improperly_configured(
    monkeypatch, entries, definition
):
    models.clear_checked_policies()
    monkeypatch.setattr(conf, "RESOLVED_SETTINGS", conf.Settings([entries]))

    with pytest.raises(ImproperlyConfigured):
        models.checked_policy(definition)
    with pytest.raises(ImproperlyConfigured):
        Role(pk=7, definition=definition).as_policy  # noqa: B018


def test_override_settings_with_a_new_operator_accepts_definitions_using_it(settings):
    definition = {"G": {"T": {"condition": {"operator": "round3_op"}}}}
    assert models.checked_policy(definition) is None

    settings.SCOPED_RBAC = {
        **settings.SCOPED_RBAC,
        "OPERATORS": {"round3_op": lambda resource, configuration: True},
    }

    assert models.checked_policy(definition) is not None


def test_a_str_subclass_never_hits_the_cached_entry_of_its_str():
    from django.utils.safestring import SafeString

    models.clear_checked_policies()
    assert models.checked_policy({"G": ["T"]}) is not None

    # The checker rejects keys and expressions that are not exactly str.
    assert models.checked_policy({"G": [SafeString("T")]}) is None
    assert models.checked_policy({SafeString("G"): ["T"]}) is None
    condition = unique_condition()
    assert models.checked_policy({"G": {"T": {"condition": condition}}}) is not None
    assert (
        models.checked_policy({"G": {"T": {"condition": SafeString(condition)}}})
        is None
    )


def test_cached_rejections_keep_no_exception():
    models.clear_checked_policies()
    for definition in ({"G": 5}, {"G": {"T": {"condition": "name =="}}}):
        assert models.checked_policy(definition) is None
        with pytest.raises(ValueError, match="Role 3"):
            Role(pk=3, definition=definition).as_policy  # noqa: B018

    kept = list(models._checked_policies.values())
    assert kept
    assert not any(isinstance(part, BaseException) for entry in kept for part in entry)

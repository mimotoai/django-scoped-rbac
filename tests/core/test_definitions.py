"""The check of a definition (a Role's policy JSON) reads ``config``, not Django."""

import pytest

from scoped_rbac import config, definitions


def test_unregistered_operator_is_not_a_policy(core_config):
    core_config({"OPERATORS": {}})
    definition = {"G": {"T": {"condition": {"operator": "nope"}}}}
    assert definitions.checked_policy(definition) is None
    assert not definitions.is_valid_definition(definition)


def test_registered_operator_is_a_policy(core_config):
    core_config({"OPERATORS": {"yes": lambda r, c: True}})
    definition = {"G": {"T": {"condition": {"operator": "yes"}}}}
    assert definitions.is_valid_definition(definition)


def test_cache_is_cleared_when_config_changes(core_config):
    d = {"G": {"T": {"condition": {"operator": "late"}}}}
    core_config({"OPERATORS": {}})
    assert definitions.checked_policy(d) is None
    core_config({"OPERATORS": {"late": lambda r, c: True}})
    assert definitions.checked_policy(d) is not None


def test_cache_is_cleared_by_reset(core_config):
    d = {"G": {"T": {"condition": {"operator": "late"}}}}
    core_config({"OPERATORS": {"late": lambda r, c: True}})
    assert definitions.checked_policy(d) is not None
    config.reset()
    config.configure({"OPERATORS": {}})
    assert definitions.checked_policy(d) is None


def test_bad_cel_function_is_a_configuration_error(core_config):
    core_config({"CEL_FUNCTIONS": {"f": lambda value: True}})
    with pytest.raises(config.ConfigurationError, match="'value' must be annotated"):
        definitions.checked_policy({"G": {"T": {"condition": "f(1)"}}})

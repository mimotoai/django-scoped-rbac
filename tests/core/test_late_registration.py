"""Operators and CEL functions registered after the settings were read, and
expressions compiled in an environment that has since changed (review of !14)."""

import pytest

from scoped_rbac import config, definitions
from scoped_rbac.cel import compile_expression, is_true
from scoped_rbac.policy import Decision, Expression


def late_fn(value: int) -> bool:
    return value == 1


@pytest.fixture(autouse=True)
def registries(monkeypatch):
    """The registries as they were, after the test (its registrations dropped)."""
    monkeypatch.setattr(
        config, "REGISTERED_OPERATORS", dict(config.REGISTERED_OPERATORS)
    )
    monkeypatch.setattr(
        config, "REGISTERED_CEL_FUNCTIONS", dict(config.REGISTERED_CEL_FUNCTIONS)
    )


def test_registering_bumps_the_registry_generation():
    before = config.registry_generation()
    config.register_operator("late_op", lambda r, c: True)
    after_operator = config.registry_generation()
    config.register_cel_function("late_fn", late_fn)

    assert before < after_operator < config.registry_generation()


def test_an_operator_registered_after_operators_were_read_is_seen():
    config.configure({})
    assert "late_op" not in config.operators()

    config.register_operator("late_op", lambda r, c: True)

    assert "late_op" in config.operators()


def test_a_cel_function_registered_after_the_environment_was_built_is_seen():
    config.configure({})
    assert "late_fn" not in config.cel_functions()
    before = config.cel_environment()

    config.register_cel_function("late_fn", late_fn)

    assert config.cel_functions()["late_fn"] is late_fn
    environment = config.cel_environment()
    assert environment is not before
    assert is_true(compile_expression("late_fn(1)", environment), {})


def test_the_environment_is_kept_while_nothing_is_registered():
    config.configure({})

    assert config.cel_environment() is config.cel_environment()
    assert config.operators() is config.operators()
    assert config.cel_functions() is config.cel_functions()


def test_a_definition_rejected_before_its_operator_was_registered_is_rechecked():
    config.configure({})
    definition = {"G": {"T": {"condition": {"operator": "late_op"}}}}
    assert definitions.checked_policy(definition) is None

    config.register_operator("late_op", lambda r, c: True)

    node = definitions.checked_policy(definition)
    assert node is not None
    assert node.should_allow("G", "T", resource={})


def test_an_expression_compiled_before_its_function_was_registered_is_allowed():
    config.configure({})
    expression = Expression("late_fn(1)")
    assert expression.evaluate_condition({}) is Decision.UNDETERMINED

    config.register_cel_function("late_fn", late_fn)

    assert expression.evaluate_condition({}) is Decision.ALLOWED


def test_a_checked_definition_with_a_late_function_is_allowed():
    config.configure({})
    definition = {"G": {"T": {"condition": "late_fn(1)"}}}
    node = definitions.checked_policy(definition)
    assert node is not None
    assert node.evaluate("G", "T", resource={}) is Decision.UNDETERMINED

    config.register_cel_function("late_fn", late_fn)

    assert definitions.checked_policy(definition).should_allow("G", "T", resource={})
    assert node.should_allow("G", "T", resource={})


@pytest.mark.parametrize(
    "first, then, decision",
    [
        ({}, {"late_fn": late_fn}, Decision.ALLOWED),
        ({"late_fn": late_fn}, {}, Decision.UNDETERMINED),
    ],
    ids=["function added", "function removed"],
)
def test_reconfiguring_recompiles_an_expression(first, then, decision):
    expression = Expression("late_fn(1)")
    config.configure({"CEL_FUNCTIONS": first})
    assert expression.evaluate_condition({}) is not decision

    config.configure({"CEL_FUNCTIONS": then})

    assert expression.evaluate_condition({}) is decision


def test_an_expression_compiled_before_the_provider_was_installed_is_recompiled(
    monkeypatch,
):
    # As one compiled before ``scoped_rbac.conf`` was imported, under Django.
    config.reset()
    monkeypatch.setattr(config, "_provider", None)  # Django's, restored after.
    expression = Expression("late_fn(1)")
    assert expression.evaluate_condition({}) is Decision.UNDETERMINED
    provided = config.Settings([{"CEL_FUNCTIONS": {"late_fn": late_fn}}])

    config.set_provider(lambda: provided)

    assert expression.evaluate_condition({}) is Decision.ALLOWED

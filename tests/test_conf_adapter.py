"""``scoped_rbac.conf`` serves Django's ``settings.SCOPED_RBAC`` through
:mod:`scoped_rbac.config`."""

import pytest
from django.core.exceptions import ImproperlyConfigured

from scoped_rbac import conf, config


def test_conf_and_config_share_objects():
    assert conf.DEFAULTS is config.DEFAULTS and conf.Settings is config.Settings
    assert conf.REGISTERED_OPERATORS is config.REGISTERED_OPERATORS
    assert conf.REGISTERED_CEL_FUNCTIONS is config.REGISTERED_CEL_FUNCTIONS
    assert conf.register_operator is config.register_operator
    assert conf.register_cel_function is config.register_cel_function


def test_configuration_errors_are_improperly_configured(monkeypatch):
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"OPERATORS": "tests.no_such_module.OPERATORS"}]),
    )
    with pytest.raises(ImproperlyConfigured) as raised:
        config.operators()
    assert isinstance(raised.value, config.ConfigurationError)


def test_a_cel_functions_error_is_improperly_configured(monkeypatch):
    # Review focus 3: Settings.cel_environment's own error.
    monkeypatch.setattr(
        conf,
        "RESOLVED_SETTINGS",
        conf.Settings([{"CEL_FUNCTIONS": {"f": "tests.no_such_module.f"}}]),
    )
    with pytest.raises(ImproperlyConfigured, match="CEL_FUNCTIONS"):
        config.cel_environment()
    with pytest.raises(ImproperlyConfigured, match="CEL_FUNCTIONS"):
        conf.cel_environment()


def test_current_is_the_django_settings():
    assert config.current() is conf.scoped_rbac_settings()


def test_conf_readers_delegate_to_config(nothing_configured_after):
    settings = config.configure({"CONDITIONAL_LIST_MAX_ROWS": 3})
    assert conf.conditional_list_max_rows() == 3
    assert conf.operators() is settings.operators
    config.reset()
    assert conf.operators() is conf.scoped_rbac_settings().operators


def test_a_changed_default_applies_once_resolved_again(monkeypatch):
    # Downstream code changes a default at app-ready time, then resolves again.
    def request_fields(request, **kwargs):
        return {}

    monkeypatch.setitem(conf.DEFAULTS, "REQUEST_FIELDS", request_fields)
    monkeypatch.setattr(conf, "RESOLVED_SETTINGS", None)
    assert config.request_fields_hook() is request_fields
    assert conf.request_fields_hook() is request_fields


def test_override_settings_after_configure_and_reset(settings):  # Review Focus 4
    config.configure({})
    config.reset()
    settings.SCOPED_RBAC = {"OPERATORS": {"late": lambda r, c: True}}
    assert "late" in config.operators()


@pytest.fixture
def nothing_configured_after():
    """Nothing is left configured after the test."""
    yield
    config.reset()

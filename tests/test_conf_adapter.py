"""``scoped_rbac.conf`` serves Django's ``settings.SCOPED_RBAC`` through
:mod:`scoped_rbac.config`."""

import pytest
from django.core.exceptions import ImproperlyConfigured

from scoped_rbac import access, conf, config, contexts, engine, errors, permissions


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
    # Settings.cel_environment's own error.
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


def test_patching_scoped_rbac_settings_redirects_current(monkeypatch):
    sentinel = config.Settings([{"CONDITIONAL_LIST_MAX_ROWS": 7}])
    monkeypatch.setattr(conf, "scoped_rbac_settings", lambda: sentinel)
    assert config.current() is sentinel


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


def test_override_settings_after_configure_and_reset(settings):
    config.configure({})
    config.reset()
    settings.SCOPED_RBAC = {"OPERATORS": {"late": lambda r, c: True}}
    assert "late" in config.operators()


@pytest.fixture
def nothing_configured_after():
    """Nothing is left configured after the test."""
    yield
    config.reset()


def test_models_reexports_definitions():
    from scoped_rbac import definitions, models

    for name in (
        "checked_policy",
        "is_valid_definition",
        "InvalidDefinition",
        "INVALID_DEFINITION_MESSAGE",
        "clear_checked_policies",
        "checked_policies_size",
        "CHECKED_POLICIES_SIZE",
        "_checked_policies",
    ):
        assert getattr(models, name) is getattr(definitions, name)


def test_function_decl_error_is_improperly_configured():
    from scoped_rbac import cel

    with pytest.raises(ImproperlyConfigured) as raised:
        cel.function_decl("f", lambda value: True)
    assert isinstance(raised.value, config.ConfigurationError)


def test_definition_cache_follows_the_settings_in_use(settings):
    from scoped_rbac import definitions

    definition = {"G": {"T": {"condition": {"operator": "only_configured"}}}}
    assert definitions.checked_policy(definition) is None
    config.configure({"OPERATORS": {"only_configured": lambda r, c: True}})
    try:
        assert definitions.checked_policy(definition) is not None
    finally:
        config.reset()
    assert definitions.checked_policy(definition) is None  # not the cached accept

    # Changing SCOPED_RBAC also invalidates it.
    settings.SCOPED_RBAC = {"OPERATORS": {"only_configured": lambda r, c: True}}
    assert definitions.checked_policy(definition) is not None
    settings.SCOPED_RBAC = {"OPERATORS": {}}
    assert definitions.checked_policy(definition) is None


def test_django_lazy_values_are_one_context_before_conf_registers_them(monkeypatch):
    # conf registers Django's lazy types on import; used before that, as_contexts
    # finds the loaded django.utils.functional itself.
    from django.utils.functional import SimpleLazyObject

    monkeypatch.setattr(contexts, "LAZY_TYPES", ())
    lazy = SimpleLazyObject(lambda: ["__SOME_CONTEXT__"])
    assert contexts.as_contexts(lazy) == [lazy]


def test_django_lazy_values_are_one_context():
    # A lazy context straight to contexts, not through access.
    from django.utils.functional import SimpleLazyObject
    from django.utils.translation import gettext_lazy

    lazy_list = SimpleLazyObject(lambda: ["a", "b"])
    assert contexts.as_contexts(lazy_list) == [lazy_list]
    lazy_value = gettext_lazy("a")
    assert contexts.usable_contexts([lazy_value])[0] is lazy_value


def test_access_reexports_are_identical():
    assert access.InvalidContext is errors.InvalidContext
    assert access.PrimaryKeyChanged is errors.PrimaryKeyChanged
    assert access.Reasons is errors.Reasons
    assert access.RESERVED_CONTEXT_PREFIX is contexts.RESERVED_CONTEXT_PREFIX
    for mod, names in (
        (
            contexts,
            [
                "context_name",
                "as_contexts",
                "usable_contexts",
                "is_reserved_context",
                "object_contexts",
                "action_iri_for",
                "_LOGGED_TYPES",
            ],
        ),
        (
            errors,
            [
                "AccessError",
                "AccessDenied",
                "ObjectNotFound",
                "ConditionalListTooLarge",
                "ReservedContext",
            ],
        ),
        (engine, ["ALLOWED", "NOT_ALLOWED", "build_policy", "sum_policies"]),
    ):
        for name in names:
            assert getattr(access, name) is getattr(mod, name)
    assert permissions.build_policy is engine.build_policy


def test_set_provider_after_configure_is_improperly_configured(monkeypatch):
    monkeypatch.setattr(config, "_provider", None)
    config.configure({})
    try:
        with pytest.raises(ImproperlyConfigured, match="config.reset"):
            config.set_provider(lambda: None)
    finally:
        config.reset()


def _mapping_source():
    return {"USER_IRI": _first}


def _first(request, user):
    return "a"


def _second(request, user):
    return "b"


def _list_source():
    return [{"USER_IRI": _first}, "tests.test_conf_adapter.SECOND_SOURCE"]


SECOND_SOURCE = {"USER_IRI": _second}

SOURCE_FORMS = [
    {"USER_IRI": _first},
    "tests.test_conf_adapter.SECOND_SOURCE",
    _mapping_source,
    [{"USER_IRI": _first}, "tests.test_conf_adapter.SECOND_SOURCE", _mapping_source],
    ({"USER_IRI": _first}, SECOND_SOURCE),
    _list_source,
    "tests.test_conf_adapter._list_source",
]


@pytest.mark.parametrize("form", SOURCE_FORMS, ids=range(len(SOURCE_FORMS)))
def test_django_and_configure_read_the_forms_alike(form, settings):
    settings.SCOPED_RBAC = form
    from_django = conf.scoped_rbac_settings()
    assert config.current() is from_django
    django_sources = from_django.sources
    django_hook = from_django.hook("USER_IRI")
    configured = config.configure(form)
    try:
        assert configured.sources == django_sources
        assert configured.hook("USER_IRI") is django_hook
    finally:
        config.reset()


@pytest.mark.parametrize("bad", [None, 42, [None], [[{}]], [{}, 42], ({}, None)])
def test_django_rejects_a_bad_source_as_improperly_configured(bad, settings):
    settings.SCOPED_RBAC = bad
    with pytest.raises(ImproperlyConfigured, match="SCOPED_RBAC"):
        conf.scoped_rbac_settings()

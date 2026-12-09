import pytest

from scoped_rbac import config, policy


def test_configure_then_current_is_that_settings():
    s = config.configure({"OPERATORS": {"op": lambda r, c: True}})
    assert config.current() is s and "op" in config.operators()


def test_reset_returns_to_the_provider(monkeypatch):
    marker = config.Settings([{}])
    monkeypatch.setattr(config, "_provider", lambda: marker)
    config.configure({})
    config.reset()
    assert config.current() is marker


def test_without_configure_or_provider_defaults_apply(monkeypatch):
    monkeypatch.setattr(config, "_provider", None)
    config.reset()
    assert config.policy_for_staff() == policy.POLICY_FALSE
    assert config.conditional_list_max_rows() == 10_000


def test_the_default_settings_are_built_once(monkeypatch):
    monkeypatch.setattr(config, "_provider", None)
    config.reset()
    assert config.current() is config.current()


def test_bad_operators_setting_is_a_configuration_error():
    config.configure({"OPERATORS": "tests.no_such_module.OPERATORS"})
    with pytest.raises(config.ConfigurationError, match="OPERATORS"):
        config.operators()


def test_import_string_errors_are_import_errors():
    with pytest.raises(ImportError, match="doesn't look like a module path"):
        config.import_string("nodots")
    with pytest.raises(ImportError, match='does not define a "nope"'):
        config.import_string("json.nope")
    with pytest.raises(ImportError):
        config.import_string("tests.no_such_module.OPERATORS")


def test_import_string_imports_the_attribute():
    from tests.conformance.operators import istrue

    assert config.import_string("tests.conformance.operators.istrue") is istrue


def test_configure_reads_the_forms_of_scoped_rbac(core_config):
    path = "tests.conformance.operators.OPERATORS"
    for sources in (
        {"OPERATORS": path},
        "tests.settings_example_1.DEFAULTS_1",
        lambda: {"OPERATORS": path},
        ["tests.settings_example_1.DEFAULTS_1", {"OPERATORS": path}],
    ):
        settings = config.configure(sources)
        assert config.current() is settings
        assert config.operators()

    settings = core_config({"OPERATORS": {"a": None}}, {"OPERATORS": {"b": None}})
    assert config.current() is settings
    assert {"a", "b"} <= set(config.operators())


def test_accessors_read_the_current_settings(core_config):
    def hook(request, user):
        return "urn:x"

    staff = policy.policy_from_json({"C": {"A": ["T"]}})
    core_config(
        {
            "POLICY_FOR_STAFF": staff,
            "POLICY_FOR_AUTHENTICATED": staff,
            "POLICY_FOR_UNAUTHENTICATED": staff,
            "CONDITIONAL_LIST_MAX_ROWS": 7,
            "USER_IRI": hook,
            "REQUEST_FIELDS": hook,
            "CEL_FUNCTIONS": {},
        }
    )
    for read in (
        config.policy_for_staff,
        config.policy_for_authenticated,
        config.policy_for_unauthenticated,
    ):
        assert read().should_allow("C", "A", "T")
    assert config.conditional_list_max_rows() == 7
    assert config.user_iri_hook() is hook
    assert config.request_fields_hook() is hook
    assert config.cel_functions() == {}
    assert config.cel_environment() is config.current().cel_environment


def test_registered_operators_and_cel_functions_are_added():
    config.register_operator("registered_op", lambda r, c: True)
    config.register_cel_function("registered_fn", lambda: True)
    try:
        config.configure({})
        assert "registered_op" in config.operators()
        assert "registered_fn" in config.cel_functions()
    finally:
        del config.REGISTERED_OPERATORS["registered_op"]
        del config.REGISTERED_CEL_FUNCTIONS["registered_fn"]


def test_configuration_errors_use_the_registered_class(monkeypatch):
    class Custom(config.ConfigurationError):
        pass

    monkeypatch.setattr(config, "_error_class", config.ConfigurationError)
    config.set_configuration_error_class(Custom)
    assert type(config.configuration_error("m")) is Custom
    config.configure({"CONDITIONAL_LIST_MAX_ROWS": 0})
    with pytest.raises(Custom, match="CONDITIONAL_LIST_MAX_ROWS"):
        config.conditional_list_max_rows()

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
    for sources, expected in (
        ({"OPERATORS": path}, {"istrue"}),
        ("tests.settings_example_1.DEFAULTS_1", {"operator1"}),
        (lambda: {"OPERATORS": path}, {"istrue"}),
        (
            ["tests.settings_example_1.DEFAULTS_1", {"OPERATORS": path}],
            {"operator1", "istrue"},
        ),
    ):
        settings = config.configure(sources)
        assert config.current() is settings
        assert expected <= set(config.operators())

    settings = core_config({"OPERATORS": {"a": None}}, {"OPERATORS": {"b": None}})
    assert config.current() is settings
    assert {"a", "b"} <= set(config.operators())


def test_a_tuple_of_sources_is_like_a_list(core_config):
    settings = config.configure(
        ({"OPERATORS": {"a": None}}, {"OPERATORS": {"b": None}})
    )
    assert {"a", "b"} <= set(config.operators())
    assert len(settings.sources) == 2


def _first(request, user):
    return "a"


def _second(request, user):
    return "b"


def two_sources():
    return [{"USER_IRI": _first}, {"USER_IRI": _second}]


def test_a_single_source_returning_a_list_is_merged_and_the_last_wins():
    for single in (two_sources, "tests.core.test_config.two_sources"):
        settings = config.configure(single)
        assert len(settings.sources) == 2
        assert config.user_iri_hook() is _second


def test_configure_warns_when_a_provider_is_installed(monkeypatch):
    marker = config.Settings([{}])
    monkeypatch.setattr(config, "_provider", lambda: marker)
    with pytest.warns(RuntimeWarning, match="config.reset"):
        config.configure({})


def test_configure_does_not_warn_without_a_provider(monkeypatch, recwarn):
    monkeypatch.setattr(config, "_provider", None)
    config.configure({})
    assert not [w for w in recwarn if issubclass(w.category, RuntimeWarning)]


def test_the_error_class_must_subclass_configuration_error():
    with pytest.raises(TypeError):
        config.set_configuration_error_class(ValueError)
    with pytest.raises(TypeError):
        config.set_configuration_error_class("not a class")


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


def test_set_provider_after_configure_is_an_error(monkeypatch):
    # configure() before the Django adapter is imported would silently drop
    # SCOPED_RBAC: refuse, and leave the configuration alone.
    monkeypatch.setattr(config, "_provider", None)
    settings = config.configure({})
    marker = config.Settings([{}])
    with pytest.raises(config.ConfigurationError, match="config.reset"):
        config.set_provider(lambda: marker)
    assert config._provider is None and config.current() is settings


def test_reset_then_set_provider_works(monkeypatch):
    monkeypatch.setattr(config, "_provider", None)
    config.configure({})
    config.reset()
    marker = config.Settings([{}])
    config.set_provider(lambda: marker)
    assert config.current() is marker


def test_removing_the_provider_after_configure_is_allowed(monkeypatch):
    monkeypatch.setattr(config, "_provider", None)
    config.configure({})
    config.set_provider(None)


def _mapping_source():
    return {"USER_IRI": _first}


def _list_source():
    return [{"USER_IRI": _first}, "tests.core.test_config.SECOND_SOURCE"]


SECOND_SOURCE = {"USER_IRI": _second}

SOURCE_FORMS = {
    "dict": ({"USER_IRI": _first}, 1, _first),
    "dotted path": ("tests.core.test_config.SECOND_SOURCE", 1, _second),
    "callable": (_mapping_source, 1, _first),
    "mixed list": (
        [{"USER_IRI": _first}, "tests.core.test_config.SECOND_SOURCE", _mapping_source],
        3,
        _first,
    ),
    "tuple": (({"USER_IRI": _first}, SECOND_SOURCE), 2, _second),
    "callable returning a list": (_list_source, 2, _second),
    "path of a callable returning a list": (
        "tests.core.test_config._list_source",
        2,
        _second,
    ),
}


@pytest.mark.parametrize("form", SOURCE_FORMS)
def test_every_form_of_sources_normalises_alike(form):
    sources, count, winner = SOURCE_FORMS[form]
    settings = config.configure(sources)
    assert len(settings.sources) == count
    assert config.user_iri_hook() is winner


@pytest.mark.parametrize(
    "bad",
    [None, 42, [None], [[{}]], [{}, 42], ({}, None), lambda: None, lambda: 42],
    ids=[
        "None",
        "int",
        "[None]",
        "nested list",
        "[{}, 42]",
        "tuple",
        "-> None",
        "-> 42",
    ],
)
def test_configure_rejects_a_source_that_is_not_a_mapping_path_or_callable(bad):
    config.configure({"USER_IRI": _first})
    before = config.current()
    with pytest.raises(config.ConfigurationError, match="SCOPED_RBAC"):
        config.configure(bad)
    assert config.current() is before


def test_the_error_names_the_bad_value():
    with pytest.raises(config.ConfigurationError, match="42"):
        config.configure([{}, 42])

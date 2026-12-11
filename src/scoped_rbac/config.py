"""Configuration of the policy engine, without Django.

The settings are those of ``SCOPED_RBAC`` (see :mod:`scoped_rbac.conf`):
:func:`configure` sets them directly, in any of the forms ``SCOPED_RBAC`` takes.
:func:`current` is the configured :class:`Settings`; else those of the provider
(in a Django process, :mod:`scoped_rbac.conf` provides ``settings.SCOPED_RBAC``);
else the defaults.
"""

import importlib
import threading
import warnings
from collections.abc import Mapping


class ConfigurationError(Exception):
    """A setting that cannot be used: a malformed ``OPERATORS``,
    ``CEL_FUNCTIONS`` or ``CONDITIONAL_LIST_MAX_ROWS``; a dotted path given as the
    whole ``OPERATORS`` or ``CEL_FUNCTIONS`` setting, or as a ``CEL_FUNCTIONS``
    entry, that cannot be imported; or sources that are not in one of the forms of
    ``SCOPED_RBAC`` (see :func:`normalise_sources`). An ``OPERATORS`` entry given as
    a string is not imported: it fails when the operator is used. (A dotted path
    that cannot be imported in a ``POLICY_FOR_*`` setting or a hook raises
    ``ImportError``, and a value that is not policy JSON raises ``ValueError``
    (:class:`scoped_rbac.policy.PolicyJSONError`) or ``TypeError``.) Inside a
    Django process, once ``scoped_rbac.conf`` is imported, configuration errors are
    also Django's ``ImproperlyConfigured``."""


_error_class = ConfigurationError


def set_configuration_error_class(cls):
    """Raise configuration errors as instances of `cls`, a subclass of
    :class:`ConfigurationError`."""
    global _error_class
    if not (isinstance(cls, type) and issubclass(cls, ConfigurationError)):
        raise TypeError(f"{cls!r} is not a subclass of ConfigurationError")
    _error_class = cls


def configuration_error(message):
    """A configuration error with `message`, of the registered class."""
    return _error_class(message)


def import_string(dotted_path):
    """The attribute or class named by the last part of `dotted_path`, imported
    from the module the rest names. ``ImportError`` if it cannot be."""
    try:
        module_path, class_name = dotted_path.rsplit(".", 1)
    except ValueError as err:
        raise ImportError(f"{dotted_path} doesn't look like a module path") from err

    module = importlib.import_module(module_path)
    try:
        return getattr(module, class_name)
    except AttributeError as err:
        raise ImportError(
            f'Module "{module_path}" does not define a "{class_name}" attribute/class'
        ) from err


#: The defaults of the hook settings (``USER_IRI``, ``USER_FROM_IRI``,
#: ``REQUEST_FIELDS``, ``NINJA_USER``) and of ``CONDITIONAL_LIST_MAX_ROWS``, read
#: by :meth:`Settings.hook` and :meth:`Settings.conditional_list_max_rows`. The
#: other entries are not read from here: the policy settings default to
#: ``POLICY_FALSE`` and ``UNIFORM_ERRORS`` to ``True`` in :class:`Settings`, and
#: ``CEL_FUNCTIONS`` and ``OPERATORS`` to empty. Downstream code may change an
#: entry at app-ready time.
DEFAULTS = {
    "POLICY_FOR_AUTHENTICATED": "scoped_rbac.policy.POLICY_FALSE",
    "POLICY_FOR_STAFF": "scoped_rbac.policy.POLICY_FALSE",
    "POLICY_FOR_UNAUTHENTICATED": "scoped_rbac.policy.POLICY_FALSE",
    "CEL_FUNCTIONS": None,
    "OPERATORS": None,
    "UNIFORM_ERRORS": True,
    "USER_IRI": "scoped_rbac.iris.default_user_iri",
    "USER_FROM_IRI": "scoped_rbac.iris.default_user_from_iri",
    "REQUEST_FIELDS": "scoped_rbac.access.default_request_fields",
    "NINJA_USER": None,
    "CONDITIONAL_LIST_MAX_ROWS": 10_000,
}


class Settings:
    """Lazy loading and resolution of `scoped_rbac` settings."""

    def __init__(self, sources):
        self._sources = sources
        self._resolved_sources = None
        self._policy_for_unauthenticated = None
        self._policy_for_authenticated = None
        self._policy_for_staff = None
        self._cel_functions = None
        self._cel_environment = None
        self._operators = None
        self._hooks = {}

    @property
    def policy_for_unauthenticated(self):
        if self._policy_for_unauthenticated is None:
            self._policy_for_unauthenticated = self.resolve_policy(
                "POLICY_FOR_UNAUTHENTICATED"
            )
        return self._policy_for_unauthenticated

    @property
    def policy_for_authenticated(self):
        if self._policy_for_authenticated is None:
            self._policy_for_authenticated = self.resolve_policy(
                "POLICY_FOR_AUTHENTICATED"
            )
        return self._policy_for_authenticated

    @property
    def policy_for_staff(self):
        if self._policy_for_staff is None:
            self._policy_for_staff = self.resolve_policy("POLICY_FOR_STAFF")
        return self._policy_for_staff

    # The merged registries and the CEL environment are kept with the registry
    # generation (:func:`registry_generation`) they were built at, as one
    # ``(generation, value)`` pair assigned whole: readers see it complete. A
    # :func:`register_operator` or :func:`register_cel_function` since makes them
    # build again (a reader racing a registration may build twice). The
    # generation is read before the registries, so a registration while building
    # leaves a pair already out of date, never a new generation with old values.

    @property
    def cel_functions(self):
        """The CEL extension functions, by name: the ``CEL_FUNCTIONS`` setting with
        those of :func:`register_cel_function` (built again after one)."""
        built = self._cel_functions
        generation = _registry_generation
        if built is None or built[0] != generation:
            merged = self.resolve_dict_setting("CEL_FUNCTIONS")
            merged.update(REGISTERED_CEL_FUNCTIONS)
            built = self._cel_functions = (generation, merged)
        return built[1]

    @property
    def cel_environment(self):
        """The CEL environment with :attr:`cel_functions` registered: the same
        object until a :func:`register_operator` or :func:`register_cel_function`
        (policy expressions compiled in another are compiled again)."""
        built = self._cel_environment
        generation = _registry_generation
        if built is None or built[0] != generation:
            from scoped_rbac.cel import new_environment

            try:
                environment = new_environment(self.cel_functions)
            except (TypeError, ValueError, ImportError) as exc:
                raise configuration_error(
                    f'SCOPED_RBAC["CEL_FUNCTIONS"] cannot be registered: {exc}'
                ) from exc
            built = self._cel_environment = (generation, environment)
        return built[1]

    @property
    def operators(self):
        """The policy operators, by name: the ``OPERATORS`` setting with those of
        :func:`register_operator` (built again after one)."""
        built = self._operators
        generation = _registry_generation
        if built is None or built[0] != generation:
            merged = self.resolve_dict_setting("OPERATORS")
            merged.update(REGISTERED_OPERATORS)
            built = self._operators = (generation, merged)
        return built[1]

    def hook(self, key):
        """The callable of setting `key` (the last source's value, else the
        default), with a dotted path imported."""
        if key not in self._hooks:
            value = DEFAULTS[key]
            for source in self.sources:
                value = source.get(key, value)
            if isinstance(value, str):
                value = import_string(value)
            self._hooks[key] = value
        return self._hooks[key]

    def raw(self, key):
        """The value of setting `key` as configured (the last source's, else
        the default), a dotted path not imported."""
        value = DEFAULTS[key]
        for source in self.sources:
            value = source.get(key, value)
        return value

    def conditional_list_max_rows(self):
        value = DEFAULTS["CONDITIONAL_LIST_MAX_ROWS"]
        for source in self.sources:
            value = source.get("CONDITIONAL_LIST_MAX_ROWS", value)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise configuration_error(
                'SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"] must be a positive int, '
                f"not {value!r}"
            )
        return value

    def uniform_errors(self, front_end):
        value = True
        for source in self.sources:
            value = source.get("UNIFORM_ERRORS", value)
        if isinstance(value, dict):
            return bool(value.get(front_end, True))
        return bool(value)

    @property
    def sources(self):
        if self._resolved_sources is None:
            self._resolved_sources = [
                self.resolve_source(source) for source in self._sources
            ]
        return self._resolved_sources

    def resolve_source(self, source):
        # A dotted path may name another (as ``SCOPED_RBAC = [path]`` always has,
        # the first import being eager): follow it once more.
        for _ in range(2):
            if isinstance(source, str):
                source = import_string(source)
        if callable(source):
            source = source()
        return source

    def resolve_policy(self, policy_key):
        from scoped_rbac.policy import (
            POLICY_FALSE,
            Policy,
            RootPolicy,
            policy_from_json,
        )

        result = POLICY_FALSE
        for source in self.sources:
            value = source.get(policy_key, POLICY_FALSE)
            if isinstance(value, str):
                value = import_string(value)
            if callable(value):
                value = value()
            if not isinstance(value, Policy):
                value = policy_from_json(value)

            if isinstance(value, RootPolicy):
                result = result.sum_with(value.policy)
            else:
                result = result.sum_with(value)
        return result

    def resolve_dict_setting(self, setting_key):
        result = {}
        for source in self.sources:
            value = source.get(setting_key, {})
            if isinstance(value, str):
                try:
                    value = import_string(value)
                except ImportError as exc:
                    raise configuration_error(
                        f'SCOPED_RBAC["{setting_key}"] names {value!r}, which '
                        f"cannot be imported: {exc}"
                    ) from exc
            if callable(value):
                value = value()
            if not isinstance(value, Mapping):
                raise configuration_error(
                    f'SCOPED_RBAC["{setting_key}"] must be a mapping (or the dotted '
                    f"path of one, or a callable returning one), not {value!r}"
                )
            result.update(value)
        return result


#: The CEL functions of :func:`register_cel_function`, by name.
REGISTERED_CEL_FUNCTIONS = {}
#: The operators of :func:`register_operator`, by name.
REGISTERED_OPERATORS = {}
#: Bumped by each registration (see :func:`registry_generation`), after the
#: registry changed, under :data:`_registration_lock`.
_registry_generation = 0
_registration_lock = threading.Lock()


def registry_generation():
    """A number that changes with each :func:`register_operator` and
    :func:`register_cel_function`: what was built from the registries at another
    (:class:`Settings`' operators, CEL functions and environment, the checked
    role definitions of :mod:`scoped_rbac.definitions`) is out of date. A change
    made to ``REGISTERED_OPERATORS`` or ``REGISTERED_CEL_FUNCTIONS`` directly does
    not change it."""
    return _registry_generation


def register_cel_function(name, func):
    """Add the CEL function `func` as `name` to the ``CEL_FUNCTIONS`` of every
    :class:`Settings`, including those already read."""
    global _registry_generation
    with _registration_lock:
        REGISTERED_CEL_FUNCTIONS[name] = func
        _registry_generation += 1


def register_operator(name, func):
    """Add the policy operator `func` as `name` to the ``OPERATORS`` of every
    :class:`Settings`, including those already read."""
    global _registry_generation
    with _registration_lock:
        REGISTERED_OPERATORS[name] = func
        _registry_generation += 1


#: The :class:`Settings` set by :func:`configure`, until :func:`reset`.
_configured = None
#: The settings without configuration or provider, built when first needed.
_default = None
#: A callable returning the :class:`Settings` when none are configured (in a
#: Django process, :func:`scoped_rbac.conf.scoped_rbac_settings`), or ``None``.
_provider = None


def normalise_sources(sources):
    """The list of sources of `sources`, in any form of ``SCOPED_RBAC``: a mapping,
    the dotted path of one, a callable returning one, or a list or tuple of these.
    A dotted path or callable at the top is resolved at once (it may itself give a
    list or tuple). Each source of the result is a ``Mapping``, a ``str`` (dotted
    path) or a callable, left for :class:`Settings` to resolve when read; any other
    value (``None``, a number, a nested list) is a configuration error naming it.
    Used by :func:`configure` and by ``scoped_rbac.conf`` for
    ``settings.SCOPED_RBAC``."""
    original = sources
    if isinstance(sources, str):
        sources = import_string(sources)
    if callable(sources) and not isinstance(sources, Mapping):
        sources = sources()
    sources = list(sources) if isinstance(sources, (list, tuple)) else [sources]
    for source in sources:
        if not isinstance(source, (Mapping, str)) and not callable(source):
            raise configuration_error(
                f"SCOPED_RBAC must be a mapping, the dotted path of one, a callable "
                f"returning one, or a list or tuple of these; got {source!r}"
                + (f" in {original!r}" if source is not original else "")
            )
    return sources


def configure(sources):
    """Configure the engine with `sources`, in the forms of ``SCOPED_RBAC``: a
    mapping of settings, the dotted path of one, a callable returning one, or a
    list or tuple of these (merged in order, the last winning). A dotted path or
    callable at the top may also give such a list. In a Django process (a provider
    is installed), this replaces ``SCOPED_RBAC`` and warns with a
    ``RuntimeWarning``: ``SCOPED_RBAC`` and ``override_settings`` are ignored until
    :func:`reset`. Returns the :class:`Settings`, which
    :func:`current` returns until :func:`reset` (or :func:`configure` again).
    A dotted path or callable at the top is resolved at once (a path that cannot be
    imported raises the ``ImportError``, here); everything else, including the
    paths and callables inside the mapping or list, is resolved when it is read."""
    global _configured
    sources = normalise_sources(sources)
    if _provider is not None:
        warnings.warn(
            "config.configure() replaces the SCOPED_RBAC setting: SCOPED_RBAC and "
            "override_settings are ignored until config.reset(). Do not call it in "
            "a Django process.",
            RuntimeWarning,
            stacklevel=2,
        )
    _configured = Settings(sources)
    return _configured


def reset():
    """Forget the configured settings (and the defaults built so far):
    :func:`current` is then the provider's settings, or the defaults."""
    global _configured, _default
    _configured = None
    _default = None


def set_provider(provider):
    """`provider`, a callable returning a :class:`Settings`, gives
    :func:`current` when nothing is configured; ``None`` for none. It must return
    the same :class:`Settings` object until the configuration changes: the cache of
    checked role definitions (:mod:`scoped_rbac.definitions`) is keyed on its
    identity (and :func:`registry_generation`), and a new object clears it. A
    configuration set by :func:`configure` is an error (``ConfigurationError``):
    :func:`configure` before the provider was installed (in Django, before
    ``scoped_rbac.conf`` was imported) would silently ignore the provider's
    ``SCOPED_RBAC``; call :func:`reset` first."""
    global _provider
    if provider is not None and _configured is not None:
        raise configuration_error(
            "config.configure() was called before the provider was installed (for "
            "Django, before scoped_rbac.conf was imported), so SCOPED_RBAC would be "
            "silently ignored. Call config.reset() before installing the provider."
        )
    _provider = provider


def current():
    """The :class:`Settings` in use: those configured (:func:`configure`), else
    the provider's (:func:`set_provider`), else the defaults."""
    global _default
    if _configured is not None:
        return _configured
    if _provider is not None:
        return _provider()
    if _default is None:
        _default = Settings([{}])
    return _default


def operators():
    """The policy operators, by name: the ``OPERATORS`` setting, with those of
    :func:`register_operator`."""
    return current().operators


def cel_functions():
    """The CEL extension functions, by name: the ``CEL_FUNCTIONS`` setting,
    with those of :func:`register_cel_function`."""
    return current().cel_functions


def cel_environment():
    """The CEL environment, with :func:`cel_functions` registered, in which
    policy expressions are compiled."""
    return current().cel_environment


def policy_for_unauthenticated():
    """The policy of every unauthenticated user (``POLICY_FOR_UNAUTHENTICATED``)."""
    return current().policy_for_unauthenticated


def policy_for_authenticated():
    """The base policy of every authenticated user (``POLICY_FOR_AUTHENTICATED``)."""
    return current().policy_for_authenticated


def policy_for_staff():
    """The policy of staff users (``POLICY_FOR_STAFF``)."""
    return current().policy_for_staff


def conditional_list_max_rows():
    """The most objects a list evaluates a conditional grant on, one by one
    (``CONDITIONAL_LIST_MAX_ROWS``, a positive ``int``)."""
    return current().conditional_list_max_rows()


def request_fields_hook():
    """The function giving the fields a grant's condition reads beside the
    resource's own (``REQUEST_FIELDS``). Its default is
    :func:`scoped_rbac.access.default_request_fields`, which needs Django: outside
    Django, configure the setting."""
    return current().hook("REQUEST_FIELDS")


def user_iri_hook():
    """The function giving a user's IRI (``USER_IRI``). Its default is
    :func:`scoped_rbac.iris.default_user_iri`, which needs Django: outside Django,
    configure the setting."""
    return current().hook("USER_IRI")

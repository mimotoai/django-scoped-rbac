from collections.abc import Mapping

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.utils.module_loading import import_string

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


def policy_for_unauthenticated():
    """The default policy for unauthenticated users may be defined via settings. The
    value in settings may be either a Policy instance or a string fully qualified name
    of a Policy instance or a function that returns a Policy instance. For example:

    .. code-block:: python

       SCOPED_RBAC = {
            "POLICY_FOR_UNAUTHENTICATED": "my_app.default_policy_for_unauthenticated",
         ...
       }
    """
    return scoped_rbac_settings().policy_for_unauthenticated


def policy_for_authenticated():
    """The base policy for authenticated users may be defined via settings. The value in
    settings may be either a Policy instance or a string fully qualified name of a
    Policy instance or function that returns a Policy instance. For example:

    .. code-block:: python

       SCOPED_RBAC = {
            "POLICY_FOR_AUTHENTICATED": "my_app.base_policy_for_authenticated",
         ...
       }
    """
    return scoped_rbac_settings().policy_for_authenticated


def policy_for_staff():
    """The default policy for staff users may be defined via settings. The value in
    settings may be either a Policy instance or a string fully qualified name of a
    Policy instance or a function that returns a Policy instance. For example:

    .. code-block:: python

       SCOPED_RBAC = {
           "POLICY_FOR_STAFF": "my_app.default_policy_for_staff"
       }
    """
    return scoped_rbac_settings().policy_for_staff


def cel_functions():
    """The registered CEL extension functions for use in CEL policy expressions. The
    value of the setting may be either a function or the string fully qualified name of
    a function that will be registered for use in CEL policy expressions. Functions
    must have type-annotated parameters or be a ``cel.FunctionDecl``; see
    :mod:`scoped_rbac.cel`. For example:

    .. code-block:: python

       SCOPED_RBAC = {
           "CEL_FUNCTIONS": {
               "is_allowed_transition": "myapp.workflow.is_allowed_transition",
           }
       }
    """
    return scoped_rbac_settings().cel_functions


def cel_environment():
    """The CEL environment, with :func:`cel_functions` registered, in which policy
    expressions are compiled.
    """
    return scoped_rbac_settings().cel_environment


def operators():
    """Policy operators to be registered for use as policy conditions. The value of the
    setting may be either a function that returns the operator or the string fully
    qualified name of an Operator instance or a function that returns an Operator
    instance. An operator is called as ``operator(resource, configuration)`` and
    returns a truthy value to allow, a falsy one to deny or ``None`` when it cannot
    tell. It must not change `resource`: for a write it is the request body the
    view then saves (``resource.get(...)``, never ``resource.pop(...)``). It must not depend on the order of the configuration's keys: conditions
    whose configurations differ only in key order are the same condition. For
    example:

    .. code-block:: python

       SCOPED_RBAC = {
           "OPERATORS": {
               "is_allowed_transition": "myapp.workflow.allowed_transition_operator",
           }
       }
    """
    return scoped_rbac_settings().operators


def uniform_errors_enabled(front_end):
    """Whether ``front_end`` (``"drf"`` or ``"ninja"``) serves the uniform
    problem-details errors. ``SCOPED_RBAC["UNIFORM_ERRORS"]`` is ``True`` (the
    default), ``False`` or a dict ``{"drf": bool, "ninja": bool}`` (a missing key
    is ``True``)."""
    return scoped_rbac_settings().uniform_errors(front_end)


def conditional_list_max_rows():
    """The most objects a list evaluates a conditional grant on, one by one:
    ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]``, a positive ``int`` (default
    10 000). A list with more candidates is a 400
    ``conditional_list_too_large`` (see
    :class:`scoped_rbac.access.ConditionalListTooLarge`), rather than evaluating
    them all and passing their keys to the database in one query (past the
    database's limit on query parameters, a 500). Keep it below that limit
    (SQLite: 32 766, 999 before 3.32; PostgreSQL with psycopg: 65 535). It
    counts the rows of the conditional contexts before any other filter of the
    list: for large contexts, grant the list outright (without a condition) or
    raise it. The system check ``scoped_rbac.E003`` checks it at startup. For
    example:

    .. code-block:: python

       SCOPED_RBAC = {
           "CONDITIONAL_LIST_MAX_ROWS": 2_000,
       }
    """
    return scoped_rbac_settings().conditional_list_max_rows()


def user_iri_hook():
    """The function ``(request, user) -> str`` giving a user's IRI:
    ``SCOPED_RBAC["USER_IRI"]``, a callable or the dotted path of one. The default
    gives ``urn:scoped-rbac:user:<pk>``. For example:

    .. code-block:: python

       SCOPED_RBAC = {
           "USER_IRI": "myapp.users.user_iri",
           "USER_FROM_IRI": "myapp.users.user_from_iri",
       }
    """
    return scoped_rbac_settings().hook("USER_IRI")


def user_from_iri_hook():
    """The function ``(request, iri) -> User | None`` finding the user an IRI
    names (``None`` when it names none): ``SCOPED_RBAC["USER_FROM_IRI"]``, a
    callable or the dotted path of one. The default parses
    ``urn:scoped-rbac:user:<pk>``. Set it together with ``USER_IRI``."""
    return scoped_rbac_settings().hook("USER_FROM_IRI")


def request_fields_hook():
    """The function ``(request, *, permission, context, resource) -> Mapping``
    giving the fields a grant's condition reads beside the resource's own when
    it is evaluated for `request`: ``SCOPED_RBAC["REQUEST_FIELDS"]``, a callable
    or the dotted path of one. Its fields win over the resource's (and so over
    any request body field) of the same name. `resource` is what the condition
    would read without it: a mapping, a ``RequestResource``, an object with
    ``to_cel()``, or ``None``. The default,
    :func:`scoped_rbac.access.default_request_fields`, gives ``requester``. An
    application's hook calls it and extends what it returns.

    The hook is called when a condition reads a field, on every evaluation (it
    is not cached). One that raises or returns a non-mapping, or a setting that
    does not resolve to a callable (``None``, a non-callable, a dotted path that
    does not import), is logged at ERROR on ``scoped_rbac.access``: conditions
    that read a variable (a request field or a member of the resource) are then
    undetermined, those that read none still decide.

    A hook relies on `permission`, not on ``request.method``: `request` is
    whichever first built the request's cached policy, a DRF ``Request`` or
    the ``HttpRequest`` it wraps, or the copy of an OPTIONS on which scrudful
    checks another method for ``Allow``. `context` is a ``str`` name
    (``SOME_CONTEXT`` for a check naming no specific context), or a
    placeholder that is not a ``str`` for a context value that is not one.
    For example:

    .. code-block:: python

       SCOPED_RBAC = {
           "REQUEST_FIELDS": "myapp.access.request_fields",
       }
    """
    return scoped_rbac_settings().hook("REQUEST_FIELDS")


def request_fields_setting():
    """``SCOPED_RBAC["REQUEST_FIELDS"]`` as configured, not resolved."""
    return scoped_rbac_settings().raw("REQUEST_FIELDS")


def ninja_user_hook():
    """The function ``(request) -> User`` by which the ninja front end resolves the
    request's user (e.g. from ``request.auth``): ``SCOPED_RBAC["NINJA_USER"]``, a
    callable or the dotted path of one, or ``None`` (the default; see
    :func:`scoped_rbac.ninja.resolve_user`). A hook returning the session's user
    (e.g. ``lambda request: request.user``) bypasses the CSRF check that
    ``resolve_user`` makes for the session's user."""
    return scoped_rbac_settings().hook("NINJA_USER")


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

    @property
    def cel_functions(self):
        if self._cel_functions is None:
            self._cel_functions = self.resolve_dict_setting("CEL_FUNCTIONS")
            self._cel_functions.update(REGISTERED_CEL_FUNCTIONS)
        return self._cel_functions

    @property
    def cel_environment(self):
        if self._cel_environment is None:
            from scoped_rbac.cel import new_environment

            try:
                self._cel_environment = new_environment(self.cel_functions)
            except (TypeError, ValueError, ImportError) as exc:
                raise ImproperlyConfigured(
                    f'SCOPED_RBAC["CEL_FUNCTIONS"] cannot be registered: {exc}'
                ) from exc
        return self._cel_environment

    @property
    def operators(self):
        if self._operators is None:
            self._operators = self.resolve_dict_setting("OPERATORS")
            self._operators.update(REGISTERED_OPERATORS)
        return self._operators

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
            raise ImproperlyConfigured(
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
                    raise ImproperlyConfigured(
                        f'SCOPED_RBAC["{setting_key}"] names {value!r}, which '
                        f"cannot be imported: {exc}"
                    ) from exc
            if callable(value):
                value = value()
            if not isinstance(value, Mapping):
                raise ImproperlyConfigured(
                    f'SCOPED_RBAC["{setting_key}"] must be a mapping (or the dotted '
                    f"path of one, or a callable returning one), not {value!r}"
                )
            result.update(value)
        return result


RESOLVED_SETTINGS = None


def _settings_changed(setting, **kwargs):
    """Resolve the settings again when ``SCOPED_RBAC`` changes
    (``override_settings``): a new :class:`Settings` object, which also clears
    what is computed from it (``scoped_rbac.models.checked_policy``)."""
    global RESOLVED_SETTINGS
    if setting == "SCOPED_RBAC":
        RESOLVED_SETTINGS = None


setting_changed.connect(_settings_changed)


def scoped_rbac_settings():
    global RESOLVED_SETTINGS
    if RESOLVED_SETTINGS is None:
        retrieved_settings = getattr(settings, "SCOPED_RBAC", dict())
        retrieved_settings = resolve_scoped_rbac_settings(retrieved_settings)
        if not isinstance(retrieved_settings, list):
            retrieved_settings = [retrieved_settings]
        RESOLVED_SETTINGS = Settings(retrieved_settings)
    return RESOLVED_SETTINGS


def resolve_scoped_rbac_settings(retrieved_settings):
    if isinstance(retrieved_settings, str):
        retrieved_settings = import_string(retrieved_settings)
    if callable(retrieved_settings):
        retrieved_settings = retrieved_settings()

    if isinstance(retrieved_settings, list):
        retrieved_settings = [import_string(source) for source in retrieved_settings]
    else:
        retrieved_settings = [retrieved_settings]
    return retrieved_settings


REGISTERED_CEL_FUNCTIONS = {}


def register_cel_function(name, func):
    global REGISTERED_CEL_FUNCTIONS
    REGISTERED_CEL_FUNCTIONS[name] = func


REGISTERED_OPERATORS = {}


def register_operator(name, func):
    global REGISTERED_OPERATORS
    REGISTERED_OPERATORS[name] = func

"""Django's ``settings.SCOPED_RBAC``, served through :mod:`scoped_rbac.config`.

The settings, registries and defaults live in :mod:`scoped_rbac.config`; the names
here are the same objects. On import this module makes Django's settings the
provider of :func:`scoped_rbac.config.current` (Django's app registry imports it
when it is ready), and configuration errors instances of
:class:`DjangoConfigurationError`, an ``ImproperlyConfigured``.
"""

from collections.abc import Mapping  # noqa: F401 (importable from here before)

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.utils.functional import LazyObject, Promise
from django.utils.module_loading import import_string

from . import config, contexts

# The same objects as config's (downstream code mutates DEFAULTS and the registries).
from .config import (  # noqa: F401
    DEFAULTS,
    REGISTERED_CEL_FUNCTIONS,
    REGISTERED_OPERATORS,
    Settings,
    register_cel_function,
    register_operator,
)


class DjangoConfigurationError(config.ConfigurationError, ImproperlyConfigured):
    """A configuration error, caught as Django's ``ImproperlyConfigured`` and as
    :class:`scoped_rbac.config.ConfigurationError`."""


config.set_configuration_error_class(DjangoConfigurationError)

# A lazy string or object is one context, never iterated or evaluated.
contexts.register_lazy_types(Promise, LazyObject)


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
    return config.current().policy_for_unauthenticated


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
    return config.current().policy_for_authenticated


def policy_for_staff():
    """The default policy for staff users may be defined via settings. The value in
    settings may be either a Policy instance or a string fully qualified name of a
    Policy instance or a function that returns a Policy instance. For example:

    .. code-block:: python

       SCOPED_RBAC = {
           "POLICY_FOR_STAFF": "my_app.default_policy_for_staff"
       }
    """
    return config.current().policy_for_staff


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
    return config.current().cel_functions


def cel_environment():
    """The CEL environment, with :func:`cel_functions` registered, in which policy
    expressions are compiled.
    """
    return config.current().cel_environment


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
    return config.current().operators


def uniform_errors_enabled(front_end):
    """Whether ``front_end`` (``"drf"`` or ``"ninja"``) serves the uniform
    problem-details errors. ``SCOPED_RBAC["UNIFORM_ERRORS"]`` is ``True`` (the
    default), ``False`` or a dict ``{"drf": bool, "ninja": bool}`` (a missing key
    is ``True``)."""
    return config.current().uniform_errors(front_end)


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
    return config.current().conditional_list_max_rows()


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
    return config.current().hook("USER_IRI")


def user_from_iri_hook():
    """The function ``(request, iri) -> User | None`` finding the user an IRI
    names (``None`` when it names none): ``SCOPED_RBAC["USER_FROM_IRI"]``, a
    callable or the dotted path of one. The default parses
    ``urn:scoped-rbac:user:<pk>``. Set it together with ``USER_IRI``."""
    return config.current().hook("USER_FROM_IRI")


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
    return config.current().hook("REQUEST_FIELDS")


def request_fields_setting():
    """``SCOPED_RBAC["REQUEST_FIELDS"]`` as configured, not resolved."""
    return config.current().raw("REQUEST_FIELDS")


def ninja_user_hook():
    """The function ``(request) -> User`` by which the ninja front end resolves the
    request's user (e.g. from ``request.auth``): ``SCOPED_RBAC["NINJA_USER"]``, a
    callable or the dotted path of one, or ``None`` (the default; see
    :func:`scoped_rbac.ninja.resolve_user`). A hook returning the session's user
    (e.g. ``lambda request: request.user``) bypasses the CSRF check that
    ``resolve_user`` makes for the session's user."""
    return config.current().hook("NINJA_USER")


RESOLVED_SETTINGS = None


def _settings_changed(setting, **kwargs):
    """Resolve the settings again when ``SCOPED_RBAC`` changes
    (``override_settings``): a new :class:`Settings` object. The cache of
    :func:`scoped_rbac.definitions.checked_policy` clears itself because
    ``config.current()`` then changes identity."""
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


# The lambda stays: it looks scoped_rbac_settings up when called, so
# monkeypatching conf.scoped_rbac_settings still redirects config.current().
config.set_provider(lambda: scoped_rbac_settings())

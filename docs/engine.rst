Using the policy engine without Django
======================================

From 0.14.0 the policy engine imports no web framework and no ORM. You can build
a user's effective policy and ask it questions in a process where Django is not
installed.

Which modules are neutral
-------------------------

These modules of ``scoped_rbac`` import nothing from ``django``,
``rest_framework``, ``ninja`` or ``scrudful``, nor from the Django-side modules
of the package (``conf``, ``models``, ``access``, ``iris``, ``permissions`` and
the rest); the project's import-linter contract enforces it:

* ``scoped_rbac.policy``: the policy algebra, ``policy_from_json`` and
  ``RootPolicy.should_allow``;
* ``scoped_rbac.engine``: ``build_policy``, ``sum_policies``, and the constant
  policies ``ALLOWED`` and ``NOT_ALLOWED``;
* ``scoped_rbac.config``: the settings, without Django;
* ``scoped_rbac.cel``: compiling and evaluating conditions (its public API is
  unchanged);
* ``scoped_rbac.contexts``, ``rbac_contexts``, ``definitions``, ``errors``,
  ``registry`` and ``bodies``.

Every public import path that worked before still works and gives the same
object, except the few names listed in the 0.14.0 entry of the change log
(``policy.operators``, ``access.Promise`` and ``access.LazyObject``,
``models.CHECKED_POLICIES_SIZE``, and some private helpers that moved).

Configuring the engine
----------------------

``scoped_rbac.config.configure(sources)`` takes a mapping of settings, the dotted
path of one, a callable returning one, or a list or tuple of these, merged in
order with the last winning. A dotted path or callable at the top may also give
such a list. These are the forms the ``SCOPED_RBAC`` Django setting takes too
(both go through ``config.normalise_sources``). A value that is none of them (a
number, ``None``, a list inside a list) raises ``config.ConfigurationError`` at
once; a dotted path or callable inside a list is resolved when the settings are
first read. ``config.current()`` returns the settings in force, and
``config.reset()`` forgets them.

Settings that cannot be used raise at the first read: a malformed ``OPERATORS``,
``CEL_FUNCTIONS`` or ``CONDITIONAL_LIST_MAX_ROWS`` raises
``config.ConfigurationError``, and so does a dotted path given as the whole
``OPERATORS`` or ``CEL_FUNCTIONS`` setting, or as a ``CEL_FUNCTIONS`` entry, that
cannot be imported. An ``OPERATORS`` entry given as a string is not imported: it
fails with a ``TypeError`` when the operator is used. A dotted path that cannot
be imported in a policy setting or a hook raises ``ImportError``; a policy
setting that is not policy JSON raises ``ValueError``
(``scoped_rbac.policy.PolicyJSONError``) or ``TypeError``.

Operators and CEL functions registered with ``config.register_operator`` and
``config.register_cel_function`` take effect even after the settings were first
read; an expression compiled before is compiled again in the new CEL environment.

Two hooks default to functions that need Django: ``config.request_fields_hook()``
is ``scoped_rbac.access.default_request_fields`` and ``config.user_iri_hook()`` is
``scoped_rbac.iris.default_user_iri``. Outside Django, set ``REQUEST_FIELDS`` and
``USER_IRI`` before calling those two accessors; the policy engine itself does
not call them.

In a Django project, do not call ``configure()``. ``scoped_rbac.conf`` installs a
provider so that ``SCOPED_RBAC`` applies to the engine; once anything is
configured, ``config.current()`` returns it in preference to the provider, so
``SCOPED_RBAC`` and ``override_settings`` are ignored until ``config.reset()``.
``configure()`` emits a ``RuntimeWarning`` when a provider is installed, for this
reason. Calling ``configure()`` before ``scoped_rbac.conf`` is imported makes
Django's setup fail: installing the provider (``config.set_provider``) then raises
a ``config.ConfigurationError``, since the configuration would hide
``SCOPED_RBAC`` without a word. Call ``config.reset()`` first. The configuration
errors under Django are a subclass of ``config.ConfigurationError`` that is also
Django's ``ImproperlyConfigured``.

Building a policy and asking it
-------------------------------

``engine.build_policy(defaults, assignments)`` returns a ``RootPolicy``.
``defaults`` is a list of policies that apply to everyone it is built for, such as
the settings' ``POLICY_FOR_AUTHENTICATED`` (the grants it makes under each of its
contexts are also made in ``SOME_CONTEXT``). ``assignments`` is a list of
``(role_policy, context)`` pairs: the role's policy applies in that context
(and every grant is also made in ``SOME_CONTEXT``, so that "allowed in any
context" questions work). Where the assignments come from is up to you: under
Django they are the user's ``RoleAssignment`` rows.

``RootPolicy.should_allow(permission, context, resource=None)`` is true if, and
only if, the policy allows the permission in the context, for the resource if
there is one. A ``Permission`` is an ``(action, resource_type)`` pair.

.. code-block:: python

    from scoped_rbac import config
    from scoped_rbac.engine import build_policy
    from scoped_rbac.policy import Permission, policy_from_json

    settings = config.configure(
        {"POLICY_FOR_AUTHENTICATED": {"*": {"http.GET": ["app.Thing"]}}}
    )

    editor = policy_from_json({"http.PUT": ["app.Thing"]})
    policy = build_policy(
        [settings.policy_for_authenticated],
        [(editor, "team-a")],
    )

    allowed = policy.should_allow(Permission("http.PUT", "app.Thing"), "team-a")
    denied = policy.should_allow(Permission("http.PUT", "app.Thing"), "team-b")
    readable = policy.should_allow(Permission("http.GET", "app.Thing"), "team-b")

Default policies are keyed context, then action, then resource type, and ``"*"`` as
a context means any context. So here every authenticated user may ``GET`` an
``app.Thing`` in any context, and a user assigned the ``editor`` role in context
``team-a`` may also ``PUT`` one there and nowhere else. The names follow the front
ends': actions are ``http.<METHOD>`` and resource types are IRIs (see
:ref:`Policies`).

What is not here yet
--------------------

Only the engine is neutral. Reading grants from storage, filtering lists, checking
writes, and workflow authorization still need Django and arrive in later phases of
the framework-neutral core.

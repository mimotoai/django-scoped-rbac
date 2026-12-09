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

Every import path that worked before still works, and gives the same object.

Configuring the engine
----------------------

``scoped_rbac.config.configure(sources)`` takes the same forms as the
``SCOPED_RBAC`` Django setting: a mapping of settings, the dotted path of one, a
callable returning one, or a list of these, merged in order with the last
winning. ``config.current()`` returns the settings in force, and
``config.reset()`` forgets them. A setting that cannot be read raises
``config.ConfigurationError``.

In a Django project, do not call ``configure()``. ``scoped_rbac.conf`` installs a
provider so that ``SCOPED_RBAC`` applies to the engine, and the configuration
errors are then a subclass of ``config.ConfigurationError`` that is also Django's
``ImproperlyConfigured``.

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
        {"POLICY_FOR_AUTHENTICATED": {"*": {"GET": ["Thing"]}}}
    )

    editor = policy_from_json({"PUT": ["Thing"]})
    policy = build_policy(
        [settings.policy_for_authenticated],
        [(editor, "team-a")],
    )

    allowed = policy.should_allow(Permission("PUT", "Thing"), "team-a")
    denied = policy.should_allow(Permission("PUT", "Thing"), "team-b")
    readable = policy.should_allow(Permission("GET", "Thing"), "team-b")

Default policies are keyed context, then action, then resource type, and ``"*"`` as
a context means any context. So here every authenticated user may ``GET`` a
``Thing`` in any context, and a user
assigned the ``editor`` role in context ``team-a`` may also ``PUT`` one there and
nowhere else.

What is not here yet
--------------------

Only the engine is neutral. Reading grants from storage, filtering lists, checking
writes, and workflow authorization still need Django and arrive in later phases of
the framework-neutral core (see
``docs/superpowers/specs/2026-12-08-framework-neutral-core-design.md``).

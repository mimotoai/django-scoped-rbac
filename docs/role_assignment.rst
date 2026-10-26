.. index:: Role Assignment Resource

.. _Role Assignment Resource:

************************
Role Assignment Resource
************************

A *Role Assignment Resource* assigns a :ref:`Role <Role Resource>` to a user within
a context.

IRI
===

``rbac.RoleAssignment``. Schema and JSON-LD context are served and linked as for the
role.

Example
=======

.. sourcecode:: json

   {
     "url": "https://example.com/api/role-assignments/7/",
     "rbac_context": "project-a",
     "user": "urn:scoped-rbac:user:42",
     "role": "https://example.com/api/roles/2/"
   }

Element Definitions
===================

.. tabularcolumns:: |l|l|L|
.. list-table::
   :widths: 20 10 70
   :header-rows: 1

   * - Property
     - Value
     - Description
   * - :index:`url <pair: url; Role Assignment Resource>`
     - string
     - The absolute detail URL. Read-only.
   * - :index:`rbac_context <pair: rbac_context; Role Assignment Resource>`
     - string
     - The context in which the role is assigned.
   * - :index:`user <pair: user; Role Assignment Resource>`
     - string
     - The IRI of the user, given by the ``SCOPED_RBAC["USER_IRI"]`` setting (a callable
       ``(request, user) -> str`` or its dotted path; default
       ``urn:scoped-rbac:user:<pk>``). On input it is read back with
       ``SCOPED_RBAC["USER_FROM_IRI"]`` (``(request, iri) -> User | None``); an IRI
       that names no user is a 400 ``{"user": ["Not a user of this API."]}``. No user
       endpoint is needed (or served).
   * - :index:`role <pair: role; Role Assignment Resource>`
     - string
     - The absolute detail URL of the role on the front end that serves the request.
       On input its scheme and host must be the request's and its path must resolve to
       a role detail route of scoped-rbac (of either front end, when both are
       mounted), else 400 ``{"role": ["Not a role of this API."]}``.

Methods, conditional requests, hidden objects and errors are those of the :ref:`Role
Resource`. The resource type IRI of the list is ``rbac.RoleAssignment/list`` for
grants, and of a role assignment ``rbac.RoleAssignment``.

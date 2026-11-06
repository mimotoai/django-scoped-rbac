.. index:: Role Assignments Collection

.. _Role Assignments Collection:

***************************
Role Assignments Collection
***************************

The *Role Assignments Collection* lists the :ref:`Role Assignment Resources <Role
Assignment Resource>` the requesting user may read, as a :ref:`paged list <Paging>` of
:ref:`Resource Envelopes <Resource Envelope>`.

IRI
===

``rbac.RoleAssignment.list`` (served like ``rbac.Role.list``: see :ref:`Roles
Collection`).

Methods
=======

.. list-table::
   :widths: 25 75
   :header-rows: 1

   * - Method
     - Behaviour
   * - ``GET``, ``HEAD``
     - The list. Needs ``http.GET`` on ``rbac.RoleAssignment/list``, and filters the
       assignments to the contexts in which the user may read them.
   * - ``POST``
     - Creates an assignment. Needs ``http.POST`` on ``rbac.RoleAssignment`` in the
       body's ``rbac_context``. The answer is 201 with ``Location``, ``ETag`` and
       ``Last-Modified``.
   * - ``OPTIONS``
     - 204 with a Link to the HTTP Schema Resource (served by GET) and the
       methods this requester may use in ``Allow``; no grant needed.

DRF serves it at ``role-assignments/`` of ``scoped_rbac.urls``, django-ninja at
``role-assignments/`` of ``scoped_rbac.ninja.api.router()``.

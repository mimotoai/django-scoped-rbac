.. index:: Roles Collection

.. _Roles Collection:

****************
Roles Collection
****************

The *Roles Collection* lists the :ref:`Role Resources <Role Resource>` the requesting
user may read, as a :ref:`paged list <Paging>` of :ref:`Resource Envelopes <Resource
Envelope>`.

IRI
===

``rbac.Role.list`` (its JSON Schema and JSON-LD context are served at
``<semantic>/schemas/rbac.Role.list.json`` and
``<semantic>/contexts/rbac.Role.list.jsonld``, where ``<semantic>`` is where you
included ``scoped_rbac.semantic_urls``).

Methods
=======

.. list-table::
   :widths: 25 75
   :header-rows: 1

   * - Method
     - Behaviour
   * - ``GET``, ``HEAD``
     - The list. Needs ``http.GET`` on ``rbac.Role/list`` (the resource type IRI of
       the list). The roles are filtered to the contexts in which the user may read
       roles. It sends the list's ``ETag`` and ``Last-Modified`` (304 for a
       matching ``If-None-Match``).
   * - ``POST``
     - Creates a role. Needs ``http.POST`` on ``rbac.Role`` in the body's
       ``rbac_context``. The body is JSON (:ref:`Role Resource`); the answer is 201
       with the new role, ``Location``, ``ETag`` and ``Last-Modified``. An
       ``If-Match``, ``If-None-Match`` or ``If-Unmodified-Since`` is evaluated
       against the list's validators first (412, or 400 for a malformed one).
   * - ``OPTIONS``
     - 204 with a Link to the Semantic HTTP 0.1 HTTP Schema Resource (served by
       GET) and the methods this requester may use in ``Allow``. It needs no grant.

Other methods are 405. Both front ends serve it: ``/api/roles/`` with DRF
(``scoped_rbac.urls``) and ``roles/`` of ``scoped_rbac.ninja.api.router()`` with
django-ninja.

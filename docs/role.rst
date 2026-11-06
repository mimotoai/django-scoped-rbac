.. index:: Role Resource

.. _Role Resource:

*************
Role Resource
*************

A *Role Resource* defines a set of permissions, to be assigned to users within a
context (see :ref:`Role Assignment Resource`).

IRI
===

``rbac.Role``. Its JSON Schema (``application/schema+json``) and JSON-LD context
(``application/ld+json``) are served by ``scoped_rbac.semantic_urls`` and linked
from every response with the ``Link`` header.

Example
=======

``GET /api/roles/2/``

.. sourcecode:: http

   HTTP/1.1 200 OK
   Content-Type: application/json
   ETag: "a38fdb38c96f45f6834536565532ca76"
   Last-Modified: Mon, 26 Oct 2026 01:19:58 GMT
   Link: <https://example.com/api/semantic/schemas/rbac.Role.json>; rel="describedby"; type="application/schema+json", <https://example.com/api/semantic/contexts/rbac.Role.jsonld>; rel="http://www.w3.org/ns/json-ld#context"; type="application/ld+json"

   {
     "url": "https://example.com/api/roles/2/",
     "rbac_context": "project-a",
     "definition": {"http.GET": {"app.Thing": true}}
   }

The keys are in this order. The body has no ``@type``: the type of the resource is
given by its JSON-LD context.

Element Definitions
===================

.. tabularcolumns:: |l|l|L|
.. list-table::
   :widths: 20 10 70
   :header-rows: 1

   * - Property
     - Value
     - Description
   * - :index:`url <pair: url; Role Resource>`
     - string
     - The absolute detail URL of the role on the front end that served it. Read-only:
       omit it when writing.
   * - :index:`rbac_context <pair: rbac_context; Role Resource>`
     - string
     - The context the role itself belongs to (who may read or change it). Contexts
       starting with ``__`` and ``*`` are reserved and rejected.
   * - :index:`definition <pair: definition; Role Resource>`
     - object
     - The policy the role grants wherever it is assigned: action IRI, then resource
       type IRI, then ``true`` or a condition. The format is that of :ref:`Policies`.
       A JSON object that is not a policy (``{"http.GET": 5}``), or whose conditions
       cannot be evaluated (a CEL expression that does not compile in the settings'
       environment or is not a string, an operator that is not registered), is a
       400, ``{"definition": [{"code": "invalid", "message": "Not a valid policy
       definition."}]}``, from both front ends. A role stored with such a definition
       (before this check) grants nothing, and is logged (logger
       ``scoped_rbac.access``).

Methods
=======

.. list-table::
   :widths: 25 75
   :header-rows: 1

   * - Method
     - Behaviour
   * - ``GET``, ``HEAD``
     - The role, with ``ETag``, ``Last-Modified`` and ``Link``. A role the user may not
       read is a 404, as a missing one is (also for the anonymous user).
   * - ``PUT``, ``PATCH``
     - Replace (all of ``rbac_context`` and ``definition``) or change (any subset).
       Both need ``If-Match`` or ``If-Unmodified-Since``: 428 without one, 412 when it
       fails. ``PUT`` never creates.
   * - ``DELETE``
     - Delete; needs a precondition too. 204.
   * - ``OPTIONS``
     - 204 with a Link to the HTTP Schema Resource (served by GET) and the
       methods this requester may use in ``Allow``; no grant needed.

A role that is readable but whose method the user may not use is 403; unreadable is
404; unauthenticated is 401. Conditional requests (304, 412, 428) are decided only
after both checks, and never tell a hidden role from a missing one.

Errors
======

Errors are `RFC 9457 <https://www.rfc-editor.org/rfc/rfc9457>`_ problem details,
``application/problem+json``, linked to the problem-details schema and context of
Semantic HTTP 0.1. A validation error is a 400:

.. sourcecode:: json

   {
     "type": "about:blank",
     "title": "Bad Request",
     "status": 400,
     "detail": "Invalid input.",
     "code": "invalid",
     "errors": {"definition": [{"code": "invalid", "message": "This value is not valid."}]}
   }

A missing precondition is a 428:

.. sourcecode:: json

   {
     "type": "about:blank",
     "title": "Precondition Required",
     "status": 428,
     "detail": "This request must be conditional.",
     "accepted-precondition-headers": ["If-Match", "If-Unmodified-Since"],
     "code": "precondition_required"
   }

See :ref:`Semantic HTTP` for every status and ``code``.

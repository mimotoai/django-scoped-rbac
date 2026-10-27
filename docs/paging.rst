.. index:: Paging

.. _Paging:

******
Paging
******

Every collection (:ref:`Roles Collection`, :ref:`Role Assignments Collection`, and
the collections of the resources of your application) is the list envelope of
Semantic HTTP 0.1. The DRF front end (``scoped_rbac.rest.RbacPagination``) and the
django-ninja front end (``scoped_rbac.ninja.crud_router``) send the same envelope for
the same request, filtered to the objects the user may read.

Example
=======

``GET /api/roles/``

.. sourcecode:: json

   {
     "count": 1,
     "page_count": 1,
     "first": "https://example.com/api/roles/?page=1",
     "previous": null,
     "next": null,
     "last": "https://example.com/api/roles/?page=1",
     "content": [
       {
         "href": "https://example.com/api/roles/2/",
         "etag": "\"a38fdb38c96f45f6834536565532ca76\"",
         "last_modified": "Mon, 26 Oct 2026 01:19:58 GMT",
         "link": "<https://example.com/api/semantic/schemas/rbac.Role.json>; rel=\"describedby\"; type=\"application/schema+json\", ...",
         "content": {"url": "https://example.com/api/roles/2/", "...": "..."}
       }
     ]
   }

The response carries the ``Link`` header of the list's schema and context
(``rbac.Role.list``).

Element Definitions
===================

.. tabularcolumns:: |l|l|L|
.. list-table::
   :widths: 20 10 70
   :header-rows: 1

   * - Property Name
     - Value
     - Description
   * - ``count``
     - integer
     - The number of resources in the whole list (the objects the user may read).
   * - ``page_count``
     - integer
     - The number of pages.
   * - ``first``, ``last``
     - string
     - The URLs of the first and the last page.
   * - ``previous``, ``next``
     - string or null
     - The URLs of the adjacent pages, ``null`` at the ends.
   * - ``content``
     - array
     - The page's :ref:`Resource Envelopes <Resource Envelope>`.

Query parameters
================

``page``
   The page number, counting from 1.

``page_size``
   The number of resources per page: 100 by default, at most 1000.

A bad ``page`` or ``page_size`` is a 400 problem (``application/problem+json``) whose
``errors`` member has the canonical code ``invalid``, ``min_value`` or ``max_value``
under the parameter's name. Both front ends read them as pydantic's (lax) ints from
a string: surrounding whitespace, a sign, leading zeros, single underscores between
digits and a fraction of zeros are accepted (``" 2"``, ``"1_0"``, ``"1.0"``); other
spellings (``"1.5"``, ``"1e0"``, non-ASCII digits such as ``"٣"``) are ``invalid``.
The request-level authorization and the conditional-list limit come first. Page counts and ``count`` are correct for conditional
grants too: the list is filtered in one queryset before it is paginated.

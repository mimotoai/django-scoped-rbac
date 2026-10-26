.. index:: Resource Envelope

.. _Resource Envelope:

*****************
Resource Envelope
*****************

A *Resource Envelope* is one entry of the ``content`` of a :ref:`list <Paging>`: a
resource together with the data a client needs to cache it and to follow it, without
a request per resource. It is the entry shape of the list envelope of `Semantic HTTP
0.1 <https://gitlab.com/dcharbon/semantic-http-spec>`_, produced through `scrudful
<https://pypi.org/project/scrudful/>`_ by both the DRF and the django-ninja front
ends.

Example
=======

An entry of a list of :ref:`Roles <Role Resource>`. The ``etag``, ``last_modified``
and ``link`` are exactly the ``ETag``, ``Last-Modified`` and ``Link`` headers that a
``GET`` of ``href`` sends.

.. sourcecode:: json

   {
     "href": "https://example.com/api/roles/2/",
     "etag": "\"a38fdb38c96f45f6834536565532ca76\"",
     "last_modified": "Mon, 26 Oct 2026 01:19:58 GMT",
     "link": "<https://example.com/api/semantic/schemas/rbac.Role.json>; rel=\"describedby\"; type=\"application/schema+json\", <https://example.com/api/semantic/contexts/rbac.Role.jsonld>; rel=\"http://www.w3.org/ns/json-ld#context\"; type=\"application/ld+json\"",
     "content": {
       "url": "https://example.com/api/roles/2/",
       "rbac_context": "project-a",
       "definition": {"http.GET": {"app.Thing": true}}
     }
   }

Element Definitions
===================

.. tabularcolumns:: |l|l|L|
.. list-table::
   :widths: 20 10 70
   :header-rows: 1

   * - Property Name
     - Value
     - Description
   * - :index:`href <pair: href; Resource Envelope>`
     - string
     - The absolute URL of the resource.
   * - :index:`etag <pair: etag; Resource Envelope>`
     - string
     - The resource's ``ETag`` (quoted, as the header sends it). Absent when the
       resource has no validators.
   * - :index:`last_modified <pair: last_modified; Resource Envelope>`
     - string
     - The resource's ``Last-Modified`` as an HTTP date. Absent when the resource has
       no validators.
   * - :index:`link <pair: link; Resource Envelope>`
     - string
     - The ``Link`` header value of the resource: its JSON Schema
       (``rel="describedby"``) and its JSON-LD context.
   * - :index:`content <pair: content; Resource Envelope>`
     - object
     - The resource itself, the body a ``GET`` of ``href`` answers.

The entries are read from the objects the requesting user is authorized to read: a
resource the user may not read is not in the list, and its ``ETag`` is never shown.
Because ``@type`` is not part of the bodies, a resource's type is given by its JSON-LD
context only.

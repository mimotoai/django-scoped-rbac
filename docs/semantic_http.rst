.. index:: Semantic HTTP

.. _Semantic HTTP:

*************
Semantic HTTP
*************

django-scoped-rbac serves `Semantic HTTP 0.1
<https://gitlab.com/dcharbon/semantic-http-spec>`_ through `scrudful
<https://pypi.org/project/scrudful/>`_ (0.10), which defines conditional
requests, the schema and JSON-LD context ``Link`` headers, the *HTTP Schema
Resource* (linked from every response, served by GET) and the list envelope. There are two first-class front ends, and a project may use
either or both:

* :ref:`Django REST framework <DRF Front End>` (``pip install
  'django-scoped-rbac[drf]'``);
* :ref:`django-ninja <Ninja Front End>` (``pip install
  'django-scoped-rbac[ninja]'``).

For the same request against the same data they answer with the same status, the
same significant headers (``ETag``, ``Last-Modified``, ``Link``, ``Location``,
``Allow``, ``Content-Type``) and the same body, down to the bytes. A parity suite
(``tests/semantic``) runs every contract case against both front ends, and against
both mounted at once. The design is in
``docs/superpowers/specs/2026-10-25-semantic-http-drf-ninja-design.md``.

Setup common to both front ends
===============================

Include the schema and JSON-LD context views once, whichever front ends you use
(a system check, ``scoped_rbac.E002``, fails if they are not in the URLconf while a
front end serves a resource):

.. code-block:: python

   # settings.py
   SCRUDFUL = {"BASE_URL": "https://api.example.com"}

   # the root urls.py
   from scrudful.rest_framework import hsr_urls

   urlpatterns = [
       path("api/semantic/", include("scoped_rbac.semantic_urls")),
       # The DRF front end's HTTP Schema Resources (root URLconf only).
       path("", include(hsr_urls())),
       ...
   ]

Each path's HTTP Schema Resource (HSR) is built once, without a request, so its
links to these documents resolve against ``SCRUDFUL["BASE_URL"]`` (scrudful 0.10;
without it building the HSR is a configuration error). The ninja front end serves
its HSRs under each ``ScrudfulRouter`` (``.../_hsr/<name>``); the DRF one from
``hsr_urls()``. The two front ends link to their own HSR URLs, which serve the
same document.

``scoped_rbac.semantic_urls`` needs neither framework. It serves
``schemas/<iri>.json`` (``application/schema+json``) and
``contexts/<iri>.jsonld`` (``application/ld+json``) for every registered resource
type; the responses link to them. Adopters register their own with
``scoped_rbac.semantic.register_schema(iri, schema)`` and
``register_context(iri, context)`` (a mapping, a callable returning one, or for a
context the absolute URL of one you host yourself, which is linked and not served).
A resource served by both front ends needs an *explicit* schema (the system check
``scoped_rbac.E001``), as each front end would otherwise generate its own, and
the generated ones differ.

A list links the documents of ``"<iri>.list"``. When those are not registered they
are derived from the item's: the list envelope's schema
(``scrudful.collection.collection_schema``, each entry's ``content`` a ``$ref`` to
``"<iri>.json"``, titled ``"<iri> list"``) when ``<iri>`` has a schema, explicit or
generated, and its JSON-LD context (``collection_context`` with
``scoped_rbac.semantic.VOCABULARY``, each entry's ``content`` read with
``"<iri>.jsonld"``, or with the URL of a context you host) when ``<iri>`` has a
context. They are the same documents as the shipped ``rbac.Role.list`` ones. A
registered ``.list`` document still wins, and a list derived from an explicit item
schema satisfies ``scoped_rbac.E001``. The documents are computed once (the shipped
files are read once, a generated schema is built once), and each lookup returns a
copy.

The contract
============

.. list-table::
   :widths: 18 82
   :header-rows: 1

   * - Concern
     - Behaviour
   * - Success Links
     - Every 2xx with a body has the schema ``Link`` (``rel="describedby"``,
       ``type="application/schema+json"``) and the JSON-LD context ``Link``. A list
       links the documents of ``"<iri>.list"``. A resource type IRI containing ``/``
       gets no default Links. ``@type`` is not emitted in bodies: a JSON-LD context
       cannot assert a type, and the type is given by the context.
   * - OPTIONS
     - A 204 without content, with one Link to the path's HTTP Schema Resource
       (``rel="https://w3id.org/semantic-http/ns#http-schema-resource-document"``),
       which a GET serves, the same for every requester. OPTIONS needs no RBAC
       grant (no ``http.OPTIONS``) and no authenticated user. ``Allow`` lists the
       methods **this requester** may use: each method's request-level check, and
       on an item its object check, run as for that method (a PUT or POST without
       its body, so in some context, and whatever the conditions on the body's
       fields, which decide the write itself). An object the requester may not
       read is the 404 of a missing one, once some method passes its
       request-level check (whichever: a requester who may only write gets it
       too); a requester who passes none gets 204 ``Allow: OPTIONS`` either way.
       A session's CSRF check is not made (OPTIONS is safe). DRF authenticates
       it (bad credentials: 401); on ninja bad credentials make the requester
       anonymous (``Allow: OPTIONS``). Both apply their throttles. Every other
       response of the path carries the HSR link too. A request rewritten from
       an OPTIONS (middleware setting ``request.method``) is refused (403, 401
       for the anonymous).
   * - 413
     - A body over Django's ``DATA_UPLOAD_MAX_MEMORY_SIZE`` (``RequestDataTooBig``)
       is a 413 ``request_too_large`` problem ("Request body exceeds the
       configured size limit."), the same from both front ends
       (``problems.request_too_large_problem``), not Django's HTML 400.
   * - 405
     - A method the endpoint does not serve is a 405 ``method_not_allowed``
       problem with ``Allow``, after the authentication (and CSRF check) and the
       throttles, as DRF's ``initial()`` runs them: on ninja, the path's first
       operation's ``auth`` and throttles. With ninja's ``auth`` required (see
       *Resolving the user* in the ninja documentation), a request without
       credentials is a 401 there too.
   * - References
     - ``role`` and ``user`` are absolute IRIs, in and out. ``role`` is the detail
       URL of the role on the serving front end (with both mounted, each accepts the
       other's role IRIs). ``user`` is given by ``SCOPED_RBAC["USER_IRI"]`` and read
       back by ``SCOPED_RBAC["USER_FROM_IRI"]``; the default is
       ``urn:scoped-rbac:user:<pk>``.
   * - Conditional requests
     - 304, 400 (malformed precondition), 412 and 428, only after authorization.
       Validators come from the object the authorization approved. PUT, PATCH and
       DELETE on a resource with validators need ``If-Match`` or
       ``If-Unmodified-Since`` (428 without). The default validators are the
       model's ``etag`` and ``modified_at``. A conditional request never
       distinguishes a hidden object from a missing one.
   * - List validators and conditional creates
     - A list of a resource with validators sends ``ETag`` and ``Last-Modified``
       and answers ``If-None-Match`` with 304. They are the requester's: of every row the list shows them (not
       only the page; the same values from both front ends,
       ``scoped_rbac.conditional``): ``ETag`` hashes each row's primary key and
       entity-tag, ``Last-Modified`` is the newest row's (none when a row has
       none; a deleted row doesn't change it: compare entity-tags). On DRF the
       rows are ``filter_queryset(get_queryset())``: a filter backend of your
       own beyond ``RbacFilter`` makes them depend on the query string, where
       ninja's don't. A POST to the list evaluates its
       ``If-Match`` (strong; ``*`` passes), ``If-None-Match`` (``*`` fails: the
       list exists) and ``If-Unmodified-Since`` against them: 412
       ``precondition_failed``, 400 ``malformed_precondition`` (or the list's 400
       ``conditional_list_too_large``), after the authorization and before the
       body's validation, never a 428 or a 403 (a requester who may create but
       not list gets an empty list's validators).
       A POST whose precondition needs the validators locks the collection
       (``CollectionLock``) in a transaction held until the create commits, so
       two conditional creates carrying one ``If-Match`` give one 201 and one
       412, under READ COMMITTED (Django's default; on SQLite one waiting longer
       than the connection's ``timeout`` is a 500); ``*`` and a malformed header
       read no row and take no lock. The lock is on the model's write database:
       migrate ``scoped_rbac`` there. Only conditional creates take it: an
       unconditional create, an update or a delete may still change the list
       between another create's check and its save.
   * - Lists
     - The scrud list envelope (:ref:`Paging`) with ``page`` and ``page_size``, of
       the objects the user may read: filtered to the contexts granting the list
       permission, with conditional grants evaluated per object.
   * - Errors
     - RFC 9457 ``application/problem+json`` (``type``, ``title``, ``status``,
       ``detail``, and a ``code``) with the problem-details schema and context
       Links; see below.
   * - Validation errors
     - 400 (not 422), ``errors`` keyed by dotted field path, each a list of
       ``{"code", "message"}`` with the canonical codes (``required``, ``null``,
       ``blank``, ``invalid``, ``min_length``, ``max_length``, ``min_value``,
       ``max_value``) and scoped-rbac's wording; non-field errors under ``""``.
   * - Request bodies
     - JSON only. A body of any other media type, including ``+json`` types, is
       415 ``unsupported_media_type``; a body that is not JSON is 400
       ``parse_error``. An empty body is no body.
   * - Responses
     - JSON whatever the request asks for: ``Accept`` (``text/html``,
       ``application/xml``, ``application/ld+json``, ...) and ``?format=`` are
       ignored, never a 406; DRF's browsable API is off. A URL in a response
       (``url``, ``role``, ``Location``, ``href``) does not carry the request's
       ``?format=``.
   * - Schemas
     - One per resource type IRI, served by ``semantic_urls``. scoped-rbac ships the
       canonical schemas and contexts of ``rbac.Role``, ``rbac.RoleAssignment``,
       ``rbac.Policy`` and the list variants; an adopter's list variants are derived
       from the item's documents unless registered.
   * - JSON-LD
     - A context per resource type, shipped for scoped-rbac's own resources and
       supplied by the adopter for theirs. The vocabulary base is
       ``scoped_rbac.semantic.VOCABULARY``.

Statuses of authorization
=========================

.. list-table::
   :widths: 40 60
   :header-rows: 1

   * - Request
     - Answer
   * - Anonymous or unauthenticated, and the method is not granted
     - 401 ``not_authenticated``. ``WWW-Authenticate`` is sent only when the
       authentication supplies a challenge: DRF's session authentication has
       none, so the response is 401 without one (DRF alone would answer 403 here); a
       token API sends its scheme's challenge. On ninja it is the challenge of the
       operation's first auth object (HTTP Basic: ``Basic realm="api"``, as DRF's
       ``BasicAuthentication``; another: its ``www_authenticate``).
   * - The user has the method nowhere
     - 403 ``permission_denied``, before any lookup.
   * - The object is missing, or the user may not read it
     - 404 ``not_found``, the same body for both, for everyone including the
       anonymous user ("hidden equals missing"), for every method.
   * - The object is readable but the method is not permitted on it
     - 403 (401 for the anonymous user).
   * - A write into a reserved context (starting ``__``, or ``*``)
     - 400 ``reserved_rbac_context``.
   * - A list ``rbac_context`` holding an array or object
     - 400 validation problem, ``rbac_context``: ``invalid``, "A context is a
       string, not an array or object." (``access.InvalidContext``).
   * - A write that changes the primary key
     - 400 ``primary_key_changed``.
   * - A Role ``definition`` that is a JSON object but not a policy, or has a
       condition that cannot be evaluated (CEL that does not compile, an unknown
       operator)
     - 400 validation problem, ``definition``: ``invalid``, "Not a valid policy
       definition.".
   * - A list whose conditional grant would be evaluated on more objects than
       ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]``
     - 400 ``conditional_list_too_large``.
   * - A save that moves the object to a context where the user may not write
     - Rolled back and 403.
   * - A method the endpoint does not serve
     - 405 ``method_not_allowed``, for every user.
   * - Missing, failed or malformed precondition
     - 428 ``precondition_required``, 412 ``precondition_failed``, 400
       ``malformed_precondition``, after every authorization check.

A 401 or 403 problem may carry a ``reasons`` member, a list of strings: the
messages of the grant conditions that did not allow the request (see
:ref:`Policies`). It is absent when there are none, and never on a 404, which
would show that the object exists. Both front ends answer alike (the helpers are
``scoped_rbac.problems.reasons_member`` and ``access_error_reasons``).

Conditional grants
------------------

A grant can carry a CEL condition on the object. A list needs a request-level check
before any object is read; for a user whose only list grant is conditional the
decision is *undetermined* and the request passes for a list only when the list is
filtered per object (``AccessControlledAPIView.defers_to_object_checks``; true for
``list`` with ``RbacFilter`` on ``AccessControlledModelViewSet``, and for the ninja
list handler). Other requests with only a conditional grant need the object (403
otherwise). Each object costs one CEL evaluation, so a list with a conditional grant
costs one query for the candidates and one evaluation per candidate.

The candidates are the objects in the contexts that grant the list only by a
condition (every object but those granted outright, for a condition in any context
``"*"``). At most ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` (default 10 000) are
evaluated: a list with more is a 400 ``conditional_list_too_large`` problem
("This list needs checking object by object on more objects than the configured
limit; narrow it or ask for an unconditional grant."), the same from both front ends,
rather than reading them all and passing every allowed key to the database in one
query (which fails past the database's limit on query parameters). Keep the
setting below that limit (SQLite: 32 766, 999 before 3.32; PostgreSQL with
psycopg: 65 535). A list granted outright is not limited. The limit counts the
rows of the conditional contexts (of every context, for a condition in ``"*"``)
before any other filter of the list (a search, a page): for large contexts, grant
the list outright (without a condition) or raise the limit. A list filtered per
object (a model without an ``rbac_context`` column or with ``rbac_contexts`` of its
own, or a custom ``contexts_for``)
counts every object it examines, outright grants and a grant in ``"*"``
included: only a superuser's list is not limited there, so a large list of such a
model needs the column and the default contexts. The system check
``scoped_rbac.E003`` fails at startup unless the setting is a positive ``int``. On
both front ends the request-level check comes first, then the limit, then the
``page`` / ``page_size`` parameters. Models used in
field conditions must define ``to_cel()``, returning the fields the conditions read; a
list over a model without it raises ``TypeError``. A ``get_queryset`` that calls
``filter_queryset`` inside ``get_object`` gets the context-only scope there (the
object's condition is decided once, by the object check, not per row).

Error responses
===============

``SCOPED_RBAC["UNIFORM_ERRORS"]`` (default ``True``; ``False``; or ``{"drf": bool,
"ninja": bool}``) turns the uniform errors off per front end. A front end that opts out
answers its framework's native error bodies and media types (DRF's ``{"detail":
...}`` and field-error dict; ninja's ``{"detail": ...}`` and 422 for validation;
scrudful's own ``{"detail": ...}`` for 400, 412 and 428). Statuses of the
authorization decisions stay as above, and Links, validators and OPTIONS are kept.
DRF reads the setting per request; ninja reads it once, when the handlers and the
router are built, so restart after changing it.

The uniform errors reach what the front end's own error handling sees: DRF's
``EXCEPTION_HANDLER`` and the ninja API's exception handlers, plus ninja's 405 for
paths it routes. Site-wide responses (Django's unmatched-URL 404, the 500 page) are
not touched by this release, because changing them would also change the admin and
HTML pages.

Problem details for the whole site
----------------------------------

To answer 404 and 500 with problem details under your API prefix only, add handlers
that delegate to Django's defaults outside it:

.. code-block:: python

   # urls.py
   handler404 = "myproject.errors.not_found"
   handler500 = "myproject.errors.server_error"

.. code-block:: python

   # myproject/errors.py
   from django.http import JsonResponse
   from django.views import defaults

   from scoped_rbac import problems
   from scoped_rbac.problems import PROBLEM_LINKS

   API_PREFIX = "/api/"


   def _problem(status, code):
       body = problems.error_problem(status, code=code)
       response = JsonResponse(body, status=status, content_type="application/problem+json")
       response["Link"] = PROBLEM_LINKS
       return response


   def not_found(request, exception, template_name="404.html"):
       if request.path.startswith(API_PREFIX):
           return _problem(404, "not_found")
       return defaults.page_not_found(request, exception, template_name)


   def server_error(request, template_name="500.html"):
       if request.path.startswith(API_PREFIX):
           return _problem(500, "server_error")
       return defaults.server_error(request, template_name)

Known differences
=================

* **Format-suffix URLs** of a project's DRF router (``things/1.json``) are DRF's,
  and out of the contract; ninja does not serve them. A suffix no renderer has
  (``things/1.api``) is a 404 on DRF. scoped-rbac's own routes have none (and no
  API root): a 404 on both front ends (on ninja after ``APPEND_SLASH``'s
  redirect). DRF's lookup refuses a primary key with a dot: ``OPTIONS
  things/1.0/`` is a 404 on DRF for everyone (no route); on ninja, whose route
  matches, it is the 404 of a missing object for a requester who passes some
  method's check, and a 204 ``Allow: OPTIONS`` for one who passes none. Its
  other methods are a 404 on both.
* **The HSR link's URL** differs: each front end serves its HTTP Schema Resources
  at URLs of its own. The documents are the same.
* **Adopters' own DRF ``ValidationError`` messages** are replaced by the canonical
  wording of their code, unless raised with the code ``scoped_rbac_invalid``, which
  keeps the message (scoped-rbac's own "Not a role of this API." uses it).
* **The ninja building blocks are synchronous functions** (the access core does
  synchronous database work). An ``async def`` operation is supported where scrudful
  runs the block as a hook in a thread (``rbac_load``, ``item_check``,
  ``list_check``); a block the handler calls itself (``authorized_list``,
  ``authorize_write``, ``save_checked``) goes through ``sync_to_async``. A
  refusal's ``reasons`` are worked out in the check, in that thread.

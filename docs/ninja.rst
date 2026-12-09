.. index:: django-ninja

.. _Ninja Front End:

*************************
django-ninja front end
*************************

The ninja front end is building blocks (``scoped_rbac.ninja``) over the
framework-neutral authorization core (``scoped_rbac.access``), and ``crud_router``, a
``ScrudfulRouter`` serving a model like ``AccessControlledModelViewSet`` does, with
the same responses. It follows the DRF classes' order of checks, so both answer the
same request the same way (see :ref:`Semantic HTTP`). It does not need Django REST
framework.

.. code-block:: shell

   uv add 'django-scoped-rbac[ninja]'

Setup
=====

.. code-block:: python

   from django.urls import include, path
   from ninja import NinjaAPI
   from scrudful.ninja import ScrudfulRouter

   import scoped_rbac.ninja.api
   from scoped_rbac.ninja import install_error_handlers

   api = NinjaAPI(urls_namespace="ninja", default_router=ScrudfulRouter())
   api.add_router("scoped-rbac/", scoped_rbac.ninja.api.router())   # roles etc.
   api.add_router("projects/", project_router())
   # After every router is added, before api.urls is read.
   install_error_handlers(api)

   urlpatterns = [
       path("ninja/", api.urls),
       path("ninja/semantic/", include("scoped_rbac.semantic_urls")),
   ]

and, in the settings, ``SCRUDFUL = {"BASE_URL": "https://api.example.com"}``:
each path's HTTP Schema Resource (HSR, which every response links to, served
under its ``ScrudfulRouter`` at ``_hsr/<name>``) is built without a request, and
its relative links resolve against it (a ``ConfigError`` when it is built
otherwise).

``crud_router`` decides an OPTIONS's ``Allow`` as the DRF front end does (an
``allowed`` hook running each method's own check), so a requester who may only
write gets the 404 of an object they may not read. A router of your own,
built from the blocks below, gets scrudful's default: the object is loaded with
its GET operation, so that requester gets a 204 ``Allow: OPTIONS`` there.

``install_error_handlers(api)`` must be called **before the API's routers are bound**
(before ``api.urls`` is read; ``ImproperlyConfigured`` otherwise: it marks the detail
routes and sets the 405 on the URL patterns), and after registering any exception
handler of your own for the classes it handles, which it replaces. It also installs
``DRFStyleJSONRenderer`` for the **whole NinjaAPI**, not only scoped-rbac's routes
(when the API uses ninja's own ``JSONRenderer`` without ``json_dumps_params``), so
that the JSON is the bytes DRF sends: compact, UTF-8, ``application/json`` without a
``charset`` (also on scrudful's own responses and problem details, whose
``charset=utf-8`` it drops). It does not copy DRF's encoder: datetimes, ``Decimal`` and ``UUID`` must
be resolved to JSON types by your schemas, and ``allow_nan=False`` turns a ``NaN`` or
infinity into a 500, like DRF's ``STRICT_JSON``.

``install_error_handlers`` also sets the API's parser (``api.parser``) to
``scoped_rbac.ninja.RbacBodyParser``, so that an operation's typed body parameters
read the body scoped-rbac authorizes, as DRF's ``request.data`` reads it (see
``request_json``): nothing when ``Content-Length`` is 0 or missing (even where an
ASGI server read a chunked body), 415 for a body of another media type than JSON
(and for a JSON part of a multipart form), 400 ``parse_error`` for a body DRF
cannot read. Form and file parameters are read as by ninja's ``Parser``, from
``request.POST`` and ``request.FILES``, and ``request_content`` authorizes a form by
those same fields (see below). An API
created with a parser of your own (``NinjaAPI(parser=...)``) is refused
(``ImproperlyConfigured``): it could read a body otherwise than it was authorized;
subclass ``RbacBodyParser`` without changing ``parse_body`` instead.

**Testing**: ninja's ``ninja.testing.TestClient`` builds requests without
``CONTENT_LENGTH``, ``CONTENT_TYPE`` or ``REQUEST_METHOD`` in ``request.META``, so
scoped-rbac reads their JSON bodies as nothing (``{}``: what is authorized is not
what a typed body parameter may read; with only ``CONTENT_LENGTH`` given, a 415).
Test an API through Django's test ``Client`` (``django.test.Client``, which sets
them, as a server does), or give ``TestClient`` all three, e.g.
``client.post("/things/", json=body, META={"CONTENT_LENGTH":
str(len(json.dumps(body))), "CONTENT_TYPE": "application/json", "REQUEST_METHOD":
"POST"})``.

The system check ``scoped_rbac.E002`` fails if ``scoped_rbac.semantic_urls`` is not in
the URLconf.

``scoped_rbac.ninja.api.router()`` serves scoped-rbac's own endpoints (``roles/``,
``role-assignments/``, ``user-rbac-policy/``) with the shipped schemas, and
``scoped_rbac.ninja.schemas`` has their pydantic schemas (``RoleIn``, ``RolePatch``,
``RoleOut``, ``RoleAssignmentIn``, ...): the field types ``CharField`` and
``IRIReference`` accept and reject what the DRF serializers do, with the same
errors at the same paths.

Worked example: ``Project``
===========================

The same model as in the :ref:`DRF guide <DRF Front End>`:

.. code-block:: python

   # api.py
   from typing import Annotated

   from ninja import Schema
   from scoped_rbac import semantic
   from scoped_rbac.ninja import crud_router, detail_iri
   from scoped_rbac.ninja.schemas import CharField, RbacContext

   from .models import Project

   IRI = Project.resource_type.iri
   DETAIL = "project-detail"

   # Registered once for the resource; shared with the DRF front end. The list's
   # documents are registered under "<IRI>.list".
   SCHEMA = {
       "$schema": "https://json-schema.org/draft/2020-12/schema",
       "title": "Project",
       "type": "object",
       "properties": {
           "url": {"type": "string", "format": "uri", "readOnly": True},
           "rbac_context": {"type": "string", "maxLength": 2048},
           "name": {"type": "string", "minLength": 1, "maxLength": 128},
       },
       "required": ["name"],
   }
   semantic.register_schema(IRI, SCHEMA)
   semantic.register_context(IRI, {
       "@context": {"@version": 1.1, "@vocab": "https://example.org/vocab#", "url": "@id"}
   })


   class ProjectIn(Schema):
       rbac_context: RbacContext = ""
       name: Annotated[str, CharField(max_length=128)]


   class ProjectOut(Schema):
       url: str
       rbac_context: str
       name: str

       @staticmethod
       def resolve_url(obj, context):
           return detail_iri(context["request"], DETAIL, obj.pk)


   def etag(project):
       return f"{project.pk}.{project.updated_at:%Y%m%d%H%M%S%f}"


   def project_router():
       return crud_router(
           model=Project,
           iri=IRI,
           schema_in=ProjectIn,
           schema_out=ProjectOut,
           queryset=Project.objects.order_by("pk"),
           url_name=DETAIL,
           etag_func=etag,
           last_modified_func=lambda project: project.updated_at,
           schema=SCHEMA,
       )

``crud_router`` serves, for ``/projects/``: the list (``GET``/``HEAD``), ``POST``, and
for ``/projects/{pk}/`` ``GET``, ``HEAD``, ``PUT``, ``PATCH``, ``DELETE``, and OPTIONS
everywhere. **Authorization comes before validation**, as in DRF: the handlers read
the JSON body themselves, check the raw body against the policy, and only then
validate it with the pydantic schema, so a body that fails both is a 403 in both front
ends. OpenAPI still documents the typed body. A validation error is a 400 problem, not
ninja's 422.

The hooks
=========

Resource type IRI
   ``iri=`` of ``crud_router`` (required); lists are authorized as ``"<iri>/list"``.

JSON-LD context, JSON Schema
   ``semantic.register_context`` and ``semantic.register_schema``. ``schema=`` of
   ``crud_router`` registers an explicit schema (a mapping or a callable); without it
   the output schema's JSON schema is ninja's generated one. A resource served by both
   front ends needs an explicit one (``scoped_rbac.E001``), exactly one per IRI.

Validators
   ``etag_func`` and ``last_modified_func``, with the object; they default to the
   model's ``etag`` and ``modified_at``. PUT, PATCH and DELETE need a precondition
   (428 without) when there are validators. The list's validators are computed
   from them (:ref:`Semantic HTTP`, "List validators and conditional creates"):
   ``crud_router`` gives ``scrudful_list`` and ``scrudful_create`` (``list_load``)
   ``scoped_rbac.conditional``'s, and runs a POST carrying a precondition in a
   transaction (an operation decorator of its router).

Queryset
   ``queryset=`` (default: the model's default manager) is what the list shows,
   what the detail routes look up and what a write is read back through, as DRF's
   ``queryset``: a row it leaves out is a 404, identical to a missing one.

``contexts_from``, ``contexts_for``
   ``contexts_from=`` takes the raw body (the very body the handler then saves:
   read it, never change it, ``body.get`` not ``body.pop``; a change is a bug
   in the ``contexts_from``, and is saved) and gives the contexts it writes, in
   any sequence, a string being one context, any one
   of which allowed suffices (default ``access.body_contexts``: the column it
   writes, its ``rbac_context``, ``""`` when absent, a repeated one needing each
   of its values; not its ``rbac_contexts``: name a writable multi-context field
   in a ``contexts_from`` of your own that returns only the contexts the body
   writes, and save with ``save_checked``, see
   :ref:`writes-contexts-and-conditions`);
   ``contexts_for=`` takes
   an object and gives its contexts, any one of which suffices for the object
   checks and the post-save check of a create or an update. The default,
   ``None``, is the object's own contexts: its ``rbac_contexts`` if the model
   defines them, else its ``rbac_context`` column (``access.object_contexts``;
   passing ``access.object_contexts`` is the same as the default). Any other is
   custom: the list filters per object in those contexts and the detail lookup is
   not narrowed by the ``rbac_context`` column, so a list never shows an object
   its detail hides (see ``CONDITIONAL_LIST_MAX_ROWS``).

Error entity
   Problem details (``problems.problem_entity()``) are installed by
   ``install_error_handlers``.

User resolver
   ``SCOPED_RBAC["NINJA_USER"]``, below.

``UNIFORM_ERRORS``
   ``SCOPED_RBAC["UNIFORM_ERRORS"]``, below.

For handlers you write yourself, the building blocks compose in the same order:
``rbac_load(model, iri, ...)`` is the ``load`` of an item operation (request-level
check, lookup scoped by context, object check: 403 or 404 as in DRF);
``authorized_list(request, queryset, iri)`` is a list handler's queryset;
``authorize_write(request, iri, contexts, resource)`` authorizes a body's contexts;
``save_checked(request, iri, instance=..., save=...)`` saves in a transaction and
re-checks the saved object (reserved context, primary key change, a move to a
forbidden context), rolling back on failure, and returns what it checked: the
saved object read back through ``queryset`` (annotations included), or for a
create of several a list of them. A write that moves the object out of
``queryset`` is read back through the model's base manager, without the
queryset's annotations: give the output schema's annotated fields a default.
Its ``save`` returns, for an
update, the saved instance or ``None`` (``save=obj.save``: the instance); for a
create, the created instance, or a non-empty list, tuple or ``QuerySet`` of
them, which is all it can check: any other result (``None``, an empty one, a
str, bytes, mapping, iterator or generator) is rolled back with a
``TypeError``. The blocks are synchronous functions (the access core does
synchronous database work), so an ``async def`` handler calls one it uses itself
(``authorized_list``, ``authorize_write``, ``save_checked``) through
``sync_to_async``; the ones given to scrudful as hooks (``rbac_load``,
``item_check``, ``list_check``) run in a thread there, so such an operation may be
``async def``. A refusal's ``reasons`` are then worked out in the check, in that
thread, not in the error handler (which ninja runs on the event loop).

The body a PUT's ``rbac_load`` (and ``authorize_write`` given
``request_content(request)``) authorizes is the body the operation's parameters
read, with the parser ``install_error_handlers`` sets:

* a JSON body is read as DRF reads it, by both: one that DRF cannot read, or that
  ``json.loads`` of its bytes reads otherwise (a byte-order mark, UTF-16 without
  its ``charset``, ``NaN``, UTF-8 declared as latin-1), is a 400 ``parse_error``,
  and a JSON body of another media type a 415. It is read as empty (``{}``) only
  when DRF reads none (``Content-Length`` 0 or missing), and then a typed body
  parameter reads none either, even where an ASGI server read a body;
* a form (``application/x-www-form-urlencoded``, ``multipart/form-data``) is
  authorized by ``request.POST``, the fields ninja's ``Form`` parameters read,
  whatever its ``Content-Length`` (under ASGI Django builds ``request.POST`` from
  the whole body), as the handler gets them once the parameters are read: by
  the handler or its ``load`` (``rbac_load``), not by a scrudful ``before``
  hook, which runs before the parameters are read (a list field given once is
  then still its value; the library's ``item_check`` reads JSON only). In an
  operation with ``Form`` parameters, a form field given
  more than once that is not a list ``Form`` field (a ``list[str]`` ``Form``
  parameter, or such a field of a ``Form`` schema) is refused, a 400 validation
  error naming the field, before anything is checked or written: ninja would
  read one of its values (the last), while a condition would read them all (a
  negated one, ``name != 'x'``, passes the list of ``name=x&name=x``). That
  holds for every field of the form, a field the handler reads itself with
  ``request.POST.getlist`` included: declare it as a list ``Form`` field. The
  400 comes before ``rbac_load`` looks the object up, alike for any client and
  any object, existing or not. A list ``Form`` field is the list of its values,
  even given once (as ninja gives it to the handler); every value is
  authorized, and a condition reads that list. A list ``rbac_context`` (e.g. a
  bulk create writing an object in each) needs each of its values, each checked
  as the object written there: a condition reads that value as its
  ``rbac_context``, in the check that one of the contexts allows the request
  too (so ``rbac_context == 'A'`` passes ``rbac_context=A`` given once, and
  ``rbac_context != 'secret'`` refuses ``secret`` among others). An
  ``rbac_contexts`` list counts only through a
  ``contexts_from`` that names it (any one of its contexts then;
  ``save_checked`` checks where the object lands). An operation without
  ``Form`` parameters that reads ``request.POST`` itself is not covered: it
  must read every value of a field with ``getlist`` (and so authorize what it
  writes), or use ``save_checked``. A JSON body parameter in a multipart form
  is a 415.

Use ``save_checked`` too: it re-checks what was written (the object in any one of
its contexts, and after an update in its new ``rbac_context``), as
:ref:`writes-contexts-and-conditions` describes.

ninja runs an operation's throttles before its handler, and so before ``rbac_load``
or ``authorize_write``, while DRF checks the permission first (``IsAuthorized``),
then throttles. To answer in DRF's order, an item operation of your own passes
``item_check(iri, load=its_rbac_load)`` to ``@scrudful`` (the hook then reads the
load's ``contexts_from`` and ``post_save_checked``), and a create
``item_check(iri)`` (or ``item_check(iri, contexts_from=...)``) to
``@scrudful_create`` (scrudful 0.8.0; ``crud_router`` does):

.. code-block:: python

   from scoped_rbac.ninja import (
       item_check,
       rbac_load,
       request_json,
       save_checked,
       validate_body,
   )

   load_project = rbac_load(Project, IRI)

   @router.put("/{pk}/", response=ProjectOut)
   @scrudful(load=load_project, **item_check(IRI, load=load_project), **validators)
   def replace_project(request, pk: str, obj):
       # The body is validated here, after the lookup and the preconditions.
       values = validate_body(request, ProjectIn, request_json(request))
       for name, value in values.items():  # only the fields the body gives
           setattr(obj, name, value)
       # save returns the saved instance, or None for obj itself (obj.save)
       return save_checked(request, IRI, instance=obj, save=obj.save)

``item_check`` returns ``{"before": ...}``, and both front ends then answer in this
order:

1. authentication (and, for a session user's unsafe request, the CSRF check);
2. ``before``: the request-level check, in ``SOME_CONTEXT``, or for a PUT or POST
   in the body's contexts with the body as the resource. The body is read as DRF
   reads ``request.data``: another media type than JSON is a 415; it is decoded
   with the ``Content-Type``'s ``charset`` (one Python does not know is ignored)
   or else UTF-8, and a body that does not decode, starts with a byte-order mark
   or is not JSON is a 400 ``parse_error``; one that is not a JSON object is
   checked as ``{}`` (the default context; a condition on its fields fails
   closed). 401 for the anonymous user, else 403. A request it refuses uses none
   of a throttle's quota;
3. the throttles (429);
4. the path parameters, ``load`` (the lookup: 404 for a hidden or missing object,
   403 for a visible one the method is not allowed on) and the preconditions
   (304, 412, 428);
5. the handler, which validates the body (400) and saves it.

Do not declare the body as a typed parameter of the operation (``payload:
ProjectIn``): ninja validates its parameters before ``load``, so a body with a
missing or invalid field would be a 400 where DRF answers the 404 of a hidden
object or the 403 of a visible one, and the front ends would differ. Read it with
``request_json(request)`` and validate it with ``validate_body`` in the handler, as
``crud_router`` does.

Pass ``item_check`` the ``contexts_from`` you pass ``rbac_load``: they make the
same check, one implementation. ``rbac_load`` and ``authorize_write`` still make
it, so an operation without the hook is checked too, only after its throttles.

ninja validates a list operation's ``page`` and ``page_size`` (``scrudful_list``'s
query parameters) before the handler runs, and runs its throttles before that, while
DRF checks the permission, then throttles, then filters the list
(``CONDITIONAL_LIST_MAX_ROWS``) and only then paginates. To answer in DRF's order, a
list operation of your own passes the hooks of ``list_check(iri, queryset)`` to
``scrudful_list`` (scrudful 0.8.0; ``crud_router`` does), and returns
``checked_list(request)``, the rows they authorized:

.. code-block:: python

   from scoped_rbac.ninja import checked_list, list_check

   @router.api_operation(["GET", "HEAD"], "/", response=list[ProjectOut])
   @scrudful_list(
       href_func=href,
       **list_check(IRI, Project.objects.order_by("pk")),
   )
   def list_projects(request):
       return checked_list(request)

``list_check`` returns ``{"before": ..., "after_throttles": ...}``, and both front
ends then answer a list in this order:

1. authentication;
2. ``before``: the request-level check (401 for the anonymous user, else 403), as
   DRF's ``IsAuthorized``. A request it refuses uses none of a throttle's quota;
3. the throttles (429);
4. ``after_throttles``: ``authorized_list``, the per-object filter, whose
   ``CONDITIONAL_LIST_MAX_ROWS`` limit is a 400 ``conditional_list_too_large``. A
   request it refuses has used its throttle quota (as in DRF), and a throttled
   request evaluates no condition;
5. the ``page`` and ``page_size`` parameters, then the handler.

``after_throttles`` filters once a request and keeps the result for
``checked_list``, which raises ``RuntimeError`` when it did not run for the request
(nothing is listed unchecked); it also makes the request-level check again (the
policy is cached per request), so it never lists for a request that was not
checked. An operation with a ``before`` of its own calls ``list_check``'s from it.
``queryset`` may also be a callable ``(request, **path_params)``, given the path
parameters as the URL has them (strings, not yet validated). The hooks are
synchronous; an ``async def`` list operation may use them too (scrudful runs them
in a thread, and pages ``checked_list``'s queryset off the event loop). Their errors are ``AccessError`` subclasses, which
``install_error_handlers`` answers. scrudful verifies its hooks against ninja 1.7.0
and 1.7.1 (``ConfigError`` at startup on a ninja whose per-operation checks
differ), which is why the ``[ninja]`` extra pins ``django-ninja>=1.7,<1.8``.

Resolving the user
==================

``scoped_rbac.ninja.resolve_user(request)`` sets ``request.user``, the user that is
authorized:

* With ``SCOPED_RBAC["NINJA_USER"]`` set (a callable ``(request) -> User``, or its
  dotted path), its result; ``None`` is the anonymous user. Use it to take the user
  from ``request.auth``, e.g. ``lambda request: request.auth.owner``.
* Otherwise ``request.auth`` if a ninja auth class authenticated a user.
* Otherwise Django's ``request.user``: the session's user. A request without one
  (an API mounted without Django's authentication middleware) is the anonymous
  user's, for the error handlers too: a denial is 401.

Whichever of these it is, an inactive user (``is_active`` false: a session user
kept by e.g. ``AllowAllUsersModelBackend``, ``django_auth``'s, an auth class's or
the hook's) is the anonymous user, as with DRF's authentication: no grants, no
CSRF exemption.

Consequences:

* **Session-cookie APIs**: ninja's views are CSRF-exempt, so a cookie alone would
  authorize a write. When the user is the session's authenticated user (the same
  model and primary key as the session's), however it was obtained (the session
  itself, ``django_auth``, ``request.user`` or ``request.auser()`` in an auth,
  the user read again by an auth or a ``NINJA_USER`` hook), an unsafe request
  must pass Django's CSRF check, as DRF's ``SessionAuthentication`` enforces it:
  403 ``"CSRF Failed: <reason>"``. It is decided by the auth object that
  authenticated the request (as DRF decides by its authenticator that
  succeeded), not by what else the request carries: only a user an
  ``HttpBearer``, ``HttpBasicAuth`` or ``APIKeyHeader`` (or a subclass)
  authenticated, with its own credential on the request (an ``Authorization``
  header of its scheme, ``Bearer`` or ``Basic``; its ``param_name`` header), is
  not CSRF-checked, even with the same user's session cookie, as DRF's ``TokenAuthentication`` / ``BasicAuthentication`` before
  ``SessionAuthentication``. Always checked: a user ``django_auth`` (or another
  ``APIKeyCookie``), an ``APIKeyQuery`` (even with a valid key: any page can add
  a query parameter to a cross-site form's action, so a query key with the
  session's cookie needs the CSRF token; a client without the cookie is
  unaffected), an auth callable or a ``NINJA_USER`` hook gave, the session's
  user without ``auth``, and a request whose authenticator is unknown (an
  operation ``install_error_handlers`` did not see, e.g. under ninja's
  ``TestClient``). An ``Authorization`` header or an API key that did not itself
  authenticate the request (an ambient Basic gate the browser re-sends, a key
  added to a URL) exempts nothing, nor does such an auth that authenticated
  without its credential (e.g. a subclass falling back to the session's user).
  To know which auth object succeeded, scoped-rbac runs its own copy of ninja's
  authentication loop, installed only where the operation's
  ``_run_authentication`` is ninja 1.7.0's or 1.7.1's (by a digest of its
  source, as scrudful guards its copy of ninja's checks); on any other (another
  ninja, an ``Operation`` subclass overriding it) it logs a warning once and
  every unsafe request by the session's user is CSRF-checked. Give your own non-cookie auth one of those
  base classes for its requests to be exempt.
* **API-key auth** (a ninja auth class whose ``request.auth`` is not a user) without a
  ``NINJA_USER`` hook authorizes as the anonymous user, never as the session's
  user whose cookie the request may also carry: set the hook to map the key to a
  user.
* **An API with auth requires it.** ``NinjaAPI(auth=...)`` (or an operation's
  ``auth``) refuses a request none of its auth objects authenticates before
  scoped-rbac sees it: a 401, so anonymous grants
  (``POLICY_FOR_UNAUTHENTICATED``) never apply there, and a hidden or missing
  object answers 401, not 404. DRF's authentication classes (e.g.
  ``BasicAuthentication``) let such a request through as the anonymous user.
  To answer as DRF, mount the API without ``auth`` and let ``NINJA_USER`` find
  the user, returning ``None`` (anonymous) when there is none, or end the auth
  list with a callable accepting every request, e.g.
  ``auth=[HttpBasicAuth(), lambda request: True]``: a request it accepts has a
  ``request.auth`` that is not a user, so it is anonymous.
* ninja's ``django_auth`` has its own CSRF check, whose failure detail differs
  ("CSRF check Failed"): use it on a route, and its message is the one sent.

Unauthenticated denials are 401 ``not_authenticated``, as on DRF. ``WWW-Authenticate``
is the challenge of the operation's first auth object, as DRF sends its first
authenticator's: the object's ``www_authenticate`` attribute (a ``str``) if it has
one, else ``Basic realm="api"`` for an ``HttpBasicAuth`` (DRF's
``BasicAuthentication`` default), else none (``scoped_rbac.ninja.auth_challenge``).
With Django session authentication (no auth object, or ``django_auth``) there is
none, and the response is a 401 without a challenge, as on DRF. Give an auth object
the ``www_authenticate`` of your DRF authenticator (e.g. ``'Token'`` for DRF's
``TokenAuthentication``) to send the same challenge.

Errors
======

``install_error_handlers`` answers as DRF: access errors (403, 404, 400 reserved
context, primary key change and ``conditional_list_too_large``, 400 validation
problem for ``InvalidContext``: ``rbac_context``, ``invalid``; 401 for the
anonymous), ninja's validation errors as
400 problems keyed by dotted field path (without ``body``/``query``/``path``
prefixes), a body that is not JSON as 400 ``parse_error``, a body of another media
type (including ``+json`` types) as 415 ``unsupported_media_type``, and ninja's 405
for a method no operation of a path serves as DRF's 405, ``Allow`` included
(ninja's own 405, or on a ``ScrudfulRouter`` path scrudful's; not on its HSR
routes, public as scrudful serves them).

A 401 or 403 problem carries a ``reasons`` member, a list of strings, when the
refusal has reasons, and none otherwise; a 404 never does. It is the same member
as on DRF (``scoped_rbac.problems.access_error_reasons``).

``UNIFORM_ERRORS``
------------------

``SCOPED_RBAC = {"UNIFORM_ERRORS": {"ninja": False}}`` keeps only the access errors,
as ninja's native ``{"detail": ...}`` with the same statuses; validation is ninja's
422. **ninja reads the setting when ``install_error_handlers`` runs and
``crud_router`` is built**, so restart after changing it (DRF reads it per request).

Known difference
================

The HSR link targets each front end's own HSR URL (the documents are the same).
Everything else is byte for byte the DRF front end's, the 412, 428 and 400
precondition problems scrudful writes included. Format-suffix URLs (``projects/1.json``) are DRF's, not
served.

Hidden objects and conditional lists
====================================

As in DRF: an object the user may not read is a 404 for everyone (including the
anonymous user) and for every method, a readable object whose method is not allowed is
a 403 (401 for the anonymous), and conditional requests are decided after both checks.
The list handler passes a user whose only list grant is conditional (undetermined at the
request level) and filters per object: one CEL evaluation per candidate, so models used
in field conditions need ``to_cel()``.

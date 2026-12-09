.. index:: Django REST framework

.. _DRF Front End:

*********************************
Django REST framework front end
*********************************

The DRF front end is ``AccessControlledModelViewSet`` with the ``IsAuthorized``
permission class, ``RbacFilter`` and ``scoped_rbac.rest.exception_handler``. It serves
:ref:`Semantic HTTP` 0.1 through scrudful. The :ref:`ninja guide <Ninja Front End>`
describes the parallel setup; a project may mount both.

.. code-block:: shell

   uv add 'django-scoped-rbac[drf]'

Settings
========

.. code-block:: python

   INSTALLED_APPS = [..., "rest_framework", "scoped_rbac"]

   REST_FRAMEWORK = {
       "DEFAULT_PERMISSION_CLASSES": ["scoped_rbac.permissions.IsAuthorized"],
       # RFC 9457 problem details for every error, with their Links.
       "EXCEPTION_HANDLER": "scoped_rbac.rest.exception_handler",
   }

   SCOPED_RBAC = {
       "POLICY_FOR_AUTHENTICATED": "myapp.policies.authenticated",
       # "UNIFORM_ERRORS": {"drf": False},   # see Opting out of uniform errors
       # "CONDITIONAL_LIST_MAX_ROWS": 10_000,  # see Semantic HTTP, Conditional grants
       # "USER_IRI": "myapp.users.user_iri",  # see Role Assignment, user
       # "REQUEST_FIELDS": "myapp.access.request_fields",  # see Policies, Evaluation
   }

``IsAuthorized`` denies, and logs an error for, a view that cannot be authorized (one
with no ``resource_type_iri_for``). Under it as the default, every non-RBAC view,
DRF's schema view included, must say ``permission_classes = [AllowAny]``, and the API
root is ``scoped_rbac.urls.OpenRouter``'s (it is open).

URLs
====

.. code-block:: python

   from django.urls import include, path
   from scrudful.rest_framework import hsr_urls
   from scoped_rbac.urls import OpenRouter
   import scoped_rbac.urls

   router = OpenRouter()
   router.registry.extend(scoped_rbac.urls.router.registry)  # roles, role-assignments
   router.register("projects", ProjectViewSet)

   urlpatterns = [
       path("api/", include(router.urls)),
       # The schemas and JSON-LD contexts every response links to.
       path("api/semantic/", include("scoped_rbac.semantic_urls")),
       # The HTTP Schema Resources every response links to (root URLconf only).
       path("", include(hsr_urls())),
   ]

and set ``SCRUDFUL = {"BASE_URL": "https://api.example.com"}``, which the HSRs'
links resolve against (scrudful builds them without a request). Without
``hsr_urls()`` every request of a scoped-rbac view raises ``ImproperlyConfigured``
(``manage.py check``: ``scrudful.E003``).

Without ``semantic_urls`` in the URLconf the system check ``scoped_rbac.E002`` fails
and every response would fail to build its Links.

Worked example: ``Project``
===========================

.. code-block:: python

   # models.py
   from django.db import models
   from scoped_rbac.models import AccessControlledModel
   from scoped_rbac.registry import ResourceType


   class Project(AccessControlledModel):
       # The resource type IRI: what grants name, and what the schema, context
       # and Links are registered under. It must not contain "/".
       resource_type = ResourceType("app.Project", "Project", "A project.")

       name = models.CharField(max_length=128)
       updated_at = models.DateTimeField(auto_now=True)

       def to_cel(self):
           """The fields conditions read, e.g. ``name == "Apollo"``. Required when
           a grant is conditional on the object's fields."""
           return {"name": self.name}

.. code-block:: python

   # api.py
   from rest_framework import serializers
   from scoped_rbac import access, semantic
   from scoped_rbac.rest import AccessControlledModelViewSet
   from scoped_rbac.serializers import DetailIRIField

   from .models import Project

   IRI = Project.resource_type.iri

   # The JSON Schema and JSON-LD context of the resource (the hooks below).
   semantic.register_schema(IRI, {
       "$schema": "https://json-schema.org/draft/2020-12/schema",
       "title": "Project",
       "type": "object",
       "properties": {
           "url": {"type": "string", "format": "uri", "readOnly": True},
           "rbac_context": {"type": "string", "maxLength": 2048},
           "name": {"type": "string", "minLength": 1, "maxLength": 128},
       },
       "required": ["name"],
   })
   semantic.register_context(IRI, {
       "@context": {
           "@version": 1.1,
           "@vocab": "https://example.org/vocab#",
           "url": "@id",
       }
   })
   # The list's documents are registered under "<IRI>.list"; scrudful's
   # collection_schema and collection_context build them.


   class ProjectSerializer(serializers.ModelSerializer):
       url = DetailIRIField("project-detail")   # the router's detail route name

       class Meta:
           model = Project
           fields = ["url", "rbac_context", "name"]

       # The contexts a body writes, or None (default: its rbac_context). A
       # list body (a bulk create) writes those of its objects.
       contexts_from = staticmethod(access.contexts_of_each(access.body_contexts))


   def etag(project):
       return f"{project.pk}.{project.updated_at:%Y%m%d%H%M%S%f}"


   class ProjectViewSet(AccessControlledModelViewSet):
       queryset = Project.objects.order_by("pk")
       serializer_class = ProjectSerializer
       resource_type_iri = IRI

       class Meta:
           # Validators take the object, which authorization has already approved.
           etag_func = etag
           last_modified_func = lambda project: project.updated_at

A user with ``{"http.GET": {"app.Project": true, "app.Project/list": true}}`` in
context ``project-a`` now lists and reads the projects of ``project-a``, and gets the
envelope, ``ETag``, ``Link`` and problem details of :ref:`Semantic HTTP`.

The hooks
=========

Resource type IRI
   ``resource_type_iri`` on the view (required). A list is authorized as
   ``"<iri>/list"``; override ``list_type_iri`` to change it. Every check, the
   request's and the object's (``has_object_permission``, ``is_readable``), is
   on the view's IRI (``resource_type_iri_for(request)``), as ninja's on its
   router's, whatever the object's ``resource_type`` (a model need not have
   one).

JSON-LD context
   ``semantic.register_context(iri, context)``: a mapping, a callable, or the URL of a
   context you host. Its list variant is ``"<iri>.list"``.

JSON Schema
   ``semantic.register_schema(iri, schema)``. Without one, the serializer's schema
   (``AutoSchema().map_serializer``) is registered as DRF's generated one; an explicit
   schema always wins. A resource served by both front ends needs an explicit one.

Validators
   ``Meta.etag_func`` and ``Meta.last_modified_func``, called with the object
   ``get_object()`` returned after every authorization check. They default to the
   model's ``etag`` and ``modified_at`` where it has them; with neither there are no
   validators and no preconditions. ``Meta.object_validators = False`` keeps scrudful's
   ``(view, request, **kwargs)`` form, which runs before authorization.
   With ``object_validators`` (the default when there are item validators),
   ``Meta.list_etag_func`` and ``list_last_modified_func`` are the list's
   (:ref:`Semantic HTTP`, "List validators and conditional creates"), computed
   from ``rbac_list_rows(request)`` (``filter_queryset(get_queryset())``, once
   per request, which ``list`` also pages through); a conditional GET's page is
   checked first (scrudful's ``check_page``: 400, 404, the preconditions
   ignored); a declared ``Meta`` may set either (``None``:
   none). A POST carrying a precondition runs in a transaction on
   ``router.db_for_write(get_queryset().model)``, opened in ``initial`` and
   ended in ``dispatch``: an override of ``initial`` or ``dispatch`` must call
   ``super()``, and one of ``list`` must page ``rbac_list_rows``.

``contexts_from``
   A classmethod (or staticmethod) of the serializer class, taking the request
   body: the contexts
   written, for the request-level check of POST and PUT (any one allowed
   suffices), or ``None`` when the body writes none (a POST is then checked in
   ``""``, a PUT keeps the object's context on a view declaring
   ``rbac_put_keeps_context = True``, as ``AccessControlledModelViewSet`` does
   since its ``perform_update`` re-checks the saved object, and is checked in
   ``""`` on any other view): a bare ``str`` names one context; name a writable multi-context
   field's contexts here, only those the body writes (the viewset's post-save
   check then sees where the object lands). The body is a mapping (``{}`` for a
   JSON string, number or null), or a list for a list body (a bulk create),
   which it must then handle: ``access.contexts_of_each(item_contexts)`` builds
   one that does (a list writes the union of its objects' contexts; a
   non-object item writes none). It is ``request.data`` itself, which the
   serializer then saves: read it, never change it (``body.get``, not
   ``body.pop``; a change is a bug in the ``contexts_from``, and is saved). It
   may return the contexts in any sequence, a string being one context (see
   :ref:`writes-contexts-and-conditions`). One that raises on a body shape it does not
   expect (``AttributeError``, ``TypeError``, ``KeyError``, ``ValueError``)
   refuses the request (403) on both front ends, rather than a 500, and is
   logged at ERROR with its traceback, naming the view: fix it. Without it, ``access.body_contexts``: the column
   the body writes, its ``rbac_context`` (``None`` when absent; a repeated (list)
   ``rbac_context`` needs each of its values), not its ``rbac_contexts``. The object is then checked
   where it lands, after the save (``check_post_save_permissions``, after a
   create as after an update); see
   :ref:`writes-contexts-and-conditions` for why any one context suffices.

``contexts_for``
   A method of the permission class, taking the object (default
   ``access.object_contexts``: the model's ``rbac_contexts``, else ``[rbac_context]``).
   Subclass ``IsAuthorized`` and set it in ``permission_classes``. Overriding it
   (even with one that returns ``super()``'s: it cannot be told apart) makes the
   list filter per object in those contexts (``RbacFilter``) and the detail
   lookup unnarrowed by the ``rbac_context`` column, as the object check reads
   them, so a list never shows an object its detail hides (see
   ``CONDITIONAL_LIST_MAX_ROWS``). The list and the detail's visibility (403 or
   404) read one requirement of the permissions
   (``AccessControlledAPIView.rbac_requirement``): every ``permission_classes``
   entry and every operand of ``&`` is required, each ``IsAuthorized`` in its own
   ``contexts_for``; a ``|`` is met by either operand, and an operand of ``|``
   that is not an RBAC permission (``AllowAny``, one of your own) offers no
   alternative (the list, and the detail lookup filtered the same way, show only
   what RBAC allows); ``~`` requires nothing (with only ``~``, an object is listed
   if any ``IsAuthorized`` allows it). So with ``[IsAuthorized,
   FolderIsAuthorized | X]`` an object is listed only if both the column and
   the folder allow it, and one they do not is a 404 on its detail too.

Pagination
   ``pagination_class`` (default ``rest.RbacPagination``: scrudful's
   ``ScrudfulPagination`` with ``page_size`` 100, at most 1000). It reads ``page`` and
   ``page_size`` as the ninja front end does (pydantic's lax ``int``) and names every
   bad one in a 400. To read them otherwise, override ``_parse_parameter`` in a
   subclass, not ``_integer`` (the 400 would then name the first bad one only).

Error entity
   ``Meta.error`` / ``Meta.list_error`` and ``Meta.error_body_func`` /
   ``Meta.list_error_body_func``: the problem details entity (default
   ``problems.problem_entity()``) and the body of scrudful's 400, 412 and 428
   (``problems.conditional_problem``).

``Meta`` overrides
   A ``Meta`` on your viewset updates the defaults of
   ``AccessControlledModelViewSet.scrudful_meta()`` (``href_func``, ``location_func``,
   ``error``, the Links, the validators); its callables are plain functions. Overrides
   of ``get_object``, ``perform_create`` and ``perform_update`` must call ``super()``.
   After a create or an update the response is the object read back through
   ``get_queryset()`` (annotations included; ``serializer.instance`` is that
   copy), as ninja answers. A write that moves the object out of
   ``get_queryset()`` is answered from the model's base manager, without the
   queryset's annotations: make the serializer fields of annotations
   ``read_only`` (DRF then omits them).
   ``get_success_headers(data)`` keeps DRF's signature: a ``create`` written as
   DRF's ``CreateModelMixin.create`` gets the ``Location`` of the object
   ``perform_create`` saved.

User resolution
   DRF's own authentication classes (``DEFAULT_AUTHENTICATION_CLASSES``) give
   ``request.user``; ``policy_for(request)`` builds that user's policy. The
   ``NINJA_USER`` hook is for ninja only.

Authentication and 401
======================

An unauthenticated request that is denied is a 401 ``not_authenticated``. DRF itself
answers 403 when the first authentication class sends no challenge: with
``SessionAuthentication`` alone, this front end answers **401, without a
``WWW-Authenticate`` header** (session authentication has no scheme to challenge
with), not DRF's native 403. A token API (``TokenAuthentication``, or
any class with an ``authenticate_header``) sends its scheme's ``WWW-Authenticate`` as
DRF does.
Unsafe requests of a session user are CSRF-checked by ``SessionAuthentication``.

JSON-only bodies
================

``AccessControlledModelViewSet.parser_classes`` is ``[RbacJSONParser]``, as the
ninja front end is JSON only: a form, multipart or other body, including ``+json``
media types, is 415 ``unsupported_media_type``. An adopter whose clients post forms
must override ``parser_classes`` on the viewset.

``scoped_rbac.rest.RbacJSONParser`` is DRF's ``JSONParser`` with one more refusal,
shared with the ninja front end (``scoped_rbac.bodies``): a body that its declared
``charset`` and a reading of its bytes as JSON (``json.loads``, ninja's parser) both
read, as different values, is a 400 ``parse_error``; e.g. UTF-8 sent as
``application/json; charset=latin-1`` (``"Ã©"`` as declared, ``"é"`` as bytes).
Every other body is parsed or refused as by ``JSONParser``. A view of your own that
reads a body (an ``AccessControlledAPIView`` with ``IsAuthorized``, say) should set
``parser_classes = [RbacJSONParser]`` to accept the bodies both front ends accept.

JSON-only responses
===================

``AccessControlledModelViewSet`` and ``UserRbacPolicyView`` answer JSON whatever the
request asks for, as the ninja front end: ``renderer_classes`` is ``[JSONRenderer]``
and ``content_negotiation_class`` is ``scoped_rbac.rest.JSONOnlyNegotiation``, which
ignores ``Accept`` and ``?format=``, never answers 406 and picks the view's first JSON
renderer (on a project router with format suffixes, ``things/1.json`` still selects
as DRF does, a suffix no renderer has being a 404; ``scoped_rbac.urls`` has none). DRF's browsable API is
therefore off on these views. URLs in responses (``url``, ``role``, ``Location``,
``href``) are reversed without the ``?format=`` DRF would copy from the request. To
bring the browsable API back on a viewset (it then answers ``text/html`` where ninja
answers JSON, outside the contract), set both:

.. code-block:: python

   from rest_framework.negotiation import DefaultContentNegotiation
   from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer


   class ProjectViewSet(AccessControlledModelViewSet):
       renderer_classes = [JSONRenderer, BrowsableAPIRenderer]
       content_negotiation_class = DefaultContentNegotiation

Errors
======

Errors are problem details while ``UNIFORM_ERRORS`` is on for ``"drf"``. An
``scoped_rbac.access.AccessError`` your own code raises (e.g. from
``access.authorized_list`` or ``access.filter_authorized`` called in a view) is
answered as the ninja front end answers it: 403 (401 unauthenticated), 404,
400 ``reserved_rbac_context`` / ``primary_key_changed`` /
``conditional_list_too_large``, ``InvalidContext`` as a validation problem (code
``invalid``, detail "Invalid input.", its message under ``errors.rbac_context``),
and another subclass with its status, code and message (a ``field`` attribute of
your own does not make it a validation problem); a subclass of
``ReservedContext``, ``PrimaryKeyChanged`` or ``InvalidContext`` keeps a code and
message of its own. The bodies are the same as ninja's only with uniform errors
on: off, each front end gives its own (DRF's ``{"detail": ...}``, a list, or field
errors). Your own
DRF ``ValidationError`` messages are replaced by scoped-rbac's canonical wording for
their code (``required``, ``invalid``, ...), unless you raise them with the code
``scoped_rbac_invalid``, which keeps the message and reports code ``invalid``:

.. code-block:: python

   raise serializers.ValidationError("Not a project of ours.", code="scoped_rbac_invalid")

Opting out of uniform errors
----------------------------

``SCOPED_RBAC = {"UNIFORM_ERRORS": {"drf": False}}`` (or ``False`` for both front
ends) returns DRF's native errors: ``{"detail": ...}``, DRF's field-error dict, and
scrudful's ``{"detail": ...}`` for 400, 412 and 428. The statuses stay as decided
(403/404, 401 for the anonymous), and Links, validators and OPTIONS are kept. The
setting is read **per request** on DRF (the ninja front end reads it when it is
built).

Mounting DRF twice
==================

When the same viewsets are mounted at two prefixes (or beside ninja's copy), give each
mount a URL namespace and use ``NamespaceVersioning``, so that the detail URLs a
request produces (``Location``, ``href``, ``url``) are reversed under the mount it
came through:

.. code-block:: python

   urlpatterns = [
       path("v1/", include((router.urls, "v1"), namespace="v1")),
       path("beta/", include((router.urls, "beta"), namespace="beta")),
   ]
   REST_FRAMEWORK["DEFAULT_VERSIONING_CLASS"] = (
       "rest_framework.versioning.NamespaceVersioning"
   )

If the detail route does not exist (``NoReverseMatch``) the ``Location`` header
is dropped (any other error is raised), but ``href_func`` (a
list's entries) fails with a 500: the configuration must be right.

Hidden objects, conditional requests
====================================

An object the user may not read is a 404, for everyone including the anonymous user
and for every method; a readable object whose method is not permitted is a 403 (401
for the anonymous user). A 304, 412 or 428 is decided after both checks, so it never
distinguishes a hidden object from a missing one (see :ref:`Semantic HTTP`).

A 401 or 403 problem carries a ``reasons`` member, a list of strings, when the
refusal has reasons (the messages of the conditions that did not allow it), and
none otherwise. A 404 never does. ``IsAuthorized`` still returns ``False``
(``|`` composition works) and records them on the request. With ``UNIFORM_ERRORS``
off for ``"drf"``, the member is added where the body is a mapping. See
:ref:`Policies`.

Lists
=====

Conditional list grants: a list is gated by a relaxed request-level check only for a
view whose ``defers_to_object_checks`` is true (``list`` with ``RbacFilter``,
the default on ``AccessControlledModelViewSet``), then filtered per object with one
CEL evaluation per candidate. Each model used under a field condition needs
``to_cel()``. A ``get_queryset`` calling ``filter_queryset`` inside ``get_object``
gets the context-only scope.

Composed permissions: a detail lookup (``get_object``) is narrowed by context only
when ``IsAuthorized``'s object check must pass (an ``IsAuthorized``, either operand
of ``&``, both operands of ``|``). With ``IsAuthorized | X``, whose ``X`` may allow
the object without its condition (a DRF permission's ``has_object_permission``
allows by default), or ``~IsAuthorized``, the detail GET is filtered per object as
a list is, so that an object whose condition denies stays a 404 like a missing one;
it then evaluates a condition per candidate and can answer the 400
``conditional_list_too_large`` past ``CONDITIONAL_LIST_MAX_ROWS``.

Not in the contract
===================

Format-suffix URLs (``things/1.json``) of a project's own DRF router are DRF's, and
out of the Semantic HTTP contract. ``scoped_rbac.urls`` registers no format-suffix
routes and no API root (both are a 404, as on ninja); ``OpenRouter`` keeps
``DefaultRouter``'s (with an open root) for projects' routers. A site-wide problem+json 404/500 is not installed: see :ref:`Semantic HTTP`
for ``handler404`` / ``handler500`` limited to your API prefix.

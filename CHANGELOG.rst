======================
scoped_rbac Change Log
======================

.. current developments

v0.14.0
====================

The policy engine runs without Django. Every public import path that worked before still
works and gives the same object, except these (not some private helpers of
``models``: ``_cache_key``, ``_JSON_TYPES``, ``_KEY_DEPTH``,
``_checked_policies_lock`` and ``_checked_policies_settings``, nor
``cel.import_string`` and ``cel.ImproperlyConfigured``):

* ``scoped_rbac.policy.operators`` is ``config.operators``, no longer
  ``conf.operators``; patching ``conf.operators`` no longer reaches ``policy``.
* ``scoped_rbac.access.Promise`` and ``access.LazyObject`` are gone; import them
  from ``django.utils.functional``.
* ``models.CHECKED_POLICIES_SIZE`` is a copy of ``definitions``' value: rebinding
  it on ``models`` has no effect.

``scoped_rbac.cel``'s public API
(``compile_expression``, ``evaluate``, ``is_true``, ``new_environment``,
``function_decl``, ``InvalidExpression``) is unchanged. See ``docs/engine.rst``.

**Added:**

* ``scoped_rbac.config``: ``configure(sources)`` (the forms of ``SCOPED_RBAC``,
  also a tuple, and mappings or callables inside a list), ``current()``,
  ``reset()`` and ``ConfigurationError``. Under Django, ``conf`` installs a
  provider so ``SCOPED_RBAC`` applies; ``configure()`` there overrides it (and
  ``override_settings``) until ``reset()``, and warns with a ``RuntimeWarning``.
  ``configure()`` and ``SCOPED_RBAC`` take the same forms (a mapping, the dotted
  path of one, a callable returning one, or a list or tuple of these; a dotted
  path or callable at the top may give a list), through ``config.normalise_sources``.
* ``config.registry_generation()``, which changes with each ``register_operator``
  and ``register_cel_function``.
* The Django-free modules ``scoped_rbac.contexts``, ``errors``, ``engine``
  (``build_policy``, ``sum_policies``, ``ALLOWED``, ``NOT_ALLOWED``) and
  ``definitions``.
* ``contexts.register_lazy_types`` (a ``TypeError`` for a non-type), and
  ``iris.register_role_iri_builder``. ``contexts.as_contexts`` registers Django's
  ``Promise`` and ``LazyObject`` itself whenever ``django.utils.functional`` is
  loaded and they are not registered, whatever else is registered, so a lazy
  context is never iterated before ``scoped_rbac.conf`` is imported.
* ``scoped_rbac.ninja.role_iri``, the ninja front end's role IRI builder (the old
  names stay importable from ``scoped_rbac.ninja.api``).
* A CI job, ``test-core``, running the engine's tests on Python 3.11 to 3.14 with
  Django absent.

**Changed:**

* A malformed ``OPERATORS``, ``CEL_FUNCTIONS`` or ``CONDITIONAL_LIST_MAX_ROWS``
  raises ``config.ConfigurationError`` (so does a dotted path given as the whole
  ``OPERATORS`` or ``CEL_FUNCTIONS`` setting, or as a ``CEL_FUNCTIONS`` entry, that
  cannot be imported; an unimportable dotted path in a policy setting or hook
  raises ``ImportError``; a value that is not policy JSON, a ``ValueError`` or
  ``TypeError``). Under Django, once ``scoped_rbac.conf`` is imported, the error
  is a subclass that is also ``ImproperlyConfigured``, so existing handlers still
  catch it.
* ``SCOPED_RBAC`` that is none of its forms (``None``, a number, a list inside a
  list) raises ``ConfigurationError`` up front. A dotted path inside a list that
  cannot be imported now fails at the first read of the settings, not in
  ``conf.scoped_rbac_settings()``. A tuple, or a callable or dotted path giving a
  list, is accepted, and a list may hold mappings and callables as well as dotted
  paths.
* ``config.set_provider`` raises ``ConfigurationError`` (``ImproperlyConfigured``
  under Django) when ``configure()`` already ran: configuring before
  ``scoped_rbac.conf`` is imported used to hide ``SCOPED_RBAC`` without a word.
  Call ``config.reset()`` first.
* ``register_operator`` and ``register_cel_function`` take effect after the
  settings were first read: the merged operators and CEL functions, the CEL
  environment and the cache of checked role definitions are built again. A
  ``policy.Expression`` compiles again when the CEL environment changes (settings
  configured or provided since, or any registration since), in the new
  environment. A broken ``CEL_FUNCTIONS`` now also raises on evaluating an
  expression compiled earlier.
* ``SCOPED_RBAC`` applies once ``scoped_rbac.conf`` is imported (installing the app
  does that): a process that imports only ``scoped_rbac.policy`` without the app
  no longer reads it.
* ``iris.role_iri`` uses the builders registered when the app is ready: the app
  config registers DRF's, then ninja's, each only if installed (django-ninja is
  detected by its distribution metadata; its builder imports nothing of ninja
  until it serves a request). A process that never imported a front end's module
  (a DRF app whose own serializers do not import ``scoped_rbac.serializers``)
  still gets role IRIs for the requests that front end serves. With
  no builder registered, ``role_iri`` returns ``None`` and logs a WARNING once per
  process.
* ``AccessError`` has no ``__getattr__``: ``message`` is a property that falls back
  to the class's ``default_message`` (and can be set), and an ``AttributeError``
  raised inside a ``reasons`` function propagates as itself.
* The release flow is ``scripts/release.py``. A version must be a final ``X.Y.Z``
  that is the next patch, minor or major of the higher of the target branch's
  version and the latest final release on PyPI. ``needs-release`` exits 12 when the
  package changed since the released version's tag without a version bump, and 1
  when that version is on PyPI but has no ``v`` tag on origin (tags are read with
  ``git ls-remote``); the GitLab release text starts "PyPI:". In CI, an MR opened
  from the default branch no longer suppresses its branch pipeline (which
  publishes), and ``version-check`` fetches from the target project, so a fork's
  MR works.
* ``scoped_rbac.__version__`` comes from the package's metadata.

v0.13.2
====================

**Added:**

* The public names 0.13.1's entry left out: ``scoped_rbac.access.RequestFieldsResource``
  (what a condition reads for a request: the resource's fields with the
  ``REQUEST_FIELDS`` hook's), ``conf.DEFAULTS["REQUEST_FIELDS"]`` (the default hook,
  ``scoped_rbac.access.default_request_fields``), the ``scoped_rbac.problems``
  helpers ``reasons_member`` and ``access_error_reasons`` (the ``reasons`` member
  of a 401 or 403), and the ``reasons=`` keyword of ``problems.error_problem``
  and of ``AccessDenied``.
* Documentation: ``docs/policies.rst`` describes the misconfigured hook and the
  copies of a bound policy; ``docs/semantic_http.rst``, ``docs/drf.rst`` and
  ``docs/ninja.rst`` describe the optional ``reasons`` member of 401 and 403
  problems (absent when there are none, never on a 404); the README has an
  "Upgrading from 0.12" section (a resource field named ``requester`` is shadowed
  by the request field).

**Fixed:**

* The first example of "Conditions that read the requester" in
  ``docs/policies.rst`` granted nothing (a string value in the dict form is a
  resource type IRI); it is now in the list form, and a test checks it (#75).
* The docs overstated two things of ``REQUEST_FIELDS`` (#78): a failing hook
  makes undetermined every condition that reads a variable (a request field or
  a member of the resource; ``true`` and operators still decide), and the hook
  is not cached: it runs on every evaluation (three times on one refused object
  check), not "at most once per resource and context".
* An ``async def`` ninja operation's 401 or 403 computes its ``reasons`` in the
  check, in the thread it runs in, not in the error handler, which ninja calls
  on the event loop (#74). A model whose ``to_cel()`` queries no longer turns a
  refusal into a 500 (``SynchronousOnlyOperation``), and a ``REQUEST_FIELDS``
  hook that queries no longer logs a false "hook failed" ERROR on
  ``scoped_rbac.access``. Covered: ``item_check``, ``rbac_load``,
  ``list_check``, ``authorized_list`` and ``authorize_write`` (called through
  ``sync_to_async``); ``save_checked`` already computed them in its
  transaction. A sync operation still computes them only for an error answer,
  and an OPTIONS's ``Allow`` checks never do. The docs also no longer say the
  ninja blocks need ``def`` handlers: an ``async def`` operation is supported.
* A ``SCOPED_RBAC["REQUEST_FIELDS"]`` that is a dotted path that does not import
  no longer raises on every condition check (a 500): it is handled as a hook
  that raises, logged at ERROR on ``scoped_rbac.access`` naming the setting's
  value, conditions reading a variable undetermined, conditions reading none still
  decided. A ``None`` or non-callable value was already handled so (#78).
* An ``AccessError`` subclass whose ``__init__`` does not call
  ``super().__init__`` answers with no ``reasons`` instead of a 500, and, when it
  sets no ``message`` either, with its class's ``default_message`` (#78).
* ``copy.copy`` and ``copy.deepcopy`` of the policy ``policy_for`` returns give a
  policy bound to the same request, evaluating alike; it used to lose the
  request, so conditions reading ``requester`` came out undetermined (#78).

v0.13.1
====================

Grant conditions read the requester, and refusals carry their conditions'
``reasons`` (#73). ``scoped_rbac.cel``'s public API and the ``/policy`` wire format
are unchanged.

**Added:**

* ``SCOPED_RBAC["REQUEST_FIELDS"]``: a hook (a callable, or its dotted path)
  ``(request, *, permission, context, resource) -> Mapping`` whose fields are
  variables of grant conditions, with the resource's members. The default,
  ``scoped_rbac.access.default_request_fields``, gives ``requester``:
  ``{"iri": ...}``, or ``None`` when anonymous. An application's hook calls it and
  extends its result. It is called lazily, at most once per resource and context
  evaluated; one that raises or returns a non-mapping is logged at ERROR on
  ``scoped_rbac.access`` and its conditions are ``UNDETERMINED``.
* ``AccessDenied(message=None, *, reasons=())`` with ``.reasons``, and
  ``access.refusal_reasons``. The 401 and 403 problems of both front ends carry a
  ``reasons`` member (a list of strings) when it is not empty (with
  ``UNIFORM_ERRORS`` off, where the framework's body is a mapping). A 404 never
  does, nor an ``AccessDenied`` of a class answering another status. DRF's
  ``IsAuthorized`` still returns ``False``, so ``|`` composition works, and
  records the reasons on the request (``access.record_reasons``,
  ``access.recorded_reasons``). ``AccessControlledAPIView`` clears that record
  before its permission and object permission checks (cooperative: ``super()``
  runs, and so do the checks of a mixin after it in the bases) and after each
  passes, so a refusal by the view's own code after the checks carries none.
* Known limitation: in ``[IsAuthorized | X, Y]``, where ``X`` overrules
  ``IsAuthorized``'s refusal and ``Y`` then refuses without reasons of its own,
  the 403 carries ``IsAuthorized``'s reasons (the requester's own policy's
  messages, never another user's).
* Reasons are deferred: ``reasons`` (of ``AccessDenied`` and of
  ``record_reasons``) may be a function of no arguments, called when they are
  first read, and every refusal of a policy decision gives one. They are computed
  only for an error answer, so an allowed request costs nothing more, even where
  a check on its way refused (a context of a multi-context object, a permission
  composed with ``|``, a method an OPTIONS's ``Allow`` leaves out).

**Changed:**

* ``scoped_rbac.access.policy_for(request)`` returns a ``RequestPolicy``, a
  ``RootPolicy`` subclass bound to the request, so every evaluation sees the
  request fields. It pickles as a plain ``RootPolicy`` of the same node (without
  the request), and ``RequestPolicy.from_json`` returns a ``RootPolicy``.
* **Breaking:** the request fields **win** over the resource's members and over any
  body field in conditions: a field named ``requester``, or any field an
  application's hook supplies, is now shadowed. Rename such a field, or read it
  another way. A hook that does not return ``requester`` leaves it readable from
  the resource or the body: call ``default_request_fields`` and extend its result.

**Docs:**

* Policies, "Conditions that read the requester", and the ``/policy`` note.

v0.12.1
====================

Breaking: scrudful 0.10 (Semantic HTTP 0.1 at ``37ec1ce``) and create
preconditions (#62). The README's "Upgrading from 0.11" lists the steps.

**Added:**

* ``scoped_rbac.conditional`` (#62): ``list_etag``, ``list_last_modified``,
  ``visible_rows``, ``has_create_preconditions``, ``list_validators_needed``
  and ``lock_collection``; the ``CollectionLock`` model; DRF's
  ``AccessControlledModelViewSet.rbac_list_rows``.
* A ``test-postgres`` CI job (PostgreSQL 14) runs the ``postgres``-marked tests
  (``SCOPED_RBAC_TEST_PG_HOST``): concurrent conditional creates serialize.
* ``scoped_rbac.semantic.schema_path(iri)`` and ``context_target(iri)``: the
  request-free link targets of a resource type's schema and context (a path, or
  the URL a context was registered as). ``schema_link`` / ``context_link`` still
  return absolute URLs for a request.
* ``scoped_rbac.access.checks_allow(request)``: whether `request` is the copy of an
  OPTIONS on which scrudful checks one method for ``Allow``.

**Changed:**

* **Breaking:** scrudful 0.10 (``scrudful>=0.10.1,<0.11``; was ``>=0.8,<0.9``),
  Semantic HTTP 0.1 at spec commit ``37ec1ce``. On both front ends:

  - OPTIONS answers **204 without content**, with one Link to the path's HTTP
    Schema Resource (HSR), which a GET serves, the same for every requester (was a
    200 whose body was the HSR). Every response of a described path carries the
    HSR link too, after its other Links. The two front ends link to HSR URLs of
    their own (DRF's ``hsr_urls()`` route, by URL name; ninja's under each
    ``ScrudfulRouter``, by path) that serve the same document.
  - ``Allow`` lists the methods **this requester** may use (was every method the
    path serves): each method's request-level check, and on an item its object
    check, as for that method. A PUT or POST is checked without its body, in some
    context, whatever the conditions on the body's fields (they decide the write
    itself). An object the requester may not read is the OPTIONS's 404, as a
    missing one's, once some method passes its request-level check (whichever:
    a requester who may only write gets it too); one who passes none gets 204
    ``Allow: OPTIONS`` either way. On ninja, the ``AccessError`` of a
    ``list_check`` / ``item_check`` ``before`` or an ``rbac_load`` is read as
    scrudful's denial for an OPTIONS (it answered the whole OPTIONS with a 401
    or 403), ``crud_router`` decides ``Allow`` with each method's own check (an
    ``allowed`` hook, so a write-only grantee's 404 is DRF's), and a session's
    CSRF check is not made on OPTIONS (it listed no write without a token).
  - A request rewritten from an OPTIONS (middleware setting ``request.method``
    of an OPTIONS, e.g. from ``X-HTTP-Method-Override``) is refused, 403 (401
    for the anonymous), on both front ends: it would get the checks of
    scrudful's per-method copies, which read no body.
  - Set ``SCRUDFUL["BASE_URL"]``: the HSR is built without a request, and the
    schema and context links (``link_options``, now request-free targets) resolve
    against it. Response Links resolve against it too (without it, against the
    request, as before), so they agree with the HSR whatever the ``Host``.
  - DRF: the root URLconf must include
    ``path("", include(scrudful.rest_framework.hsr_urls()))``, else every request
    of a scoped-rbac view raises ``ImproperlyConfigured``; ``manage.py check``
    reports ``scrudful.E003`` (scoped_rbac's ``ready()`` registers scrudful's DRF
    checks). A
    viewset whose ``resource_type_iri`` depends on the request can't have its HSR
    built (``scrudful.E005``): set its Links on ``Meta``.
  - ninja: every operation on a ``ScrudfulRouter`` needs an entity
    (``@described(Entity(...))``). A method no operation of the path routes is
    scrudful's JSON 405, still after DRF's refusals (authentication, CSRF,
    throttles), which now carry the HSR link, and with ``Allow`` in DRF's order;
    the HSR routes are left to scrudful (public: no CSRF check). Django's
    ``PermissionDenied`` is answered as the ``AccessError`` it stands for.
    The ``[ninja]`` extra needs django-ninja 1.7.0 to 1.7.3 (was ``<1.8``).
  - scrudful 0.9 evaluates a create's preconditions against the list's
    validators, which scoped-rbac's lists now have (#62, below).

* **Breaking:** create preconditions (#62). Every ``AccessControlledModelViewSet``
  and ``crud_router`` list of a resource with validators (its model's ``etag`` /
  ``modified_at``, or ``etag_func`` / ``last_modified_func``; on DRF with
  ``object_validators``, the default then) sends ``ETag`` and ``Last-Modified``
  (the requester's: of every row the list shows them, the same values from both
  front ends) and answers ``If-None-Match`` with 304. A POST to the list evaluates
  ``If-Match``, ``If-None-Match`` and ``If-Unmodified-Since`` against them,
  after the authorization and before the body's validation: a POST carrying a
  stray one can now be a 412 or a 400 (it was a 201). A precondition needing the
  validators locks the collection in a transaction held until the create
  commits, so two conditional creates carrying one ``If-Match`` give one 201
  and one 412 (under READ COMMITTED, Django's default; MySQL at REPEATABLE READ
  is refused, see ``conditional.lock_collection``). Migration
  ``0008_collectionlock`` adds the lock's table: run ``migrate`` on every
  database that stores an access-controlled model (a router's
  ``allow_migrate`` must allow ``scoped_rbac.CollectionLock`` there). A
  list page that is a 400 or 404 ignores the preconditions, on both front ends
  (scrudful 0.10.1, now required: ``scrudful>=0.10.1,<0.11``). DRF:
  ``initial``, ``dispatch`` and ``list`` are overridden (the transaction opens
  in ``initial``, on ``router.db_for_write(get_queryset().model)``, and ends in
  ``dispatch``; ``list`` pages ``rbac_list_rows``): an override must call
  ``super()``, or page that. A model's ``etag`` / ``modified_at`` that is not a
  column (a property) is read row by row; a list with a row without a
  modification time has none.


* The contexts a body writes are read from any sequence, not only a ``list`` or
  ``tuple`` (#55): ``access.body_contexts`` (a repeated ``rbac_context``),
  ``contexts_body`` and ``contexts_of_each`` (a list body), the contexts a
  ``contexts_from`` returns (``as_contexts``; a context that is a sequence stands
  for each of its own), ``authorize_request``'s check of each value of a
  repeated ``rbac_context``, and ninja's list bodies take any
  ``collections.abc.Sequence`` but a string (``scoped_rbac.bodies.is_array``). A
  string is one context: a ``str``, ``bytes``, ``bytearray``, ``memoryview`` or
  ``collections.UserString`` (subclasses included), or a string-like sequence of
  your own (one whose first item is of its own type, one long and equal to its
  own first item), or a lazy value (a ``django.utils.functional.Promise`` or
  ``LazyObject``, such as a ``SimpleLazyObject``, even one standing for a
  list), which is never evaluated: an array is told by its type. A value that
  cannot be iterated (a number) is one context. A read-only sequence of two
  contexts was read as one context (the sequence itself), a 403 where a list
  was allowed; ``as_contexts`` read ``bytes`` as its integers
  (``list(b"A") == [65]``), a ``UserString`` or a lazy string as its
  characters, and raised ``TypeError`` for a number.

* Every context is read by one name before it is checked
  (``access.context_name``, new), on the request side (``authorize_request``,
  ``may_request``, ``check_not_reserved``), the object side (``usable_contexts``,
  ``may_act_in``, ``may_act_on``, the per-object list filter) and after the save
  (``written_contexts``, which now also reads nested arrays):

  - a ``str``, subclasses included, as the exact ``str`` of its characters (a
    ``(str, Enum)`` or ``StrEnum`` member as its value; a subclass hashing or
    comparing as another name as its own characters);
  - a context that is not a ``str`` names no context, so only a grant in every
    context (``"*"``) reaches it, and is never reserved: a lazy string
    (``gettext_lazy``, ``lazystr``), a ``UserString``, an object passing as a
    ``str`` (``SimpleLazyObject``), ``bytes``, a number, ``None``, a value of
    your own that hashes and compares as a string. It is not read (no
    ``str()``, no call of a lazy function). The first value of each type is
    logged at WARNING, once per process (a type told by its module and name),
    naming its type (not its value; ``None`` is not logged), so the log stays
    bounded whatever a request sends.

  On master a lazy string or a ``UserString`` was found by its hash and
  equality, as the ``str`` it stands for; a value of your own hashing and
  comparing as a name was too. Give ``str`` contexts from a ``contexts_for``
  or ``contexts_from`` (``str()`` of a lazy string). An unhashable value (a
  writable ``memoryview``) was a 500. ``usable_contexts`` still returns the
  contexts given (an ``IsAuthorized.has_context_permission`` of your own gets
  them as before); an object's contexts are still not flattened (an array
  among them names no context).

* A ``contexts_from`` returning contexts that cannot be read (a sequence of
  your own raising when read) is refused (403, logged at ERROR with its
  traceback), as one raising on a body shape is, rather than a 500.

**Fixed:**

* A negated condition (``rbac_context != 'secret'``, ``name != 'restricted'``)
  could be passed by a list where the value written was the forbidden one
  (#56):

  - ninja: in an operation with ``Form`` parameters, a form field given more
    than once that is not a list ``Form`` field is refused, a 400 validation
    error naming the field (``RbacBodyParser.parse_querydict``), before
    anything is checked or written; a field the handler reads itself with
    ``getlist`` included (declare it as a list ``Form`` field). ninja read one
    of its values (the last), while every value was authorized as a list.
    Query parameters and files are read as before.
  - ninja: a list ``Form`` field given once is authorized as the list of its
    one value, as ninja gives it to the handler (it was its value: ``tags !=
    ['restricted']`` passed ``tags=restricted``).
  - Both front ends: each value of a list ``rbac_context`` (a JSON array, a
    list ``Form`` field) is checked as the object written there, the body
    with that value as its ``rbac_context`` (it was checked against the whole
    list), in the check of every value as in the check that one of the
    contexts allows the request: ``rbac_context == 'A'`` allows ``["A"]``,
    ``rbac_context != 'secret'`` refuses ``["public", "secret"]``. A ``str``
    value is read as the exact ``str`` of its characters. A context a
    ``contexts_from`` names from elsewhere, or one that is not a ``str``, is
    checked with the body as it is. Each distinct value is checked once (a
    ``str`` by its characters; a number, bool or ``null`` by its type and
    value, a float by its exact bits so that ``-0.0`` is not ``0.0``; any
    other value each time), and the body is copied only for a value whose
    check evaluates a condition (linear time without conditions).
    ``{"rbac_context": ["secret"]}`` is now a 403 on both front ends, where
    the check passed and the field then refused the list (400).

    **A condition reading** ``rbac_context`` **as a list no longer sees it**
    in a value's own check: it reads that value, ``size(rbac_context) <= 2``
    or ``'A' in rbac_context`` a string, not the list, so a cap on the size of
    a bulk write written that way no longer holds. Only in the check that one
    of the contexts allows the request does a context read the body as it is:
    one a ``contexts_from`` names from elsewhere, or one that is not a
    ``str`` (a number, bool or ``null`` of the list, which then fails
    closed). Cap it elsewhere (e.g. the serializer or schema).
  - Both front ends: a list ``rbac_context`` holding an array or object (a
    nested value: ``[["A"]]``, ``[{"a": 1}]``, ``["A", ["B"]]``) is refused,
    a 400 validation problem naming ``rbac_context`` (``invalid``, "A context
    is a string, not an array or object."), before any grant
    (``access.InvalidContext``): a context is a string. Such values were
    flattened and each checked, at a cost quadratic in the body with a
    conditional grant. A number, bool or ``null`` in the list still names no
    context.
  - Both front ends: at the request level, a reserved ``rbac_context`` (a
    ``str``, or a value of a list) in a JSON object body of a PUT or POST,
    and of a PATCH through ninja's ``rbac_load``, is refused (400
    ``reserved_rbac_context``) whatever a ``contexts_from`` of your own
    names, ``None`` included. One that left the column out let
    ``["__SOME_CONTEXT__"]`` through the request-level check (as on master),
    where every grant is also held; one returning ``None`` let
    ``authorize_write``, or a PATCH through ``rbac_load`` alone, store an
    object there. Elsewhere (a PUT keeping the object's context, DRF's
    PATCH, a list body, a field aliased onto the column) the check after the
    save catches it (DRF's viewsets, ``crud_router``, ``save_checked``),
    whose answer depends on the grants. The request-level refusals come
    before any grant, in order (after a 403 for contexts that cannot be
    read, in a cycle or raising, which only code of your own makes): a
    reserved context among those written (those ``contexts_from``
    returns), then an array or object in a list ``rbac_context``
    (``InvalidContext``), then a reserved ``rbac_context`` of the body.
  - DRF: an ``AccessError`` subclass of ``ReservedContext``,
    ``PrimaryKeyChanged`` or ``InvalidContext`` with a code or message of its
    own keeps them, as on ninja (with uniform errors on); it was a 400
    ``invalid`` with a generic message, or its code was ``invalid``.
  - Both front ends: each ``str`` context is evaluated once in the check that
    one of the contexts allows the request (a ``contexts_from`` naming one
    context again and again cost that many evaluations, as on master).

  An operation without ``Form`` parameters that reads ``request.POST`` itself
  must read every value with ``getlist``, or use ``save_checked``
  (``docs/ninja.rst``).

* A body whose contexts were nested deeply (an ``rbac_context`` of about 1000 or
  more nested arrays, which ``json.loads`` reads on Python 3.12 and later; 3.11's
  refuses such a body first, a 400 ``parse_error``) was a 500 from every write
  endpoint of both front ends, for any user, the anonymous one included: the
  contexts were read recursively. They are now read iteratively, each once
  (``access._flattened``), so such a body is answered as any other (a 400: a
  reserved context nested in it is refused, and an array in a list
  ``rbac_context`` names no context), and the cost is linear in the body (it
  was the depth times the number of contexts). Contexts nested in a
  cycle or that raise when read (only a ``contexts_from`` or a parser of your own
  makes them; logged at ERROR), or nested deeper than 100 000 (deeper than
  ``json.loads`` reads before Python 3.14, whose reads about 116 000; logged at
  WARNING) are refused (403), rather than read without end or answered with a
  500.

**Docs:**

* The precondition problems (412, 428, 400) scrudful's ninja adapter writes are byte
  for byte DRF's (the docs said their whitespace differed); the parity suite now
  compares their bytes.

* A ``contexts_from`` and an operator function get the request body the view
  then saves (or, for an object check, the object itself), not a copy: they must
  read it and never change it (``body.get``, not ``body.pop``). A change is a bug
  in that code, and is saved. Stated in the ``contexts_from`` contract
  (``access.body_contexts``, the DRF and ninja pages) and the operator semantics
  (``docs/policies.rst``).

v0.11.1
====================

Semantic HTTP release. The branch carries version 0.11.0; CI's publish job bumps
the patch version, so 0.11.1 is the first release published with these changes.
scoped-rbac now serves Semantic HTTP 0.1 through scrudful 0.8 from two first-class
front ends, Django REST framework and django-ninja, which answer the same request the
same way; see the design document
``docs/superpowers/specs/2026-10-25-semantic-http-drf-ninja-design.md`` and the new
*Semantic HTTP*, *Django REST framework front end* and *django-ninja front end*
documentation pages. It is a breaking release: read **Changed** before upgrading.

**Added:**

* ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]`` (default 10 000,
  ``scoped_rbac.conf.conditional_list_max_rows()``): the most objects a list
  evaluates a conditional grant on, one by one. A list with more candidates is a
  400 ``conditional_list_too_large`` problem, the same from both front ends
  (``scoped_rbac.access.ConditionalListTooLarge``; in DRF, raised by
  ``RbacFilter`` as ``scoped_rbac.filters.AccessAPIError``). Keep it below the
  database's limit on query parameters.

* System check ``scoped_rbac.E003``: ``SCOPED_RBAC["CONDITIONAL_LIST_MAX_ROWS"]``
  must be a positive ``int``. The limit counts the rows of the conditional
  contexts before any other filter of the list: for large contexts, grant the list
  outright or raise it.

* ``scoped_rbac.ninja.list_check(iri, queryset)`` and ``checked_list(request)``:
  ``list_check`` gives a list operation its two hooks
  (``scrudful_list(**list_check(...))``, scrudful 0.8.0): ``before``, the
  request-level check, after authentication and before ninja's throttles, and
  ``after_throttles``, the per-object filter (with the conditional-list limit),
  after the throttles and before the ``page`` / ``page_size`` errors. That is
  DRF's order in both front ends: authentication, the check, the throttles, the
  filter and its limit, the parameters. A request the check refuses uses no
  throttle quota; one the limit refuses does, and a throttled request evaluates
  no condition. The operation returns ``checked_list(request)``, the rows
  ``after_throttles`` authorized (``RuntimeError`` when it did not run). ``crud_router``'s list uses them; an adopter's own list operation needs
  them to answer as DRF. They replace ``authorize_before_parameters``, a run
  decorator for ninja's ``decorate_view`` added earlier on this release's
  branch, which needed ``install_error_handlers`` and is removed.

* ``scoped_rbac.ninja.item_check(iri, *, contexts_from=...)``: the ``before``
  hook of an item or create operation (``@scrudful(**item_check(...))``,
  ``@scrudful_create(**item_check(...))``, scrudful 0.8.0), which makes the
  request-level check where DRF's ``IsAuthorized`` makes it: after
  authentication (and the CSRF check), before ninja's throttles. A PUT's or
  POST's body is read for it as DRF reads ``request.data`` (415, 400
  ``parse_error``). It shares its implementation with ``rbac_load``, which still
  makes the check (an operation without the hook is checked after its
  throttles). ``crud_router``'s item and create operations use it.

* The list documents (``"<iri>.list"``) of a resource that registers none are
  derived from the item's: the list envelope's schema when the item has a schema
  (explicit or generated), its JSON-LD context when the item has a context (a
  served one, or the URL of one you host). They are the documents scoped-rbac
  ships for ``rbac.Role.list`` and ``rbac.RoleAssignment.list``. Before, the list
  ``Link`` of an adopter's resource that registered no list documents was a 404.
  A registered list document still wins, and a list derived from an explicit item
  schema satisfies ``scoped_rbac.E001``.

* ``scoped_rbac.models.checked_policy`` / ``is_valid_definition`` (and
  ``INVALID_DEFINITION_MESSAGE``), ``scoped_rbac.filters.AccessAPIError`` (also ``scoped_rbac.rest.AccessAPIError``),
  ``scoped_rbac.ninja.schemas.PolicyDefinition``, ``access.request_user``,
  ``access.written_contexts``, ``access.check_not_reserved``,
  ``access.persisted_copy``, ``models.model_etag`` / ``models.model_modified_at``
  and ``semantic.cached_schema``: the shared implementations both front ends now
  call.

* System check ``scoped_rbac.E002``: when a front end serves a resource,
  ``scoped_rbac.semantic_urls`` must be in the URLconf (every response links to its
  views), else the check fails with "scoped_rbac.semantic_urls is not in the URLconf;
  every Semantic HTTP response would fail".

* Documentation: the guides *Semantic HTTP* (the shared contract), *Django REST
  framework front end* and *django-ninja front end* (each with a worked ``Project``
  example and every hook), and the pages for the resource envelope, paging, roles,
  role assignments and their collections rewritten for the 0.1 shapes. The example
  project mounts both front ends.

* ``scoped_rbac.ninja.crud_router(*, model, iri, schema_in, schema_out, ...)``: the
  ninja counterpart of ``AccessControlledModelViewSet``, a ``ScrudfulRouter``
  serving a model's list, create, retrieve, replace, update and destroy with the
  same responses as the DRF front end (validators, Links, ``Location``, the list
  envelope, problem details). It authorizes before it validates, as DRF does: the
  handlers read the JSON body themselves, check it (the raw body is the
  resource of conditions), then validate it with the pydantic schema, so a body
  that fails both is a 403 in both front ends. OpenAPI still documents the
  typed body. Building it records that ninja serves the resource and registers
  its schema (``schema=``, else the output schema's as ninja's generated one).
  Also ``partial_schema``, ``validate_body``, ``detail_iri``, ``request_json``,
  ``validation_error`` and ``field_error`` (a validator error carrying canonical
  codes and messages).

* ``scoped_rbac.ninja.api.router()``: scoped-rbac's own endpoints for ninja
  (``roles/``, ``role-assignments/``, ``user-rbac-policy/``), as
  ``scoped_rbac.urls`` serves them for DRF, with the shipped schemas, and
  ``scoped_rbac.ninja.schemas``: the pydantic ``RoleIn`` / ``RolePatch`` /
  ``RoleOut`` and ``RoleAssignmentIn`` / ``RoleAssignmentPatch`` /
  ``RoleAssignmentOut``, whose ``CharField`` and ``IRIReference`` field types
  accept exactly what the DRF serializers accept (``5`` is ``"5"``, whitespace is
  trimmed) and report the same errors at the same paths.

* ``install_error_handlers(api)`` also answers ninja's 405 (a method no
  operation of the path serves) with the DRF front end's 405 problem, byte for
  byte, answers an ``AccessDenied`` of the anonymous user with 401 as DRF does,
  maps a 415 to ``unsupported_media_type``, and sends JSON as
  ``application/json`` without a ``charset`` parameter, as DRF does. It must be
  called before ``api.urls`` is read (``ImproperlyConfigured`` otherwise).
  An API using ninja's own ``JSONRenderer`` (without ``json_dumps_params``) then
  writes JSON as DRF's ``JSONRenderer`` does by default
  (``scoped_rbac.ninja.DRFStyleJSONRenderer``: compact, UTF-8, ``NaN``
  rejected, U+2028 and U+2029 escaped).

* CSRF for the ninja front end: when ``resolve_user`` keeps the session's user
  (no ``NINJA_USER`` hook, no user in ``request.auth``), an unsafe request of an
  authenticated user must pass Django's CSRF check, as DRF's
  ``SessionAuthentication`` enforces it (403 ``"CSRF Failed: <reason>"``).
  ninja's views are CSRF-exempt, so a session cookie alone authorized writes.

* ``AccessControlledModelViewSet`` registers its serializer's JSON schema
  (``AutoSchema().map_serializer``) as DRF's generated schema of its resource
  type; an explicitly registered schema still wins. ``semantic.shipped_schema(iri)``
  reads a schema scoped-rbac ships. ``iris.register_role_detail_route`` names
  the routes ``role_from_iri`` accepts.

* ``scoped_rbac.ninja``: building blocks for django-ninja operations decorated
  with ``scrudful.ninja``, over the access core, in the DRF front end's order of
  checks (``pip install 'django-scoped-rbac[ninja]'``; DRF is not needed).
  ``rbac_load(model, iri, ...)`` is an item operation's ``load`` (request-level
  check, in the body's contexts for a PUT; lookup, scoped by context for GET and
  HEAD; object check: 403 or 404 as in DRF); ``authorized_list(request,
  queryset, iri)`` is a list handler's queryset; ``authorize_write(request, iri,
  contexts, resource=None)`` authorizes a body's contexts; ``save_checked(request,
  iri, *, instance, save, ...)`` saves in a transaction and re-checks the saved
  object (reserved context, primary key change, a move to a forbidden context),
  rolling back on failure; ``install_error_handlers(api)`` answers errors as the
  DRF front end's problem details (validation errors are 400 with ``errors`` keyed
  by dotted field path and the canonical codes, not ninja's 422), or, with
  ``UNIFORM_ERRORS`` off for ``"ninja"``, maps only the access errors to ninja's
  ``{"detail": ...}``; ``resolve_user(request)`` picks the user to authorize. Also
  ``request_content`` and ``default_contexts_from``.

* The ``SCOPED_RBAC["NINJA_USER"]`` setting: a callable ``(request) -> User`` (or
  its dotted path) giving the user the ninja building blocks authorize, e.g. from
  ``request.auth``. Without it, ``request.auth`` is used when a ninja auth class
  authenticated a user, else Django's ``request.user``. A hook returning the
  session's user (e.g. ``lambda request: request.user``) bypasses the CSRF check
  made for the session's user.

* ``problems.error_problem(status, *, code=None, detail=None)``, the wording of
  framework errors shared by both front ends (the reason phrase for 401, 405 and
  ``parse_error``; the exception's message for 403 and 404), and
  ``problems.PROBLEM_LINKS``. ``rest.PROBLEM_LINKS`` is now the same value.

* ``scoped_rbac.access``: the order of authorization checks, shared by the front
  ends. ``authorize_request(request, permission, contexts, resource=None, *,
  list_request)`` is the request-level check (an undetermined decision passes only
  for a list, which is filtered per object); ``authorized_list`` gates a list and
  filters it per object; ``authorized_object`` gates, loads and then checks one
  object (403 before any lookup for a user without the method anywhere; then 404
  for a missing or unreadable object, 403 for a readable one);
  ``scope_queryset`` picks context-only (one object) or per-object (list)
  filtering; ``recheck_saved`` is the post-save check of one permission;
  ``may_read`` tells a 403 from a 404. ``IsAuthorized``, ``RbacFilter`` and
  ``AccessControlledAPIView`` call them, with no change in behaviour.

* ``scoped_rbac.semantic``: the registry of the JSON Schemas and JSON-LD contexts
  that responses link to (``register_schema``, ``register_context``, ``schema_for``,
  ``context_for``, ``schema_link``, ``context_link``, ``link_options``), shared by
  the DRF and ninja front ends, with shipped documents for ``rbac.Role``,
  ``rbac.RoleAssignment``, ``rbac.Policy`` and the list variants. ``url`` is
  ``readOnly`` in the Role and RoleAssignment schemas, which serve reads and writes
  alike. ``scoped_rbac.semantic_urls`` serves them (``include`` it once), and the
  system check ``scoped_rbac.E001`` flags a resource served by both front ends
  without an explicitly registered schema. The vocabulary base of the
  contexts is the one constant ``semantic.VOCABULARY``.

* ``scoped_rbac.problems``: RFC 9457 problem details shared by the DRF and ninja
  front ends (``problem``, ``from_access_error``, ``validation_problem``,
  ``conditional_problem``, canonical validation codes and messages), and the
  ``SCOPED_RBAC["UNIFORM_ERRORS"]`` setting (``True`` by default, ``False`` or
  ``{"drf": bool, "ninja": bool}``) to opt out of them. A front end that opts out
  answers its framework's native error bodies and media types: DRF's
  ``{"detail": ...}`` / field-error dict, ninja's ``{"detail": ...}`` (validation
  is ninja's 422), and scrudful's own ``{"detail": ...}`` for 400, 412 and 428 (no
  problem error entity and no ``error_body_func``, so no problem Links either).
  Statuses stay as decided (403/404, 401 for the anonymous), and Links,
  validators and OPTIONS are kept (OPTIONS stops describing the errors as problem
  details). DRF reads the setting per request; ninja when ``install_error_handlers``
  runs and ``crud_router`` is built. Success JSON stays DRF-style on ninja.

* ``scoped_rbac.access``: the framework-neutral authorization core (it imports no
  web framework), shared by the DRF classes and other front ends. Public names:
  ``policy_for``; the errors ``AccessError`` and its subclasses ``AccessDenied``,
  ``ObjectNotFound``, ``ReservedContext`` and ``PrimaryKeyChanged`` (each with a
  ``code`` and ``message``); ``SaveCheck`` (save in a transaction on the write
  database, re-check the persisted copy, roll back by raising);
  ``filter_authorized`` (per-object list filtering) and ``scope_by_context``
  (context-only filtering for one object); ``may_act_in``, ``may_act_on``,
  ``may_request``, ``check_object_access``; ``object_contexts``,
  ``is_reserved_context`` and ``action_iri_for``. ``permissions.policy_for`` is
  ``access.policy_for``.

* ``scoped_rbac.urls.OpenRouter`` and ``OpenAPIRootView``: a ``DefaultRouter``
  whose API root is open (``AllowAny``), for projects whose default permission class
  is ``IsAuthorized`` (#13).

* ``AccessControlledAPIView.defers_to_object_checks(request)``: a hook (default
  ``False``; ``True`` for ``list`` with ``RbacFilter`` on
  ``AccessControlledModelViewSet``) by which a view lets ``IsAuthorized`` pass an
  undetermined GET or HEAD to its per-object checks (#5).

* ``RootPolicy.list_scope(permission, *, exclude=())`` and ``ListScope``: from the
  shape of the policy (no condition is evaluated), whether ``permission`` is
  granted outright in any context (``unrestricted``), the named contexts that grant
  it ``outright`` and those that may grant it by a condition (``conditional``), and
  whether a condition that applies in every context may grant it
  (``conditional_anywhere``). Contexts in ``exclude`` (e.g. ``SOME_CONTEXT``; a
  single string is one context) are left out.

* ``access.check_object_access(request, permission, obj, contexts)``: returns if
  ``permission`` is allowed on ``obj``, else raises ``AccessDenied`` if the user may
  read (``http.GET``) it and ``ObjectNotFound`` if not, for front ends without a
  permission-class pipeline. ``AccessControlledAPIView.is_readable(request, obj)``
  is its DRF counterpart, through the view's ``IsAuthorized`` permissions.

**Changed:**

* **Behaviour change (DRF):** ``scoped_rbac.urls`` registers no format-suffix
  routes (``roles/1.json``, ``roles.json``) and no API root
  (``scoped-rbac/``): both are a 404, as on ninja (on master they were served).
  ``OpenRouter`` keeps ``DefaultRouter``'s routes for projects' own routers.

* **Behaviour change (both front ends):** a create answers with the object read
  back after the save through the view's queryset (annotations included), as an
  update does: ``SaveCheck.create`` returns the copies it checked (the instance,
  or a list), DRF's ``perform_create`` sets ``serializer.instance`` to it, and
  ninja's ``crud_router`` create renders it (it rendered the saved instance,
  without its annotations: a 500 after the commit). A write that moves the
  object out of the queryset is read back through the base manager, without
  the queryset's annotations (see the front ends' documentation).

* **Behaviour change (ninja):** a method a path does not serve is answered
  after the path's first operation's authentication (and the CSRF check) and
  throttles, as DRF's ``initial()`` runs them: bad credentials are a 401 and a
  throttled request a 429, not a 405. scrudful's automatic OPTIONS still
  ignores ninja's ``auth`` (documented).

* **Behaviour change (both front ends):** a body over Django's
  ``DATA_UPLOAD_MAX_MEMORY_SIZE`` is a 413 ``request_too_large`` problem
  (``problems.request_too_large_problem``; DRF's ``rest.RequestTooLarge``), the
  same from both, not Django's HTML 400. Its title is RFC 9110's "Content Too
  Large" on every Python (problem titles of 413, 414, 416 and 422 no longer
  follow the interpreter's ``HTTPStatus`` phrase, which changed in 3.13).

* DRF: ``IsAuthorized.contexts_from`` reads ``contexts_from`` on the view's
  ``get_serializer_class()`` (when it has one), not only ``serializer_class``.

* **Behaviour change (both front ends):** a model without an ``rbac_context``
  column (contexts only from ``rbac_contexts``), a model with the column that
  defines its own ``rbac_contexts`` (a class attribute such as a property, or
  a queryset annotation: ``access.listed_per_object``), and any model with a
  custom ``contexts_for``, is scoped per object, so that a list shows exactly
  what a detail request shows: a list keeps the objects allowed in any one of
  their usable contexts (``contexts_for``; none, none listed), a detail lookup
  is not narrowed by context and is decided by the object check. Every object
  the list examines counts against ``CONDITIONAL_LIST_MAX_ROWS`` (400
  ``conditional_list_too_large`` past it, whose message now reads "This list
  needs checking object by object on more objects than the configured limit;
  ..."), a grant in ``"*"`` included; only a superuser's list is not scanned. A
  large table of such a model needs the column and the default contexts. A
  ``contexts_for`` is custom when declared: DRF, an ``IsAuthorized`` subclass
  overriding it (``permissions.custom_contexts_for``; even an override
  returning ``super()``'s opts in); ninja, ``contexts_for=`` given to
  ``crud_router``, ``rbac_load``, ``list_check`` or ``authorized_list`` (their
  default is now ``None``; passing ``access.object_contexts`` is the default
  too, ``access.non_default_contexts_for``). DRF: when several
  ``IsAuthorized`` must all pass (``permission_classes`` entries, operands of
  ``&``) and one overrides ``contexts_for``, an object is listed only if every
  one allows it, each in its own contexts, as its detail requires, and an
  object they do not all allow to be read is a 404 on its detail too. The list
  and the detail's visibility read one requirement of the permissions
  (``AccessControlledAPIView.rbac_requirement``): every entry and ``&`` operand
  required, a ``|`` met by either operand (``access.AnyOf``; a non-RBAC operand
  offers no alternative), ``~`` requiring nothing; with an ``IsAuthorized`` in
  it overriding ``contexts_for``, the detail lookup is not narrowed by the
  column. With a custom
  ``contexts_for`` a column model's list was filtered by the column while its
  detail was decided by ``contexts_for``: a listed object could be a 404. Every
  GET on a model without the column was a 500 (``FieldError``), also on master
  through ``RbacFilter``. ``contexts_for`` is called once per object: prefetch
  the relations it reads in the view's queryset (see *Models listed per
  object* in the policies documentation).

* **Behaviour change (both front ends):** an object's reserved contexts
  (``__``-prefixed, ``__SOME_CONTEXT__`` included, under which every grant is
  also held, or ``"*"``, normalised or not) grant nothing, in object checks and
  per-object lists alike (``access.usable_contexts``, read by
  ``access.may_act_on``, DRF's ``IsAuthorized.has_object_permission`` and the
  per-object list filter): ``rbac_contexts`` of ``["__SOME_CONTEXT__"]`` made
  an object readable by anyone with a grant anywhere. An object whose only
  contexts are reserved has none: only a superuser may read or act on it (404
  to everyone else), and only a superuser's list includes it.

* **Behaviour change (both front ends):** a create's save must return what it
  created (``access.SaveCheck.create``: DRF's ``perform_create``, ninja's
  ``save_checked``): the saved instance, or a non-empty list, tuple or
  ``QuerySet`` of saved instances (a ``many=True`` create). Anything else
  (``None``, e.g. ``save_checked(..., instance=None, save=obj.save)``; an
  empty result; a str, bytes, mapping, iterator or generator; a serializer
  whose ``create()`` returns an unsaved instance) is rolled back with a
  ``TypeError``: what was saved could not be checked, and was kept unchecked
  (no reserved-context or post-save check). An update's save may still return
  ``None`` for the instance itself.

* **Behaviour change (DRF):** the object checks (``IsAuthorized``'s
  ``has_object_permission`` and ``has_context_permission``, and
  ``AccessControlledAPIView.is_readable``, which tells a 403 from a 404) name
  the resource type as the request check, ``RbacFilter`` and ninja's router do:
  ``view.resource_type_iri_for(request)`` (``permissions.view_permission``). On
  master they used the object's ``resource_type.iri``: a view whose
  ``resource_type_iri`` differs from its model's is now granted by its own IRI
  only, and a model without ``resource_type`` is served instead of a 500.

* **Behaviour change (DRF):** after an update, the response is the object read
  back through ``get_queryset()`` after the save (its annotations reflecting the
  update), as ninja's ``save_checked`` answers; it was the saved instance
  refreshed on its concrete fields only, whose annotations were those from
  before the update. ``serializer.instance`` is that copy after
  ``perform_update``.

* DRF: ``AccessControlledModelViewSet.get_success_headers(data=None, ...)``
  keeps DRF's signature (``CreateModelMixin.create`` passes the response data;
  this class's overrode it as ``(instance, request=None)``, so a subclass
  passing ``serializer.data`` lost its ``Location``). The ``Location`` is that of
  the object ``perform_create`` saved, whatever the argument (DRF's own answer
  without one, e.g. ``many=True``); only a missing detail route
  (``NoReverseMatch``) gives none, and any other error is raised instead of
  swallowed. The class no longer overrides ``create``.

* ``access.authorize_request(..., written=True)``: the contexts it is given are
  refused when reserved (400) whatever the resource is (a mapping, a list, a
  payload, ``None``); pass ``written=False`` only for the library's own
  ``SOME_CONTEXT`` (any context, where nothing is written).
  ``access.request_contexts`` returns ``(contexts, resource, written)``.

* **Behaviour change (both front ends):** a create is also checked in the
  created object's ``rbac_context`` column, as an update moving it is, besides
  any one of its contexts (``contexts_for``): ``rbac_contexts`` ``["A"]`` with
  ``rbac_context`` ``"C"`` and no grant in ``C`` is a 403 (it was created and
  listed in ``C``). An update tells a move of the column from the stored row.

* **Behaviour change (both front ends):** a PUT whose body writes no context
  keeps the object's (DRF's ``ModelSerializer`` update, ninja's
  ``exclude_unset``) and is checked as a PATCH: in ``SOME_CONTEXT`` at the
  request level, then on the object's current contexts
  (``access.request_contexts``). A user who may PUT only in ``A`` can PUT a role
  in ``A`` without naming its ``rbac_context`` (it was a 403, checked in
  ``""``). A POST keeps the ``""`` default. DRF: this is
  ``AccessControlledModelViewSet``'s answer (``rbac_put_keeps_context = True``,
  as its ``perform_update`` re-checks the saved object); ``IsAuthorized`` on
  any other view (e.g. an ``AccessControlledAPIView`` with its own ``put``)
  still checks a PUT that omits ``rbac_context`` in ``""``, unless the view
  declares ``rbac_put_keeps_context = True``. ninja: this is
  ``crud_router``'s answer (``post_save_checked=True``); ``rbac_load`` and
  ``item_check`` by default still check a PUT that omits ``rbac_context`` in
  ``""``, since a handler without ``save_checked`` may write a schema default
  there.

* **Behaviour change (both front ends):** objects stored in a reserved context
  are hidden, whatever the policy, a grant or condition in ``"*"`` and a
  superuser's included: every detail request, for every method, answers 404
  for one whose ``rbac_context`` is reserved, normalised or not (PUT, PATCH
  and DELETE reached a row stored in ``__SOME_CONTEXT__``, where every grant is
  also held: DRF's DELETE was a 204); lists exclude the plain forms in their own
  query (``access.exclude_reserved``: an ``rbac_context`` starting with ``__``
  or equal to ``"*"``). A context reserved only once normalised can be stored
  only by writes that bypass both front ends (GitLab #47) and may then be
  listed.

* DRF: a detail lookup is narrowed by context only (no per-row condition, no
  ``conditional_list_too_large`` on a single-object GET) whenever
  ``IsAuthorized``'s object check must pass, through ``&`` and both sides of
  ``|`` too; ``IsAuthorized | X`` (``X`` may allow the object alone) and
  ``~IsAuthorized`` keep the per-object filter, so that a hidden object stays a
  404: a detail GET on such a view evaluates a condition per candidate and can
  answer ``conditional_list_too_large``.

* **Behaviour change (both front ends):** a PUT's or POST's body naming a
  reserved context (``__``-prefixed, ``__SOME_CONTEXT__`` included, under which
  every grant is also held, or ``"*"``) is refused at the request-level check,
  before the permission check: a 400 ``reserved_rbac_context`` whatever the
  user's grants (``access.authorize_request``). After a save, the reserved check
  (400) comes before the permission check (403) for an update as for a create,
  so a PATCH into ``__x`` or ``"*"`` is a 400 whatever the grants.

* ninja: ``rbac_load`` checks a PATCH that writes contexts (by default its
  ``rbac_context``, only if it has one) in them, after the object check, as
  DRF's post-save check does; reserved ones are a 400. Pass
  ``post_save_checked=True`` to ``rbac_load`` from an operation that saves with
  ``save_checked`` to answer in DRF's exact order (``crud_router`` does): a PUT
  without ``rbac_context`` then keeps the object's and a PATCH's destination is
  checked after the body's validation. ``item_check(iri, load=load)`` reads the
  load's ``contexts_from`` and ``post_save_checked`` (one source for both).

* **The contexts_from contract (both front ends):** every ``contexts_from``
  (``IsAuthorized``'s and a serializer's, ninja's ``contexts_from=``) returns
  the contexts the body writes, or ``None`` when it writes none; the default
  (``access.body_contexts``) returns ``None`` for a body without
  ``rbac_context``. One rule (``access.request_contexts``) then decides: a
  POST writing none is checked in ``""``, a PUT in ``""`` (``rbac_load`` alone)
  or as keeping the object's context (DRF, ``crud_router``), a PATCH writing
  none has no destination check, a PATCH writing contexts is checked in them.
  A list, as adopters' serializer ``contexts_from`` returned before, is the
  contexts written; a bare ``str`` is one context (not its characters), on
  every path (``access.as_contexts``). A ``contexts_from`` gets ``{}`` for a
  JSON string, number
  or null body and a list body as it is (a bulk create), on both front ends
  (ninja passed ``{}`` for a list); ``access.contexts_of_each(item_contexts)``
  builds one that takes a list (the union of its objects' contexts, a
  non-object item writing none). A ``contexts_from`` that raises on a body shape
  it does not expect (``AttributeError``, ``TypeError``, ``KeyError``,
  ``ValueError``) refuses the request (403, logged) on both front ends instead
  of a 500 (``access.call_contexts_from``).

* The default contexts of a PUT's or POST's request-level check
  (``IsAuthorized.contexts_from`` without a serializer ``contexts_from``, and
  the ninja ``default_contexts_from``) are one shared implementation,
  ``scoped_rbac.access.body_contexts(content)``: the column the body writes,
  its ``rbac_context`` (``""`` when absent), as before. New: a repeated (list)
  ``rbac_context``, e.g. a form field given more than once, needs each of its
  values (the object's one ``rbac_context`` may be any of them). A body's
  ``rbac_contexts`` is not among them: a model with a writable multi-context
  field names its contexts in a ``contexts_from`` of its own, where any one
  allowed suffices (see *Writes: contexts and conditions* in the policies
  documentation).

* **Behaviour change (both front ends):** a create is checked after the save
  as an update is, in the same transaction (403 and rolled back on denial):
  the method must be allowed in any one of the contexts the created object
  ends up in (``contexts_for(obj)``, as ``check_post_save_permissions`` and
  ninja's ``save_checked`` read them), whatever the body named, with the saved
  object as the resource of conditions. This is the owner's rule that an
  unsafe write needs the permission in its destination. It covers a context
  ``save()`` derives, contexts from relations (``rbac_contexts``, e.g. tags),
  and a body whose ``rbac_contexts`` the serializer ignores (the object lands
  in ``""``). **Adopters whose ``contexts_for`` derives a created object's
  contexts** (e.g. from a parent, through an annotation of the view's
  queryset) now need the create permission there too: a create a grant in the
  body's context alone used to allow is now a 403. A model without contexts
  (no ``rbac_context`` or ``rbac_contexts``, e.g. ``User``) is not checked; one
  whose contexts are empty (e.g. a tagged object created without tags) is
  denied to everyone but a superuser.

* Conditional grants must hold for the saved object too (the post-save checks
  evaluate them on it). ``RoleAssignment.cel_resource(request)`` gives
  conditions its ``user`` and ``role`` IRIs as the API's bodies carry them, next
  to ``to_cel()``'s ``rbac_context``, ``user_id`` and ``role_id``, so delegation
  grants ("may assign role X", e.g. ``role.endsWith('/roles/7/')``) hold before
  and after the save on both front ends; ``access.cel_resource`` is what object
  checks and list filtering hand a condition.

* **Behaviour change (DRF):** ``AccessControlledModelViewSet`` parses bodies with
  ``scoped_rbac.rest.RbacJSONParser`` instead of DRF's ``JSONParser``. It refuses
  (400 ``parse_error``) a body that its declared ``charset`` and ``json.loads``
  of its bytes both read, as different values, e.g. UTF-8 sent as
  ``charset=latin-1`` or ``cp1252``, which ``JSONParser`` read as mojibake; the
  ninja front end refuses it too (the rule is ``scoped_rbac.bodies``, shared by
  both). Every other body is parsed or refused as before. Give views of your
  own that read a body ``parser_classes = [RbacJSONParser]`` to match.

* A Role ``definition`` must be a policy whose conditions can be evaluated: a
  JSON object that ``policy_from_json`` cannot read (``{"http.GET": 5}``), or with
  a condition that is invalid (issue #17), a CEL expression that does not compile
  in the settings' environment, or an operator that is not registered, is a 400
  validation problem, ``definition``: ``invalid``, "Not a valid policy
  definition.", from both front ends (POST, PUT and PATCH), checked by
  ``scoped_rbac.models.checked_policy``. Such a role used to be saved, and then
  failed requests of the users it was assigned to with a 500 (every request, or
  those reaching the condition). A role already stored with such a definition
  now grants nothing (fail closed) and is logged as an error (logger
  ``scoped_rbac.access``, with the role's primary key), instead of failing its
  holders' requests. Evaluating an invalid condition of a policy built otherwise
  (``policy.py``) still raises, as before.

* ``policy_from_json`` raises ``scoped_rbac.policy.PolicyJSONError`` (a
  ``ValueError``) where it raised a bare ``Exception`` ("Invalid policy
  content"), ``TypeError`` for an action list item that is not an object (was
  ``AttributeError``), and for a resource list item that is neither a name nor an
  operator configuration a ``PolicyJSONError`` that is also a
  ``NotImplementedError``, as before. Code catching ``Exception`` is unaffected.

* ``Role.as_policy`` goes through the same check as the front ends' writes and
  ``policy_for`` (cached) and raises a ``ValueError`` naming the role for exactly
  the definitions ``policy_for`` leaves out (it raised the parser's error, and
  accepted invalid conditions). Checked role policies are kept across requests,
  keyed by the definition's content, at most 1024, until the settings change.

* A ``SCOPED_RBAC["OPERATORS"]`` or ``["CEL_FUNCTIONS"]`` dotted path that cannot
  be imported is ``ImproperlyConfigured`` (was ``ImportError``), and the role
  check lets configuration errors through rather than answering 400 or skipping
  the role.

* The shipped schemas and contexts are read and parsed once, DRF's generated
  schema is built once per serializer class and ninja's once per
  ``crud_router``; ``semantic.schema_for`` and ``context_for`` return copies, so a
  caller cannot change the next response.

* **Breaking:** ``AccessControlledModelViewSet`` and ``UserRbacPolicyView`` answer
  JSON whatever the request asks for, as the ninja front end: their
  ``renderer_classes`` is ``[JSONRenderer]`` and their ``content_negotiation_class``
  the new ``scoped_rbac.rest.JSONOnlyNegotiation``, which ignores ``Accept`` and
  ``?format=``, never answers 406 and picks the view's first JSON renderer (a
  format-suffix URL still selects as DRF does). DRF's browsable API is off on
  these views by default (``Accept: text/html`` and ``?format=api`` get JSON); set
  both attributes on a subclass to bring it back. The URLs in responses
  (``url``, ``role``, ``Location``, ``href``) no longer carry the ``?format=``
  DRF copied from the request (``serializers.resource_reverse``).

* ``django-ninja`` is pinned to 1.7.x in the ``ninja`` extra (and so in the dev
  group): ``install_error_handlers`` relies on ninja internals, so each minor
  release is vetted before the pin moves.

* The package description mentions the django-ninja front end and Semantic HTTP.

* **Breaking:** ``AccessControlledModelViewSet`` accepts JSON request bodies
  only (``parser_classes = [JSONParser]``): a form, multipart or other body is a
  415 ``unsupported_media_type``, as on the ninja front end (set
  ``parser_classes`` to accept more). An empty body of any type is no body.

* **Breaking:** an object the anonymous user may not read is a 404 for every
  method, as for any user: ``check_object_permissions`` turns a
  ``NotAuthenticated`` into a 404 like a ``PermissionDenied`` (it was a 401,
  which told a hidden object from a missing one). A readable object's denial
  stays 401.

* **Breaking:** DRF is now an optional extra: install
  ``django-scoped-rbac[drf]``. A ``ninja`` extra is added; ``scrudful`` is pinned
  to 0.8 (``>=0.8,<0.9``). The ``ninja`` extra pins ``django-ninja>=1.7,<1.8``:
  ``install_error_handlers`` relies on ninja internals, and scrudful's
  ``scrudful_list(before=..., after_throttles=...)`` hooks, which
  ``crud_router`` uses, are verified on ninja
  1.7.0 and 1.7.1 only (scrudful raises ``ConfigError`` at startup on a ninja
  whose per-operation checks differ).

* **Breaking:** under scrudful 0.6 (and 0.7), conditional writes require preconditions: a
  ``PATCH`` (like ``PUT``) on a Role endpoint now returns 428 unless it sends
  ``If-Match`` or ``If-Unmodified-Since``. ETag values changed: they no longer
  have the scrudful version appended, so previously issued ETags now fail with 412
  and clients must refetch.

* **Breaking:** canonical Role and RoleAssignment representations, with absolute
  IRIs for references. A Role is ``{"url", "rbac_context", "definition"}`` and a
  RoleAssignment ``{"url", "rbac_context", "user", "role"}``, in that key order;
  writes take the same keys minus ``url`` (PATCH any subset). ``role`` is the
  role's absolute detail URL on the serving front end (input must match the
  request's scheme and host and resolve to a role detail route, else 400
  ``{"role": ["Not a role of this API."]}``). ``user`` is no longer a link to a
  ``user-detail`` route: it is the IRI given by the new
  ``SCOPED_RBAC["USER_IRI"]`` setting (``(request, user) -> str``, a callable or
  dotted path; default ``urn:scoped-rbac:user:<pk>``) and read back through
  ``SCOPED_RBAC["USER_FROM_IRI"]`` (``(request, iri) -> User | None``; default
  parses that URN), else 400 ``{"user": ["Not a user of this API."]}``. The
  serializers are ``ModelSerializer``\ s without the ``etag``/``modified_at``
  hidden fields: ``Role.save`` and ``RoleAssignment.save`` now set a fresh
  ``etag`` (``uuid4().hex``) and ``modified_at`` on every save, overriding values
  passed in. Both models are ordered by ``pk`` (migration ``0007``). New module
  ``scoped_rbac.iris`` (``user_iri``, ``user_from_iri``, ``role_from_iri``,
  ``absolute``, ``ROLE_DETAIL_URL_NAMES``), importable without DRF or ninja.

* ``get_contexts_for`` returns only the contexts in which the permission may be
  granted (#5), sorted: those granting it outright or by a condition, no longer
  every context with any grant. A policy granting nothing, or with only top-level
  conditions, now lists no contexts (``[]``) instead of being unrestricted
  (``None``), so list filtering fails closed.

* Breaking: list filtering keeps only the contexts where the specific list
  permission may be granted; conditional grants are evaluated per object (lists may
  shrink, or grow where a conditional ``*`` grant used to list nothing); HEAD lists
  are filtered like GET (#5). ``filter_authorized``/``RbacFilter`` list the objects in
  the contexts granting the permission outright plus each object (one query for the
  candidates, one evaluation each) for which a condition grants it, with the object
  as the resource, in one queryset, so pagination and ``count`` are correct.
  Unless the list is unrestricted, objects stored in ``__SOME_CONTEXT__`` are not
  listed. Only ``get_object`` lookups (``AccessControlledAPIView.get_object``) on a
  view with a top-level ``IsAuthorized`` permission use the context-only scope (``access.scope_by_context``); the object's condition is
  decided once, by the object check, not per row. Every other GET or HEAD queryset
  is filtered per object, including a list whose URL has a keyword named like the
  lookup and a detail action that lists objects with ``filter_queryset``.
  Migration: a model listed under a field-conditional grant must define
  ``to_cel()`` (returning the fields the conditions read), as object checks already
  require; without it the list raises ``TypeError``.

* Breaking: ``IsAuthorized.has_permission`` (which has no resource) passes an
  ``UNDETERMINED`` decision, not only ``ALLOWED``, for a GET or HEAD to ``list`` on
  an ``AccessControlledModelViewSet`` whose ``filter_backends`` include
  ``RbacFilter``, which filters per object and fails closed. A user whose only list
  grant is conditional on the objects' fields now gets 200 with the matching objects
  instead of 403. ``DENIED`` is still 403. ``retrieve``, other actions, other views
  and other methods are unchanged (403 for a conditional-only grant), unless a view
  opts in with the new hook ``AccessControlledAPIView.defers_to_object_checks(request)``
  (default ``False``; return ``True`` only if every object the request can expose is
  checked per object afterwards and nothing, such as a validator or a conditional
  response, answers before those checks). New keyword
  ``access.may_request(..., allow_undetermined=False)``.

* Breaking: ``IsAuthorized`` now denies (403) and logs an ERROR for a view that lacks
  ``resource_type_iri_for`` (#13). Under ``DEFAULT_PERMISSION_CLASSES =
  [IsAuthorized]``, DRF's API root, schema views and other non-RBAC views must set
  ``permission_classes = [AllowAny]`` (or another class) explicitly. Migration: for
  an open API root, register viewsets on ``scoped_rbac.urls.OpenRouter`` instead
  of DRF's ``DefaultRouter``.

* Breaking: a request on an object the user cannot read is 404 for every method (it
  was 403 for writes, revealing that the object exists); an object the user can read
  but not act on is 403. ``AccessControlledAPIView.check_object_permissions`` turns
  an object ``PermissionDenied`` into ``Http404`` unless ``is_readable``; with no
  ``IsAuthorized`` permission on the view it stays 403, as do ``NotAuthenticated``
  and the post-save re-check (moving an object into a context the user may not
  write).

* **Breaking:** the DRF front end serves Semantic HTTP 0.1 through scrudful 0.8.
  Every ``AccessControlledModelViewSet`` subclass is decorated with
  ``scrudful_viewset`` when it is created, with a ``Meta`` that a ``Meta`` on the
  subclass can override (``AccessControlledModelViewSet.scrudful_meta``):

  - **Links:** 2xx responses carry the schema Link (``rel="describedby"``,
    ``type="application/schema+json"``) and the JSON-LD context Link of the view's
    resource type IRI (lists: ``"<iri>.list"``), pointing at
    ``scoped_rbac.semantic_urls``, which must now be included in the URLconf.
    ``UserRbacPolicyView`` links the ``rbac.Policy`` documents. A resource type IRI
    containing ``/`` gets no default Links.
  - **Conditional requests:** validators come from the object ``get_object()``
    returns, after every authorization check, and default to the model's ``etag`` /
    ``modified_at`` where it has them. PUT, PATCH and DELETE on such a model
    (Role and RoleAssignment included) now return 428 without ``If-Match`` or
    ``If-Unmodified-Since``; a 201 carries ``Location``, ``ETag`` and
    ``Last-Modified`` (not for a ``many=True`` create). Migration: the validator
    callbacks of a declared ``Meta`` now take the object (``etag_func(obj)``);
    set ``object_validators = False`` on it to keep the
    ``(view, request, **kwargs)`` form, which runs before authorization.
  - **List envelope:** lists use scrudful's envelope (``count``, ``page_count``,
    ``first``, ``previous``, ``next``, ``last``, ``content``: entries with
    ``href``, ``etag``, ``last_modified``, ``link`` and ``content``) through
    ``rest.RbacPagination``, with ``page`` (from 1) and ``page_size`` (100, at most
    1000), in place of ``results``. A bad ``page``/``page_size`` is a 400 with the
    canonical codes ``invalid``, ``min_value`` or ``max_value``.
    ``DefaultPageNumberPagination`` is no longer the default.
  - **Errors** are RFC 9457 problem details (``application/problem+json``, with
    the problem-details schema and context Links) when ``REST_FRAMEWORK
    ["EXCEPTION_HANDLER"]`` is the new ``"scoped_rbac.rest.exception_handler"``:
    ``type``, ``title``, ``status``, ``detail`` and a ``code``
    (``permission_denied``, ``not_found``, ``reserved_rbac_context``,
    ``primary_key_changed``, ``not_authenticated``, ``method_not_allowed``,
    ``parse_error``, ``precondition_required``, ...). Validation errors are 400
    with ``errors: {"<dotted.path>": [{"code", "message"}]}`` (non-field errors
    under ``""``), in scoped-rbac's own wording per canonical code; scoped-rbac's
    own messages (e.g. "Not a role of this API.") are kept, with code ``invalid``.
    Unauthenticated requests are 401 (DRF answered 403 with session
    authentication). scrudful's 400/412/428 are problem details too.
  - **OPTIONS** answers with the HTTP Schema Resource and needs no RBAC grant and
    no authenticated user (it was RBAC-checked and could be 403). A method the
    view does not serve is now 405 for every user (it could be 403).
  - ``Allow`` is sent only on OPTIONS and 405 responses.

  ``perform_create`` / ``perform_update`` raise the DRF equivalent (same ``code``)
  of an ``access.AccessError`` from the save hooks. The stub ``list``, ``retrieve``,
  ``update`` and ``delete`` overrides of ``AccessControlledModelViewSet`` are
  removed (``delete`` made DRF list DELETE as allowed on list routes).

**Fixed:**

* ``authorize_write`` for a PATCH writing no context was a 400 (it took the
  library's ``__SOME_CONTEXT__`` for a reserved context the body names), and a
  reserved context passed with a list or payload resource (a bulk create) was
  not refused: the refusal now follows where the contexts come from, not the
  resource's type.

* DRF answered 403 (401 anonymous) for an object stored in a context reserved
  only once normalised, where ninja answered 404: the reserved check now comes
  before the object permissions, a 404 on both.

* **Security (ninja):** an auth callable returning the session's user
  (``lambda request: request.user if request.user.is_authenticated else
  None``) put it in ``request.auth``, so ``resolve_user`` skipped the session
  CSRF check: a cookie alone authorized a write. Whenever the user is the
  session's authenticated user (the same model and primary key, however
  obtained: the session, ``django_auth``, ``request.user`` or
  ``request.auser()`` in an auth, the user read again by an auth or a
  ``NINJA_USER`` hook), an unsafe request must pass the CSRF check; a hook
  returning ``request.user`` no longer bypasses it. It is decided by the auth
  object that authenticated the request (recorded per operation), as DRF
  decides by its authenticator: only a user an ``HttpBearer``,
  ``HttpBasicAuth`` or ``APIKeyHeader`` authenticated is not checked (never
  an ``APIKeyQuery``'s, even with a valid key: a cross-site form can add any
  query parameter), even with the same user's session cookie, as DRF's
  ``TokenAuthentication`` / ``BasicAuthentication`` before
  ``SessionAuthentication``, provided its own credential is on the request (an
  ``Authorization`` header of its scheme, its key header).
  An ``Authorization`` header or a key that did not authenticate the request
  (an ambient Basic gate, a key added to a URL), or such an auth that
  authenticated without its credential (falling back to the session), exempts
  nothing; an unknown authenticator is checked. The copy of ninja's
  authentication loop that records the authenticator is installed only for
  ninja 1.7.0's / 1.7.1's code (by the digest of its source); with any other,
  a warning is logged once and every session user is CSRF-checked.

* ninja: an auth whose ``request.auth`` is not a user (an API key, say), with
  no ``NINJA_USER`` hook, authorized as the session's user whose cookie the
  request also carried; it is the anonymous user, as documented. The
  documentation now says that ``NinjaAPI(auth=...)`` requires authentication
  (anonymous grants never apply, a hidden object is a 401), unlike DRF's
  authentication classes, and how to configure it as DRF's (an auth list
  ending with an accept-all callable).

* Documented: deleting a Role deletes its assignments in every context, which
  the delete does not check (a GitLab issue tracks it); ninja's ``TestClient``
  sets no ``CONTENT_LENGTH`` / ``CONTENT_TYPE`` / ``REQUEST_METHOD``, so test
  through Django's test ``Client`` or pass them.

* ninja kept an inactive user, granting their roles: the session's (e.g. with
  ``AllowAllUsersModelBackend``, also without a CSRF check), ``request.auth``'s
  (``django_auth``, an auth class returning one) and the ``NINJA_USER``
  hook's. Every inactive user ``resolve_user`` yields is the anonymous user
  now, as with DRF's authentication.

* The memo of passed request-level checks added on this branch is removed:
  every check is evaluated (about 7 µs with a CEL condition; a write makes two
  or three). It answered for the previous user after ``request.user`` changed,
  and, keyed by the body's identity, for a body changed in place between two
  checks, whose conditions were then not evaluated again. A ``contexts_from`` that raises on a body shape is logged at ERROR
  with its traceback, naming the view or operation (still refused, 403).

* A checked save reads its row once after the save (twice before: a refresh
  and a fresh copy), besides the stored column read before an update.

* An operator condition on a RoleAssignment got a dict instead of the instance
  on this branch (an operator reading ``resource.user_id`` was a 500): operator
  functions get the object, as before; CEL reads its fields
  (``policy.RequestResource``).

* DRF: ``IsAuthorized.has_permission`` raises an ``AccessError`` other than a
  denial as its DRF exception (``permissions.drf_error``): a body naming a
  reserved context is a 400 also without scoped-rbac's exception handler (it
  was a 500). An object without contexts is denied to a ``None`` user
  (``UNAUTHENTICATED_USER = None``) instead of a 500.

* ninja: ``save_checked(save=obj.save)`` (a save returning ``None``) failed with
  an ``AttributeError``; a handler that changed ``obj.rbac_context`` before
  ``save_checked`` had the move unchecked; a PATCH through ``rbac_load`` with a
  ``contexts_from`` naming ``""`` for a body without context fields was checked
  in ``""`` though it moves nothing.

* **Security:** a create's post-save check could use a policy first built after
  the save, which included the grants the create itself made: with DRF's
  ``AllowAll | IsAuthorized`` (whose OR short-circuits before the save), or a
  ninja ``save_checked`` without an earlier check, a user without grants could
  create a RoleAssignment of a role granting ``http.POST`` on RoleAssignments
  for themself (201). ``access.SaveCheck`` now builds the request's policy before
  any save, for creates as for updates.

* **Security:** a body naming ``__SOME_CONTEXT__`` passed the request-level check
  for anyone with the method anywhere (every grant is also held there), so an
  ``rbac_load``-only ninja PUT saved an object in it; and a PATCH through
  ``rbac_load`` alone did not check its destination. Both are refused now (see
  **Changed**).

* A body nested deeper than ``bodies._same`` could recurse (3000 levels, which
  ``json.loads`` parses) was a 500 on every write, and one deeper than the
  interpreter can parse (100000 levels) a 500 in both front ends; both are now a
  400 ``parse_error`` on both front ends (``_same`` is iterative,
  ``decode_json`` and ``RbacJSONParser`` answer a ``RecursionError`` as a parse
  error).

* ninja: after a ``save_checked`` write, every later ``rbac_load`` in the
  request answered ``None`` on a failed lookup or check; only the load (with
  the same path parameters) of the object saved is now excused, scrudful
  loading it again for the validators.

* A body is no longer read a second time when its charset is UTF-8 or ASCII
  (``check_read_alike``: the readings cannot differ), and a RoleAssignment's
  ``user`` and ``role`` IRIs are computed once per user and role in a request
  rather than for every row of a conditional list.

* ``page`` and ``page_size`` are read alike by both front ends: DRF's
  ``RbacPagination`` used ``int()`` (``"1.0"`` was a 400 on DRF and page 1 on
  ninja, ``"٣"`` page 3 on DRF and a 400 on ninja); it now reads them as pydantic's
  lax ints, which ninja's parameters are. scrudful 0.7's ``ScrudfulPagination``
  does this (and names both bad parameters in one 400); ``RbacPagination`` is
  now that class with scoped-rbac's settings. A subclass should override
  ``_parse_parameter``, not ``_integer``: with ``_integer`` overridden, the 400
  names the first bad parameter only.

* ninja's ``OPTIONS`` bodies and scrudful's own 400, 412 and 428 bodies are
  written by the API's renderer (scrudful 0.7), so they are the bytes DRF sends.
  scrudful 0.7 labels them, and the error entity's responses, with the
  renderer's ``charset``; ``install_error_handlers`` drops a lone
  ``charset=utf-8`` from a JSON ``Content-Type`` (from its exception handlers'
  answers and from its URL patterns' responses), as it already did for ninja's
  own responses, so both front ends send ``application/json`` and
  ``application/problem+json`` without a ``charset`` (JSON defines none,
  RFC 8259).

* ninja's 401s now send the ``WWW-Authenticate`` challenge DRF sends for the same
  configuration: the operation's first auth object's ``www_authenticate``, or
  ``Basic realm="api"`` for ``HttpBasicAuth`` (``scoped_rbac.ninja.auth_challenge``);
  none with session authentication, as before.

* A ``SCOPED_RBAC["CEL_FUNCTIONS"]`` entry that cannot be registered (not
  callable, no signature) or an ``OPERATORS`` value that is not a mapping made
  every role with a condition grant nothing and every write of one a 400; it is
  now ``ImproperlyConfigured``. ``SCOPED_RBAC`` changes (``override_settings``)
  are now picked up: the resolved settings are reset. ``scoped_rbac.E003`` also
  reports settings that cannot be imported.

* The documented ``ResourceCondition`` form, an object in a list two levels down
  mapping resource types to a condition (e.g. the settings default
  ``{"ctx": {"http.GET": ["a", {"app.Thing": "owner == 'me'"}]}}``), could never
  be parsed: ``_policy_from_resource_condition`` tested for a ``str`` and then
  called ``.items()``, and an object without ``"operator"`` raised. It now grants
  per the condition (a CEL string, a condition object or an operator
  configuration); keys are checked as everywhere else. A condition object in
  that list (an object with ``"condition"``) is still an error (a 400 on write),
  not grants on resource types named ``"condition"`` and ``"message"``. The
  grammar docstrings of ``scoped_rbac.policy`` describe what the parser reads.

* A list with a grant conditional in every context (or in many objects'
  contexts) evaluated every candidate row and passed every allowed primary key
  in one ``pk__in`` query, a 500 past the database's limit on query parameters
  (and slow long before): see ``CONDITIONAL_LIST_MAX_ROWS`` above.

* A request without a ``user`` attribute (a ninja API mounted without Django's
  authentication middleware, with no auth and no ``NINJA_USER`` hook) failed with
  a 500 (``AttributeError``) in ``policy_for``. A missing or ``None`` user is the
  anonymous user everywhere it is read, and its denials are 401, also from the
  ninja error handlers when ``resolve_user`` did not run (they answered 403).

* An ``access.AccessError`` raised by an adopter's own DRF code (a view calling
  ``access.authorized_list`` or ``filter_authorized`` itself, say) was a 500:
  ``scoped_rbac.rest.exception_handler`` now answers every subclass as the ninja
  front end does (403, or 401 unauthenticated with the authenticator's
  ``WWW-Authenticate`` challenge when it has one; 404; the 400s; another subclass
  with its status, code and message).

* A ninja list answered a bad ``page`` or ``page_size`` (400, or 422 with uniform
  errors off) before its request-level check and the conditional-list limit;
  DRF answers 401 / 403 / ``conditional_list_too_large`` first. ``crud_router``'s
  list now answers in DRF's order (see ``list_check``): authentication, the
  request-level check, ninja's throttles, the per-object filter and its
  conditional-list limit, then the parameters. A request the check refuses uses
  none of a throttle's quota; a throttled request is a 429 before any condition
  is evaluated, however large its list. A ``crud_router`` list works through
  ninja's ``TestClient(router)`` (without ``install_error_handlers``).

* ninja item and create operations ran their throttles before the request-level
  check: a throttled user without a grant got 429 where DRF answers 401 / 403,
  and a throttled PUT or POST whose body is not JSON (or of another media
  type) 429 where DRF answers 400 / 415. ``crud_router``'s operations now answer in DRF's
  order (see ``item_check``): authentication, the check, the throttles, then
  the lookup (404, 403), preconditions and validation. A throttled request for
  a hidden object is a 429 in both, as DRF throttles before its lookup.

* The DRF front end sent ``Allow`` on a 429 answering an OPTIONS request (the
  ninja front end does not); ``Allow`` is now sent on an OPTIONS description
  and a 405 only.

* The ninja building blocks (``request_json``, ``request_content``, and so
  ``item_check``, ``rbac_load`` and ``crud_router``) decoded a JSON body as
  Python's ``json.loads`` decodes bytes: UTF-16 and UTF-32 detected, a UTF-8
  byte-order mark skipped, the ``charset`` ignored. They now decode it as DRF's
  ``JSONParser`` does: with the ``Content-Type``'s ``charset`` (one Python does
  not know is ignored; a codec that is not a text encoding is a 400), else
  ``DEFAULT_CHARSET``, then parse the text. So a body with a byte-order mark,
  or in UTF-16 without that charset, is a 400 ``parse_error`` in both front
  ends, and ``charset=latin-1`` is honoured in both. A body whose declared
  ``charset`` reads it as another value than ninja's own parser does
  (``json.loads`` of the bytes, which a typed payload parameter uses; e.g.
  UTF-8 declared as latin-1) is a 400 ``parse_error`` in both front ends (see
  ``RbacJSONParser`` under **Changed**), so that what is authorized is what is
  validated.

* **Security:** an adopter's ninja operation with a typed body parameter and
  ``rbac_load`` alone (no ``item_check``, no ``save_checked``) could write a
  body into a context it was not checked in: ``rbac_load`` authorized ``{}``
  (the default context) where ninja's parser (``json.loads(request.body)``)
  read the body: one with a byte-order mark, UTF-16, ``NaN``, a JSON part of a
  multipart form, or, under ASGI, a body sent without ``Content-Length``
  (chunked) or with ``Content-Length: 0``, which Django's ``ASGIRequest`` reads
  anyway (a JSON body, or a urlencoded form, whose ``request.POST`` ninja's
  ``Form`` parameters read). Now:

  - ``request_content`` authorizes a form (urlencoded or multipart) by
    ``request.POST``, the fields ``Form`` parameters read, whatever its
    ``Content-Length``, a field given more than once as the list of every
    value, each of which is authorized (see ``access.body_contexts`` under
    **Changed**; a condition reads the list); any other body as
    ``request_json`` reads it: 400 ``parse_error`` for a body DRF cannot read,
    415 for another media type; ``{}`` only when DRF reads no body
    (``Content-Length`` 0 or missing) or for a JSON value that is not an
    object;
  - ``install_error_handlers`` sets the API's parser to the new
    ``scoped_rbac.ninja.RbacBodyParser``, whose ``parse_body`` returns what
    ``request_json`` returns (and raises its 400 / 415, answered as such, not as
    ninja's own 400), so a typed body parameter reads exactly the body that was
    authorized (nothing, when ``Content-Length`` is 0 or missing). A JSON part
    of a multipart form is a 415, as in DRF's JSON-only front end; form and
    file parameters are read as before.
  - **Breaking (ninja):** ``install_error_handlers`` raises
    ``ImproperlyConfigured`` for an API with a parser of its own
    (``NinjaAPI(parser=...)`` other than ninja's ``Parser``); subclass
    ``RbacBodyParser`` instead.

* A ninja 429 whose throttle's ``wait()`` was 0 sent ``Retry-After: 0``; as in
  DRF, it now sends no ``Retry-After`` (a wait of 0.2 is ``Retry-After: 1`` in
  both). A ``Retry-After`` an operation sets itself is kept.

* A ninja 429 said ``"Too many requests."``; it now says what DRF's says
  (``"Request was throttled."``, then ``"Expected available in N seconds."``
  when the throttle gives a wait), so both front ends answer a throttled
  request with the same problem.

* A ninja PUT (or POST) whose body had no ``Content-Length`` (a chunked body) was
  authorized against its content but validated and saved as ``{}``.
  ``request_content`` now reads no body when ``Content-Length`` is 0 or missing,
  as ``request_json`` and DRF's ``request.data`` do: the body authorized is the
  body validated.

* ``crud_router`` without ``queryset`` listed the default manager's rows but
  looked up detail requests through the base manager, so GET, PUT, PATCH and
  DELETE reached rows the default manager hides (a soft delete, say). The
  default manager's queryset is now listed, looked up and read back alike, as
  DRF's ``queryset``: a hidden row is a 404 identical to a missing one in both
  front ends. ``rbac_load``'s second call after a ``save_checked`` write (for the
  validators) now returns ``None`` when the write moved the object out of reach,
  so the committed write is answered without validators, as DRF answers it, not
  with a 404.

* ``ruff`` skips the planning documents in ``docs/superpowers``, whose Python
  code blocks failed CI's repository-wide ``ruff format --check``.

* A POST or PUT whose body gives an ``rbac_context`` that is a JSON object or
  list failed with a 500 (``TypeError: unhashable type``) in the request-level
  check, in both front ends. Such a context now matches only grants in any
  context (``"*"``): others get a 403, and the serializer's 400 follows for a
  user granted everywhere.

* The ninja front end now answers byte for byte as the DRF front end (the parity
  suite, ``tests/semantic/test_parity.py``): its JSON is DRF's compact UTF-8
  form, its access-error problems (401, 403, 404, reserved context) send
  ``Access-Control-Expose-Headers: Link`` as its other problems do, and
  ``crud_router``'s 204 has no ``Content-Type``. Known remaining difference,
  from scrudful: the OPTIONS bodies and the 412 / 428 / 400 bodies of failed
  preconditions that scrudful's ninja adapter writes are the same JSON in other
  bytes (``json.dumps`` defaults).

* A role IRI or a default user URN with a non-canonical integer primary key
  (``01``, ``+1``, ``1_0``, a non-ASCII digit) no longer names the row: one row
  has one IRI. ``iris.role_from_iri`` accepts only scoped-rbac's own role detail
  views, not another app's route with the same name (``ROLE_DETAIL_URL_NAMES`` is
  now a mapping of URL name to view predicate).

* The DRF ``RoleSerializer`` rejects a ``definition`` that is not a JSON object
  (400, ``invalid``), as the shipped ``rbac.Role`` schema says.

* A POST or PUT whose JSON body is not an object (a list, a string, ``null``) no
  longer fails with a 500 in ``IsAuthorized``: the default context is checked, a
  condition fails closed (it has no fields to read), and the serializer's 400
  follows.

* ``scoped_rbac.ninja.request_content`` no longer fails on a body already read
  as a form; it gives the form's fields.

* A grant conditional on the fields of a ``Role`` or ``RoleAssignment`` (e.g. on
  ``rbac.Role/list``) made list filtering fail with ``TypeError: CEL data must be
  a mapping``. ``Role.to_cel()`` gives CEL ``rbac_context`` and ``definition``,
  and ``RoleAssignment.to_cel()`` gives ``rbac_context``, ``user_id`` and
  ``role_id``.

* ``RoleViewSet`` and ``RoleAssignmentViewSet`` computed ``ETag`` and
  ``Last-Modified`` with an unscoped lookup before authorization, so a 304 or 412
  could reveal an object the user may not read (#14), and
  ``RoleAssignmentViewSet``'s callbacks never ran. Hidden and missing objects now
  answer identically for conditional requests too.

v0.10.1
====================

Policy engine release. The branch carries version 0.10.0; CI's publish job bumps the
patch version, so 0.10.1 is the first release published with these changes. See the
new *Policies* documentation page.

**Added:**

* ``PolicyNode``: every policy is now one immutable node type with ``allow_all``,
  ``children`` (a read-only mapping of key to node) and ``conditions`` (a tuple of
  ``Expression``/``Operator``, the new ``Condition`` base class). ``sum_with``
  returns a new node: allow-all is or-ed, children are merged key by key, and
  conditions are concatenated left then right without exact duplicates (the same
  class and kind, the same JSON value, by value for numbers but not for other
  JSON types, and not by key order, and the same message).
  ``policy_from_json`` returns a ``PolicyNode`` for every input.
* Three-valued evaluation: ``Decision`` (``ALLOWED``, ``DENIED``,
  ``UNDETERMINED``), ``evaluate(*keys, resource=None)`` on policies and
  ``RootPolicy.evaluate(permission, context_id, resource=None)``. A CEL condition
  that fails to evaluate (e.g. a missing value, or no resource) or is not a boolean
  is ``UNDETERMINED``, as is an operator returning ``None``. ``should_allow`` is
  unchanged: ``True`` only for ``ALLOWED``, so the server still denies.
* ``RootPolicy.explain(permission, context_id, resource=None)`` (and ``explain`` on
  policies): the decision and each condition evaluated to reach it, with its own
  decision and message (``Explanation``, ``ConditionResult``).
* ``scoped_rbac.cel.evaluate(compiled_expression, data)``, returning ``True``,
  ``False`` or ``None`` (undetermined). The existing ``scoped_rbac.cel`` functions
  are unchanged.
* Policy JSON: a condition object may carry a ``"message"`` string
  (``{"condition": "...", "message": "..."}``; a message that is not a string is
  ignored), and a condition in the list form (``[{"http.DELETE": ...}]``) may be
  exactly such an object, which is now evaluated (0.9.2 raised ``TypeError`` for
  it). Any other object there is still taken as a CEL expression, which raises
  when evaluated.
* Policy JSON: the key ``"*"`` matches any context, action or resource type at its
  level (``{"http.GET": {"*": true}}`` is ``{"http.GET": true}``). A settings
  default's grants in ``"*"`` are also granted in ``__SOME_CONTEXT__``, like its
  other context grants, as in 0.9.2.
* ``RootPolicy.from_json``, reading the ``/policy`` wire format back into a policy
  for clients and tests: for a policy of plain ``Expression`` and ``Operator``
  conditions, one that evaluates and explains every request as the original (a
  subclass of either is read back as its base condition). (Its GET list
  filtering may differ in either direction: top-level conditions are under
  ``"*"`` in the wire format, and contexts that grant nothing are left out of
  it.)
* ``permissions.build_policy(defaults, assignments)`` and
  ``RootPolicy.add_policies(policies)``, which build a user's policy in one pass;
  ``policy_for`` uses them. Policies can be copied (a copy is the policy itself)
  and pickled.
* Conformance fixtures in ``tests/conformance`` for other implementations of the
  policy engine.

**Changed:**

* ``GET /policy`` (``RootPolicy.to_json()``) uses an explicit wire format: exactly
  three levels of keys (context, action IRI, resource type IRI), each a name or
  ``"*"`` (any), with leaves ``true`` or ``{"conditions": [...]}``. Clients reading
  it must be updated. For a role ``{"http.GET": ["app.Thing"]}`` assigned in
  ``ctx`` (``__SOME_CONTEXT__`` entries omitted), and for a superuser:

  .. code-block:: text

     0.9.2:  {"ctx": {"http.GET": ["app.Thing"]}}        true
     0.10:   {"ctx": {"http.GET": {"app.Thing": true}}}  {"*": {"*": {"*": true}}}

* ``"*"`` is reserved in policies: it no longer names a context, action or resource
  type. A GET list is not restricted to particular contexts when the user's policy
  grants the listed permission in any context (``"*"``) without conditions, as when
  it allows everything; other grants in any context are ignored when filtering, so
  they do not widen a list restricted to named contexts. (As with named contexts,
  a grant of only the list permission does not grant reading each object; #5.)
* Writes that would put an object in the context ``"*"`` (after the same
  normalisation as for ``__``-prefixed contexts, so e.g. ``" *"`` and the
  fullwidth ``"＊"`` too) are rejected with 400, code ``reserved_rbac_context``.
* A settings default that is only a context name or a list of context names (e.g.
  ``"ctx1"`` or ``["ctx1", "ctx2"]``, or the deprecated ``PolicySet("ctx1")``) is
  treated like any other context grant: GET lists are restricted to those
  contexts (0.9.2 left them unfiltered), and the grants also apply in
  ``__SOME_CONTEXT__`` (0.9.2 did not copy them there), so list and other
  requests checked in some context are allowed by them.
* A policy made only of top-level conditions leaves GET lists unfiltered however it
  was built; 0.9.2 filtered one built as a ``CompoundPolicy``, or merged with an
  empty grant, to no contexts (#5). So does a policy that grants nothing, such as a
  settings default ``{}`` or ``PolicyDict({})`` (alone or merged with another such
  policy), which 0.9.2 filtered to no contexts: it is the same as ``false``.
* Merged conditions are kept in merge order, which can change the order in which
  conditions are evaluated and listed.
* ``policy_for`` merges a user's role assignments in role order (by the role's
  primary key, then the assignment's), so the conditions of several roles in one
  context are evaluated, and listed in ``/policy``, in that order; before, they
  followed the order in which the database returned the assignments, which is
  unspecified. (So the same roles in many contexts are also merged once.)
* ``to_json`` of a policy other than ``RootPolicy`` gives the node's form
  (``true``, ``false`` or ``{"children": ..., "conditions": [...]}``), and that of
  an ``Expression`` or ``Operator`` its condition object
  (``{"condition": ..., "message": ...}``).
* Policies are portable, and JSON is their serialisation format: a condition may
  hold only JSON values. A CEL expression, operator configuration or message
  given in Python that is not made of exactly ``dict`` (with ``str`` keys),
  ``list``, ``str``, ``int``, finite ``float``, ``bool`` and ``None`` raises
  ``TypeError`` or ``ValueError`` when the condition is made, naming the
  offending value (0.9.2 accepted any value, and some, such as ``bytes``, behaved
  differently on the server and in a client). Numbers follow I-JSON: a number
  outside ±(2**53 − 1) is rejected however written (``1e16`` too), and an
  integral ``float`` within that range is stored as an ``int``. Condition values
  are nested at most 64 levels deep; a shared value is checked once, and one that
  contains itself fails at once. Tuples are stored as lists. A CEL expression
  that is a JSON value but not a string is still kept as an invalid condition.
  Strings and keys must not have lone surrogates. Policy keys (contexts,
  actions, resource types) must be ``str``, checked as policy JSON is parsed;
  errors are ``TypeError`` or ``ValueError``, worded alike, naming the key's
  place. A message in policy JSON that is not exactly a ``str``, or has a lone
  surrogate, is ignored. A role definition stored with a lone surrogate in a key
  or condition value (e.g. a ``"\ud800"`` escape) now raises when it is parsed,
  like other malformed definitions (#17).
* Conditions are immutable: their attributes cannot be assigned, and their
  ``expression``, ``configuration``, ``condition_json()``, ``to_json()``,
  ``explain()`` results and the configuration an operator function is called
  with are fresh copies, so changing them changes no decision. Policies and
  conditions have slots and no instance ``__dict__``, and ``__init__`` cannot be
  run again on one. Subclasses of ``Expression`` and ``Operator`` are host
  implementations: ``/policy`` carries only their base condition, and their class
  is part of their identity. An ``Operator``'s configuration that is not a
  ``dict`` is named by its type in the error.
* ``RootPolicy`` has slots too (``policy`` and ``__weakref__``): setting any other
  attribute on one, which 0.9.2 allowed, raises ``AttributeError``. (Its
  ``policy`` can still be replaced.)
* ``RootPolicy.from_json`` raises ``ValueError`` for any input that is not in the
  wire format, including Python values in its structure that JSON never produces
  (such as ``str`` subclass keys, or a tuple of conditions). A condition's value
  is read as a condition made in Python is, so a tuple in it is read as a list.
* Only ``PolicyNode``, ``Expression`` and ``Operator`` can be merged; any other
  ``Policy`` subclass raises ``NotImplementedError``.
* A condition the grammar does not allow, such as ``{"condition": 42}`` (issue
  #17), is kept as a condition that raises when evaluated (0.9.2 stored ``None``,
  which raised when reached or merged), and appears in ``/policy`` as
  ``{"invalid": 42, "kind": "cel"}``. A client must treat it as an error, never as
  allowing.
* Grants in a deprecated ``ExpressionList(...)`` or
  ``CompoundPolicy(expressions=...)`` (members that are not conditions) are now
  treated like any other grants: also granted in ``__SOME_CONTEXT__``, and
  counted when GET lists are filtered. 0.9.2 evaluated them in their own
  contexts, but left them out of both.

**Deprecated:**

* ``PolicyTrue``, ``PolicyFalse``, ``PolicySet``, ``PolicyDict``, ``ExpressionList``
  and ``CompoundPolicy`` are now functions that emit a ``DeprecationWarning`` and
  return the equivalent ``PolicyNode`` (``POLICY_TRUE``/``POLICY_FALSE`` for the
  first two). They are no longer classes, so ``isinstance`` checks against them
  raise ``TypeError``, and their results do not have the old attributes and methods
  (``policies``, ``allowed``, ``expressions``, ``policy_dict``, ``keys()``,
  ``add_*``); use ``allow_all``, ``children`` and ``conditions``. They cannot be
  subclassed.

**Fixed:**

* ``RootPolicy.to_json`` and ``/policy`` no longer fail for policies with operator
  conditions (``Operator.to_json`` raised), and for plain conditions the output
  round-trips through ``RootPolicy.from_json``; ``Operator.from_json`` returns an
  ``Operator`` (#28).

**Upgrade notes:**

* Check for existing rows whose ``rbac_context`` is ``"*"``, which are not changed
  or rejected: a ``RoleAssignment`` there now applies in every context.
* Conditions built in Python in ``SCOPED_RBAC`` settings (``Expression(...)``,
  ``Operator(...)``, or values in a JSON-style default) must use JSON values only
  (see **Changed**); otherwise resolving the setting now raises ``TypeError`` or
  ``ValueError``. Replace e.g. ``Decimal``, ``datetime``, enum members and lazy
  translation strings with plain strings or numbers.
* Check stored role definitions before upgrading. A definition with a number
  outside ±(2**53 − 1) (however written, e.g. ``1e16``), a condition value nested
  more than 64 levels deep, or a lone surrogate in a key or condition value now
  fails when it is parsed: every request of a user it is assigned to then fails
  with a server error (failing closed) until the definition is fixed.
* Such definitions can still be created through the REST API, which does not
  validate them: a role posted with, e.g., ``1e16`` or ``9007199254740992`` in an
  operator configuration is saved (201), and its assignees' requests then fail
  as above. (Numbers that are not finite, such as ``1e400`` or ``NaN``, are
  rejected by the JSON parser with 400, as before.)
* Role definitions and settings defaults with a ``"*"`` key (as a context,
  action or resource type) now grant in every context, action or resource type
  at that level, widening what they allow; check for existing ones, as for rows
  stored with ``rbac_context`` ``"*"``.
* ``/policy`` shows a user the configuration of every operator condition in their
  policy (the view allows any user), so do not put secrets in operator
  configurations.

v0.9.2
====================

**Fixed:**

* Merging roles whose grants combine conditional and unconditional permissions no
  longer raises, and which grants a merge allows no longer depends on the order
  roles are combined (#2, #3). Conditions that some merges silently dropped now
  take effect, so a request that 0.9.1 denied may be allowed when a role grants it
  conditionally.
* ``sum_with`` on ``Expression``, ``Operator``, ``ExpressionList`` and
  ``CompoundPolicy`` raises ``NotImplementedError`` for a value it cannot merge,
  instead of returning ``None`` or failing with ``AttributeError`` or
  ``RecursionError``.
* GET querysets (list and retrieve) are restricted to the contexts the user's policy
  names when a settings default's top-level condition is combined with context
  grants (roles, staff defaults or several settings sources), instead of raising;
  such conditions are ignored when filtering, so objects allowed only by them are
  not returned (404 on retrieve). A settings default given as a ``CompoundPolicy``
  instance, which 0.9.1 left unfiltered, is likewise filtered to the contexts it
  names (possibly to nothing). A default made only of top-level conditions (JSON
  conditions, ``Expression``, ``Operator`` or an ``ExpressionList`` of them) is
  still unfiltered (#5).

v0.9.1
====================

Security and authorization-behaviour release. The branch carries version 0.9.0; CI's
publish job bumps the patch version, so 0.9.1 is the first release published with
these changes.

**Fixed:**

* Security: an update (``PUT``/``PATCH``) through ``AccessControlledModelViewSet``
  could move an object, such as a ``RoleAssignment``, into a context where the user
  had no permission (#1). Updates are now also authorized against the object as
  saved (see **Changed**). Bypasses closed along the way: DRF-composed permissions,
  contexts derived by ``save()``, ``Serializer.update()``, signals, many-to-many
  fields or a ``cached_property``, read replicas, models routed to another
  database, and an update to the user's own ``RoleAssignment`` granting the
  permission that authorizes it (``policy_for`` now computes the user's grants once
  per request and caches them on the request).
* ``IsAuthorized`` checks objects with multiple ``rbac_contexts`` against each of
  them (permission in any one suffices) instead of failing; an object with no
  contexts is denied, except to superusers.
* ``PATCH`` on ``RoleViewSet`` no longer raises ``TypeError``.

**Changed:**

* After an update is saved, the RBAC permissions (``IsAuthorized`` and subclasses,
  including those inside ``&``, ``|`` and ``~``) are checked against the saved
  object, so a change of context needs the permission in the destination as well
  as in the current context; a denial (403) rolls the save back. Only the RBAC
  permissions are re-run, and **every** one of them must allow: with
  ``X | IsAuthorized``, the destination still needs RBAC permission even when ``X``
  allowed the request. Application permissions are not re-run against the new
  state.
* An update that changes an object's ``rbac_context`` also needs the permission in
  its new value, whatever ``contexts_for`` reports (``rbac_contexts``, a queryset
  annotation or an override), because ``RbacFilter`` lists objects by
  ``rbac_context``. This does not apply to creates (#6).
* ``perform_create`` and ``perform_update`` run the save and these checks in a
  transaction on the model's write database (``router.db_for_write``) and check a
  fresh instance read from it (through ``get_queryset()``, so annotations are
  present), never a read replica. They accept ``**save_kwargs`` and call
  ``serializer.save(**save_kwargs)``, so overrides pass extra save arguments (e.g.
  ``owner=self.request.user``) through ``super()``.
* Create and update responses show the object as re-read from the write database
  (including changes made by ``save()`` or signals).
* Writes into the reserved context namespace are rejected with 400 (code
  ``reserved_rbac_context``) and rolled back: any context that, after Unicode NFKC
  normalisation, removing invisible characters (categories Cf, Cc, Mn and Me, and
  the fillers U+115F, U+1160, U+3164, U+FFA0 and U+2800) and stripping whitespace,
  starts with ``__`` (such as ``__SOME_CONTEXT__``). All of an object's
  contexts are checked: ``rbac_context``, ``rbac_contexts`` (including a queryset
  annotation of that name), and those from permission classes overriding
  ``contexts_for``. A bulk create (``many=True``) checks each created object.
  Existing rows are not affected.
* An update that changes the object's primary key is rejected with 400 (code
  ``primary_key_changed``) and rolled back; with a writable primary key it could
  otherwise overwrite another object's row.
* An object saved to a database other than its write database raises
  ``ImproperlyConfigured``, since the save could be neither checked nor rolled
  back.

**Added:**

* ``AccessControlledModelViewSet.get_post_save_permissions()`` and
  ``check_post_save_permissions(request, obj, new_rbac_context=None)``: the
  permissions checked against the saved object, and the check itself. Override the
  former (e.g. return ``[]``) to change or skip the post-save check.
* ``IsAuthorized.has_context_permission(request, view, obj, context)``: whether the
  request is allowed in one given context; used for a moved ``rbac_context`` column
  and by ``has_object_permission``.
* ``AccessControlledModelViewSet.check_not_reserved_context(instance)`` and
  ``model_for(serializer)`` as extension points.

**Notes:**

* Subclasses overriding ``perform_create`` or ``perform_update`` must call
  ``super()`` (passing extra save arguments as keyword arguments), or these checks
  are skipped.
* A create whose serializer leaves no saved model instance in
  ``serializer.instance`` (e.g. ``create()`` returns an unsaved object), or such an
  item in a ``many=True`` result (a list, QuerySet or other iterable), is not
  checked after saving, since there is nothing persisted to check.
* Bulk (``many=True``) updates are not supported: ``perform_update`` raises
  ``ImproperlyConfigured`` before saving, because they bypass DRF's pre-save
  ``get_object()`` check. A subclass offering bulk updates must authorize them
  itself.
* Rolling back a denied write requires a transactional database backend; with e.g.
  MySQL's MyISAM the error is returned but the write remains. Side effects outside
  the database, such as signal handlers sending email, may run before a rollback.
* ``router.db_for_write`` for access-controlled models must not depend on mutable
  instance fields such as ``rbac_context``; otherwise a save can be routed to a
  different database than the transaction and is not rolled back (#42).
* Models whose ``rbac_contexts`` come from relations must query the instance's own
  database, e.g. ``self.tags.using(self._state.db)``; otherwise a read router may
  answer them from a replica that does not see the update.
* The pre-save object check runs outside the transaction, so a concurrent change
  between it and the save can be overwritten (#43).

v0.8.1
====================

Breaking release. The branch carries version 0.8.0; CI's publish job bumps the patch
version, so 0.8.1 is the first release published with these changes.

**Changed:**

* Requires Python 3.11+, Django 5.2+ and Django REST Framework 3.15+.
* Policy condition expressions are evaluated with Google's ``cel-expr-python``
  runtime instead of a vendored copy of ``cel-python``; the ``celpy`` and ``xlate``
  modules are no longer distributed.
* ``CEL_FUNCTIONS`` entries must have type-annotated parameters or be a
  ``cel.FunctionDecl``. Expressions that fail to evaluate deny access.
* ``Role.definition`` uses Django's ``models.JSONField``;
  ``django_jsonfield_backport`` is no longer required in ``INSTALLED_APPS``.
* ``django-rest-framework-condition`` and ``drf-extensions`` are no longer runtime
  dependencies.
* Packaging moved from Poetry to uv.
* Licensed under the MIT License (copyright David Charboneau, with portions
  copyright OpenTeams). Portions originally developed at Quansight remain under the
  BSD 3-Clause License with Quansight's copyright notice. Both are in a single
  ``LICENSE`` file, replacing ``LICENSE`` and ``LICENSE.txt``.

**Added:**

* ``scoped_rbac.cel`` with ``compile_expression``, ``is_true``,
  ``new_environment``, ``function_decl`` and ``InvalidExpression`` for evaluating
  CEL expressions.

**Fixed:**

* Removed a stray ``breakpoint()`` hit when a ``RootPolicy`` was configured as a
  default policy.


v0.0.2
====================



v0.0.1
====================



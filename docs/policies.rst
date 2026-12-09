.. _Policies:

********
Policies
********

A user's policy says which *permissions* (an action IRI and a resource type IRI) they
hold in which *contexts*, optionally only when *conditions* on the resource hold. It
is merged from the ``SCOPED_RBAC`` settings defaults and the user's role assignments
(each role's definition applies in the context of the assignment, and also in the
special context ``__SOME_CONTEXT__`` used for list and create checks), in that
order: the defaults, then the assignments in role order (by the role's primary key,
then the assignment's). Conditions keep that order.


Policy JSON
===========

Role definitions and settings defaults are written in the policy JSON grammar. A
role definition starts at the action level; a settings default starts one level
higher, at the context level. At the top level of either, and in a key's value:

- ``true`` allows everything below it, and ``false`` nothing.
- A string, or a list of strings, names the keys under which everything is allowed,
  e.g. ``["http.GET", "http.PUT"]``.
- An object maps keys to the policy below them, e.g.
  ``{"http.GET": ["app.Thing"], "http.PUT": true}``.
- A list may also contain ``{"<key>": <condition>}`` items, which allow the key
  when the condition holds, e.g. ``[{"http.DELETE": "status == 'draft'"}]``. The
  item's value is a CEL string or a condition object (below).

A *condition* is a CEL expression string, or an operator configuration such as
``{"operator": "is_allowed_transition", "field": "status"}``. It is mostly written
as a *condition object*, ``{"condition": <condition>}``, which allows when the
condition holds, whatever the remaining keys. A CEL string may also be written as
it is as a list item's value, and three levels down in a settings default; an
operator configuration, in a list two levels down, and as the value of an item
of that list (see the table below). An operator configuration written as it is
anywhere else is not a condition: as a list item's value at the top, for example,
it is an invalid condition (see below), which raises when evaluated.

Where conditions go
-------------------

The grammar counts levels from the top of the definition, so a value means
different things at different levels, and a role definition and a settings default
(which has one more level above) differ. In particular, a condition object is read
as one only at the top, as a list item's value, and two levels below the top.
Anywhere else it is read as something else, without an error, except in a list two
levels down, where a condition object, or an item that is neither a string nor an
object, raises an error when the policy is read (see below the table):

.. list-table::
   :widths: 22 39 39
   :header-rows: 1

   * - Level
     - Role definition
     - Settings default
   * - Top
     - Keys are actions. A condition object applies to every action and resource
       type.
     - Keys are contexts. A condition object applies to every request.
   * - In a key's value
     - Keys are resource types. ``{"condition": ...}`` names a resource type
       ``"condition"``. Give the action a condition with a list item at the top,
       ``[{"http.GET": "<CEL>"}]``.
     - Keys are actions. ``{"condition": ...}`` names an action ``"condition"``.
       Give the context a condition with a list item at the top,
       ``[{"ctx": "<CEL>"}]``.
   * - Two levels down
     - The resource type's grant: ``true``, ``false``, a condition object, or a
       list of operator configurations as they are (each a condition), e.g.
       ``{"http.GET": {"app.Thing": [{"operator": ...}]}}``. A string or an object
       mapping keys to conditions in the list, or a string or other object instead
       of the list, names keys below the resource type, which no request reaches,
       so it grants nothing. A condition object in the list is an error.
     - The action's grant: ``true``, ``false``, a resource type name (e.g.
       ``{"ctx": {"http.GET": "app.Thing"}}`` allows ``app.Thing``), a condition
       object (a condition on the action, for every resource type), an object
       mapping resource types to their grant (three levels down), or a list of
       resource type names, operator configurations as they are (each a
       condition on the action, for every resource type), e.g.
       ``{"ctx": {"http.GET": [{"operator": ...}]}}``, and objects mapping
       resource types to their condition (below). A condition object in the list
       is an error.
   * - Three levels down
     - Not reached by requests.
     - The resource type's grant: ``true``, ``false`` or a CEL string, which is a
       condition. A condition object, or any other value, is an invalid
       condition: evaluating it raises an error.

Two levels down, a list item that is an object with neither ``"operator"`` nor
``"condition"`` maps keys to their condition (a CEL string, a condition object or
an operator configuration): in a settings default, resource types, e.g.
``{"ctx": {"http.GET": ["app.Doc", {"app.Thing": "owner == 'me'"}]}}`` allows
``app.Doc`` and, when ``owner == 'me'``, ``app.Thing``. In a role definition those
keys are below the resource type, which no request reaches. (Before 0.11.1 such an
item raised an error when the policy was read.) A list item two levels down that is
a condition object (an object with ``"condition"``, e.g. the role
``{"http.GET": {"app.Thing": [{"condition": "a == 3"}]}}``), or neither a string
nor an object, raises an error when the policy is read: a role definition with one
is a 400.

For example, the same grant, a condition on ``http.PUT`` of ``app.Thing``:

.. code-block:: python

   # Role definition
   {"http.PUT": {"app.Thing": {"condition": "status == 'draft'"}}}
   {"http.PUT": [{"app.Thing": "status == 'draft'"}]}
   # Settings default, in the context "ctx"
   {"ctx": {"http.PUT": {"app.Thing": "status == 'draft'"}}}

Messages
--------

A condition object may carry a ``"message"`` string describing the condition, for
example for a client to show when it is not met (a message that is not a string is
ignored):

.. code-block:: json

   {
     "http.PUT": {
       "app.Thing": {"condition": "status == 'draft'", "message": "Only drafts can be edited"}
     }
   }

The value of an item in the list form may be such an object too:
``[{"http.DELETE": {"condition": "status == 'draft'", "message": "..."}}]``; only an
object with exactly these keys counts as one. The same condition with a different
message is a different condition, as are operator configurations whose values differ
in JSON type (``true`` is not ``1``). Configurations that differ only in the order
of their keys, or in numbers that are equal (``1`` and ``1.0``), are the same
condition, so an operator must not depend on the order of its configuration's keys,
and must treat its numbers by value.

JSON values only
----------------

Policies are portable, and JSON is their serialisation format: the server and a
client must see the same policy. So a condition may hold only JSON values: a CEL
expression, operator configuration or message given in Python (for example in a
``SCOPED_RBAC`` settings default built with ``Operator(...)``) must be made of
dicts with ``str`` keys, lists, ``str``, ``int``, finite ``float``, ``bool`` and
``None``, of exactly those types. Tuples are stored as lists. Anything else, such as
``bytes``, a ``Decimal``, a ``datetime``, a set, an enum member, a ``str`` subclass
or a lazy translation string, raises ``TypeError`` when the condition is made; the
message names the offending value's place.

Numbers follow I-JSON (RFC 7493), so that they mean the same in JavaScript: a
number must be within ±(2**53 − 1) however it is written (``9007199254740992``,
``9007199254740992.0`` and ``1e16`` are all rejected; every ``float`` outside that
range is integral), and an integral ``float`` within it is stored as an ``int``
(``1.0`` as ``1``, ``-0.0`` as ``0``). Condition values may have at most 64 levels
of lists and objects (an operator configuration being the first). A ``float`` that
is not finite, a number out of range, a value nested more deeply, or a value that
contains itself raises ``ValueError``. A value shared on several paths (built in
Python) is checked once, and a value containing itself fails as soon as it is
reached.

Strings, including keys, must not have lone surrogates (code points U+D800 to
U+DFFF: JSON text can write one only as a ``\u`` escape, which I-JSON forbids, and
UTF-8 cannot carry one); one raises ``ValueError``.

A message must be a ``str`` (in policy JSON, a message that is not exactly a
``str``, or has a lone surrogate, is ignored). The keys of a policy (contexts,
actions, resource types) must be ``str`` too, or making the policy raises
``TypeError`` (``ValueError`` for a lone surrogate), naming the key's place in
policy JSON. Policy JSON's keys are checked as it is parsed (its structure has a
fixed depth), and a condition value only to the 64-level limit, so a role whose
condition value is nested more deeply, or contains itself, fails at once. The
other keys of a condition object that policy JSON ignores (at the top level and
two levels below it, which is under a resource type in a role definition and under
an action in a settings default; issue #17) are not checked.

Conditions cannot be changed once made: their attributes cannot be assigned, and
everything that reads a condition's value (its ``expression`` or
``configuration``, ``to_json``, ``explain``, and the operator function, which is
called with the configuration) gets a fresh copy, so changing what it gets changes
no condition. Policies and conditions have no instance ``__dict__`` (only slots),
so nothing can be stored in one to override their values or methods, and
``__init__`` cannot be run again on one that has been made. Out of scope:
``object.__setattr__`` on a policy's slots, reaching a node's children dict
through CPython internals (such as rich comparison of its read-only mapping or
``gc.get_referents``), and assigning ``RootPolicy.policy`` (a ``RootPolicy`` is a
user's mutable, per-request accumulator).

Subclasses of ``Expression`` and ``Operator`` are host implementations, like the
operator functions registered in settings: ``/policy`` carries only their base
condition (the CEL text, or the operator name and configuration), so a client
evaluates the base condition, not the subclass's own behaviour. The Python class
is part of a condition's identity, so merging never drops a subclass for its base
condition.

Invalid conditions
------------------

A condition the grammar does not allow, such as ``{"condition": 42}``, an operator
configuration whose ``"operator"`` is not a string, or an object in the list form
that is not a condition object, is kept as an *invalid* condition. Evaluating it
raises an error; it never allows.

Any key: ``"*"``
----------------

The key ``"*"`` matches any key at its level: any context in a settings default, any
action, or any resource type. ``{"http.GET": {"*": true}}`` is the same as
``{"http.GET": true}``, and ``{"*": ["app.Thing"]}`` allows every action on
``app.Thing``. ``"*"`` is therefore reserved and cannot name a context, action or
resource type, and writing an object into the context ``"*"`` is rejected (as for
contexts starting with ``__``).

A GET or HEAD list is restricted to the objects the list permission may be granted
on (issue #5). It is not restricted when the policy allows everything or grants the
listed permission in any context (``"*"``) without conditions. Otherwise it holds
the objects in the contexts that grant the permission outright, and, where a
condition may grant it (in a named context, in ``"*"`` or at the top level), each
object for which ``should_allow`` allows it, with the object as the resource. Grants
of other permissions do not widen a list. Evaluating a condition per object costs
one query for the candidate objects and one CEL evaluation for each of them.

The request itself has no resource, so for it a condition on the objects' fields is
``UNDETERMINED``, which ``IsAuthorized`` denies. It passes an undetermined GET or HEAD
only where a per-object check that fails closed follows and nothing answers before
it: ``list`` on an ``AccessControlledModelViewSet`` whose ``filter_backends``
include ``RbacFilter``, and views whose ``defers_to_object_checks(request)`` hook
returns ``True``. Other views and actions, including ``retrieve`` (whose conditional
responses are computed before the object check), still answer 403 to a user whose
only grant is conditional. Unless the list is unrestricted, objects stored in
``__SOME_CONTEXT__`` are not listed. As for object checks, the model must define
``to_cel()`` (returning the fields conditions read): evaluating a condition on a
model instance without it raises ``TypeError``.

Only the lookup of one object in ``AccessControlledAPIView.get_object`` (as in
``retrieve``), on a view one of whose ``get_permissions()`` passes only when an
``IsAuthorized`` in it passes (an ``IsAuthorized``, either operand of ``&``, both
operands of ``|``; not ``IsAuthorized | X`` where ``X`` may allow the object
alone, nor ``~IsAuthorized``), is narrowed by context only: to the contexts that may grant the
permission, outright or by a condition, or not at all where a condition applies in
every context. No condition is evaluated per row; the object check then decides the
object's condition once, and an object it denies is a 404 like a missing one. Every
other GET or HEAD queryset ``RbacFilter`` filters is filtered per object as a list
is, including a list whose URL has a keyword named like the lookup (e.g.
``groups/<pk>/things/``) and a detail action that lists objects with
``filter_queryset``. A view that does not subclass ``AccessControlledAPIView``, or
overrides ``get_object`` without calling ``super()``, or has no top-level
``IsAuthorized`` (e.g. ``AllowAny``), also filters its lookup per object, which is
slower but fails closed. A ``get_queryset()`` that calls ``filter_queryset`` runs
inside the lookup and gets the context-only scope; derive data from an unfiltered
queryset with ``access.filter_authorized`` instead. Filtering for GET and HEAD
uses the ``rbac_context`` column only for a model whose object checks read it
(no ``rbac_contexts`` of its own, the default ``contexts_for``); other models are
scanned per object (see *Models listed per object* below).

Listing and reading an object are different permissions (e.g. ``http.GET`` on
``app.Thing/list`` and on ``app.Thing``). A grant of only the list permission in any
context leaves lists unfiltered, so a list may include objects in contexts where
the user may not read them one by one, as with grants in named contexts (issue
#5).

A request on one object that the user may not make answers 404 Not Found if the
user may not read the object either (``http.GET`` on its resource type in one of
its contexts), whatever the method, and 403 Forbidden if the user may read it. A
404 for an object the user cannot read has the same body as one for an object that
does not exist (``{"detail": "Not found."}``), so it does not reveal that the
object exists. Reading is only what decides between 404 and 403: a grant of a
write without ``http.GET`` (e.g. ``http.PATCH`` only) still allows that write. An
update that would move the object into a context where the user may not write it
answers 403, since the user could read the object as it was. A request denied
before any object is looked up (e.g. no grant of the method in any context)
answers 403, the same for every object, and an unauthenticated request keeps DRF's
401 or 403. Do not grant write methods to anonymous users: an anonymous write on an
object they cannot read answers ``NotAuthenticated`` rather than 404, which a
missing object would get. For DRF views, ``AccessControlledAPIView`` makes this choice through
``is_readable(request, obj)``; front ends without permission classes use
``scoped_rbac.access.check_object_access``.


Evaluation
==========

Evaluating a policy for a request gives one of three decisions
(:class:`scoped_rbac.policy.Decision`): ``ALLOWED``, ``DENIED`` or ``UNDETERMINED``.
``UNDETERMINED`` means a condition could not be decided, for instance because there
is no resource yet or it lacks a value the condition refers to. The server allows a
request only when the decision is ``ALLOWED``; a client may choose to treat
``UNDETERMINED`` as "possibly allowed", for example when deciding what to offer a
user before a resource exists.

A policy is a tree of nodes (:class:`scoped_rbac.policy.PolicyNode`). A request's
keys are its context, action IRI and resource type IRI. Starting at the root and
stopping at the first ``ALLOWED``:

#. a node that allows everything is ``ALLOWED``;
#. the entry for the next key is evaluated with the remaining keys, then the
   ``"*"`` entry;
#. the node's conditions are evaluated, in order.

The decision is ``ALLOWED`` if any of these is, otherwise ``UNDETERMINED`` if any is,
otherwise ``DENIED``.

Conditions:

- A CEL expression is ``ALLOWED`` when it evaluates to ``true`` and ``DENIED`` when
  ``false``. An evaluation error (such as a missing variable, which includes any
  variable when there is no resource) or a non-boolean result is ``UNDETERMINED``.
  The resource's top-level members are the expression's variables. For a
  request (``scoped_rbac.access.policy_for``), so are the request's fields, below.
- An operator function is called with the resource and its configuration. A result
  of ``None`` is ``UNDETERMINED``; otherwise a truthy result is ``ALLOWED`` and a
  falsy one ``DENIED``. An operator can return ``None`` when it cannot tell, e.g.
  without a resource. It must not change the resource: for a write's
  request-level check that is the request body the view then saves, and for an
  object check the object itself. Changing it is a bug in the operator, and what
  it changed is saved (read with ``resource.get("owner")``, never
  ``resource.pop("owner")``).

``RootPolicy.evaluate(permission, context, resource)`` gives the decision,
``RootPolicy.should_allow`` is ``True`` only for ``ALLOWED``, and
``RootPolicy.explain`` also lists each condition evaluated to reach the decision,
with its own decision and message:

.. code-block:: python

   explanation = policy.explain(Permission("http.PUT", "app.Thing"), "ctx", draft)
   explanation.to_json()
   # {"decision": "denied",
   #  "conditions": [{"condition": "status == 'draft'",
   #                  "message": "Only drafts can be edited",
   #                  "decision": "denied"}]}

Merging policies (``sum_with``) is a logical OR and never changes the policies
merged.


Conditions that read the requester
----------------------------------

A condition may read who is asking. Evaluated for a request
(``scoped_rbac.access.policy_for(request)``, which every check of both front ends
uses), a condition's variables include the **request fields**, besides the
resource's members. By default there is one, ``requester``: ``{"iri": ...}``, the
``USER_IRI`` setting's IRI of the user, or ``null`` for an anonymous request.

.. code-block:: python

   [{"http.PUT": "owner == requester.iri"}]   # a grant condition

A role definition with this grant lets the owner PUT, and nobody else. Write it in
the list form: in the dict form, ``{"http.PUT": "owner == requester.iri"}``, a
string value is a resource type IRI, so that grants ``http.PUT`` on a resource type
of that name, and no condition. A grant whose condition reads the object's own
members (as ``owner == requester.iri`` reads ``owner``) is not enough for a
detail request with ``http.GET``: it is refused (403) before the object is looked
up unless some grant allows the method outright (in any context), and the
condition then decides per object (404 for one it does not allow). A condition
that reads only request fields (``requester != null``) is decided before the
lookup, so it is enough. A list is filtered by the condition.

The fields come from ``SCOPED_RBAC["REQUEST_FIELDS"]``, a callable or its dotted
path, called as ``hook(request, *, permission, context, resource) -> Mapping``. To
add fields, call the default and extend what it returns:

.. code-block:: python

   from scoped_rbac.access import default_request_fields

   def request_fields(request, *, permission, context, resource):
       fields = default_request_fields(
           request, permission=permission, context=context, resource=resource
       )
       fields["tenant"] = {"id": request.tenant.pk}
       return fields

   SCOPED_RBAC = {"REQUEST_FIELDS": "myapp.access.request_fields"}

- The hook's fields **win** over the resource's members of the same name and over
  any field of the request body, and are there even without a resource. A field
  named ``requester`` in a resource or a body is therefore shadowed. A hook that
  does not return ``requester`` (one that drops the default's fields) leaves
  ``requester`` readable from the resource or the body, so an application's hook
  should call the default and extend its result.
- ``context`` is the context checked, as a policy looks it up: its name, a
  ``str`` (a create's, those its body writes); ``SOME_CONTEXT`` (also a ``str``,
  ``"__SOME_CONTEXT__"``) for a check that names no specific context, such as a
  list's or a read's; or a non-``str`` placeholder for a context value that is not
  a ``str``. A hook must not assume a ``str``.
- ``permission`` is the permission checked. Rely on it, not on ``request.method``:
  the request is whichever first built the request's cached policy, a DRF
  ``Request`` or the ``HttpRequest`` it wraps, or the copy of an OPTIONS on which
  scrudful checks another method for ``Allow``.
- The hook is called lazily, when a condition first reads a field, so a policy
  with no condition never calls it. It is not cached: each evaluation of a
  condition builds its own fields and calls the hook again (it runs three times on one
  refused object check), so keep it cheap.
- A hook that raises, or returns something that is not a mapping, is logged at
  ``ERROR`` on the ``scoped_rbac.access`` logger. Every condition that reads a
  variable, a request field or a member of the resource, is then
  ``UNDETERMINED`` (the whole evaluation has no variables), so the request is
  refused (failing closed); a condition that reads none (``true``, an
  ``Operator``) still decides.
- A ``REQUEST_FIELDS`` setting that does not resolve to a callable (``None``, a
  value that is not callable, a dotted path that does not import) is handled as a
  hook that raises: logged at ``ERROR`` on ``scoped_rbac.access`` naming the
  setting's value, conditions reading a variable undetermined, the others decided.
- ``copy.copy`` and ``copy.deepcopy`` of the policy ``policy_for(request)``
  returns (a bound ``RequestPolicy``) stay bound to the same request.

When a request is refused, the ``message`` of each condition that did not allow
it is the refusal's **reasons**: ``AccessDenied(message=None, *, reasons=())`` has
``.reasons``, and ``scoped_rbac.access.refusal_reasons(request, permission,
contexts, resource)`` computes them. The 401 and 403 problems of both front ends
carry a ``reasons`` member, a list of strings, only when it is not empty. With
``UNIFORM_ERRORS`` off, it is added where the framework's body is a mapping. A 404
(``ObjectNotFound``) never carries reasons, as they would show that the object
exists. An ``AccessError`` subclass that does not call ``super().__init__`` has no
reasons (it answers without a ``reasons`` member), and, if it sets no ``message``,
the detail is its class's ``default_message``. A caller of the checks of
``scoped_rbac.access`` through ``sync_to_async`` should read ``exc.reasons`` inside
the synchronous call, as the reasons are worked out when read and only the ninja
blocks read them in the check's thread; otherwise use the blocks.

Computing reasons evaluates the conditions again, so it is deferred: a refusal
holds a function computing them (``reasons`` may be a function of no arguments),
called when ``.reasons`` is first read, as an error answer reads it. A refusal
that the request gets past costs nothing more: a context refusing an object
another of its contexts allows, a permission another overrules on DRF, a method
refused in an OPTIONS's ``Allow``. A refusal of the post-save check computes its
reasons before the save is rolled back, so they read the object as saved.

On DRF, ``IsAuthorized`` still returns ``False``, so ``|`` composition of
permission classes works; it records the reasons on the request, deferred
(``access.record_reasons`` and ``access.recorded_reasons``), and the problem reads
them. ``AccessControlledAPIView`` (and so every viewset of scoped-rbac) clears the
record before DRF's permission check and object permission check and after each
passes, calling ``super()`` so that a mixin after it in the bases has its own
checks run. A 401 or 403 carries the reasons an ``IsAuthorized`` of the refusing
check recorded, and none when the view's own code refuses after the checks
passed. A view that is not an ``AccessControlledAPIView`` does not clear it.

A known limitation: the record is cleared around the whole check, not before each
permission. With ``permission_classes = [IsAuthorized | X, Y]``, where ``X``
overrules ``IsAuthorized``'s refusal and ``Y`` then refuses without recording
reasons of its own, the 403 carries ``IsAuthorized``'s reasons. They are the
messages of the requester's own policy, never another user's. Clearing before
each permission would need DRF's loop reimplemented, which cuts off the
``super()`` chain of mixins after the view, or proxies around the permissions,
which break code that recognises ``IsAuthorized`` with ``isinstance``.


Conditional grants in lists and on the front ends
-------------------------------------------------

A list request has no resource when it is checked, so a user whose only list grant is
conditional has an ``UNDETERMINED`` decision at the request level. That passes only
for a list that is then filtered per object (a view for which
``AccessControlledAPIView.defers_to_object_checks`` is true: ``list`` with
``RbacFilter`` on ``AccessControlledModelViewSet``, and the ``crud_router`` list of
the ninja front end); every other request with a conditional-only grant is 403. The
list is the objects in the contexts granting the permission outright, plus each
object for which a condition grants it: one query for the candidates and **one CEL
evaluation per candidate**, so a conditional list grant costs time per object. A
model used under a field condition must define ``to_cel()``, returning the fields the
conditions read (a list over one without it raises ``TypeError``). A ``get_queryset``
that calls ``filter_queryset`` inside ``get_object`` gets the context-only scope
there, since the object's condition is decided once by the object check. Hidden
objects, 401/403/404 and conditional requests on the two front ends are described in
:ref:`Semantic HTTP`.


.. _writes-contexts-and-conditions:

Writes: contexts and conditions
-------------------------------

A PUT or POST is checked twice, on both front ends:

#. **Before the save**, at the request level, in the contexts the body writes. By
   default (``access.body_contexts``) that is the column it writes, its
   ``rbac_context`` (``""`` when a POST has none). A PUT without one keeps the
   object's where the write is checked after the save (DRF's ``ModelSerializer``
   update, ``crud_router``'s ``exclude_unset`` with ``save_checked``) and is
   checked as a PATCH: in ``SOME_CONTEXT``, then on the object's current contexts
   (``access.request_contexts``); through ninja's ``rbac_load`` alone it is
   checked in ``""``, the default its handler may write. A list
   ``rbac_context`` (a JSON array, or a list ``Form`` field in ninja, e.g. a bulk
   create writing an object in each) needs **each** of its values, each checked
   as the object written there: a condition reads that value as its
   ``rbac_context``, in the check of every value as in the check that one of
   the contexts allows the request (so ``rbac_context != 'secret'`` refuses
   ``["public", "secret"]``, and ``rbac_context in ['A', 'B']`` allows ``["A",
   "B"]``); a context a ``contexts_from`` names from elsewhere is checked with
   the body as it is. Each value of the list is a string: a number, bool or
   ``null`` in it names no context (only ``"*"`` reaches it). In a value's own
   check a condition reads that value, never the list: a cap on the size of a
   bulk write (``size(rbac_context) <= 2``) does not hold in a condition. Only
   in the check that one of the contexts allows the request does a context read
   the body as it is: one a ``contexts_from`` names from elsewhere, or one that
   is not a string (a number, bool or ``null`` of the list, which then fails
   closed). A body's ``rbac_contexts`` is not among them.

   At the request level, before any grant is evaluated (whatever the user's
   grants), a body is refused, in this order (after a 403 for contexts that
   cannot be read: in a cycle, or an array raising when read, which only code
   of your own makes): one naming a reserved context (``__``-prefixed,
   ``__SOME_CONTEXT__`` included, or ``"*"``) among the contexts it writes, those
   its ``contexts_from`` returns (400 ``reserved_rbac_context``); then one whose
   list ``rbac_context`` holds an array or object (``[["A"]]``, ``[{"a": 1}]``:
   it names no context; a 400 validation problem naming ``rbac_context``,
   ``invalid``); then one whose ``rbac_context`` is reserved, a string or a value
   of a list (400 ``reserved_rbac_context``), whatever its ``contexts_from``
   names, ``None`` included. That last refusal reads the literal ``rbac_context``
   key of a JSON object body: of a PUT or POST, and of a PATCH through ninja's
   ``rbac_load`` (after the object check, where a PATCH's destination is
   checked). Anywhere else (a PUT that keeps the object's context, DRF's PATCH,
   a list body of a bulk create, a field of your own aliased onto the column) a
   reserved context is caught by the check after the save (DRF's viewsets,
   ``crud_router``, ``save_checked``): nothing is stored, and the answer depends
   on the grants (a 403 or 404 first for a user who may not write the object
   there). A PATCH is checked in
   the contexts it writes too (only if it writes one: without it the object keeps
   its own), by ``rbac_load`` after the object check, as DRF's post-save check
   does. ``rbac_load`` takes ``post_save_checked``, and its ``item_check`` reads it
   from the load (``item_check(iri, load=load)``: one source for both):

   * ``False`` (the default, ``rbac_load`` alone, no ``save_checked``): what the
     handler may write is checked before the save, a PUT without
     ``rbac_context`` in ``""``, a PATCH in the contexts it writes. This is all it
     guarantees: the object is written only in a column the user may write.
   * ``True`` (the operation saves with ``save_checked``, as ``crud_router``
     does): DRF's exact order. A PUT without ``rbac_context`` keeps the object's,
     a PATCH's destination is checked after the body's validation, and
     ``save_checked`` checks where the object lands, a move told from the stored
     row.

   A model that writes several contexts names them in a ``contexts_from`` of its
   own (below), where **any one** allowed suffices. The resource conditions read
   is the request body.

#. **After the save**, in the contexts the object actually ends up in, in the same
   transaction (a denial rolls the write back): after an update, the method must
   be allowed in any one of the saved object's contexts (``contexts_for``) and, if
   its ``rbac_context`` changed (told from the stored row), in the new one; after
   a create, likewise in any one of the created object's contexts
   (``contexts_for``: e.g. a context its ``save()`` derives, its tags', or its
   parent's when ``contexts_for`` says so) and in its ``rbac_context`` column,
   which it writes as an update moving it does, whatever the body named (an
   object without contexts, such as a ``User``, is not checked). An unsafe write needs the permission where the object lands.
   The resource conditions read is the **saved object**: its
   ``to_cel()``, or ``cel_resource(request)`` where defined. A reserved context is
   refused first (400), then the permission (403). The user's grants are those
   from before the write (the request's policy is built before any save), so a
   write never grants its own check, e.g. a RoleAssignment a user creates for
   themself.

An object whose contexts are empty (e.g. a tagged object created without tags) is
granted by no role: after the save it is denied to everyone but a superuser.

A model with a writable multi-context field passes the contexts a body writes
through ``contexts_from``, so that any one of them allowed passes the request-level
check (the post-save check then reads the contexts the object ends up in). It must
return **only the contexts the body actually writes**: no ``""`` default for a
column the body omits or the model doesn't have, which would let a user who may
write in ``""`` pass the check for a body that writes only other contexts. A body
that writes no context gets ``None`` (the contract of every ``contexts_from``):
a POST is then checked in ``""``, a PUT in ``""`` (``rbac_load`` alone) or as
keeping the object's context (with ``post_save_checked``), a PATCH not in a
destination. An empty list is refused. The contexts may be given in any sequence
(a ``list``, a ``tuple``, a sequence of your own, ...: ``bodies.is_array``) but a
string, which is one context: a ``str``, ``bytes``, ``bytearray``,
``memoryview`` or ``UserString`` (subclasses included, such as a ``StrEnum``
member), a string-like sequence of your own (one whose first item is of its
own type, one long and equal to its own first item), or a lazy value (a
``django.utils.functional.Promise`` or ``LazyObject``, such as a
``SimpleLazyObject``, even one standing for a list), which is never evaluated:
an array is told by its type. A value that cannot be iterated (a number) is one
context too. A context that is itself an
array stands for each of its own; contexts nested in a cycle, nested deeper than
100 000, or that raise when read are refused (403), as are contexts a
``contexts_from`` returns that cannot be read.

**A context name is a** ``str``. Each context is read as a name
(``access.context_name``): a ``str``, subclasses included, is the exact ``str``
of its characters (a ``StrEnum`` member as its value). Any other value names no
context, so only a grant in every context (``"*"``) reaches it, and it is never
reserved: a lazy string (``gettext_lazy``, ``lazystr``), a ``UserString``, an
object passing as a ``str`` (``SimpleLazyObject``), ``bytes``, a number, a value
of your own (even one that hashes and compares as a string). Such a value is not
read (no ``str()``; a lazy one's function is not called). The first value of
each type is logged at WARNING, once per process (a type told by its module and
name), naming its type but not its value, so the log stays bounded whatever a
request sends. Give ``str`` contexts: a ``contexts_for`` or ``contexts_from``
holding a lazy string returns ``str()`` of it. An object's contexts (``contexts_for``) are read by the same names, but not
flattened: an array among them names no context. An
``IsAuthorized.has_context_permission`` of your own still gets each context as
its ``contexts_for`` gives it.

**A** ``contexts_from`` **reads the body the view then saves, and must not change
it.** It gets the request body itself, not a copy (DRF's ``request.data``,
ninja's parsed body), as operator functions do: ``body.pop("rbac_contexts")`` or
``body.setdefault("rbac_context", "")`` in a ``contexts_from`` changes what is
stored after the check, which is a bug in that ``contexts_from``; read the body
(``body.get("rbac_contexts")``) and build the contexts in a value of its own.

.. code-block:: python

   from scoped_rbac import access, bodies

   @access.contexts_of_each  # a list body: the union of its objects'
   def contexts_from(body):
       if "rbac_context" not in body and "rbac_contexts" not in body:
           return None  # the body writes no context
       contexts = body.get("rbac_contexts", [])
       contexts = list(contexts) if bodies.is_array(contexts) else [contexts]
       if "rbac_context" in body:  # only if the model has this column
           contexts.insert(0, body["rbac_context"])
       return contexts

   # DRF: a classmethod of the viewset's serializer class
   class ProjectSerializer(serializers.ModelSerializer):
       @classmethod
       def contexts_from(cls, body):
           return contexts_from(body)

   # ninja: the item and create operations' building blocks
   load_project = rbac_load(Project, IRI, contexts_from=contexts_from)
   check = item_check(IRI, load=load_project)          # item operations
   create_check = item_check(IRI, contexts_from=contexts_from)  # the create
   router = crud_router(..., contexts_from=contexts_from)

An operation with a multi-context ``contexts_from`` **must save with
``save_checked``** (``crud_router`` and the DRF viewsets always do): any one context
allowed passes the request-level check, and only the post-save check sees where the
object lands (with ``rbac_load`` alone, a body writing ``["", "B"]`` from a user
who may write only in ``""`` is allowed by design, any one suffices, but no check
would refuse a write that lands it elsewhere than the body said).

**Multi-context objects: any one context suffices.** An object in several contexts
(``rbac_contexts``, or a ``contexts_for`` of your own) may be written by a user who
holds the permission in any one of them. We don't want to prevent authorized work,
and which of an object's contexts should govern a write is an ambiguity that can
only be resolved by design and policy on the customer side, to prevent the
ambiguity: model the contexts, and grant the roles, so that holding a permission in
any one of an object's contexts is meant to allow it.

**Conditional grants must hold for the saved object** as well as for the body, since
the post-save check evaluates them on the object. ``RoleAssignment`` therefore gives
conditions its ``user`` and ``role`` IRIs as the API's bodies carry them (the
``USER_IRI`` setting's IRI, and the role's detail URL on the front end serving the
request), next to ``rbac_context``, ``user_id`` and ``role_id``: a delegation grant
such as ``{"http.POST": {"rbac.RoleAssignment": {"condition":
"role.endsWith('/roles/7/')"}}}`` ("may assign role 7") holds before and after the
save, on both front ends. An operator function still gets the object itself
(``policy.RequestResource`` hands CEL the fields and operators the instance).

**A RoleAssignment's references are not visibility-checked, by design.** An
assigner may point an assignment at any Role (and at any user), whatever contexts
they may read: the role or user IRI of a body is resolved without a check of the
user's grants on it. So a body naming a role or user that does not exist is a 400
(``"Not a role of this API."``, ``"Not a user of this API."``) where one that
exists is not, which tells an assigner which primary keys exist. This is a
deliberate consequence of that decision, the same on both front ends; grant
``http.POST`` / ``http.PUT`` on ``rbac.RoleAssignment`` accordingly.

**Deleting a Role deletes its assignments, wherever they are.** A
RoleAssignment's ``role`` cascades: whoever may ``DELETE`` a Role (in the Role's
context) removes every assignment of it, in every context, including those they
have no rights in, which the delete does not check. Grant ``http.DELETE`` on
``rbac.Role`` only where that is acceptable (a GitLab issue tracks a check).

**Models listed per object**: a model without an rbac_context column (contexts
only from ``rbac_contexts``, e.g. relations), a model with the column that also
defines its own ``rbac_contexts`` (a class attribute such as a property, or a
queryset annotation: ``access.listed_per_object``), which the object checks read
instead of the column, and any model with a custom ``contexts_for``. Their lists
show exactly what a detail request shows: a list reads each object's contexts
(``contexts_for``) and keeps it if any one of them grants the list, outright
without evaluation or by a condition evaluated with the object as the resource;
an object with no usable contexts is not listed (its detail is a 404). The scan
is exact, and every object it examines counts against
``CONDITIONAL_LIST_MAX_ROWS`` (a 400 ``conditional_list_too_large`` past it),
also under a grant in every context (``"*"``); only a superuser's list is not
scanned (nor limited). A large table needs an ``rbac_context`` column and the
default contexts, listed in SQL. A detail lookup is not narrowed by context: the
object check decides that one object. A ``contexts_for`` is custom when it is
declared: DRF, an ``IsAuthorized`` subclass that overrides ``contexts_for``
(even one that only returns ``super()``'s: overriding it opts into per-object
listing); ninja, a ``contexts_for=`` other than ``access.object_contexts``
passed to ``crud_router``, ``rbac_load``, ``list_check`` or ``authorized_list``.
With the default contexts a model with the column and no ``rbac_contexts`` of
its own is filtered by the column in SQL. An object's reserved contexts
(``__``-prefixed, ``"*"``, normalised or not) grant nothing, in lists and object
checks alike (``access.usable_contexts``): an object whose only contexts are
reserved has none, so only a superuser may read, act on or list it (404 to
everyone else).

``contexts_for`` is called once per object, so the view's queryset should
prefetch the relations it reads (``prefetch_related("tags")``) and
``rbac_contexts`` should read the prefetched rows, or a list costs a query per
object. Read them only if they came from the instance's own database
(``row._state.db == self._state.db``), else query that database: a read router
may send a prefetch to a replica, which cannot see the write a post-save check is
checking (the test model ``ExampleTaggedContextsModel`` does this).

Objects stored in a reserved context are hidden, whatever the policy (a grant or
condition in ``"*"``, a superuser's):

* every detail request, for every method, on both front ends, answers 404 for an
  object whose ``rbac_context`` is reserved, normalised or not
  (``access.stored_in_reserved_context`` on the fetched object; the lookup's own
  query also excludes the plain forms);
* lists exclude, in their own query (``access.exclude_reserved``), the plain
  forms: an ``rbac_context`` starting with ``__`` or equal to ``"*"``.

A context reserved only once normalised (e.g. ``"\u200b__x"``, ``"\uff0a"``,
``" __x"``) is refused at every write through either front end, so it can be
stored only by writes that bypass them (the ORM, the admin, fixtures): such a row
may appear in a list (model-level validation would prevent storing it: GitLab
#47), though every detail request answers 404 for it.


Wire format
===========

``GET /policy`` returns the user's policy (``RootPolicy.to_json()``) in a format with
exactly three levels of keys, context, action IRI and resource type IRI, for clients
to evaluate as the server does. At each level the keys are names or ``"*"``, and a
client unions the entry for the name with the ``"*"`` entry. A leaf (at the resource
type level) is ``true`` or ``{"conditions": [<condition>, ...]}``, where each
condition is written as in policy JSON, with its message if it has one.

- Grants that apply whatever the remaining keys are under a chain of ``"*"`` keys:
  a superuser's policy is ``{"*": {"*": {"*": true}}}``, and a role
  ``[{"http.DELETE": "status == 'draft'"}]`` assigned in ``ctx`` gives
  ``{"ctx": {"http.DELETE": {"*": {"conditions": [{"condition": "status == 'draft'"}]}}}}``.
  Such conditions are listed after those already at the end of the chain (from the
  node's ``"*"`` entry), as they are evaluated after them: settings defaults
  ``[{"condition": "a == 1"}, {"*": {"*": {"*": "a == 2"}}}]`` give
  ``{"*": {"*": {"*": {"conditions": [<a == 2>, <a == 1>]}}}}``.
- Entries for names are not expanded with what the ``"*"`` entry at their level
  grants: a client must union the named entry and the ``"*"`` entry at each level.
- An invalid condition is ``{"invalid": <its value>, "kind": "cel"}`` (a CEL
  expression that is not a string) or ``{"invalid": <the configuration>, "kind":
  "operator"}`` (an operator whose name is not a string), with its message if it
  has one. A client must treat evaluating one as an error, never as allowing.
- Leaves that grant nothing, and then empty objects, are left out; a user with no
  grants gets ``{}``.
- Keys are sorted. ``__SOME_CONTEXT__`` appears as an ordinary context.

``RootPolicy.from_json(wire)`` reads the format back into a policy, for clients and
tests. For a policy whose conditions are plain ``Expression`` and ``Operator``
instances, ``RootPolicy.from_json(policy.to_json())`` evaluates and explains every
request as the original does (and raises where the original raises), and
``to_json`` is a fixpoint. A policy holding a subclass next to its own base
condition keeps both on the server but reads back as one base condition.

Policies are immutable, so copies of them are the policies themselves; they can be
pickled. The policy ``policy_for(request)`` returns, a ``RequestPolicy`` bound to
the request, pickles as a plain ``RootPolicy`` of the same grants, without the
request: read back, its conditions do not get the request fields. Its
``from_json`` likewise returns a ``RootPolicy``.

A condition may read ``requester``, which the wire format does not carry: a client
evaluating conditions itself supplies ``requester`` (and any other request field
the server's hook gives) from its own IRI, as ``{"iri": <the user's IRI>}``, or
``null`` when anonymous. The format of ``/policy`` is unchanged.

``/policy`` is available to every user, and shows them their policy in full,
including the configuration of every operator condition in it: do not put secrets
in operator configurations.

For example, an editor role assigned in ``project-1``:

.. code-block:: json

   {
     "__SOME_CONTEXT__": {
       "http.GET": {"app.Thing": true},
       "http.PUT": {"app.Thing": {"conditions": [{"condition": "status == 'draft'"}]}}
     },
     "project-1": {
       "http.GET": {"app.Thing": true},
       "http.PUT": {"app.Thing": {"conditions": [{"condition": "status == 'draft'"}]}}
     }
   }

Conformance fixtures
--------------------

``tests/conformance`` in the source repository holds language-neutral test cases,
generated with this engine, for other implementations: policies given as policy JSON
or in the wire format, their expected wire format, and requests with their expected
decisions and explanations. Its ``README.md`` describes the format.

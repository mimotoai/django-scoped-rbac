# Semantic HTTP for DRF and django-ninja: design

Status: draft for review · 2026-10-25

## Intent

django-scoped-rbac was always meant to implement the
[semantic-http-spec](https://gitlab.com/dcharbon/semantic-http-spec) (local
checkout `~/dev/semantic-http-spec`, revision **0.1**). scrudful defines the
interfaces for that spec: conditional requests, schema and JSON-LD context
`Link`s, the OPTIONS "HTTP Schema Resource" and the list envelope. scrudful 0.5.0
implements Semantic HTTP 0.1 for DRF, django-ninja and FastAPI.

This project gets **two first-class front ends, DRF and django-ninja, both
compliant with Semantic HTTP 0.1 through scrudful (0.6, see section 0)**. An adopter chooses
DRF, ninja, or both in one Django project. ninja matters because its typed
(Pydantic) schemas make it easy to describe resources precisely, which is the
groundwork for lifting JSON to RDF through JSON-LD.

The owner's downstream app (a Flask → ninja port) is only why this is happening
now. It is **not** a goal, and nothing here is shaped around it.

## Goals

1. **Adopters get, for free and to the extent possible:**
   - authorization on every method;
   - list filtering to the contexts they may act in;
   - full Semantic HTTP 0.1 compliance.

   They get hooks for the details only they can supply (resource type IRI,
   JSON-LD context, and so on).
2. **Parity:** for the same request against the same data, the DRF and ninja
   front ends answer with the same status, the same significant headers
   (`ETag`, `Last-Modified`, `Link`, `Location`, `Allow`,
   `Content-Type`) and the same body.
3. **Uniform, compliant errors by default** in both front ends, including the
   errors the framework itself produces (validation, authentication, 405,
   parse errors). This uniform handling can be turned off (opt-out).
4. scoped-rbac's own endpoints (roles, role assignments, the user's policy)
   are served compliantly by both front ends and are the reference example of
   how to fill in the hooks.
5. Adopt the latest scrudful (currently locked at 0.2.0). That means the
   **0.6** release produced by the upstream prerequisite (section 0).
6. Implement the two recorded but unimplemented decisions, #13 (deny and log a
   configuration error for a view without a resource type IRI) and #5 (list
   filtering per specific permission), in the new core. Both front ends then
   get them once, and the conformance suite checks them (owner decision,
   2026-10-25).

## Non-goals

- Anything specific to the owner's downstream app, or to scrud-django.
- Doing the JSON-LD → RDF lift itself. This project ships JSON-LD contexts and
  schemas, and the hooks for adopters to supply theirs. It does not interpret
  RDF.
- Changing the policy algebra, CEL semantics or the `/policy` wire format
  (`policy.py`, `cel.py`, `docs/policies.rst`, `tests/conformance/`). The one
  exception is the #5 fix to `RootPolicy.get_contexts_for` (its `FIXME`): it
  must filter by the specific permission, and it must leave `should_allow`,
  `to_json` and the wire format unchanged.
- Revisiting authorization decisions already made (see "Fixed behaviour" below).
- Async ninja handlers (*my call*: `policy_for` and the post-save re-check do
  synchronous database work. Async support can be a later addition.)
- Exposing users. `UserViewSet` is not routed today and stays unrouted, with
  no ninja counterpart, until #15 is resolved (*my call*).
- FastAPI.

## Anti-goals (failure even if it "works")

- **DRF and ninja behaving differently for the same request.** This is the
  owner's main anti-goal. A difference that the shared conformance suite (below)
  can't detect still counts as a failure. The suite is how parity is proven.
- Any 304, 400, 412 or 428, or any `ETag` / `Last-Modified`, computed before
  authorization, or from an object that authorization didn't approve. This is
  scrudful's central rule, and today's DRF viewsets break it (#14).
- A framework-neutral authorization path that silently differs from the
  existing DRF semantics listed under "Fixed behaviour".

## Current state (facts)

- `pyproject.toml`: `scrudful>=0.2.0` (locked 0.2.0), `djangorestframework>=3.15`
  as a hard dependency. Python ≥3.11, Django 5.2.
- Routed endpoints (`src/scoped_rbac/urls.py`): `roles`, `role-assignments`
  (DRF `DefaultRouter`), `user-rbac-policy/`.
- `rest.py`: only `RoleViewSet` is `@scrudful_viewset`. Its `etag_func` /
  `last_modified_func` use an unscoped `get_object_or_404` (#14).
  `RoleAssignmentViewSet` declares `Meta.etag_func` but isn't decorated, so
  those callbacks never run.
- Authorization lives in DRF-shaped classes: `IsAuthorized`
  (`permissions.py`), `RbacFilter` (`filters.py`), and
  `AccessControlledModelViewSet.perform_create` / `perform_update` (transaction,
  post-save re-check via `get_post_save_permissions`, reserved-context and
  primary-key checks, rollback on denial).
- `policy_for(request)` caches the policy on the request object and works on any
  object with `.user`.
- Serializers are `HyperlinkedModelSerializer`s, so a related object is shown as
  its URL. `Role`/`RoleAssignment` have `etag` and `modified_at` columns.
- Docs `resource_envelope.rst`, `paging.rst` and the `*_collection.rst` pages
  describe a 2019-era envelope that scrudful 0.5.0 doesn't produce.
- scrudful 0.5.0 (`~/dev/scrudful`, `docs/source/ninja.rst`):
  - `scrudful.ninja` has `@scrudful(load=...)` (validators come from the
    authorized object), `scrudful_create` (201 with validators),
    `scrudful_list` (paginated scrud list envelope, `page` / `page_size`),
    `Entity`, `error=`, `add_error_links`, and `ScrudfulRouter` (OPTIONS).
  - `scrudful.rest_framework` has entities, `error=` and `exception_handler`,
    but **no** `load`-style validators, no 201 validators and no list envelope.
    scrudful#2 tracks porting the first two (not the envelope) from ninja.
  - `scrudful/examples/ninja` models a `Role` scoped by `rbac_context` and was
    written so that "a scoped-rbac ninja layer could be written against it
    without working around anything."
- The spec publishes RFC 9457 problem-details schema and context:
  `https://w3id.org/semantic-http/0.1/problem-details.schema.json` and
  `…/problem-details.context.jsonld`.

## Fixed behaviour (owner decisions, do not re-litigate)

- Unsafe writes need permission in the destination context. List filtering is
  per specific permission (#5, decided but **not yet implemented**: today
  `get_contexts_for` ignores the permission, and `RbacFilter` filters only
  GET, so HEAD lists are unfiltered. This rework implements it.)
- For an object in several contexts, permission in **any one** of them is enough.
  An object with no contexts is available only to superusers.
- Role definitions apply in every context they are assigned in.
- A view without `resource_type_iri_for` under `IsAuthorized`: deny and log a
  configuration error (#13, decided but **not yet implemented**: today
  `IsAuthorized` allows such views. This rework implements it. Under
  `DEFAULT_PERMISSION_CLASSES = [IsAuthorized]` this makes DRF's API root and
  every non-RBAC view return 403, so the CHANGELOG needs a migration note. In
  ninja there is no global permission class, so the equivalent is an RBAC
  operation declared without an IRI, which is an error at declaration time.)
- The post-save check runs only the RBAC permissions (`IsAuthorized`), against a
  fresh copy read from the write database, and a denial rolls back the save.
- Contexts starting with `__` and the context `"*"` are reserved: writes into them
  are rejected (400). A primary key change through an update is rejected (400).
- Every grant is also added under `SOME_CONTEXT`, so that "allowed in any
  context" checks (list, create) work.

## Design

### 0. Prerequisite: scrudful 0.6 (owner decision, 2026-10-25)

scrudful's DRF gaps are filled **upstream in scrudful**, not in this repo, and
released as scrudful 0.6 before the DRF front end here depends on them. That
keeps scrudful the single implementation of the spec. Work in `~/dev/scrudful`:

- **scrudful#2:** load-style validators for DRF (validators and preconditions
  computed from the object `get_object()` returns, after the object checks),
  201 validators, and request/response entities.
- **A new issue:** the scrud list envelope for DRF, identical to
  `scrudful_list`'s, with the same `page` / `page_size` parameters, defaults and
  limits.
- **A new issue:** a hook for the body of scrudful's own 400/412/428
  responses in every adapter, so scoped-rbac can make them full RFC 9457
  problem details (`type`, `title`, `status`, `detail`) instead of
  `{"detail": ...}`.

Each is a normal scrudful MR with its own review. scrudful's FastAPI parity
(scrudful#3) is not part of this.

### 1. Packaging

- Extras: `django-scoped-rbac[drf]` (djangorestframework, `scrudful[drf]`) and
  `django-scoped-rbac[ninja]` (django-ninja ≥1.7,<2, `scrudful[ninja]`). Both
  extras may be installed together.
- `scoped_rbac.policy`, `cel`, `conf`, `models`, `registry` and the new neutral
  core (section 2) import with **neither** framework installed. A test checks
  this in a subprocess, the way scrudful checks it.
- Pin `scrudful>=0.6,<0.7`.
- Existing DRF import paths (`scoped_rbac.rest`, `scoped_rbac.permissions.IsAuthorized`,
  `scoped_rbac.filters.RbacFilter`, `scoped_rbac.urls`) keep working for
  adopters who install `[drf]`. *My call:* modules move only if needed to make
  the core import without DRF, and the old names stay as re-exports.

### 2. Framework-neutral core

A new module (name left to the builder) holds every authorization and write rule
that today lives inside the DRF classes. It works on a Django `HttpRequest`-like
object (anything with `.user` and `.method`) plus the resource type IRI. The
operations it needs:

- **Authorize an object for the request's method.** This is
  `IsAuthorized.has_object_permission` + `has_context_permission` without the
  view.
- **Authorized queryset**, which is `RbacFilter`'s logic.
- **Authorize a create or replace from the body's contexts.** This is
  `IsAuthorized.has_permission`, with `contexts_from` as a hook.
- **Save with re-check:** run a save callable inside `transaction.atomic` on
  the model's write database, then re-read the object fresh. Reject a changed
  primary key, re-run the RBAC check on the fresh copy, including permission
  in a changed `rbac_context`, and reject reserved contexts. Any failure rolls
  back. This is `perform_create` / `perform_update` / `_persisted_instance` /
  `_written_contexts` without DRF.
- Errors raised as framework-neutral exceptions (denied, not found,
  reserved context, primary key changed). Each front end maps them to its
  responses.

The DRF classes become thin wrappers over this core, and the ninja front end is
built on the same core.

Test strategy (*my call*): first extract the core with **no behaviour change**,
with the existing DRF suite passing unchanged, which shows the extraction
preserves today's semantics. Only then make the decided behaviour changes,
each in its own step: #13, #5, section 3, conditional writes (428 without a
precondition), the list envelope and problem+json errors. Each step updates
exactly the existing tests that encode the old behaviour (for example
`tests/helpers.py`'s `assert_permission_denied`, the `results`-based list
tests) and records the change in the CHANGELOG.

### 3. Hidden vs. missing, and check order (*my call*: a DRF behaviour change)

Today a DRF `GET` on an object the user may not read gives 404 (filtered
queryset), but a `PUT`/`DELETE` gives 403 (unfiltered queryset, then the object
check). That reveals that the object exists. Both front ends will instead do
the following, in scrudful's "no PUT-create" pattern:

- The request's method is allowed on the object: proceed, whether or not the
  user may read it. Write-only grants such as `{"http.PATCH": [...]}` keep
  working, as `tests/test_destination_derived_contexts.py` expects.
- The method isn't allowed, but the object is readable (`http.GET` in any of
  its contexts): **403**.
- The method isn't allowed and the object isn't readable, or the object
  doesn't exist: **404**.
- Preconditions (304/400/412/428) are evaluated **only after** both checks pass.
  scrudful's `load` (ninja), or its DRF equivalent, performs both checks.
- PUT does not create. Creation goes through POST to the collection.

### 4. DRF front end

- Adopt scrudful 0.5.0. Every scoped-rbac viewset, and
  `AccessControlledModelViewSet` for adopters, is scrudful-decorated, with
  validators computed from the object `get_object()` returns after the checks
  above. That fixes #14 for `RoleViewSet` and `RoleAssignmentViewSet`.
- The list response is the same scrud list envelope, with the same `page` /
  `page_size` parameters, defaults and limits, that `scrudful_list` produces
  for ninja.
- 201 responses carry `Location`, `ETag`, `Last-Modified` and the item's Links,
  as `scrudful_create` does for ninja.
- The load-style validators, 201 validators and list envelope come from
  scrudful 0.6 (section 0), not from code in this repo.

### 5. ninja front end

- Built on `scrudful.ninja`: `ScrudfulRouter`, `@scrudful(load=...)`,
  `scrudful_create`, `scrudful_list`, `add_error_links`.
- scoped-rbac provides the ninja building blocks that correspond to
  `AccessControlledModelViewSet`:
  - a `load` factory (the object check from section 3);
  - an authorized-queryset helper for list handlers;
  - a create/replace authorization helper;
  - a save-with-re-check helper.

  It also provides a way to mount scoped-rbac's own routers (roles,
  role assignments, policy). The exact API (a router factory, a base class,
  or helper functions) is left to the builder, but it must make the secure
  path the easy one, as `load` does in scrudful.
- Pydantic schemas for Role and RoleAssignment produce exactly the same
  representation as the DRF serializers (section 6, "References").
- Methods served: item `GET`, `HEAD`, `PUT`, `PATCH`, `DELETE`; collection
  `GET`, `HEAD`, `POST`; `OPTIONS` everywhere. The same set applies in DRF.
- The user is resolved from `request.user` (Django's authentication
  middleware), as `policy_for` does today. A hook lets ninja auth classes
  supply the user instead (*my call*).

### 6. The shared contract (both front ends)

| Concern | Behaviour |
|---|---|
| Success Links | Schema Link (`rel="describedby"`, `application/schema+json`) and JSON-LD context Link on every 2xx with a body, as scrudful 0.5.0 sends them. |
| OPTIONS | The 0.1 HTTP Schema Resource, from scrudful. *My call:* OPTIONS goes through the API's authentication but needs **no RBAC grant** (no `http.OPTIONS`), in both front ends. This is a DRF behaviour change: today it can return 403. ~~The body lists the methods the endpoint serves, not filtered per user, because the spec's "SHOULD NOT list methods not available to the requester" is a SHOULD and filtering would need `Vary`.~~ *Superseded (scrudful 0.10, owner decisions 2026-11-05):* OPTIONS is a 204 without content linking the HSR, which a GET serves, the same for everyone; `Allow` lists the methods this requester may use (each method's checks, as DRF makes them; a PUT or POST whatever the conditions on its body; an unreadable object the 404 of a missing one once some method passes its request-level check, `crud_router` matching DRF through an `allowed` hook). No `Vary` is needed: a response to OPTIONS is not cacheable (RFC 9110 §9.3.7). |
| References | *Owner decision:* `role` and `user` are **absolute IRIs**, in and out. `role` is the IRI of the scoped-rbac role resource. `user` comes from an adopter hook (user → IRI and IRI → user), which defaults to a URN built from the primary key. No user endpoint is needed. With both front ends mounted, each accepts the other's role IRIs as input, and the IRI a body emits is the serving front end's own (normalized by the conformance suite). The current `HyperlinkedModelSerializer` shape, which links to an unrouted `user-detail`, is replaced. |
| Conditional | scrudful's 304 / 400 / 412 / 428, only after authorization (section 3). |
| Lists | scrudful's list envelope, `page` / `page_size`, filtered to the authorized contexts. |
| Errors | RFC 9457 `application/problem+json` (with `type`, `title`, `status`, `detail`) with the spec's problem-details schema and context Links, for scoped-rbac's errors, scrudful's errors (through the section 0 hook) and the framework's own errors (validation, 401/403 auth, 404, 405, parse errors). *My call on reach:* this covers what the front end's own error handling sees, meaning DRF's `EXCEPTION_HANDLER` and the ninja API's exception handlers, plus ninja's 405s for paths it routes. Site-wide responses (Django's unmatched-URL 404, 500 pages) are out of scope, because changing them would also affect the admin and HTML pages. The docs show how to add a `handler404` / `handler500` limited to the API prefix. |
| Validation errors | **400** (*my call*: RFC 9110 fits malformed content, and DRF adopters already expect it). The field errors go in a problem-details extension member, in one shape across frameworks (shape left to the builder). |
| Schemas | Each resource's JSON Schema is served at a URL the schema Link points to. scoped-rbac's own resources ship a **canonical** schema that both front ends conform to. For adopter resources, the schema is generated (ninja from Pydantic, DRF from the serializer) and can be overridden (*my call*). *My call:* schemas are registered by **resource type IRI**, one per IRI. A resource served by only one front end uses that front end's generated schema. A resource served by both must have an explicitly supplied schema, and a missing one is a configuration error at startup. The parity guarantee covers scoped-rbac's own endpoints and the adopter worked example, which serves one model through both front ends. |
| JSON-LD | scoped-rbac ships context documents for Role, RoleAssignment and the policy document, and serves them. Adopters supply a context URL or callable per resource (the hook). |

The schema and context documents are served once, independent of front end,
so both frameworks' Links point at the same URLs (*my call*). The URL layout is
left to the builder.

### 7. Adopter hooks

Required: the resource type IRI (as today), and the JSON-LD context
(URL/callable) for their resource. Optional, with defaults:

- validators (default: the model's `etag` / `modified_at` if present);
- the JSON Schema (default: generated);
- `contexts_from` / `contexts_for` (as today);
- the error entity;
- the user resolver (ninja).

### 8. Opt-out of uniform errors

One setting under `SCOPED_RBAC` turns off the uniform error handling
(section 6), and each framework's native error responses come back.
*My call:* the setting is all-or-nothing per front end. The authorization,
conditional and Link behaviour can't be turned off.

### 9. Conformance suite (how parity is proven)

- A single suite of HTTP exchanges (request in, status/headers/body out),
  written once and run against a DRF-mounted and a ninja-mounted copy of the
  same test project, using the same data and users. It covers every row of
  section 6, every rule in "Fixed behaviour", and section 3.
- It also runs with **both** mounted at once: the same `RoleAssignment`s apply,
  and an `ETag` from one front end is valid on the other.
- Comparison ignores only values that legitimately vary (host-relative URLs
  under different mount prefixes, `Date`). Everything else must match exactly.
  *Owner decision (2026-11-05, scrudful 0.10):* the target of the HTTP Schema
  Resource link also varies. scrudful serves each front end's HSRs at URLs of
  its own (DRF by URL name at the root, ninja by path under the router), so the
  exchanges mask that target only; its relation and type are compared, and
  `test_parity.test_same_http_schema_resource` compares the HSR documents
  themselves, which must match exactly.
- New tests use plain pytest (Django test client or similar), not safetydance.
  Existing safetydance tests are kept as they are (*my call*).

### 10. Docs, CHANGELOG, release

- Rewrite the envelope, paging and collection pages for the 0.1 shapes, and add
  a ninja guide parallel to the DRF one, with a worked adopter example
  (a `Project` model) for each.
- CHANGELOG: breaking changes (Link `rel`, OPTIONS body, list envelope,
  problem+json errors, 404-for-hidden on writes, DRF now an extra). This is a
  minor version bump, done with the `release` skill.
- *My call:* DRF and ninja ship together in one release, so parity is never
  broken in a published version.

## Left to the builder

- The neutral core's module and function names, and how the DRF classes wrap it.
- The ninja building blocks' API (section 5), as long as the secure path is the
  easy one.
- The URL layout for schemas and contexts.
- The extension member shape for validation errors.
- How the conformance suite is organized and how it normalizes mount prefixes.
- The order of the work, provided parity holds at release.

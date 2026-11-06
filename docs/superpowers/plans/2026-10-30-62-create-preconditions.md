# Create Preconditions (#62) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Revised 2026-11-05** for scrudful 0.10 (adopted on `feat/scrudful-0.10`): scrudful 0.9
closed dcharbon/scrudful#9 and evaluates a create's preconditions itself, against the
list validators (DRF `Meta.list_etag_func` / `list_last_modified_func`; ninja
`scrudful_create(list_load=, list_etag_func=, list_last_modified_func=)`). This plan no
longer evaluates preconditions in scoped-rbac: it supplies the per-requester list
validators, the lock and the transaction. The owner decisions are unchanged.

**Goal:** A POST to any scoped-rbac list (DRF `AccessControlledModelViewSet`, ninja
`crud_router`, so `roles/` and `role-assignments/` included) evaluates `If-Match`,
`If-Unmodified-Since` and `If-None-Match` against the list as the requester would GET
it, atomically with the create (with respect to other conditional creates); lists gain
per-requester `ETag` / `Last-Modified`.

**Architecture:** A framework-neutral module `scoped_rbac/conditional.py` holds the list
validators (one definition for both front ends), the "which preconditions need
validators" rule and the collection lock (a `CollectionLock` model, one row per model
label). Each front end hands the validators to scrudful, takes the lock in its list
validator callback for a POST that needs them, and runs a conditional POST in one
transaction so the lock is held until the create commits.

**Tech Stack:** Django 5.2, DRF, django-ninja 1.7, scrudful 0.10, pytest + pytest-django,
PostgreSQL 14 (new CI job), psycopg 3.

**Spec:** GitLab issue dcharbon/django-scoped-rbac#62, plus the owner decisions
(2026-10-30) recorded below. scrudful's contract: `scrudful.rest_framework`
(`ScrudfulViewFunc` "Create", "Concurrency") and `scrudful.ninja` ("Create").

## Owner decisions (2026-10-30, don't re-litigate)

1. Lists get per-requester validators on both front ends; a GET of a list then sends
   `ETag` / `Last-Modified` and answers `If-None-Match` with 304.
2. The fix is in the shared code: every `AccessControlledModelViewSet` and every
   `crud_router`. CHANGELOG entry marked **Breaking** (a POST carrying a stray If-* header
   can now be 412/400).
3. Atomicity: a new lock-row model, taken only when a precondition needs the list's
   validators.
4. A `test-postgres` CI job (postgres:14 service) runs the PostgreSQL-only tests.

## Global Constraints

- Both front ends give identical answers for the same request: the validators are
  computed by `conditional.py` only; the 412/400 are scrudful's, with the same error
  entity and body function on both (`problems.problem_entity()`,
  `problems.conditional_problem`; scrudful's native body with uniform errors off).
- Order for a create (scrudful's, on both): authentication → request-level authorization
  (401/403, which reads the body: 415/400 `parse_error`) → throttles → **preconditions
  (400, 412)** → body validation (400) → save and post-save checks.
- Hidden == missing: validators come from the rows the requester may **GET** in the list
  (`filter_authorized` with the list's GET permission, no request-level check). A
  requester who may create but may not list anywhere gets the validators of an empty
  list. The precondition step never answers 403/404.
- No precondition sent → no change, no lock, no transaction, no validator computed. A
  precondition that needs no validator (`*`, malformed) → no scan and no lock (the
  callbacks return `None`; scrudful still answers `If-None-Match: *` with 412 and a
  malformed header with 400).
- The list ETag is the whole list's (every visible row, ordered by primary key, not the
  page): `"<count>-<sha256 of pk:etag lines>"`, strong. Last-Modified is the newest
  `modified_at` (none for an empty list). Both front ends compute the same values.
- Accepted exception (2026-11-05): scrudful evaluates a list's preconditions before the
  page; DRF validates the page first (`rbac_list_page`, RFC 9110 §13.2.1), ninja can't
  until scrudful does, so ninja answers a page past the last with `If-None-Match` 304
  (strict xfail, documented as a known difference).
- Note public-API additions and the breaking change in `CHANGELOG.rst` and the docs
  (`docs/drf.rst`, `docs/ninja.rst`, `docs/semantic_http.rst`, `docs/roles_collection.rst`,
  `docs/role_assignments_collection.rst`).

### Task 1: Core `scoped_rbac/conditional.py`

- `LIST_PRECONDITIONS`, `has_create_preconditions(headers)`,
  `list_validators_needed(headers)` (an `If-Match` naming tags; an `If-Unmodified-Since`
  with a valid date and no `If-Match`; an `If-None-Match` naming tags),
  `visible_rows(request, queryset, iri, contexts_for=None)`, `list_etag(rows, etag_func)`,
  `list_last_modified(rows, last_modified_func)`. Tests: `tests/test_conditional.py`.

### Task 2: `CollectionLock` and `lock_collection(model, using)`

- Model + migration `0008_collectionlock`; the lock is an `UPDATE` of the model's row
  (created on first use), inside the caller's transaction (`TransactionManagementError`
  otherwise).

### Task 3: DRF

- `scrudful_meta()` adds `list_etag_func` / `list_last_modified_func` when the item
  validators are set (a declared `Meta` overrides them). The callbacks
  (`view, request, **kwargs`): for a GET/HEAD list, the rows the list shows
  (`filter_queryset(get_queryset())`, memoized on the view and reused by the list body);
  for a POST, `None` unless `list_validators_needed`, else the lock then the rows of a GET
  of the list.
- A POST carrying a precondition runs in `transaction.atomic` on
  `router.db_for_write(get_queryset().model)`, opened in `initial` and ended in
  `dispatch` (review of !11: `dispatch` alone can't see `get_queryset()`).
- Tests: `tests/test_create_preconditions.py` (both front ends parametrized).

### Task 4: ninja

- `crud_router`: `scrudful_list(list_etag_func=, list_last_modified_func=)` over the rows
  the list returns; `scrudful_create(list_load=, list_etag_func=, list_last_modified_func=,
  error=, error_body_func=)`, `list_load` taking the lock and returning the visible rows
  (a marker without validators when none is needed); the router's operations run a POST
  carrying a precondition in `transaction.atomic` (`router.add_decorator`).
- Parity: corpus cases for the conditional creates and the list validators.

### Task 5: PostgreSQL CI job and the concurrency tests

- `tests/conftest.py` uses PostgreSQL for `default` with `SCOPED_RBAC_TEST_PG_HOST`;
  `psycopg[binary]` in the dev group; marker `postgres`; `.gitlab-ci.yml` job
  `test-postgres` (service `postgres:14`, `uv run pytest --no-cov -m postgres`).
- `tests/test_create_preconditions_postgres.py`: two conditional creates with one ETag
  give one 201 and one 412, per front end and across them. Run on PostgreSQL 14
  (Docker) for the MR: 3/3; with `lock_collection` made a no-op (a scratch mutant), the
  second create did not wait and both were 201, two rows.
- Docs and CHANGELOG.

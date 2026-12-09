# Fixes from the review of !12 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix what the review of MR !12 (request fields and refusal reasons, #73, published as 0.13.1) found, for release 0.13.2.

**Architecture:** Bug fixes in `scoped_rbac.access`, `scoped_rbac.ninja.blocks` and the docs, plus HTTP-level tests on both front ends. No new public API, no breaking change: CI's automatic patch bump publishes 0.13.2.

**Tech Stack:** Python 3.11-3.13, Django 5.2, DRF, django-ninja, asgiref, pytest, Sphinx.

**Spec:** GitLab issues dcharbon/django-scoped-rbac #74, #75, #76, #77, #78 (`glab issue view N -R dcharbon/django-scoped-rbac`). Each task below quotes what it fixes.

## Global Constraints

- Both front ends (DRF and ninja) give identical answers: status, problem body, `reasons`.
- Fail closed: no change may let a request through that 0.13.1 refuses, or show `reasons` to a requester who cannot read the object (they get 404 and no reasons).
- No breaking change and no version bump in the branch: CI publishes 0.13.2 on merge. Every user-visible fix gets an entry under a new **Unreleased** section of `CHANGELOG.rst` (Task 4 writes the section; earlier tasks add their entry to it, creating the section if absent).
- Commit subjects end with the issue number, e.g. `(#74)`; messages end with the trailer `Claude-Session: https://claude.ai/code/session_01SAZeWtHQURSMBSQ2JoHj9e`.
- Verify with `uv run pytest` (whole suite), `uv run ruff check`, `uv run ruff format --check`; docs tasks also `uv run --group docs make -C docs html` with no warnings.
- Never push, open an MR, merge or run `uv publish`.

## Review Focus

- An async ninja route (`*_async` blocks) refused while the model's `to_cel()` or the `REQUEST_FIELDS` hook queries the database: expect 403 with reasons, no 500, no ERROR log.
- A refusal of an anonymous request on an async route: 401 with reasons, the challenge header present.
- `SCOPED_RBAC["REQUEST_FIELDS"]` set to `None`, a non-callable, or a dotted path that does not import: conditions reading fields are undetermined (refused), one ERROR logged per evaluation, conditions reading no field still allow; never a 500.
- An `AccessDenied` subclass whose `__init__` does not call `super().__init__`: its refusal answers 403 with no `reasons`, not 500.
- A non-reader refused on any method: 404 with no `reasons` on both front ends.

---

### Task 1: Async ninja refusals read their reasons in sync code (#74)

**Files:**
- Modify: `src/scoped_rbac/ninja/blocks.py` (async route paths; the error handlers at about `:1137` and `:1336` only read reasons)
- Possibly modify: `src/scoped_rbac/access.py` (where `AccessDenied` is raised with deferred reasons)
- Test: `tests/test_refusal_reasons_async.py` (new)

**Issue #74:** On an async ninja route, a refusal's `reasons` are worked out in the error handler, which runs on the event loop. Working them out evaluates the refused conditions again: `to_cel()` of the model and the `REQUEST_FIELDS` hook. If `to_cel()` touches the database, a refused async PUT answers 500 (`SynchronousOnlyOperation`) instead of 403 (reproduced on `put_async`). If the hook touches the database, every async refusal logs a false "hook failed" ERROR on `scoped_rbac.access` and the reasons come out empty. Proposal: work out the reasons in the sync code where the check runs, before the exception reaches the handler, as `SaveCheck._recheck` already does (`exc.reasons  # computed and kept`).

**Interfaces:** `AccessError.reasons` (a property resolving a deferred callable once). Keep it deferred for sync routes if that is what avoids extra work there; the requirement is only that on every async path the reasons are resolved inside the sync (thread) part of the check, so the handler reads a resolved tuple.

- [ ] **Step 1: Write failing tests** on ninja async routes (every async block that checks access: list, create, GET, PUT, PATCH, DELETE, whichever the module offers), with a model whose `to_cel()` runs a query and a `REQUEST_FIELDS` hook that runs a query (`override_settings(SCOPED_RBAC=...)`). Assert for a refused authenticated request: status 403, `reasons` equals the refusing condition's message, and no record at ERROR on `scoped_rbac.access` (`caplog`). For an anonymous request: 401 with the same reasons and the `WWW-Authenticate` challenge. For a non-reader: 404 and no `reasons`. Run them with the async test client (`ninja.testing.TestAsyncClient` or Django's `AsyncClient`) under `pytest.mark.django_db(transaction=True)` if the existing async tests do so.
- [ ] **Step 2: Run them; expect 500 / ERROR log failures.**
- [ ] **Step 3: Resolve reasons in the sync part of each async check.**
- [ ] **Step 4: Run the new tests and the whole suite; all pass.**
- [ ] **Step 5: Add a Fixed entry under Unreleased in `CHANGELOG.rst`; commit** `fix: async ninja refusals read their reasons in the check, not the handler (#74)`.

### Task 2: A misconfigured hook, a subclass without reasons, a copied bound policy (#78 items 1, 3 and the copy)

**Files:**
- Modify: `src/scoped_rbac/access.py` (`request_fields_hook` / `RequestFieldsResource._computed_fields`; `AccessError.reasons`; `RequestPolicy` copying)
- Test: `tests/test_request_fields_misconfigured.py` (new), or the existing request-fields test module if one fits

**Issue #78, item 1:** `SCOPED_RBAC["REQUEST_FIELDS"] = None`, or a dotted path that does not import, raises on every condition check (500), rather than the documented "logged, conditions undetermined".
**Ruling (controller):** failing to resolve the hook (None, not callable, import error) is handled exactly as a hook that raises: logged at ERROR on `scoped_rbac.access` naming the setting's value, the fields are `None`, conditions reading a field are undetermined, conditions reading none still decide. No new system check.

**Issue #78, item 3:** an `AccessError` subclass that skips `super().__init__` crashes with a 500 when its reasons are read. A `getattr`-style default (no reasons) fixes it.

**Issue #78, item 4 (code part):** `copy.copy` of a bound policy (`RequestPolicy`) drops the request, while the docs say copies are equal. **Ruling:** fix the code: a copy (`copy.copy` and `copy.deepcopy`) of a `RequestPolicy` is a `RequestPolicy` bound to the same request, evaluating identically. Pickling (`__reduce__`) is unchanged.

- [ ] **Step 1: Failing tests:**
  - for each of `None`, `42`, `"no.such.module.hook"`: an over-HTTP check on both front ends whose condition reads `requester` is refused (403, or 404 for a non-reader), an ERROR is logged on `scoped_rbac.access`, and a grant whose condition is `true` (or reads only resource fields) still allows; no 500.
  - an `AccessDenied` subclass whose `__init__` sets `message` without calling `super().__init__`, raised from a permission/check on both front ends: 403 with no `reasons` member.
  - `copy.copy(policy_for(request))` and `copy.deepcopy(...)` evaluate a `requester` condition as the original does.
- [ ] **Step 2: Run; expect failures.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Whole suite passes.**
- [ ] **Step 5: Fixed entries under Unreleased; commit** `fix: a misconfigured REQUEST_FIELDS, an AccessError without reasons, a copied bound policy (#78)`.

### Task 3: HTTP-level tests for request fields and reasons (#77, #78 item 5)

**Files:**
- Test: `tests/test_request_fields_http.py` (new); `tests/test_refusal_reasons_front_ends.py` (the known-limitation test)

**Issue #77:** some #73 behaviour is tested only at the core level, or not over HTTP:
- the after-save recheck (`SaveCheck`) refusing on a condition that reads `requester`, on either front end;
- a failing `REQUEST_FIELDS` hook (raises, or returns a non-mapping) over HTTP;
- `reasons` on 401 and 403 problems, tested over HTTP almost only for PUT.
Proposal, on both front ends with identical answers: a create and an update refused by the after-save recheck on a `requester` condition, with that condition's `reasons`; a hook that raises and one that returns a non-mapping (refused, ERROR logged, conditions reading no field still allow); `reasons` on 401 (anonymous) and 403 for list, create, GET, PUT, PATCH and DELETE, and none for a requester who cannot read the object (404).

**Issue #78, item 5:** with a DRF permission set like `[IsAuthorized | X, Y]` (X overrules IsAuthorized, Y refuses), the 403 carries IsAuthorized's reasons; one test asserts this as correct. Make it `pytest.mark.xfail(strict=True, reason=...)` asserting the correct behaviour (no stale reasons), naming the limitation.

- [ ] **Step 1: Write the tests, parametrized over both front ends** (reuse the existing fixtures/apps the refusal-reasons tests use).
- [ ] **Step 2: Run them.** They are expected to pass against today's code. Any that fails is a real bug: fix it in this task if the fix is local and small (with a CHANGELOG Fixed entry), otherwise report it as a concern with the failing test marked `xfail(strict=True)` and a reason.
- [ ] **Step 3: Whole suite passes; commit** `test: request fields and refusal reasons over HTTP on both front ends (#77)`.

### Task 4: Docs, CHANGELOG and upgrade note (#75, #76, #78 items 2 and 4)

**Files:**
- Modify: `docs/policies.rst`, `README.rst`, `CHANGELOG.rst`, `docs/semantic_http.rst`, `docs/drf.rst`, `docs/ninja.rst`, and any docstring the wording points to (`access.py` module/`request_fields_hook`)
- Test: a docs test (new, e.g. `tests/test_docs_policy_examples.py`)

**Issue #75:** the first example in `docs/policies.rst` (about line 349), `{"http.PUT": "owner == requester.iri"}`, grants nothing: in the dict form a string value is a resource type IRI. Write it in the list form `[{"http.PUT": "owner == requester.iri"}]` and check the page's other examples. Test: build each requester example on the page with `policy_from_json` and assert it grants what its text says (owner may PUT, another user may not).

**Issue #76:** CHANGELOG heads #73's entry `v0.13.0` but 0.13.1 was published: retitle it `v0.13.1`, keep an **Unreleased** section above it holding the earlier tasks' entries. Add an "Upgrading from 0.12" section to the README, above "Upgrading from 0.11" and in its style: a resource field named `requester` is now shadowed in grant conditions by the request field `requester`; say how to rename the member or read it another way.

**Issue #78, item 2:** the docs overstate two things: a failing hook only makes undetermined the conditions that read a field (`true` and Operators still allow); "called at most once per resource and context evaluated" is not a cache — the hook runs on every evaluation (three times on one refused object check). Correct both wherever stated (CHANGELOG v0.13.1 entry may stay as published history only if it is history; fix the reference docs and docstrings).

**Issue #78, item 4 (docs part):** add to the CHANGELOG (Unreleased, **Added** or a documentation note) the public names missing from 0.13.1's entry: `RequestFieldsResource`, `conf.DEFAULTS["REQUEST_FIELDS"]`, the `problems.reasons_*` helpers (list the real names), and the `reasons=` keyword. The error-contract pages `docs/semantic_http.rst`, `docs/drf.rst`, `docs/ninja.rst` describe the optional `reasons` member of 401/403 problems (absent when there are none; never on 404). Also document the misconfigured-hook behaviour and copy behaviour Task 2 implemented, where the hook is documented.

- [ ] **Step 1: Write the docs test; run it; it fails on the dict-form example.**
- [ ] **Step 2: Make the docs and CHANGELOG edits.**
- [ ] **Step 3: Docs test, whole suite, ruff and the docs build (no warnings) pass.**
- [ ] **Step 4: Commit** `docs: request fields examples, reasons in the error contract, 0.13.1 changelog (#75, #76, #78)`.

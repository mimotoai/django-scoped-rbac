# Grant conditions that read the requester (#73) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every CEL grant condition scoped-rbac evaluates for a request can read `requester` (and an application's own request fields, through a hook), and every policy refusal carries the `message` of the conditions that refused it.

**Architecture:** `access.policy_for(request)` returns a `RequestPolicy`, a `RootPolicy` bound to the request. Its `evaluate`, `should_allow` and `explain` wrap the resource in a lazy `RequestFieldsResource`, whose `to_cel()` merges the hook's fields over the resource's. Every evaluation already goes through `policy_for`, so every path gets the fields. `AccessDenied` gains `reasons`, computed with `explain()` at the raise sites that refuse on a policy decision. Both front ends render them as a `reasons` member of 401 and 403 problems.

**Tech Stack:** Python ≥3.11, Django 5.2, DRF, django-ninja, cel-expr-python, pytest with pytest-django and safetydance.

**Spec:** `docs/superpowers/specs/2026-12-06-requester-fields-design.md`. The downstream consumer is scrud-django #60, `docs/superpowers/specs/2026-12-06-requester-grant-conditions-design.md` on scrud-django's `docs/requester-grant-conditions-design` branch.

## Global Constraints

- Setting `SCOPED_RBAC["REQUEST_FIELDS"]`: a callable, or its dotted path. Default `"scoped_rbac.access.default_request_fields"`.
- Hook signature: `hook(request, *, permission, context, resource) -> Mapping`.
- Default fields: `{"requester": {"iri": <iris.user_iri(request, user)>}}`, or `{"requester": None}` when the user is `None` or anonymous.
- The hook's fields win over the resource's fields and over any body field.
- Operators still receive the object itself (`RequestResource.instance`).
- The hook is called only when a condition is evaluated, at most once per resource and context evaluated.
- `AccessDenied.reasons`: a `tuple[str, ...]`, in evaluation order, without repeats, from the requester's own policy. Empty when there are none.
- Problem member name: `reasons` (a list of strings), present only when non-empty, on 401 and 403. `ObjectNotFound` never carries reasons.
- `access.py` stays framework-neutral. `cel.py`'s public API and the `/policy` wire format are unchanged.
- Release: the MR bumps the minor version to `0.13.0` (`uv version --bump minor`) and moves CHANGELOG's Unreleased under it. No push, MR or merge without the owner's go-ahead: a merge to `master` publishes.
- ruff, line length 88, `quote-style = "preserve"`. Commit subjects end with `(#73)`.

## Review Focus

1. **The hook raises, or returns something that is not a mapping.** The request must not 500, and no body field may stand in for `requester`. Every condition on that resource is undetermined, and the failure is logged at ERROR. Tests in Task 1.
2. **A model's `to_cel()`, or a body, has a field named `requester`.** The hook's value is the one conditions read. Tests in Tasks 1 and 2.
3. **An anonymous request.** `requester` is `null`, a condition reading `requester.iri` is undetermined and denies, and the 401 carries the reasons. Tests in Tasks 1 and 4.
4. **A conditional list of many rows.** The hook runs per row, but the user's IRI is computed once per request. Test in Task 2.
5. **A refused permission where some evaluated condition allowed in another context.** Only unmet conditions' messages appear, each once. Test in Task 3.

---

### Task 1: The request-fields hook and the request-bound policy

**Files:**
- Modify: `src/scoped_rbac/conf.py`: add `"REQUEST_FIELDS"` to `DEFAULTS`, and `request_fields_hook()`.
- Modify: `src/scoped_rbac/access.py`: add `default_request_fields`, `RequestFieldsResource` and `RequestPolicy`, and have `policy_for` return and cache a `RequestPolicy`.
- Test: `tests/test_request_fields.py` (new).

**Interfaces:**
- Produces:
  - `conf.request_fields_hook() -> Callable`, which is `scoped_rbac_settings().hook("REQUEST_FIELDS")`.
  - `access.default_request_fields(request, *, permission, context, resource) -> dict`.
  - `access.RequestFieldsResource(policy.RequestResource)`, constructed as `(request, permission, context, resource)`.
    - `.instance` is the object an operator gets: `resource.instance` for a `RequestResource`, else `resource`.
    - `.to_cel()` computes `{**base, **hook_fields}` once and caches it. `base` is `resource.to_cel()` when it has one, else the resource when it is a `Mapping`, else `{}`.
    - When the hook raises or returns a non-`Mapping`, the failure is logged at ERROR on the `scoped_rbac.access` logger and `to_cel()` returns `None`, so every condition reading a field is undetermined.
  - `access.RequestPolicy(policy.RootPolicy)` with `__slots__ = ("request",)`, constructed as `(root: RootPolicy, request)`.
    - It shares `root.policy`.
    - `evaluate`, `should_allow` and `explain` take `(permission, context_id, resource=None)` and wrap `resource` in a `RequestFieldsResource` before delegating.
    - `access.ALLOWED` and `NOT_ALLOWED` stay plain `RootPolicy` constants. `policy_for` wraps whatever `_build_policy_for` returns.

- [ ] **Step 1: Write the failing tests** in `tests/test_request_fields.py`. They use pytest-django's `settings` fixture to set `settings.SCOPED_RBAC = {**settings.SCOPED_RBAC, "REQUEST_FIELDS": hook}` where a test needs a hook of its own, and a `RequestFactory` request with `.user` set.
  - `test_policy_for_returns_a_request_policy`: `isinstance(access.policy_for(request), access.RequestPolicy)` and `isinstance(..., RootPolicy)`. Two calls return the same object.
  - `test_default_fields_name_the_requester`: for a user, `access.default_request_fields(request, permission=P, context="A", resource=None) == {"requester": {"iri": f"urn:scoped-rbac:user:{user.pk}"}}`. For `AnonymousUser()` and for a request without `.user`, it is `{"requester": None}`.
  - `test_a_condition_reads_the_requester`: grant `{"http.GET": [{EXAMPLE: {"condition": "requester.iri == name"}}]}` in `"A"`. Then `policy_for(request).should_allow(Permission("http.GET", EXAMPLE), "A", {"name": user_link(user)})` is `True`, and with `{"name": "other"}` it is `False`.
  - `test_hook_fields_win_over_resource_fields`: with the same grant, the resource `{"name": "x", "requester": {"iri": "x"}}` is not allowed, and a model instance whose `to_cel()` returns `{"requester": {"iri": "x"}, "name": "x"}` is not allowed either.
  - `test_a_requester_only_condition_is_decided_without_a_resource`: grant condition `requester.iri == '<the user's IRI>'`. `evaluate(P, "A", None)` is `Decision.ALLOWED`, and for another user it is `Decision.DENIED`.
  - `test_an_application_hook_extends_the_default`: the hook returns `{**access.default_request_fields(request, ...), "tenant": "t1"}`, and the condition `tenant == 't1' && requester != null` allows.
  - `test_the_hook_is_not_called_for_an_outright_grant`: a counting hook stays at `0` calls under an unconditional `{"http.GET": [EXAMPLE]}` grant.
  - `test_the_hook_is_called_once_per_evaluation`: under two conditions on the same resource and context, the counting hook is called exactly `1` time per `should_allow` call.
  - `test_operators_still_get_the_instance`: a registered operator records its `resource` argument, and it is the model instance itself.
  - `test_a_failing_hook_leaves_conditions_undetermined` (parametrized over a hook that raises `RuntimeError` and one that returns `["not", "a", "mapping"]`):
    - With `allow_undetermined`, the decision is `Decision.UNDETERMINED`, and `should_allow` is `False`, even for the resource `{"requester": {"iri": user_link(user)}, "name": user_link(user)}`.
    - The `scoped_rbac.access` logger recorded one ERROR (`caplog`).
  - `test_anonymous_requester_is_null`: with `request.user = AnonymousUser()`, a grant in `POLICY_FOR_UNAUTHENTICATED` with condition `requester == null` allows, and one with condition `requester.iri == 'x'` does not.

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest --no-cov tests/test_request_fields.py`
Expected: FAIL (`AttributeError: module 'scoped_rbac.access' has no attribute 'RequestPolicy'`).

- [ ] **Step 3: Implement Task 1's interfaces** in `conf.py` and `access.py`.
  - The default's IRI is cached with `models._cel_iri_cache(request)` under the key `("user", user.pk)`, the cache `RoleAssignment.cel_resource` already uses.
  - Add `REQUEST_FIELDS` to the settings reference in `docs/` beside `USER_IRI`.

- [ ] **Step 4: Run them and see them pass, then the whole suite**

Run: `uv run pytest --no-cov tests/test_request_fields.py` and then `uv run pytest`
Expected: all PASS. Any existing test that fails names a path that relied on `policy_for` returning the bare `RootPolicy`: fix the path, never the assertion.

- [ ] **Step 5: Commit**

```bash
git add src/scoped_rbac/conf.py src/scoped_rbac/access.py tests/test_request_fields.py docs/
git commit -m "Request fields for grant conditions: REQUEST_FIELDS hook, requester by default (#73)"
```

### Task 2: Every evaluation path reads the fields, on both front ends

**Files:**
- Test: `tests/test_request_fields_front_ends.py` (new). It uses `tests.semantic.exchanges.call` and `MOUNTS`, and `tests.helpers` (`grant`, `EXAMPLE`, `RA`, `user_link`).
- Modify: only the paths the tests show bypass `policy_for(request)`. Expected none. `ninja/blocks.py`'s `_check_patch_destination` merge needs no change, because the hook's fields are merged over the merged mapping at evaluation.

**Interfaces:**
- Consumes: `access.RequestPolicy`, `conf.request_fields_hook` (Task 1).

- [ ] **Step 1: Write the failing tests.**
  - Each test is parametrized over `front_end` in `["drf", "ninja"]` against `example/example-access-controlled-models/`.
  - The grant's condition is `requester.iri == name`, on the actions each test needs, plus `EXAMPLE + "/list"` for lists.
  - The user's own object has `name=user_link(user)`, and another object has `name="other"`.

  The tests:
  - `test_detail_get_follows_the_requester`: 200 for the own object, and 404 for the other (hidden).
  - `test_list_shows_only_the_requesters_rows`: the list's items are exactly the own object.
  - `test_put_and_delete_follow_the_requester`: PUT and DELETE are allowed on the own object. On the other object, PUT is 403, given a separate unconditional `http.GET` grant so it is readable, and so is DELETE.
  - `test_a_body_cannot_set_the_requester`: grant `http.POST` with condition `requester.iri == 'nobody'`. A POST body carrying `"requester": {"iri": "nobody"}` is 403 on both front ends.
  - `test_a_patch_body_cannot_set_the_requester`: grant `http.PATCH` with condition `requester.iri == name`. A PATCH of the other object whose body has `"requester": {"iri": "other"}` is 403 (the object is readable through a GET grant).
  - `test_role_assignment_routes_read_the_requester`:
    - Grant `http.POST` on `RA` with condition `user == requester.iri` ("assign roles only to yourself").
    - POSTing a role assignment for yourself is 201; for another user it is 403.
    - Routes: `scoped-rbac/role-assignments/`, with a body built as `test_create_preconditions._ra_body` builds one.
  - `test_a_conditional_list_computes_the_iri_once`: 25 rows named `user_link(user)`, listed with `iris.user_iri` wrapped by `mock.patch` (`wraps=`). It is called once for the request on each front end.

- [ ] **Step 2: Run them**

Run: `uv run pytest --no-cov tests/test_request_fields_front_ends.py`
Expected: PASS on every path that goes through `policy_for`. For any failure, find the evaluation that bypasses it and route it through `policy_for(request)`. Re-run until PASS.

- [ ] **Step 3: Run the full suite and ruff**

Run: `uv run pytest` and `uv run ruff check && uv run ruff format --check`
Expected: PASS, clean.

- [ ] **Step 4: Commit**

```bash
git add tests/test_request_fields_front_ends.py src/
git commit -m "Request fields on every path, both front ends; a body cannot set them (#73)"
```

### Task 3: `AccessDenied` carries the refusal's reasons

**Files:**
- Modify: `src/scoped_rbac/access.py`. `AccessError.__init__` gains `reasons`, and `refusal_reasons` is new. The policy-decision raise sites set reasons:
  - `authorize_request` (the raises after `_may_request_in` and after the per-name loop);
  - `_check_each_value`;
  - `check_object_access` (the `AccessDenied` branch only);
  - `recheck_saved`.
- Modify: `src/scoped_rbac/rest.py`: the post-save denial (`perform_update` / `get_post_save_permissions`, around line 1101).
- Modify: `src/scoped_rbac/ninja/blocks.py`: refusals it raises on a policy decision, if any don't already come from the sites above.
- Test: `tests/test_refusal_reasons.py` (new).

**Interfaces:**
- Produces:
  - `access.AccessDenied(message: str | None = None, *, reasons: Sequence[str] = ())`. The attribute `.reasons` is a `tuple[str, ...]`. Other `AccessError`s keep `reasons == ()`.
  - `access.refusal_reasons(request, permission, contexts: Iterable, resource) -> tuple[str, ...]`. It takes the messages of every `ConditionResult` from `policy_for(request).explain(permission, context, resource)`, over each context, whose `decision` is not `Decision.ALLOWED` and whose `message` is not `None`. They keep their first-seen order and appear once each.
  - Called only on the refusing branch, so an allowed request never calls `explain`.
- Not changed: `ObjectNotFound`, `_refuse_contexts`, CSRF refusals, `ReservedContext` and the other non-policy errors.

- [ ] **Step 1: Write the failing tests.** These are unit tests through `access` with a `RequestFactory` request.
  - `test_refusal_reasons_are_the_unmet_messages`: two roles in `"A"`, with conditions `name == 'x'` (message `"Only x."`) and `name == 'y'` (message `"Only y."`). `refusal_reasons(request, P, ["A"], {"name": "z"}) == ("Only x.", "Only y.")`.
  - `test_reasons_skip_met_and_messageless_conditions`: a condition without a message and a met condition contribute nothing.
  - `test_reasons_are_unique`: the same condition and message in two contexts appear once.
  - `test_authorize_request_refusal_carries_reasons`: `authorize_request(request, P, ["A"], {"name": "z"}, list_request=False)` raises `AccessDenied` with `.reasons == ("Only x.", "Only y.")`.
  - `test_check_object_access_403_carries_reasons_404_does_not`:
    - Readable but not writable: `AccessDenied` with reasons.
    - Unreadable: `ObjectNotFound`, which has no `.reasons` content (`== ()`).
  - `test_recheck_saved_carries_reasons`.
  - `test_an_allowed_request_never_explains`: with `RootPolicy.explain` patched to raise, an allowed `authorize_request` passes.

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest --no-cov tests/test_refusal_reasons.py`
Expected: FAIL (`TypeError` on `reasons=`, or missing `refusal_reasons`).

- [ ] **Step 3: Implement** `AccessDenied(..., reasons=)`, `refusal_reasons`, and the raise sites listed above.

- [ ] **Step 4: Run them, then the suite**

Run: `uv run pytest --no-cov tests/test_refusal_reasons.py` and then `uv run pytest`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/scoped_rbac/access.py src/scoped_rbac/rest.py src/scoped_rbac/ninja/blocks.py tests/test_refusal_reasons.py
git commit -m "AccessDenied carries the messages of the conditions that refused (#73)"
```

### Task 4: Reasons in the answers of both front ends

**Files:**
- Modify: `src/scoped_rbac/problems.py`: `from_access_error` adds `reasons` for an `AccessDenied` with reasons, and `error_problem` takes `reasons: Sequence[str] = ()`, added as a member when non-empty, for 401 and 403.
- Modify: `src/scoped_rbac/permissions.py`:
  - `drf_error` carries `exc.reasons` onto the DRF exception it returns, as a `reasons` attribute on `PermissionDenied` and on `NotAuthenticated`.
  - `IsAuthorized.has_permission`, `has_object_permission` and `has_context_permission` still **return `False`**: raising would break permissions composed with `|` (`tests/test_destination_composed_permissions.py`).
  - On a refusal they record its reasons on the request with `access.record_reasons(request, reasons)`. Each check clears an earlier record first, so a later refusal never shows stale reasons.
- Modify: `src/scoped_rbac/access.py`: add `record_reasons(request, reasons: Sequence[str]) -> None` and `recorded_reasons(request) -> tuple[str, ...]`, a request attribute holding the last refusal's reasons. They are set on the underlying `HttpRequest`, so a DRF `Request` and its `HttpRequest` read the same record.
- Modify: `src/scoped_rbac/rest.py`:
  - `_problem_for` adds `reasons` for 401 and 403. It takes them from the exception's `reasons` attribute, else from `access.recorded_reasons(request)`.
  - With `UNIFORM_ERRORS` off, `reasons` is added to `response.data` when it is a `dict`.
- Modify: `src/scoped_rbac/ninja/blocks.py`: `install_error_handlers` puts `reasons` in the 403 and in the anonymous 401, and with uniform errors off, in the body when it is a mapping.
- Test: `tests/test_refusal_reasons_front_ends.py` (new).

**Interfaces:**
- Consumes: `AccessDenied.reasons`, `refusal_reasons` (Task 3).
- Produces: problem bodies with `"reasons": [...]`, a list of `str`, which scrud-django passes through.

- [ ] **Step 1: Write the failing tests.** Each is parametrized over `front_end` in `["drf", "ninja"]`, through `call`. The grant is `http.PUT` on `EXAMPLE` with condition `requester.iri == name` and message `"Only the named user may change it."`, plus an unconditional `http.GET`.
  - `test_403_carries_reasons`: a PUT of another user's object answers 403, `body["reasons"] == ["Only the named user may change it."]`, and `body["code"] == "permission_denied"`.
  - `test_401_carries_reasons`: an anonymous requester, with the conditional grant in `POLICY_FOR_UNAUTHENTICATED`, gets 401 with the same `reasons`.
  - `test_hidden_404_carries_no_reasons`: without the GET grant, the answer is 404 and `"reasons" not in body`.
  - `test_no_messages_no_member`: a condition without a message gives 403 and `"reasons" not in body`. The body equals the one before this change: `PERMISSION_DENIED` as `detail`.
  - `test_both_front_ends_answer_alike`: `call("drf", ...)` and `call("ninja", ...)` give equal exchanges (`call` normalizes the mount).
  - `test_reasons_without_uniform_errors`: with `UNIFORM_ERRORS` `False` for each front end, `body["reasons"]` is present.
  - `test_composed_permission_still_ors` (DRF only): a view with `IsAuthorized | AllowAny` still allows the PUT that `IsAuthorized` alone refuses.

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest --no-cov tests/test_refusal_reasons_front_ends.py`
Expected: FAIL (`KeyError: 'reasons'`).

- [ ] **Step 3: Implement** the changes listed above.

- [ ] **Step 4: Run them, the suite, ruff and the conformance tests**

Run: `uv run pytest` and `uv run ruff check && uv run ruff format --check`
Expected: PASS. `tests/test_conformance.py` and `tests/test_problems.py` unchanged and passing.

- [ ] **Step 5: Commit**

```bash
git add src/scoped_rbac/problems.py src/scoped_rbac/permissions.py src/scoped_rbac/rest.py src/scoped_rbac/ninja/blocks.py tests/test_refusal_reasons_front_ends.py
git commit -m "401 and 403 problems carry the refusal's reasons, on both front ends (#73)"
```

### Task 5: Docs, changelog and the minor bump

**Files:**
- Modify: `docs/policies.rst`:
  - A section "Conditions that read the requester": `requester`, the `REQUEST_FIELDS` hook (an example extending the default), the precedence of the hook's fields, the failing-hook behavior, and `reasons` in refusals.
  - The `/policy` note: a client evaluating conditions itself supplies `requester` from its own IRI.
- Modify: `CHANGELOG.rst`: an Unreleased entry for the addition, and a **breaking** note that a field named `requester` (or any field an application's hook supplies) is now shadowed in conditions.
- Modify: `pyproject.toml` and `uv.lock`, through `uv version --bump minor` (0.12.1 to 0.13.0). Move CHANGELOG's Unreleased under `0.13.0`. Follow the project's `release` skill.

- [ ] **Step 1: Write the docs and the changelog entry.**
- [ ] **Step 2: Build the docs**

Run: `uv run --group docs make -C docs html`
Expected: success, with no new warnings.

- [ ] **Step 3: Bump the minor version**

Run: `uv version --bump minor`
Expected: `0.12.1 => 0.13.0`. Move CHANGELOG's Unreleased section under `0.13.0`.

- [ ] **Step 4: Full verification**

Run: `uv run pytest`, `uv run ruff check && uv run ruff format --check`, and the PostgreSQL job's suite locally (the `run-tests` skill names its command).
Expected: all PASS.

- [ ] **Step 5: Commit, and stop.** Push, MR and merge wait for the owner.

```bash
git add docs/ CHANGELOG.rst pyproject.toml uv.lock
git commit -m "Docs and 0.13.0 for request fields and refusal reasons (#73)"
```

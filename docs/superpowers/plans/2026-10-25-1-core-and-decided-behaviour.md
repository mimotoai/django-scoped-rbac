# Plan 1: Framework-neutral core and decided behaviour — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move every authorization and write rule out of the DRF classes into a framework-neutral module, then make the three decided behaviour changes there: #13 (deny and log), #5 (list filtering per permission, with conditional grants evaluated per object) and design section 3 (404 for hidden objects, 403 for visible ones).

**Architecture:** A new `scoped_rbac/access.py` holds `policy_for` and the authorization, list and save-with-re-check rules. It works on any request-like object with `.user` and `.method`, and imports no DRF. `permissions.py`, `filters.py` and `rest.py` become thin DRF wrappers that delegate to it. Task 1 is a pure refactor, and the 2912 existing tests must pass unchanged. Tasks 2–5 each change one behaviour and update only the tests that encode the old one.

**Tech Stack:** Python ≥3.11, Django 5.2, DRF ≥3.15, pytest + pytest-django, ruff.

**Spec:** `docs/superpowers/specs/2026-10-25-semantic-http-drf-ninja-design.md` (sections "Fixed behaviour", 2, 3; goal 6).

**Sequence:** This is plan 1 of 3. Plan 2 is `~/dev/scrudful/docs/superpowers/plans/2026-10-25-drf-parity-0.6.md`. Plan 3 is `docs/superpowers/plans/2026-10-25-3-semantic-http-front-ends.md`, and it depends on plans 1 and 2. Plans 1 and 2 are independent of each other.

## Global Constraints

- Work on branch `feat/semantic-http-drf-ninja`. **Do not merge to `master`.** CI publishes a release on every `master` push that touches `src/`, and the design ships DRF and ninja together in one release (end of plan 3). For review, open an MR against `feat/semantic-http-drf-ninja`.
- `scoped_rbac/access.py` must not import `rest_framework` (directly or through `permissions`, `filters`, `rest`, `serializers`).
- Existing public names stay importable from where they are today (re-export when moved): `scoped_rbac.permissions.{policy_for, build_policy, sum_policies, http_action_iri_for, IsAuthorized, NOT_ALLOWED, ALLOWED}`, `scoped_rbac.filters.RbacFilter`, `scoped_rbac.rest._is_reserved_context` (a test imports it).
- Do not change `should_allow`, `evaluate`, `explain`, `to_json`/`from_json` or the `/policy` wire format. The only `policy.py` change allowed is the #5 one in task 3.
- Error codes and messages stay as they are today: `permission_denied`, `reserved_rbac_context`, `primary_key_changed`, and the reserved-context message text in `rest.py`.
- ruff (line length 88, `quote-style = "preserve"`). Never reformat migrations.
- Each task adds its user-visible changes under an `Unreleased` heading at the top of `CHANGELOG.rst`, in the existing **Added:** / **Changed:** / **Fixed:** style. #13 and #5 are **Changed** (breaking) entries with migration notes.
- Verification command for every task: `uv run pytest -q` (expect all pass), plus `uv run ruff check && uv run ruff format --check`.

## Review Focus

1. **A PATCH-only (write-only) grant.** A user granted only `http.PATCH` on an object they can't read must still be able to PATCH it (200). Task 5 test `test_write_only_grant_still_writes`.
2. **Moving an object into a context the user can't read.** The post-save re-check must still answer **403**, not 404, and roll back. Task 5 test `test_moving_into_an_unreadable_context_is_403_not_404`.
3. **HEAD on a list.** It must be filtered exactly like GET (#5 item 3). Task 4 test `test_head_list_is_filtered_like_get`.
4. **A conditional grant on the list type, with pagination.** The count and pages must reflect only the objects whose condition holds, not filter after paging. Task 4 test `test_conditional_list_grant_counts_only_matching_objects`.
5. **A view without `resource_type_iri_for` hit repeatedly.** It must be denied every time but logged once per view class. Task 2 test `test_missing_iri_is_logged_once_per_view_class`.

---

### Task 1: Extract `scoped_rbac/access.py` (no behaviour change)

**Files:**
- Create: `src/scoped_rbac/access.py`
- Modify: `src/scoped_rbac/permissions.py` (move `NOT_ALLOWED`, `ALLOWED`, `_default_policies`, `_assignment_policies`, `sum_policies`, `build_policy`, `_POLICY_CACHE_ATTR`, `policy_for`, `_build_policy_for`, `http_action_iri_for`, `_object_contexts` to `access.py`, and re-export the public ones; `IsAuthorized` delegates)
- Modify: `src/scoped_rbac/filters.py` (`RbacFilter.filter_queryset_for_get` delegates to `access.filter_authorized`, still calling the module-level `policy_for` name so the existing `monkeypatch.setattr(filters, "policy_for", ...)` tests keep working)
- Modify: `src/scoped_rbac/rest.py` (`_is_reserved_context`, `_created_items`, `_is_saved_instance`, `_persisted_instance`'s body, and the save/re-check sequence in `perform_create`/`perform_update` delegate to `access`; `_is_reserved_context` stays importable from `rest`)
- Test: `tests/test_access.py` (new)

**Interfaces:**
- Produces (all in `scoped_rbac.access`; later tasks and plan 3 rely on these exact names):
  - Exceptions, all subclasses of `class AccessError(Exception)`, which has class attributes `code: str` and `default_message: str` and `__init__(self, message: str | None = None)` setting `self.message`:
    - `AccessDenied` (`code="permission_denied"`, `default_message="You do not have permission to perform this action."`)
    - `ObjectNotFound` (`code="not_found"`, `default_message="Not found."`)
    - `ReservedContext` (`code="reserved_rbac_context"`, `default_message` = today's text from `rest.check_not_reserved_context`)
    - `PrimaryKeyChanged` (`code="primary_key_changed"`, `default_message="The primary key cannot be changed by an update."`)
  - `policy_for(request) -> RootPolicy`, `build_policy(defaults, assignments) -> RootPolicy`, `sum_policies(total_policy, additional_policy) -> None`, `NOT_ALLOWED`, `ALLOWED`, all moved unchanged.
  - `action_iri_for(method: str) -> str`, which is today's `http_action_iri_for` body taking the method string. `permissions.http_action_iri_for(request)` stays as `return access.action_iri_for(request.method)`.
  - `object_contexts(obj) -> list[str]`, today's `_object_contexts`.
  - `is_reserved_context(context) -> bool`, today's `rest._is_reserved_context`, together with `RESERVED_CONTEXT_PREFIX = "__"`.
  - `may_act_in(request, permission: Permission, context: str, resource=None) -> bool`, which is `policy_for(request).should_allow(permission, context, resource)`.
  - `may_act_on(request, permission: Permission, obj, contexts: Sequence[str]) -> bool`. It is true if `may_act_in` allows in any of `contexts` with `resource=obj`. With no contexts, it is `bool(request.user.is_superuser)`.
  - `may_request(request, permission: Permission, contexts: Sequence[str], resource=None) -> bool`, true if any context allows with `resource`. This is the loop at the end of `IsAuthorized.has_permission`.
  - `filter_authorized(queryset, policy: RootPolicy, permission: Permission) -> QuerySet`, today's `filter_queryset_for_get` body after it has the policy.
  - `class SaveCheck`:
    - `__init__(self, request, *, written_contexts: Callable[[Model], Iterable[str]], recheck: Callable[[Model, str | None], None], queryset: QuerySet | None = None)`
    - `create(self, save: Callable[[], Any], *, db: str) -> Any`, today's `perform_create` body after `db` is chosen. It raises `ReservedContext`.
    - `update(self, instance: Model, save: Callable[[], Model], *, db: str) -> Model`, today's `perform_update` body from `pk_before` on. It primes `policy_for(request)` before the transaction, raises `PrimaryKeyChanged` / `ReservedContext`, and calls `recheck(persisted, new_rbac_context_or_None)`, which raises to roll back. It returns the persisted copy.
    - `persisted(self, instance: Model, db: str) -> Model`, today's `_persisted_instance`, using `queryset`, else the base manager.
- Consumes: `scoped_rbac.policy.{Permission, RootPolicy, POLICY_TRUE, POLICY_FALSE, as_node, PolicyNode}`, `scoped_rbac.conf`, `scoped_rbac.models.RoleAssignment`, `scoped_rbac.rbac_contexts`.

DRF mapping in `rest.py`: catch `access.ReservedContext` / `access.PrimaryKeyChanged` and raise `rest_framework.exceptions.ValidationError(exc.message, code=exc.code)`. `recheck` is `lambda obj, ctx: self.check_post_save_permissions(self.request, obj, new_rbac_context=ctx)`, which still raises DRF's `PermissionDenied` through `self.permission_denied`. `_persisted_instance`, `_written_contexts`, `check_not_reserved_context`, `get_post_save_permissions` and `check_post_save_permissions` stay as viewset methods (subclass hooks), delegating where noted.

- [ ] **Step 1: Write the failing tests** in `tests/test_access.py`

```python
import subprocess, sys
from types import SimpleNamespace
import pytest
from scoped_rbac import access
from scoped_rbac.policy import Permission
from .helpers import EXAMPLE, grant, make_role
from .models import ExampleAccessControlledModel

def request_for(user, method="GET"):
    return SimpleNamespace(user=user, method=method)

def test_access_imports_without_rest_framework():
    code = (
        "import sys; sys.modules['rest_framework'] = None\n"
        "import django; from django.conf import settings\n"
        "settings.configure(INSTALLED_APPS=['django.contrib.auth','django.contrib.contenttypes','scoped_rbac'])\n"
        "django.setup(); import scoped_rbac.access"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr

def test_action_iri_for_maps_head_to_get():
    assert access.action_iri_for("HEAD") == "http.GET"
    assert access.action_iri_for("PATCH") == "http.PATCH"

@pytest.mark.django_db
def test_may_act_on_any_one_context(user):
    grant(user, {"http.GET": [EXAMPLE]}, "A")
    obj = ExampleAccessControlledModel.objects.create(name="x", rbac_context="B")
    perm = Permission("http.GET", EXAMPLE)
    assert access.may_act_on(request_for(user), perm, obj, ["B", "A"])
    assert not access.may_act_on(request_for(user), perm, obj, ["B"])

@pytest.mark.django_db
def test_may_act_on_no_contexts_is_superuser_only(user, superuser):
    obj = ExampleAccessControlledModel.objects.create(name="x")
    perm = Permission("http.GET", EXAMPLE)
    assert not access.may_act_on(request_for(user), perm, obj, [])
    assert access.may_act_on(request_for(superuser), perm, obj, [])

@pytest.mark.django_db
def test_filter_authorized_matches_rbac_filter_today(user):
    for context in ("ctx1", "ctx2"):
        ExampleAccessControlledModel.objects.create(name=context, rbac_context=context)
    grant(user, {"http.GET": [f"{EXAMPLE}/list"]}, "ctx1")
    queryset = access.filter_authorized(
        ExampleAccessControlledModel.objects.all(),
        access.policy_for(request_for(user)),
        Permission("http.GET", f"{EXAMPLE}/list"),
    )
    assert [o.rbac_context for o in queryset] == ["ctx1"]

def test_errors_carry_codes():
    assert access.ReservedContext().code == "reserved_rbac_context"
    assert access.PrimaryKeyChanged().message == "The primary key cannot be changed by an update."
    assert access.AccessDenied("no").message == "no"
```

`tests/conftest.py` has no `superuser` fixture: add one beside `user`, using `django_user_model.objects.create_superuser("root", "root@example.com", "pw")`.

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest --no-cov tests/test_access.py -q`
Expected: FAIL with `ImportError: cannot import name 'access'`.

- [ ] **Step 3: Create `access.py` and move the code into it** with the Interfaces above. Moves only: copy bodies verbatim, then turn the old sites into delegations and re-exports.

- [ ] **Step 4: Run the new tests and the whole suite**

Run: `uv run pytest -q`
Expected: all pass. **2912 existing tests plus the new ones, with no existing test edited.**

- [ ] **Step 5: Lint and commit**

```bash
uv run ruff check && uv run ruff format --check
git add src/scoped_rbac/access.py src/scoped_rbac/permissions.py src/scoped_rbac/filters.py src/scoped_rbac/rest.py tests/test_access.py tests/conftest.py
git commit -m "Extract the framework-neutral access core from the DRF classes (no behaviour change)"
```

---

### Task 2: #13, deny and log a configuration error for views without `resource_type_iri_for`

**Files:**
- Modify: `src/scoped_rbac/permissions.py` (`IsAuthorized.has_permission`, `has_object_permission`, `has_context_permission`)
- Modify: `tests/urls.py`, `examples/scoped_rbac_example/urls.py`/`settings.py` (non-RBAC views opt out with `permission_classes=[AllowAny]`: the DRF `DefaultRouter` API root, `get_schema_view`, and any other view found by the failing tests)
- Modify: `CHANGELOG.rst`
- Test: `tests/test_missing_iri.py` (new)

**Interfaces:**
- Produces: the module logger `logging.getLogger("scoped_rbac")`, and `permissions._REPORTED_VIEW_CLASSES: set[type]`, which tests clear between cases.
- Behaviour, from issue #13 (verbatim decisions):
  - Deny (`return False`, so a normal DRF 403, not a 500).
  - Log at **ERROR** naming `f"{type(view).__module__}.{type(view).__qualname__}"` and `request.path`, and stating the fix: "use AccessControlledAPIView or set permission_classes explicitly (e.g. [AllowAny]) on the view".
  - Log **once per view class**.

- [ ] **Step 1: Write the failing tests** in `tests/test_missing_iri.py`. They use a module-level `class PlainView(APIView)` returning `Response({"ok": True})` with `permission_classes = [IsAuthorized]`, and an `AllowAny` twin, called through `APIRequestFactory`:

```python
@pytest.mark.parametrize("who", ["anonymous", "user", "staff"])
def test_view_without_iri_is_denied(who, request_as, caplog): ...
    # response.status_code == 403; exactly one ERROR record from logger "scoped_rbac"
    # whose message contains "tests.test_missing_iri.PlainView" and "AllowAny"
def test_missing_iri_is_logged_once_per_view_class(user, caplog): ...
    # three requests -> three 403s, one ERROR record
def test_allow_any_view_is_untouched(user, caplog): ...
    # 200, no records from "scoped_rbac"
def test_object_permission_without_iri_is_denied(user): ...
    # IsAuthorized().has_object_permission(request, PlainView(), obj) is False
```

Use an autouse fixture that clears `permissions._REPORTED_VIEW_CLASSES`.

- [ ] **Step 2: Run to verify they fail**

Run: `uv run pytest --no-cov tests/test_missing_iri.py -q`
Expected: FAIL (200 instead of 403, and no log record).

- [ ] **Step 3: Implement the deny-and-log** in the three `if not hasattr(view, "resource_type_iri_for")` branches through one helper, `_deny_unconfigured(request, view) -> bool` (returns `False`).

- [ ] **Step 4: Run the whole suite** and fix only *configuration* fallout: add `AllowAny` to the non-RBAC views in `tests/urls.py` and the example project. Do not weaken any assertion.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 5: CHANGELOG** **Changed** (breaking): "`IsAuthorized` now denies (403) and logs an ERROR for a view that lacks `resource_type_iri_for` (#13). Under `DEFAULT_PERMISSION_CLASSES = [IsAuthorized]`, DRF's API root, schema views and other non-RBAC views must set `permission_classes = [AllowAny]` (or another class) explicitly." Then commit:

```bash
git commit -am "IsAuthorized denies and logs views without resource_type_iri_for (#13)"
```

---

### Task 3: #5 policy, contexts and per-object scope for a specific permission

**Files:**
- Modify: `src/scoped_rbac/policy.py` (`PolicyNode._may_grant`, `ListScope`, `RootPolicy.list_scope`, `RootPolicy.get_contexts_for`)
- Modify: `tests/test_policy_contexts.py` (only the cases whose expected contexts change because they now depend on the permission)
- Modify: `CHANGELOG.rst`
- Test: `tests/test_policy_list_scope.py` (new)

**Interfaces:**
- Produces, in `scoped_rbac.policy`:
  - `@dataclass(frozen=True) class ListScope`:
    - `unrestricted: bool`: the permission is granted outright in any context (`"*"`), or the root is allow-all.
    - `outright: frozenset[str]`: named contexts (not `"*"`, not `SOME_CONTEXT`) where `_grants_outright` holds.
    - `conditional: frozenset[str]`: named contexts where it may be granted by a condition, but not outright.
    - `conditional_anywhere: bool`: a condition that applies in every context may grant it. That means a condition on the root node, or a conditional (not outright) grant reached through the `"*"` context key.
  - `RootPolicy.list_scope(self, permission: Permission) -> ListScope`. It **excludes** `rbac_contexts.SOME_CONTEXT` from both sets. To avoid importing `rbac_contexts` into `policy.py`, take the name as a keyword: `list_scope(permission, *, exclude=("__SOME_CONTEXT__",))`, and have the callers pass `SOME_CONTEXT`.
  - `PolicyNode._may_grant(self, keys: tuple) -> bool`: true if, following `_children_for` along `keys`, some reached node (including intermediate ones) has `allow_all` or any `conditions`. Conditions at any level apply to the resource, as `_evaluate` shows.
  - `RootPolicy.get_contexts_for(permission)` keeps its return type (`None` or a list) but is now **filtered by the permission**: `None` if `list_scope(...).unrestricted`, else `sorted(outright | conditional)`. Remove the `FIXME`. Update its docstring.
- A root with allow-all is `unrestricted`. A root with top-level conditions only is `conditional_anywhere=True` with empty sets. This replaces today's "`None` for no context grants at all", which was the fail-open case in #5 item 2.

- [ ] **Step 1: Write the failing tests** in `tests/test_policy_list_scope.py`, building roots with `permissions.build_policy` the way `test_policy_contexts.py` does. Let `P = Permission("http.GET", "T/list")`. One test per row:

| policy (as role JSON in context(s)) | expected `list_scope(P, exclude=(SOME_CONTEXT,))` |
|---|---|
| `{"http.GET": ["T/list"]}` in `c1`; `{"http.GET": ["Other"]}` in `c2` | `outright={"c1"}`, others empty or false (#5 item 1) |
| `{"http.GET": {"T/list": "name == 'a'"}}` in `c1` | `conditional={"c1"}` |
| `{"http.GET": ["T/list"]}` in `c1` and `{"http.GET": {"T/list": "x"}}` in `c1` | `outright={"c1"}`, `conditional=set()` |
| default `{"*": {"http.GET": ["T/list"]}}` | `unrestricted=True` |
| default `{"*": {"http.GET": {"T/list": "true"}}}` | `conditional_anywhere=True`, sets empty |
| `{"*": {"http.GET": ["Other"]}}` default plus `T/list` in `c1` | `outright={"c1"}`, `unrestricted=False` |
| superuser (`POLICY_TRUE` root) | `unrestricted=True` |

Also add `test_get_contexts_for_is_filtered_by_permission`: row 1 gives `["c1"]` and never `"c2"`.

- [ ] **Step 2: Run to verify they fail**

Run: `uv run pytest --no-cov tests/test_policy_list_scope.py -q`
Expected: FAIL (`AttributeError: 'RootPolicy' object has no attribute 'list_scope'`).

- [ ] **Step 3: Implement** `_may_grant`, `ListScope`, `list_scope` and the new `get_contexts_for`. Use `_grants_outright` for `outright` and `unrestricted`, and `_may_grant` for `conditional` / `conditional_anywhere`. Each named context is classified with keys `(context, action, type)`, through that context's own children and the `"*"` ones, exactly as `should_allow` would match.

- [ ] **Step 4: Run the whole suite.** Update **only** the `test_policy_contexts.py` / `test_policy.py` / `test_policy_json.py` / `test_policy_merge_cost.py` expectations that listed contexts not granting the permission. Each edited expectation must now equal the contexts that grant it.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 5: CHANGELOG** **Added** `RootPolicy.list_scope` / `ListScope`. **Changed**: "`get_contexts_for` returns only the contexts in which the permission may be granted (#5)". Then commit:

```bash
git commit -am "Policy: list scope per permission, with conditional contexts (#5)"
```

---

### Task 4: #5 filtering, per permission, per object for conditional grants, and for HEAD

**Files:**
- Modify: `src/scoped_rbac/access.py` (`filter_authorized`)
- Modify: `src/scoped_rbac/filters.py` (filter `GET` **and** `HEAD`)
- Modify: `tests/test_list_filtering.py` (`StubPolicy` grows `list_scope`; `test_a_conditional_grant_in_any_context_alone_lists_nothing` becomes `test_a_conditional_grant_in_any_context_lists_matching_objects`)
- Modify: `CHANGELOG.rst`
- Test: `tests/test_list_filtering.py`

**Interfaces:**
- `access.filter_authorized(queryset, policy, permission) -> QuerySet`, now built on `policy.list_scope(permission, exclude=(SOME_CONTEXT,))`:
  - `unrestricted`: return `queryset`.
  - Otherwise, the candidates for per-object checking are:
    - `queryset.filter(rbac_context__in=conditional)`, or the whole `queryset` if `conditional_anywhere`;
    - minus the rows already in `outright`.
  - Evaluate `policy.should_allow(permission, obj.rbac_context, obj)` on each candidate and collect the allowed primary keys.
  - Return `queryset.filter(Q(rbac_context__in=outright) | Q(pk__in=allowed_pks))`. A single queryset keeps pagination and `count()` correct.
  - Nothing outright and nothing allowed: return `queryset.none()`.
  - Use `.iterator()` for candidates.
- `RbacFilter.filter_queryset` filters when `request.method in ("GET", "HEAD")`.

- [ ] **Step 1: Write the failing tests** in `tests/test_list_filtering.py`:

```python
def test_list_is_filtered_per_permission(user, objects):
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")
    grant(user, {"http.GET": ["app.Other"]}, "ctx2")
    assert listed(user) == ["ctx1"]          # #5 item 1: ctx2 no longer leaks

def test_head_list_is_filtered_like_get(user, objects):
    grant(user, {"http.GET": [EXAMPLE, EXAMPLE_LIST]}, "ctx1")
    get = client_for(user).get(LIST_URL); head = client_for(user).head(LIST_URL)
    assert head.status_code == 200
    assert int(head["Content-Length"]) == len(get.content)   # #5 item 3

def test_a_conditional_grant_in_any_context_lists_matching_objects(user, objects, default_for_authenticated):
    default_for_authenticated({"*": {"http.GET": {EXAMPLE_LIST: "name == 'ctx2'"}}})
    assert listed(user) == ["ctx2"]

def test_conditional_list_grant_counts_only_matching_objects(user):
    # 5 objects in "c" named n0..n4; grant {"http.GET": {EXAMPLE_LIST: "name in ['n1','n3']"}} in "c"
    # response.data["count"] == 2 and the page holds exactly n1, n3
```

`test_head_list_is_filtered_like_get` may need `CommonMiddleware`/`ConditionalGetMiddleware` behaviour for `Content-Length`. If HEAD bodies are stripped without a length, compare the `count` of a GET with `?format=json` and assert instead that the HEAD queryset matches by checking `RbacFilter().filter_queryset` with a HEAD `Request` (a stub policy listing `ctx1`) returns only `ctx1`.

- [ ] **Step 2: Run to verify they fail**

Run: `uv run pytest --no-cov tests/test_list_filtering.py -q`
Expected: FAIL. ctx2 is listed, HEAD is unfiltered, and the conditional list is empty.

- [ ] **Step 3: Implement** `filter_authorized` and the HEAD change. Rewrite `StubPolicy` to answer `list_scope` (a `ListScope` built from `contexts`, with `unrestricted=contexts is None`), keeping the two stub tests' assertions.

- [ ] **Step 4: Run the whole suite**

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 5: CHANGELOG** **Changed** (breaking): "List filtering keeps only the contexts where the specific list permission may be granted; conditional grants are evaluated per object (lists may shrink, or grow where a conditional `*` grant used to list nothing); HEAD lists are filtered like GET (#5)." Then commit:

```bash
git commit -am "Filter lists per permission, per object for conditional grants, and for HEAD (#5)"
```

---

### Task 5: Hidden objects are 404; visible but not permitted is 403 (design section 3)

**Files:**
- Modify: `src/scoped_rbac/access.py` (add `check_object_access`)
- Modify: `src/scoped_rbac/rest.py` (`AccessControlledAPIView.check_object_permissions` override, plus `is_readable`)
- Modify: tests that assert 403 for an object the user cannot read (they now expect 404). Find them with the failing run in step 4.
- Modify: `CHANGELOG.rst`
- Test: `tests/test_hidden_objects.py` (new)

**Interfaces:**
- `access.check_object_access(request, permission: Permission, obj, contexts: Sequence[str]) -> None`. This is the rule for front ends that have no permission-class pipeline (ninja, in plan 3):
  - If `may_act_on(request, permission, obj, contexts)`, return.
  - Else, if `may_act_on(request, Permission("http.GET", permission.resource_type), obj, contexts)`, raise `AccessDenied`.
  - Else raise `ObjectNotFound`.
  - `Permission` is `namedtuple("Permission", "action, resource_type")`, so the read permission is `Permission("http.GET", permission.resource_type)`.
- DRF: `AccessControlledAPIView.check_object_permissions(self, request, obj)`:
  - Call `super()`.
  - On `rest_framework.exceptions.PermissionDenied` (not `NotAuthenticated`), if `not self.is_readable(request, obj)`, raise `django.http.Http404`. Otherwise re-raise.
  - `is_readable(self, request, obj) -> bool`: true if any `IsAuthorized` leaf of `get_permissions()` (use `_leaf_permissions`) allows `http.GET` on `obj.resource_type.iri` in `leaf.contexts_for(obj)`, through `access.may_act_on`. With no `IsAuthorized` leaf, it returns `True` (keep 403).
- The post-save re-check (`check_post_save_permissions`) is **not** routed through this, so moving into a forbidden context stays 403.

- [ ] **Step 1: Write the failing tests** in `tests/test_hidden_objects.py`, using `NamedModelViewSet` URLs (`EXAMPLE_URL`) and `helpers.grant`:

```python
def test_unreadable_object_is_404_for_every_method(user):           # grant nothing on it; GET/PUT/PATCH/DELETE -> 404
def test_readable_but_not_permitted_is_403(user):                   # grant http.GET only; PATCH/DELETE -> 403 (assert_permission_denied)
def test_write_only_grant_still_writes(user):                       # grant http.PATCH only in "A"; PATCH -> 200
def test_moving_into_an_unreadable_context_is_403_not_404(user):    # PATCH+GET in "A", nothing in "V"; PATCH rbac_context=V -> 403, row unchanged
def test_missing_object_is_404(user):                               # pk that doesn't exist -> 404
def test_check_object_access_raises_not_found_and_denied(user):     # access.check_object_access directly: ObjectNotFound / AccessDenied / None
```

- [ ] **Step 2: Run to verify they fail**

Run: `uv run pytest --no-cov tests/test_hidden_objects.py -q`
Expected: FAIL. The unreadable PUT/PATCH/DELETE get 403 instead of 404.

- [ ] **Step 3: Implement** `check_object_access`, `is_readable` and the `check_object_permissions` override.

- [ ] **Step 4: Run the whole suite.** Change only tests that assert 403 for an object the user has no `http.GET` on, to expect 404. List each changed test in the commit message body.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 5: CHANGELOG** **Changed** (breaking): "A request on an object the user cannot read is 404 for every method (it was 403 for writes, revealing that the object exists); an object the user can read but not act on is 403." Then commit:

```bash
git commit -am "404 for objects the user cannot read, 403 for readable ones (design section 3)"
```

# Adopt safetydance 0.5 / safetydance-django 0.1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the 18 safetydance scripted tests to safetydance 0.5 and the safetydance-django release built on it, and drop safetydance-test, type-extensions, the astor and safetydance git sources, and the `setuptools<81` pins.

**Architecture:** Test-only change; nothing under `src/` or in the wheel's metadata changes. Steps in `tests/steps.py` become plain `@step`-registered functions that **return** what they create (the role URL) instead of writing `step_data` keys. HTTP state is read from `safetydance_django.test.Http` (`Http.response`, `Http.api_client`). `@scripted_test` becomes `@test_context`. `tests/step_extensions.py` is deleted.

**Tech Stack:** safetydance 0.5.0 (PyPI, `uv_build`, no runtime deps), safetydance-django 0.1.0 (upstream `master` `fe7cd2d`), pytest-django, DRF `APIClient`, uv.

**Spec:** No design doc. The upstream migration guides are the spec: `../safetydance_django/CHANGELOG.rst` (v0.1.0, "Migrating", lines 65-120), `../safetydance_django/README.rst`, `../safetydance/docs/migrating.md`, `../safetydance/docs/testing.md` (registry rules, lines 60-262).

## Global Constraints

- Dev group pins: `"safetydance>=0.5,<0.6"` and `"safetydance-django>=0.1,<0.2"`, both from PyPI (safetydance-django 0.1.0 published 2026-10-29 01:01 UTC). After this change `[tool.uv.sources]` has no safetydance or astor entries.
- `requires-python = ">=3.11"` is unchanged (safetydance 0.5 needs ≥3.10).
- No `@context_data` fields in this project's tests. `@test_context` stores every fixture and parametrize argument by name, and a field of the same name would read it (`role_url`, `user`, `superuser`, `faker`, `client` are all live names here).
- Steps are registered once, globally, by importing `tests.steps`. Never import it under a second module name (`from steps import …`, `from conftest import …`): a second load raises `ValueError` at registration.
- `@test_context` sits directly below the `@pytest.mark.*` decorators, as `@scripted_test` does now.
- Test names stay unchanged (the run-tests skill and CLAUDE.md cite `tests/test_rest.py::test_put_permissions`).
- No CHANGELOG entry: dev-group and test changes don't reach users. The 3.14 classifier is already declared.
- ruff, line length 88, `quote-style = "preserve"`. The PostToolUse hook formats each edited file.

## Review Focus

1. **A ported assertion that silently passes.** A `Then.*` step that resolves to the wrong function, or a step that now `return`s where it used to assert, keeps the suite green without testing anything. Expect a deliberately broken expectation to fail (Task 1, Step 7).
2. **Collection order.** Today `pytest tests/test_rest.py tests/test_multiple_contexts.py` fails 4 `test_create` cases (`The step 'assign_role' couldn't be found`). Expect both file orders, and each file alone, to give the same 18 passes (Task 1, Step 6).
3. **Fixture and parametrize names shadowing context data.** `test_create`'s old `role_url` parametrize argument would shadow a `role_url` field. Expect no `@context_data` in `tests/` (`grep -rn context_data tests/` empty, Task 1, Step 8) and `test_create` no longer parametrized on a context key.
4. **CSRF default flipped.** The 0.0.6 client passed the truthy context as `enforce_csrf_checks`, and `Http.api_client` doesn't enforce CSRF. These tests either `force_authenticate`, which bypasses DRF's `SessionAuthentication` CSRF check, or are anonymous, so their outcomes must not change. Expect the existing non-safetydance CSRF tests to stay in the suite and pass in the full run (Task 1, Step 9).
5. **Lock and CI reproducibility.** CI runs `uv sync --locked` on fresh images for 3.11–3.13. Expect `uv lock --check` to pass, no `astor`, `safetydance-test`, `type-extensions` or (unless something else needs it) `setuptools` in `uv.lock`, and no `pkg_resources`/`ast.Str` warnings at collection (Task 1, Step 8).

---

### Task 1: Swap the dependencies and port the scripted tests

**Files:**
- Modify: `pyproject.toml` (dev group lines 50-58; `[tool.uv]` lines 68-71; `[tool.uv.sources]` lines 73-75)
- Modify: `uv.lock` (regenerated)
- Modify: `tests/steps.py` (whole file)
- Delete: `tests/step_extensions.py`
- Modify: `tests/test_rest.py`
- Modify: `tests/test_multiple_contexts.py:1-45`

**Interfaces:**
- Consumes (upstream): `from safetydance import step`; `from safetydance_django.test import And, Given, Http, Then, When, test_context`. `Http.response` (raises `ContextDataNotSet` before the first request) and `Http.api_client` (DRF `APIClient`). The http steps exist only as `Given.http.<name>`.
- Produces (in `tests/steps.py`, all `@step`, bare names):
  - `role(role_json: dict | None) -> str | None`: the new role's `Location`, or `None` for `None`.
  - `create_editor_role(context_url: str) -> str`
  - `multiple_contexts_editor_role() -> str`
  - `multiple_contexts_reader_role() -> str`
  - `get_role_list() -> None`
  - `role_list_contains(*role_urls: str) -> None`
  - `role_list_does_not_contain(*role_urls: str) -> None`
  - `assign_role(role_url: str, user: TestUser, context_url: str) -> None`
  - `get_user_rbac_policy() -> None`
  - `put_safe(*args, **kwargs) -> None` and `delete_safe(*args, **kwargs) -> None`, which set `Http.response`.
  - The module-level `role_url`, `multiple_contexts_editor_url` and `multiple_contexts_reader_url` keys are removed.

- [ ] **Step 1: Rewrite the dev group in `pyproject.toml`**

Replace lines 50-58 (the comment, `astor`, `safetydance`, both `==` pins, the setuptools comment and `setuptools<81`) with `"safetydance>=0.5,<0.6",` and `"safetydance-django>=0.1,<0.2",`.

- [ ] **Step 2: Remove the uv build constraint and git sources**

Delete the `[tool.uv]` `build-constraint-dependencies` line and its comment, keeping `default-groups`. Delete the `[tool.uv.sources]` table: `astor` and `safetydance` are its only entries.

- [ ] **Step 3: Relock, and watch the old tests fail**

Run: `uv lock && uv sync && uv run pytest --no-cov -q tests/test_rest.py tests/test_multiple_contexts.py`
Expected: collection errors, `ModuleNotFoundError: No module named 'safetydance_test'`. The new packages are installed, and the tests still use the old API.

- [ ] **Step 4: Port `tests/steps.py` to the Interfaces above**

Imports: `logging`, `rest_framework.reverse.reverse`, `from safetydance import step`, `from safetydance_django.test import Given, Http, Then, When`, plus the three project imports already there. Drop the unused imports (`dataclass`, `pformat`, `pytest`, `User`, `Faker`, `status`, `APITestCase`, `TestStepPrefix`, `scripted_test`, `step_data`) and the commented `safetydance_django.steps` import. Mechanical rules:
- every bare `http_response` becomes `Http.response`
- `http_client` becomes `Http.api_client`
- `role_url = http_response["location"]` becomes `return Http.response["location"]`
- the three role steps `return role(...)`
- the `multiple_contexts_*_url = role_url` lines go

Delete `tests/step_extensions.py`.

- [ ] **Step 5: Port `tests/test_rest.py` and `tests/test_multiple_contexts.py`**

`test_rest.py`:
- Imports: `from faker import Faker`, `from safetydance_django.test import And, Given, Http, Then, When, test_context`, and `from . import steps  # registers the steps`.
- Replace `fake = step_data(...)` with module-level `fake = Faker()`.
- `@scripted_test` becomes `@test_context`, and `http_response` becomes `Http.response`.
- Each `Given/And.create_editor_role(x)` followed by a read of `role_url` becomes `<name> = And.create_editor_role(x)`. In `test_simple_role_assignment` the name is `role_url`.

`test_multiple_contexts.py`:
- Imports: `from safetydance_django.test import And, Given, Then, When, test_context` and `from .steps import multiple_contexts_editor_role, multiple_contexts_reader_role`. Drop `Context`, `TestUser`, the `step_extensions` import and the `*_url` keys.
- Parametrize on `"rbac_context, create_role, status_code"` (the same 6 rows, minus the key column).
- Body: `role_url = create_role()` and then `And.assign_role(role_url, user, rbac_context)` in the `if`.

`test_a_scalar_body_…` is unchanged.

- [ ] **Step 6: Run the ported tests in both orders**

Run each of:
- `uv run pytest --no-cov -q tests/test_rest.py tests/test_multiple_contexts.py`
- `uv run pytest --no-cov -q tests/test_multiple_contexts.py tests/test_rest.py`
- `uv run pytest --no-cov -q tests/test_rest.py`
- `uv run pytest --no-cov -q tests/test_multiple_contexts.py`

Expected: `18 passed`, `18 passed`, `8 passed`, `10 passed`.

- [ ] **Step 7: Prove the assertions still bite**

Temporarily change the final `Then.http.status_code_is(200)` in `test_put_permissions` to `201`, and `role_list_does_not_contain(role_in_context2_url)` in `test_list_filtering` to `role_list_contains(role_in_context2_url)`.
Run: `uv run pytest --no-cov -q tests/test_rest.py::test_put_permissions tests/test_rest.py::test_list_filtering`
Expected: `2 failed`, both with `AssertionError`. Revert both edits (`git diff tests/test_rest.py` shows only the port).

- [ ] **Step 8: Check the lock and environment hygiene**

Run:
- `uv lock --check`
- `grep -nE '^name = "(astor|safetydance-test|type-extensions|setuptools)"' uv.lock`
- `grep -rn "safetydance_test\|step_extensions\|step_data\|scripted_test\|context_data" tests/`
- `uv run pytest --no-cov --collect-only -q 2>&1 | grep -iE "pkg_resources|ast\.(Num|Str|NameConstant)"`

Expected: the lock check passes and the last three print nothing. If `setuptools` is listed, `uv tree --invert --package setuptools` must name a dependency other than safetydance.

- [ ] **Step 9: Full suite and lint**

Run: `uv run pytest && uv run ruff check && uv run ruff format --check`
Expected: the same collected count as before the change (6107 at planning time), all passed, and ruff clean.

- [ ] **Step 10: Commit**

```bash
git add pyproject.toml uv.lock tests/steps.py tests/test_rest.py tests/test_multiple_contexts.py
git rm tests/step_extensions.py
git commit -m "Tests: move to safetydance 0.5 and safetydance-django 0.1, drop safetydance-test"
```

### Task 2: Update the lint config, docs and comments that describe the old wiring

**Files:**
- Modify: `pyproject.toml:115-117` (ruff `per-file-ignores` for `tests/**`)
- Modify: `CLAUDE.md:109-112` ("Testing gotchas" safetydance bullet)
- Modify: `.claude/skills/run-tests/SKILL.md` (line 3 description, lines 31-37, 41-45, 49)
- Modify: `tests/test_access.py:18`

**Interfaces:**
- Consumes: Task 1's wiring (`@test_context`, `Http.response`, steps registered by importing `tests.steps`).
- Produces: docs only.

- [ ] **Step 1: Narrow the `tests/**` ignores**

Remove `F403`, `F405` and `F821` from the list and run `uv run ruff check`. Add back only a code that ruff still reports, and only for the files it reports in, as an extra `per-file-ignores` entry. Replace the comment with one that is true now: step modules imported for registration (F401) and the other existing codes.
Expected: `uv run ruff check` is clean.

- [ ] **Step 2: Replace the CLAUDE.md bullet**

New text for lines 109-112:

> REST tests (`tests/test_rest.py`, `tests/test_multiple_contexts.py`) use safetydance 0.5 scripted steps: `@test_context` (below the `pytest.mark`s), steps registered globally by importing `tests.steps`, HTTP state in `safetydance_django.test.Http` (`Http.response`, `Http.api_client`). `@test_context` stores fixtures by name, so don't add `@context_data` fields named like fixtures. Steps return what they create.

If Task 3 doesn't add 3.14, keep a one-clause note naming Task 3's blocker.

- [ ] **Step 3: Rewrite the run-tests skill's safetydance sections**

- Description (line 3): keep "interpret safetydance BDD test failures".
- Lines 31-37: the four-file list becomes three files, with the same facts as the CLAUDE.md bullet.
- Remove the `pkg_resources` bullet (41-42) and the `step_data` initializer bullet (43-45). Replace them with:
  - `StepNotFound` → the step module wasn't imported, or the step lacks `@step`, or an http step was called without `.http`.
  - `ValueError` at registration → a step name registered twice, or `tests.steps` imported under a second name.
  - `ContextDataNotSet` → `Http.response` read before any request.
- Line 49 (the 3.14 bullet): delete it, or name Task 3's blocker.

- [ ] **Step 4: Fix the stale comment at `tests/test_access.py:18`**

Change it to: `# Shadows the project's `superuser` fixture (tests/fixtures.py) in this module.`

- [ ] **Step 5: Verify and commit**

Run: `uv run ruff check && uv run ruff format --check && uv run pytest --no-cov -q`
Expected: clean, all passed.

```bash
git add pyproject.toml CLAUDE.md .claude/skills/run-tests/SKILL.md tests/test_access.py
git commit -m "Docs: describe the safetydance 0.5 test wiring; narrow test lint ignores"
```

### Task 3: Run CI on Python 3.14

**Files:**
- Modify: `.gitlab-ci.yml:1` (the git comment, only if no git sources remain), `.gitlab-ci.yml:36-38` (the matrix)
- Modify: `CLAUDE.md` / `.claude/skills/run-tests/SKILL.md`, only if a blocker is found (Task 2, Steps 2-3)

**Interfaces:**
- Consumes: Task 1's lock.
- Produces: CI matrix `["3.11", "3.12", "3.13", "3.14"]`, or a comment naming the real blocker.

- [ ] **Step 1: Run the suite on 3.14**

Run: `uv run --python 3.14 pytest --no-cov -q`
Expected: all passed. If it fails or can't resolve, record the failing package and error. The dependency is the blocker, not safetydance.

- [ ] **Step 2: Update the matrix**

If Step 1 passed: add `"3.14"` to the matrix and delete the line 37 comment. Otherwise: rewrite the comment to name the blocker from Step 1.
Delete the line 1 comment, because Task 1 removed the git sources it explains. Leave the images as they are; moving to slim images is out of scope.

- [ ] **Step 3: Commit**

```bash
git add .gitlab-ci.yml CLAUDE.md .claude/skills/run-tests/SKILL.md
git commit -m "CI: test on Python 3.14 now that safetydance supports it"
```

Use the message "CI: name the Python 3.14 blocker" if 3.14 wasn't added.

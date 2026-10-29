---
name: run-tests
description: Run django-scoped-rbac's tests — the full suite, a single module/test, or the lint and migration checks — and interpret safetydance BDD test failures. Use when verifying a change, debugging a failing test, or before committing.
---

# Running the tests

All commands run from the repo root; `uv run` syncs `.venv` from `uv.lock` first.

| Goal | Command |
|---|---|
| Full suite + coverage | `uv run pytest` |
| Fast, no coverage | `uv run pytest -q --no-cov -p no:warnings` |
| One module | `uv run pytest --no-cov tests/test_policy.py` |
| One test | `uv run pytest --no-cov "tests/test_rest.py::test_put_permissions"` |
| By keyword | `uv run pytest --no-cov -k cel` |
| Lint + format check | `uv run ruff check && uv run ruff format --check` |
| Pending migrations | `uv run pytest --no-cov tests/test_migrations.py` |

Before claiming work is done, run the full suite and the lint check, and report the
actual pass/fail counts.

## How the test environment is wired

- Django settings come from `tests/conftest.py::pytest_configure`, which calls
  `settings.configure(...)` — there is no settings module. Add test-only apps or
  `SCOPED_RBAC` options there.
- `scoped_rbac.conf` caches resolved settings (and the CEL environment) in the
  module-global `RESOLVED_SETTINGS`. A test that changes `SCOPED_RBAC` must build its
  own `conf.Settings(...)` (see `tests/test_load_settings.py`) or reset that global.
- `tests/test_rest.py`, `tests/test_multiple_contexts.py` and `tests/steps.py` use
  **safetydance** 0.5 scripted tests (`Given/When/Then`). `@test_context` (from
  `safetydance_django.test`) goes directly below the `pytest.mark`s. Steps are plain
  `@step` functions, registered globally when `tests.steps` is imported, and return
  what they create. HTTP state is in `safetydance_django.test.Http` (`Http.response`,
  `Http.api_client`); the http steps resolve only as `Given.http.<name>`.
  `@test_context` stores fixtures and parametrize arguments by name, so
  don't add `@context_data` fields named like them.

## Interpreting failures

- `StepNotFound` → the step module wasn't imported, the step lacks `@step`, or an
  http step was called without `.http`.
- `ValueError` at registration → a step name registered twice, or `tests.steps`
  imported under a second name.
- `ContextDataNotSet` → `Http.response` read before any request.
- On Python 3.14, 9 body-depth tests fail (`test_bodies.py`, `semantic/test_parity.py`
  `deep-100000`) on a real 500: `bodies.decode_json` relies on `json.loads` raising
  `RecursionError`; fix `bodies.py` (depth limit), not the test depth. Out of CI for this.
- A CEL condition evaluating to `False` unexpectedly: evaluation errors fail closed.
  Reproduce with `scoped_rbac.cel.compile_expression` and inspect
  `compiled.eval(data=...)` directly to see the `ERROR` value.

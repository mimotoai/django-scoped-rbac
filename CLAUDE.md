# django-scoped-rbac

Django / DRF app for role-based access control where roles are assigned *within* an
access-control context (e.g. "editor in project A"), with optional CEL conditions on
permissions. Import package: `scoped_rbac` (in `src/`). Python ≥3.11, Django 5.2 LTS.
Serves Semantic HTTP 0.1 (via scrudful 0.10) from two front ends, DRF (`[drf]` extra)
and django-ninja (`[ninja]` extra), with identical answers; design in
`docs/superpowers/specs/2026-10-25-semantic-http-drf-ninja-design.md`.

## Commands

```shell
uv sync                                   # .venv with dev deps (default group)
uv run pytest                             # tests + coverage
uv run pytest --no-cov "tests/test_rest.py::test_put_permissions"
uv run ruff check && uv run ruff format --check
uv run lint-imports                       # the engine imports no Django-side module
uv run --group docs make -C docs html     # docs → build/sphinx/html
uv lock                                   # after any pyproject.toml dependency change
SCOPED_RBAC_BUILD_TESTS=1 uv run pytest --no-cov tests/test_semantic.py -k wheel  # real `uv build`
cd examples && uv run python manage.py check   # example project mounts both front ends
```

Project skills: `run-tests`, `build-docs`, `release` (in `.claude/skills/`).
A PostToolUse hook ruff-formats Python files after each edit.

## Architecture

- `policy.py` — the policy algebra. Every policy is one immutable
  `PolicyNode(allow_all, children, conditions)`, with `Expression` (CEL) /
  `Operator` conditions; `policy_from_json` builds nodes and `sum_with` merges them
  (OR). `RootPolicy.should_allow(permission, context_id, resource)` is the entry
  point; lookups are nested `context → action IRI → resource type IRI`, and `"*"`
  matches any key. `evaluate` is three-valued (`Decision`), `explain` lists the
  conditions evaluated, and `RootPolicy.to_json`/`from_json` is the fixed-depth
  `/policy` wire format (see `docs/policies.rst`, `tests/conformance/`).
  `PolicySet` / `PolicyDict` / `ExpressionList` / `CompoundPolicy` are deprecated
  functions returning nodes.
- Framework-neutral modules (no `django`, `rest_framework`, `ninja`, `scrudful`, nor
  Django-side `scoped_rbac` modules; import-linter enforces it for the modules
  listed here except `__init__` (which imports only `importlib.metadata`), and the
  `test-core` CI job runs `tests/core` with Django absent): `__init__`, `bodies`, `cel`,
  `config` (`configure`/`current`/`reset`, `ConfigurationError`; `conf` installs
  the Django provider), `contexts`, `definitions`, `engine` (`build_policy`,
  `sum_policies`, `ALLOWED`, `NOT_ALLOWED`), `errors`, `policy`, `rbac_contexts`,
  `registry`. See `docs/engine.rst`. Never add `scoped_rbac_core/` to this dist:
  pip deletes files that moved between dists on upgrade.
- `access.py` — front-end-neutral (no DRF or ninja) authorization core; needs Django (ORM):
  `policy_for`, the `AccessError` family, `authorize_request`/`authorized_list`/
  `authorized_object`, `SaveCheck`, `scope_by_context`, `body_contexts`. Both
  front ends call it, in the same order of checks. Writes: the request check is
  in the written column, `rbac_context` (each value of a repeated one), unless a
  `contexts_from` names more (any one then); after the save, a create or an
  update needs any one of the object's
  `contexts_for` (multi-context: any one suffices, by owner decision,
  docs/policies.rst; an update also its new `rbac_context`; objects without
  contexts, e.g. User, skipped); conditions then read the saved object
  (`cel_resource`). Hidden == missing: an unreadable object is 404 for every
  method and user (anonymous included); readable-but-not-permitted is 403 (401 for
  anonymous).
- `bodies.py` — JSON request bodies read alike by both front ends (DRF's decoding,
  and refusing a body `json.loads` of its bytes reads otherwise); used by ninja's
  `request_json`/`request_content` and DRF's `rest.RbacJSONParser`.
- `problems.py` — RFC 9457 problem details and canonical validation codes shared by
  both front ends. `SCOPED_RBAC["UNIFORM_ERRORS"]` opts out per front end (DRF reads
  it per request; ninja at `install_error_handlers`/`crud_router` build time).
- `iris.py` (user/role IRIs, `USER_IRI`/`USER_FROM_IRI`; each installed front end's
  role IRI builder is registered by `ScopedRbacConfig.ready()`, DRF's in
  `serializers.py`, ninja's lazy one in `ninja_iri.py`, which imports ninja only
  on its first request), `semantic.py` (registry of JSON Schemas / JSON-LD contexts
  by resource-type IRI; data in `semantic_data/`),
  `semantic_urls.py` (plain Django views serving them; must be included once).
- `checks.py` — `scoped_rbac.E001` (resource served by both front ends needs an
  explicit schema), `E002` (`semantic_urls` not in the URLconf) and `E003`
  (`check_conditional_list_max_rows`: `CONDITIONAL_LIST_MAX_ROWS` must be a
  positive int).
- `ninja/` — `blocks.py` (`rbac_load`, `authorized_list`, `list_check`/`checked_list`
  (a list's `scrudful_list(**list_check(...))`: `before` is the check, before the
  throttles; `after_throttles` the filter and its cap, after them), `item_check`
  (`before` of `@scrudful`/`@scrudful_create`: the check `rbac_load` shares),
  `save_checked`, `install_error_handlers`, `resolve_user`/`NINJA_USER`), `crud.py`
  (`crud_router`),
  `schemas.py` and `api.py` (scoped-rbac's own endpoints). Call
  `install_error_handlers` before the API's routers are bound; it also sets
  `api.parser` to `RbacBodyParser` (typed bodies read what was authorized) and
  refuses an API with a parser of its own. A session user's
  unsafe requests are CSRF-checked unless a `NINJA_USER` hook returns the session
  user (don't).
- `permissions.py` — re-exports `policy_for(request)` (defined in `access.py`),
  which builds a user's `RootPolicy` from the
  settings defaults plus their `RoleAssignment`s; `IsAuthorized` is the DRF
  permission class. Every grant is also added under `SOME_CONTEXT` so "allowed in
  any context" checks (list/create) work. The policy is cached per request, so
  checks made after a save use the grants from before it.
- `rest.py` — `AccessControlledModelViewSet` is `scrudful_viewset`-decorated per
  subclass (`scrudful_meta`), JSON-only (`parser_classes = [RbacJSONParser]`, 415
  otherwise), lists use `RbacPagination`. `perform_update` saves in a transaction on
  the write DB, then re-checks a fresh copy with the `IsAuthorized` permissions only
  (`get_post_save_permissions`) and rolls back on denial; creates/updates into a
  `__`-prefixed context are rejected. Overrides must call `super()`.
- `filters.py` — `RbacFilter` restricts querysets to `rbac_context__in` the user's
  contexts.
- `conf.py` — the Django adapter of `config`: provides `settings.SCOPED_RBAC` to
  `config.current()` (a mapping, dotted path, callable, or a list or tuple of
  these, merged; the same forms as `config.configure()`, via
  `config.normalise_sources`), cached in `RESOLVED_SETTINGS`, which resets on
  `setting_changed`; registers `DjangoConfigurationError` (also
  `ImproperlyConfigured`) as the error class and Django's lazy types as
  one-context values.
- `cel.py` — **public API** over Google's `cel-expr-python`: `compile_expression`,
  `is_true`, `new_environment`, `function_decl`, `InvalidExpression`. Used by
  `policy.Expression` and by the downstream `scrud-django` project — keep these
  names and signatures stable, and note any change in `CHANGELOG.rst`.
- `models.py` — `AccessControlledModel` (abstract, has `rbac_context`), `Role`
  (JSON `definition`), `RoleAssignment`. `rest.py`/`urls.py` expose them via DRF.

## CEL semantics (non-obvious)

- Expressions compile with `disable_check=True`: each top-level key of the resource
  mapping (or of `resource.to_cel()`) is a CEL variable.
- Any evaluation error or non-`bool` result **denies** (`is_true` returns `False`).
- cel-cpp dispatches functions on concrete argument types; a `DYN` parameter never
  matches. Hence `CEL_FUNCTIONS` entries need annotated params
  (`bool/int/float/str/bytes/dict/list`) or an explicit `cel.FunctionDecl`.
- Function names must not shadow CEL builtins (`int`, `double`, `string`, ...).

## Testing gotchas

- `tests/core` must not import Django (it also runs with Django not installed); it
  configures the engine through the `core_config` fixture (`tests/core/conftest.py`).
  `config.configure()` warns under Django; pytest's `filterwarnings` ignores that.
  `config.set_provider()` raises if `configure()` ran first (call `config.reset()`).
- Test Django settings live in `tests/conftest.py::pytest_configure`, not a module.
- REST tests (`tests/test_rest.py`, `tests/test_multiple_contexts.py`) use safetydance
  0.5 scripted steps: `@test_context` (below the `pytest.mark`s), steps registered
  globally by importing `tests.steps`, HTTP state in `safetydance_django.test.Http`
  (`Http.response`, `Http.api_client`). `@test_context` stores fixtures and
  parametrize arguments by name, so don't add `@context_data` fields named like
  them. Steps return what they create.
- Python 3.14 is not in the Django `test` matrix (`test-core` runs it): `bodies.decode_json` relies on `json.loads`
  raising `RecursionError` for a too-deep body; 3.14 parses it and DRF 500s (the
  deep-nesting tests catch it). Fix `bodies.py` with a depth limit, not the test depth.
- `tests/test_migrations.py` fails if a model change lacks a migration; generate
  one with a settings module that includes `scoped_rbac` (e.g. the example project
  in `examples/`).

## Conventions

- ruff, line length 88, `quote-style = "preserve"` — don't churn quotes.
- Migrations are excluded from ruff; never reformat existing migrations.
- Run tests and lint before claiming a change works; report real results.

## Known issues (pre-existing, not yet fixed)

- `authentication.py::ConditionalAnonymousAuthentication` references undefined
  names and cannot run; it is unused.
- `UserViewSet` object checks still read `obj.rbac_context`, which `User` lacks (#15).
- Root `manage.py` points at a nonexistent `scoped_rbac.settings`; use
  `examples/manage.py`.

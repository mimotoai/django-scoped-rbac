# Framework-neutral core, phase 1: the engine without Django (0.14.0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the policy engine (policy algebra, CEL, configuration, role-definition checking, context naming, access errors and policy building) importable and usable with Django not installed. Release it as 0.14.0 with no public API change.

**Architecture:**

- **Neutral configuration module:** `scoped_rbac/config.py` takes over the `Settings` class, the operator and CEL-function registries and `DEFAULTS` from `conf.py`. It adds `configure()`/`current()`/`reset()`, plus a provider hook through which `conf.py` keeps serving Django's `settings.SCOPED_RBAC`.
- **Engine reads config:** `cel.py` and `policy.py` read configuration from `config` instead of `conf`.
- **Pure helpers move out:** the pure parts of `models.py` and `access.py` move into new neutral modules (`definitions`, `contexts`, `errors`, `engine`). The old modules re-export every moved name.
- **Tests:** a `tests/core/` suite runs in a CI job where Django is not installed.
- **Guards:** an import-linter contract and a subprocess import test keep Django out of the neutral modules.
- **Release tooling:** the auto-patch-bump publish job is replaced by scrudful's `scripts/release.py` flow.

**Tech Stack:** Python ≥3.11, Django 5.2, cel-expr-python, pytest (+ pytest-django for the Django suite), import-linter, uv 0.9, GitLab CI.

**Spec:** `docs/superpowers/specs/2026-12-08-framework-neutral-core-design.md`, phase 0 (the repo items; registering `scoped-rbac-core` on PyPI waits for phase 3, its first release) and phase 1. This plan also corrects the spec's sequencing: phase 5a needs `RequestFieldsResource`, `refusal_reasons` and the `may_*` checks, which are phase 2 (Task 7 updates the spec).

## Global Constraints

- **No public API change.** Every name importable today from `scoped_rbac.conf`, `scoped_rbac.cel`, `scoped_rbac.policy`, `scoped_rbac.models`, `scoped_rbac.access` and `scoped_rbac.permissions` stays importable from there and is the same object as its new home's.
  - `scoped_rbac.cel`'s public functions keep their names and signatures: `compile_expression`, `evaluate`, `is_true`, `new_environment`, `function_decl`, `InvalidExpression`.
- **The neutral modules:** `scoped_rbac/__init__.py`, `bodies.py`, `cel.py`, `config.py`, `contexts.py`, `definitions.py`, `engine.py`, `errors.py`, `policy.py`, `rbac_contexts.py`, `registry.py`.
  - They import nothing from `django`, `rest_framework`, `ninja` or `scrudful`, nor from `scoped_rbac.{conf,models,access,iris,permissions,rest,filters,serializers,urls,ninja,problems,semantic,semantic_urls,conditional,checks,apps,admin,authentication}`.
  - The ban covers lazy imports inside functions too.
- **No `scoped_rbac_core/` directory in this distribution, ever.** The core package arrives in phase 3 from its own dist. Shipping it here first would let pip delete it on upgrade.
  - A file this dist has shipped stays in this dist, as a re-export if necessary.
- **Kept identities:**
  - `conf.DEFAULTS is config.DEFAULTS`; downstream code mutates it.
  - `conf.RESOLVED_SETTINGS` remains a module global that tests and downstream code assign (including `= None`), and Django's settings are resolved through it.
  - `conf.Settings is config.Settings`.
  - `conf.REGISTERED_OPERATORS is config.REGISTERED_OPERATORS`, and likewise for `REGISTERED_CEL_FUNCTIONS`.
- **Configuration errors stay catchable as Django's `ImproperlyConfigured`** inside a Django process, as `config.ConfigurationError` everywhere.
- **Bare names in `policy.py`:** it keeps calling the module-level names `operators` and `compile_expression`, because tests monkeypatch `policy.operators` and `policy.compile_expression`.
- **Logger name:** the "context of type … is not a str" warning keeps logging on the logger `"scoped_rbac.access"`.
- **Version** `0.14.0`, set in the MR (`uv version 0.14.0`). CHANGELOG gets a `v0.14.0` section.
- **Pushing:** no push, MR or merge without the owner's go-ahead. A merge to `master` publishes.
- **ruff:** line length 88, `quote-style = "preserve"`.
- **Public-repo hygiene:** no product or company names other than this project's own in code, docs, tests or commit messages, and no absolute local paths.

## Review Focus

1. **A Django process that evaluates a policy with an `Operator` or a CEL `Expression`** without ever importing `scoped_rbac.conf` directly (e.g. code that imports only `scoped_rbac.policy` after `django.setup()`). It must still read `settings.SCOPED_RBAC`. Test in Task 2.
2. **A lazy context in a Django process passed straight to `contexts.as_contexts`/`usable_contexts`**, not through `access` (e.g. `gettext_lazy("a")`, or `SimpleLazyObject(lambda: ["a", "b"])`). It stays one unevaluated context, exactly as today. Test in Task 4.
3. **A CEL-function setting error raised by `cel.function_decl`** when called directly, or by `config.Settings.cel_environment`, inside Django. It is still caught by `except ImproperlyConfigured`. Tests in Tasks 2 and 3.
4. **`config.configure()` then `config.reset()` in a Django process, followed by `override_settings(SCOPED_RBAC=...)`.** Django settings apply again, and the checked-definition cache does not serve definitions checked under the old settings. Test in Task 2.
5. **The unnamed-context warning after the move.** It is still emitted once per type, on logger `"scoped_rbac.access"`, and the autouse fixture that clears `access._LOGGED_TYPES` still resets it. Test in Task 4.

---

### Task 1: Release tooling and repo hygiene (spec phase 0)

**Files:**
- Create: `scripts/release.py` (port of scrudful's `scripts/release.py` at 5abe2d9: same commands `check-bump`, `needs-release`, `create-release`; `PACKAGE = "django-scoped-rbac"`, `PACKAGE_PATHS = ("src/scoped_rbac/",)`)
- Create: `tests/test_release_script.py` (port of scrudful's `tests/test_release_script.py`, with paths and package name swapped)
- Modify: `.gitlab-ci.yml`
- Modify: `.claude/skills/release/SKILL.md`, `CLAUDE.md`
- Modify: `src/scoped_rbac/__init__.py`
- Delete: `src/scoped_rbac/.permissions.py.swo` (tracked)

**Interfaces:**
- Produces: `python scripts/release.py {check-bump BASE TARGET | needs-release | create-release}`, with exit codes as in scrudful (`needs-release`: 0 = publish, 10 = already released).
- Produces: `scoped_rbac.__version__` = the installed distribution's version.

- [ ] **Step 1: Write the failing tests**

  Port scrudful's release-script tests, with `scrudful/…` paths swapped for `src/scoped_rbac/…`. Add:

  ```python
  def test_version_is_the_distributions():
      from importlib.metadata import version
      import scoped_rbac
      assert scoped_rbac.__version__ == version("django-scoped-rbac")
  ```

- [ ] **Step 2: Run them and confirm they fail**

  Run: `uv run pytest --no-cov tests/test_release_script.py tests/test_packaging.py -k "release or version"`

  Expected: FAIL. The module `scripts/release.py` doesn't exist yet, and `__version__` is `0.0.1`.

- [ ] **Step 3: Implement**

  - Copy and adapt `release.py`.
  - In `__init__.py`, set `__version__` from `importlib.metadata.version("django-scoped-rbac")`. Fall back to `"0+unknown"` on `PackageNotFoundError`. Import nothing else.
  - Run `git rm src/scoped_rbac/.permissions.py.swo`.

- [ ] **Step 4: Replace the CI publish flow in `.gitlab-ci.yml`**

  - Pin every job image to `ghcr.io/astral-sh/uv:0.9-python3.12-bookworm` (the `test` matrix: `uv:0.9-python${PYTHON_VERSION}-bookworm`), so `uv_build>=0.9,<0.10` keeps matching.
  - Add `version-check` exactly as in scrudful's CI (merge requests).
  - Replace `publish` with scrudful's:
    - `resource_group: publish`;
    - the tip-of-default-branch check;
    - `needs-release` (exit 10 = done);
    - `create-release`;
    - `uv build`, `uv publish`;
    - `rules: - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`.
  - Delete the `uv version --bump patch` / commit / `git push` lines and their `before_script`.

- [ ] **Step 5: Rewrite the release skill and fix CLAUDE.md**

  - **Release skill:** describe the new flow. The version is set in the MR (`uv version 0.14.0`), and the merge publishes. Nothing bumps automatically.
  - **Owner steps outside the repo:** the CI variable the publish job reads (`UV_PUBLISH_TOKEN` or PyPI trusted publishing), and deleting the now-unused `PROJECT_ACCESS_TOKEN`.
  - **CLAUDE.md:** `policy_for` lives in `access.py`; `permissions.py` re-exports it.

- [ ] **Step 6: Verify**

  Run:

  ```
  uv run pytest --no-cov tests/test_release_script.py tests/test_packaging.py
  uv run ruff check
  uv run ruff format --check
  ```

  Expected: PASS.

  Then run `uv run --no-project --with packaging python scripts/release.py needs-release`. Expected: exit 10, because 0.13.1 is on PyPI.

- [ ] **Step 7: Commit**

  Message: `Release flow: version set in the MR, publish via scripts/release.py; drop the auto patch bump`

### Task 2: `config` — configuration without Django

**Files:**
- Create: `src/scoped_rbac/config.py`
- Modify: `src/scoped_rbac/conf.py` (becomes the Django adapter over `config`)
- Modify: `src/scoped_rbac/apps.py` (`ready()` imports `conf`)
- Create: `tests/core/__init__.py`, `tests/core/conftest.py`, `tests/core/test_config.py`
- Test (Django side): `tests/test_conf_adapter.py`

**Interfaces:**
- Produces in `scoped_rbac.config`:
  - **`class ConfigurationError(Exception)`.**
  - **`configuration_error(message: str) -> ConfigurationError`:** an instance of the registered error class.
  - **`set_configuration_error_class(cls: type[ConfigurationError]) -> None`.**
  - **`import_string(dotted_path: str) -> object`:** importlib-based. Raises `ImportError` on a malformed path or a missing attribute, with Django's messages: `"%s doesn't look like a module path"` and `'Module "%s" does not define a "%s" attribute/class'`.
  - **`DEFAULTS`:** the dict moved verbatim from `conf.py`.
  - **`REGISTERED_CEL_FUNCTIONS`, `REGISTERED_OPERATORS`, `register_cel_function(name, func)`, `register_operator(name, func)`:** moved verbatim.
  - **`class Settings`:** moved verbatim. Every `raise ImproperlyConfigured(msg)` becomes `raise configuration_error(msg)`, and `import_string` is `config.import_string`.
  - **`configure(sources: Mapping | str | Callable | list) -> Settings`:** accepts the same forms `conf.resolve_scoped_rbac_settings` reads.
  - **`current() -> Settings`:** precedence is configured → provider → a lazily built `Settings([{}])` default.
  - **`reset() -> None`:** clears the configured Settings and the default.
  - **`set_provider(provider: Callable[[], Settings] | None) -> None`:** stores the provider in the module global `_provider` (tests patch it). The configured Settings and the default live in `_configured` and `_default`.
  - **Accessors over `current()`:** `operators()`, `cel_functions()`, `cel_environment()`, `policy_for_unauthenticated()`, `policy_for_authenticated()`, `policy_for_staff()`, `conditional_list_max_rows()`, `request_fields_hook()`, `user_iri_hook()`.
- Produces in `scoped_rbac.conf`:
  - **`class DjangoConfigurationError(config.ConfigurationError, ImproperlyConfigured)`,** registered at import with `set_configuration_error_class`.
  - **`config.set_provider(scoped_rbac_settings)`** at import.
  - **Re-exports:** `DEFAULTS`, `Settings`, `REGISTERED_*`, `register_*`, all the same objects.
  - **Unchanged:** `RESOLVED_SETTINGS`, `scoped_rbac_settings()`, `resolve_scoped_rbac_settings()`, `_settings_changed`.
  - **Public reader functions:** keep their names and docstrings, and delegate to `config.current()`.
- Produces in `tests/core/conftest.py`:
  - A fixture `core_config(*sources) -> Settings` that calls `config.configure(list(sources))` and resets afterwards.
  - An autouse fixture that configures `{"OPERATORS": tests.conformance.operators.OPERATORS}` for each test and resets after, so core tests see the conformance operators with or without Django.

- [ ] **Step 1: Write the failing tests in `tests/core/test_config.py`**

  ```python
  def test_configure_then_current_is_that_settings():
      s = config.configure({"OPERATORS": {"op": lambda r, c: True}})
      assert config.current() is s and "op" in config.operators()

  def test_reset_returns_to_the_provider(monkeypatch):
      marker = config.Settings([{}])
      monkeypatch.setattr(config, "_provider", lambda: marker)
      config.configure({}); config.reset()
      assert config.current() is marker

  def test_without_configure_or_provider_defaults_apply(monkeypatch):
      monkeypatch.setattr(config, "_provider", None); config.reset()
      assert config.policy_for_staff() == policy.POLICY_FALSE
      assert config.conditional_list_max_rows() == 10_000

  def test_bad_operators_setting_is_a_configuration_error():
      config.configure({"OPERATORS": "tests.no_such_module.OPERATORS"})
      with pytest.raises(config.ConfigurationError, match="OPERATORS"):
          config.operators()

  def test_import_string_errors_are_import_errors():
      with pytest.raises(ImportError, match="doesn't look like a module path"):
          config.import_string("nodots")
      with pytest.raises(ImportError, match='does not define a "nope"'):
          config.import_string("json.nope")
  ```

  Write Django-side tests in `tests/test_conf_adapter.py`:

  ```python
  def test_conf_and_config_share_objects():
      assert conf.DEFAULTS is config.DEFAULTS and conf.Settings is config.Settings
      assert conf.REGISTERED_OPERATORS is config.REGISTERED_OPERATORS

  def test_configuration_errors_are_improperly_configured(monkeypatch):
      monkeypatch.setattr(conf, "RESOLVED_SETTINGS",
                          conf.Settings([{"OPERATORS": "tests.no_such_module.OPERATORS"}]))
      with pytest.raises(ImproperlyConfigured):
          config.operators()

  def test_current_is_the_django_settings():
      assert config.current() is conf.scoped_rbac_settings()

  def test_override_settings_after_configure_and_reset(settings):   # Review Focus 4
      config.configure({}); config.reset()
      settings.SCOPED_RBAC = {"OPERATORS": {"late": lambda r, c: True}}
      assert "late" in config.operators()
  ```

  Add a subprocess test in `tests/test_packaging.py` (Review Focus 1). Run `django.setup()` with `SCOPED_RBAC={"OPERATORS": {"istrue": "tests.conformance.operators.istrue"}}`, then `import scoped_rbac.policy` only. Build `RootPolicy().add_policy(policy_from_json({"C": {"A": {"T": {"condition": {"operator": "istrue"}}}}}))`, and assert `should_allow(Permission("A", "T"), "C", True)` is true.

- [ ] **Step 2: Run them and confirm they fail**

  Run: `uv run pytest --no-cov tests/core/test_config.py tests/test_conf_adapter.py`

  Expected: FAIL with `ModuleNotFoundError: scoped_rbac.config`.

- [ ] **Step 3: Implement `config.py`, then turn `conf.py` into the adapter**

  - Move the code. Keep the `conf` docstrings on the delegating functions; the Sphinx docs and readers quote them.
  - `apps.ScopedRbacConfig.ready()` gains `from . import conf  # noqa: F401`, which registers the provider and the error class.

- [ ] **Step 4: Run the new tests and the whole suite**

  Run: `uv run pytest --no-cov tests/core/test_config.py tests/test_conf_adapter.py`, then `uv run pytest`.

  Expected: PASS. In particular `tests/test_load_settings.py` and `tests/test_models.py::test_a_bad_operators_setting_is_a_configuration_error` pass unchanged.

- [ ] **Step 5: Commit**

  Message: `config: Settings, registries and configure()/current() without Django; conf serves settings.SCOPED_RBAC through it`

### Task 3: `cel`, `policy` and `definitions` read `config`

**Files:**
- Modify: `src/scoped_rbac/cel.py`
- Modify: `src/scoped_rbac/policy.py:23-25`
- Create: `src/scoped_rbac/definitions.py` (moved from `models.py:14-168`)
- Modify: `src/scoped_rbac/models.py` (re-exports)
- Test: `tests/core/test_definitions.py`, `tests/test_cel.py` (moves in Task 5)

**Interfaces:**
- Consumes: from Task 2, `config.import_string`, `config.configuration_error`, `config.cel_environment`, `config.operators` and `config.current`.
- Produces:
  - **`cel.py`:** imports no Django. `function_decl` raises `config.configuration_error(...)` (same message) and imports dotted paths with `config.import_string`. `compile_expression(expression, environment=None)` defaults to `config.cel_environment()`.
  - **`policy.py`:** has `from .config import operators` and keeps `from .cel import compile_expression`. Both stay bare module names, called as `operators()` and `compile_expression(...)`.
  - **`definitions.py`:** `INVALID_DEFINITION_MESSAGE`, `InvalidDefinition`, `CHECKED_POLICIES_SIZE`, `clear_checked_policies()`, `checked_policies_size()`, `checked_policy(definition)`, `is_valid_definition(definition) -> bool`, and the private helpers. The cache is invalidated on identity of `config.current()`.
  - **`models.py`:** re-exports each of those names, and `_checked_policies`, as the same objects.

- [ ] **Step 1: Write the failing tests**

  In `tests/core/test_definitions.py`:

  ```python
  def test_unregistered_operator_is_not_a_policy(core_config):
      core_config({"OPERATORS": {}})
      assert definitions.checked_policy({"C": {"A": {"T": {"condition": {"operator": "nope"}}}}}) is None

  def test_cache_is_cleared_when_config_changes(core_config):
      d = {"C": {"A": {"T": {"condition": {"operator": "late"}}}}}
      core_config({"OPERATORS": {}}); assert definitions.checked_policy(d) is None
      core_config({"OPERATORS": {"late": lambda r, c: True}}); assert definitions.checked_policy(d) is not None

  def test_bad_cel_function_is_a_configuration_error(core_config):
      core_config({"CEL_FUNCTIONS": {"f": lambda value: True}})
      with pytest.raises(config.ConfigurationError, match="'value' must be annotated"):
          definitions.checked_policy({"C": {"A": {"T": {"condition": "f(1)"}}}})
  ```

  In `tests/test_conf_adapter.py`:

  ```python
  def test_models_reexports_definitions():
      for name in ("checked_policy", "is_valid_definition", "InvalidDefinition",
                   "INVALID_DEFINITION_MESSAGE", "clear_checked_policies",
                   "checked_policies_size", "CHECKED_POLICIES_SIZE", "_checked_policies"):
          assert getattr(models, name) is getattr(definitions, name)

  def test_function_decl_error_is_improperly_configured():  # Review Focus 3
      with pytest.raises(ImproperlyConfigured):
          cel.function_decl("f", lambda value: True)
  ```

- [ ] **Step 2: Run them and confirm they fail**

  Run: `uv run pytest --no-cov tests/core/test_definitions.py tests/test_conf_adapter.py`

  Expected: FAIL (no `scoped_rbac.definitions`).

- [ ] **Step 3: Implement**

  - Move the code.
  - `models.py` imports the definition names from `.definitions` for the `Role` model's use, and keeps `__all__`-free re-exports, each with a `# re-exported` comment.

- [ ] **Step 4: Run the whole suite**

  Run: `uv run pytest`

  Expected: PASS. That includes the 9 tests that monkeypatch `policy.operators` and the 2 that patch `policy.compile_expression`.

- [ ] **Step 5: Commit**

  Message: `cel, policy and the definition check read config, not Django settings; definitions.py`

### Task 4: `contexts`, `errors` and `engine` out of `access`

**Files:**
- Create: `src/scoped_rbac/contexts.py`, `src/scoped_rbac/errors.py`, `src/scoped_rbac/engine.py`
- Modify: `src/scoped_rbac/access.py` (remove the moved code, re-export it)
- Modify: `src/scoped_rbac/conf.py` (registers Django's lazy types)
- Test: `tests/core/test_contexts.py`, `tests/test_conf_adapter.py`

**Interfaces:**
- **`contexts.py`** (moved from `access.py`):
  - **Constants and lookups:** `RESERVED_CONTEXT_PREFIX`, `_ANY_CONTEXT`, `action_iri_for(method)`, `object_contexts(obj)`.
  - **Naming:** `_Unnamed`, `context_name(context)`, `_exact_str(value)`, `_LOGGED_TYPES`, `_log_unnamed(context)`, `is_reserved_context(context)`, `_INVISIBLE_FILLERS`, `_INVISIBLE_CATEGORIES`.
  - **Collections:** `as_contexts(value)`, `usable_contexts(contexts)`.
  - **Lazy types:** new `LAZY_TYPES: tuple[type, ...] = ()` and `register_lazy_types(*types: type) -> None`. `as_contexts` treats an instance of any registered type as one context, never iterated. This replaces `issubclass(kind, Promise | LazyObject)`.
  - **Logger:** `logger = logging.getLogger("scoped_rbac.access")`.
- **`errors.py`:** `Reasons`, `_deferred`, `_resolved`, `AccessError`, `AccessDenied`, `ObjectNotFound`, `ReservedContext`, `InvalidContext`, `PrimaryKeyChanged`, `ConditionalListTooLarge`.
- **`engine.py`:** `NOT_ALLOWED`, `ALLOWED`, `_default_policies`, `_assignment_policies`, `sum_policies(total_policy, additional_policy)`, `build_policy(defaults, assignments)`. These are moved from `access.py:133-169`.
- **`access.py`:** re-exports every name above, as the same objects. `_flattened` stays in `access.py`, because a test monkeypatches `access._flattened`.
- **`conf.py`:** at import, calls `contexts.register_lazy_types(Promise, LazyObject)`.

- [ ] **Step 1: Write the failing tests**

  In `tests/core/test_contexts.py`, define a local `class Lazy:` stand-in:

  ```python
  def test_registered_lazy_type_is_one_context(monkeypatch):
      monkeypatch.setattr(contexts, "LAZY_TYPES", ())
      contexts.register_lazy_types(Lazy)
      value = Lazy()
      assert contexts.as_contexts(value) == [value]

  def test_unnamed_context_logged_once_on_access_logger(caplog):   # Review Focus 5
      contexts._LOGGED_TYPES.clear()
      with caplog.at_level("WARNING", logger="scoped_rbac.access"):
          contexts.context_name(1); contexts.context_name(2)
      assert [r.name for r in caplog.records] == ["scoped_rbac.access"]

  def test_build_policy_grants_in_some_context():
      root = engine.build_policy([], [(policy_from_json({"A": {"T": True}}), "C")])
      assert root.should_allow(Permission("A", "T"), SOME_CONTEXT)
  ```

  In `tests/test_conf_adapter.py` (Review Focus 2):

  ```python
  def test_django_lazy_values_are_one_context():
      from django.utils.functional import SimpleLazyObject
      from django.utils.translation import gettext_lazy
      lazy_list = SimpleLazyObject(lambda: ["a", "b"])
      assert contexts.as_contexts(lazy_list) == [lazy_list]
      assert contexts.usable_contexts([gettext_lazy("a")])[0].__class__ is not str

  def test_access_reexports_are_identical():
      for mod, names in ((contexts, ["context_name", "as_contexts", "usable_contexts",
                                     "is_reserved_context", "object_contexts",
                                     "action_iri_for", "_LOGGED_TYPES"]),
                         (errors, ["AccessError", "AccessDenied", "ObjectNotFound",
                                   "ConditionalListTooLarge", "ReservedContext"]),
                         (engine, ["ALLOWED", "NOT_ALLOWED", "build_policy", "sum_policies"])):
          for name in names:
              assert getattr(access, name) is getattr(mod, name)
      assert permissions.build_policy is engine.build_policy
  ```

- [ ] **Step 2: Run them and confirm they fail**

  Run: `uv run pytest --no-cov tests/core/test_contexts.py tests/test_conf_adapter.py`

  Expected: FAIL (no `scoped_rbac.contexts`).

- [ ] **Step 3: Implement**

  Move the code. Inside `access.py`, keep using the moved names through module-level imports, so existing internal call sites are unchanged.

- [ ] **Step 4: Run the whole suite**

  Run: `uv run pytest`

  Expected: PASS. `tests/test_sequence_contexts_front_ends.py` clears `access._LOGGED_TYPES`, which is the same set.

- [ ] **Step 5: Run scrud-django against it**

  In a scrud-django checkout, run its suite with this branch's scoped-rbac:

  ```
  uv run --with-editable <path to this checkout> pytest -q
  ```

  Expected: the same pass/fail set as against 0.13.1. That project uses `access.*`, `conf.DEFAULTS`, `conf.RESOLVED_SETTINGS`, `conf.cel_environment`, `conf.register_*` and `access._filter_per_object`. Record the result in the MR description.

- [ ] **Step 6: Commit**

  Message: `contexts, errors and engine: the pure parts of access, re-exported; lazy context types registered by conf`

### Task 5: The Django-free test suite and its guards

**Files:**
- Modify: `tests/conftest.py`. Import `.fixtures` (which imports faker) lazily inside the fixtures that need it. `pytest_configure` returns early when `importlib.util.find_spec("django") is None`. The autouse `no_context_type_logged_yet` imports `scoped_rbac.contexts` rather than `access`.
- Move to `tests/core/` (`git mv`, relative imports become `..deadline`, `..sizes`, `..conformance` and `.test_policy_merge_properties`):
  - **Moved as they are:** `test_policy.py`, `test_policy_conditions.py`, `test_policy_json.py`, `test_policy_merge_properties.py`, `test_policy_wire.py`, `test_deadline.py`.
  - **`test_policy_node.py`:** its one `conf.RESOLVED_SETTINGS` test becomes `core_config({"POLICY_FOR_STAFF": A1})` + `config.policy_for_staff()`.
  - **`test_conformance.py`, `test_policy_list_scope.py`, `test_policy_wide.py`, `test_policy_immutability.py`:** take `build_policy`/`sum_policies`/`ALLOWED` from `scoped_rbac.engine`. The `conf.RESOLVED_SETTINGS` use becomes `core_config`. The lazy `SafeString` tests start with `pytest.importorskip("django")`.
  - **`test_cel.py`:** `ImproperlyConfigured` becomes `config.ConfigurationError`.
  - **`test_policy_portability.py`:** the parameters built from `SafeString`/`gettext_lazy` move to a new `tests/test_policy_portability_django.py`. The core file keeps the rest and adds a local `str` subclass and a lazy proxy class standing in for them.
  - **`test_policy_contexts.py`:** its `django_db` test (lines 256-260) moves to a new `tests/test_policy_for_contexts.py`.
- Modify: `tests/conformance/generate.py`. `configure_django()` becomes `configure_engine()`, which calls `config.configure({"OPERATORS": OPERATORS})`. `policy_for` uses `engine.sum_policies`.
- Modify: `tests/test_packaging.py` (the neutral-import test), `pyproject.toml` (import-linter: dev dependency and contract), `.gitlab-ci.yml` (`lint-imports`, `test-core` job).

**Interfaces:**
- Consumes: from Task 2, the `core_config` fixture and the autouse conformance-operators fixture.
- Produces:
  - CI job `test-core`. It runs on `ghcr.io/astral-sh/uv:0.9-python${PYTHON_VERSION}-bookworm` with `PYTHON_VERSION: ["3.11", "3.12", "3.13", "3.14"]`.
  - Script:

    ```
    PYTHONPATH=src SCOPED_RBAC_CORE_ONLY=1 uv run --no-project --python ${PYTHON_VERSION} --with "cel-expr-python>=0.1.3" --with "pytest>=8" --with "pytest-cov>=6" pytest tests/core
    ```

- [ ] **Step 1: Write the failing guard tests**

  In `tests/core/test_without_django.py`:

  ```python
  @pytest.mark.skipif(not os.environ.get("SCOPED_RBAC_CORE_ONLY"), reason="core-only job")
  def test_django_is_not_installed():
      assert importlib.util.find_spec("django") is None
  ```

  In `tests/test_packaging.py`, add a subprocess test, `[sys.executable, "-c", ...]`. It imports every neutral module, then `config.configure({"OPERATORS": {"yes": istrue}})`, then evaluates one `Expression` and one `Operator` condition. It finally asserts that no `sys.modules` key equals or starts with `django.`, `rest_framework`, `ninja` or `scrudful`.

  Add the import-linter contract to `pyproject.toml`:

  ```toml
  [tool.importlinter]
  root_packages = ["scoped_rbac"]
  include_external_packages = true

  [[tool.importlinter.contracts]]
  name = "The engine does not import Django or the Django modules"
  type = "forbidden"
  source_modules = ["scoped_rbac.bodies", "scoped_rbac.cel", "scoped_rbac.config",
    "scoped_rbac.contexts", "scoped_rbac.definitions", "scoped_rbac.engine",
    "scoped_rbac.errors", "scoped_rbac.policy", "scoped_rbac.rbac_contexts",
    "scoped_rbac.registry"]
  forbidden_modules = ["django", "rest_framework", "ninja", "scrudful",
    "scoped_rbac.conf", "scoped_rbac.models", "scoped_rbac.access", "scoped_rbac.iris",
    "scoped_rbac.permissions", "scoped_rbac.rest", "scoped_rbac.filters",
    "scoped_rbac.serializers", "scoped_rbac.urls", "scoped_rbac.ninja",
    "scoped_rbac.problems", "scoped_rbac.semantic", "scoped_rbac.semantic_urls",
    "scoped_rbac.conditional", "scoped_rbac.checks", "scoped_rbac.apps",
    "scoped_rbac.admin", "scoped_rbac.authentication"]
  ```

- [ ] **Step 2: Run the guards**

  Run: `uv run lint-imports` and `uv run pytest --no-cov tests/test_packaging.py`

  Expected: both pass if Tasks 2–4 are clean. Any failure names the import to remove.

- [ ] **Step 3: Move and adapt the tests as listed under Files**

- [ ] **Step 4: Regenerate the conformance fixtures**

  Run: `uv run python tests/conformance/generate.py`, then `git status tests/conformance/fixtures`.

  Expected: no fixture changes. Update `tests/conformance/README.md`'s run instructions if they mention Django.

- [ ] **Step 5: Run the full suite and the core-only command locally**

  Run `uv run pytest`. Expected: PASS, with the same number of tests as before Task 5, plus the new ones.

  Then run the `test-core` script above. Expected:
  - every `tests/core` test passes, including `test_django_is_not_installed`;
  - at least 250 tests collected;
  - no test skipped other than the `importorskip("django")` ones.

- [ ] **Step 6: Add `uv run lint-imports` to the `lint` job, and the `test-core` job to `.gitlab-ci.yml`**

- [ ] **Step 7: Commit**

  Message: `tests/core runs without Django (CI test-core, 3.11-3.14); import-linter keeps Django out of the engine`

### Task 6: Role IRIs from front-end-registered builders

**Files:**
- Modify: `src/scoped_rbac/iris.py:67-85`, `src/scoped_rbac/serializers.py:44` (DRF), `src/scoped_rbac/ninja/api.py:51` (ninja): beside each `register_role_detail_route` call
- Test: `tests/test_iris.py`

**Interfaces:**
- Produces in `iris.py`: `ROLE_IRI_BUILDERS: list[Callable[[request, pk], str | None]]` and `register_role_iri_builder(builder) -> None`.
  - `role_iri(request, pk)` returns the first builder result that is not `None`. With no builders, or every builder returning `None`, it returns `None`.
  - It no longer imports `serializers` or `ninja`.
- The DRF builder handles requests with `versioning_scheme`; the ninja builder handles the rest. Each catches `NoReverseMatch` and returns `None`.
- Each front end registers its builder next to its `register_role_detail_route` call. Today's lazy `serializers.resource_reverse` and `ninja.blocks.detail_iri` + `ninja.schemas.ROLE_DETAIL` code moves into those builders.

- [ ] **Step 1: Write the failing tests**

  ```python
  def test_role_iri_imports_no_front_end(monkeypatch):
      monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [])
      assert iris.role_iri(object(), 1) is None

  def test_first_builder_that_answers_wins(monkeypatch):
      monkeypatch.setattr(iris, "ROLE_IRI_BUILDERS", [lambda r, pk: None, lambda r, pk: f"x/{pk}"])
      assert iris.role_iri(object(), 7) == "x/7"
  ```

  Also add a grep-style test asserting `iris.py` contains no `from .serializers` and no `from .ninja`.

- [ ] **Step 2: Run them and confirm they fail**

  Run: `uv run pytest --no-cov tests/test_iris.py`

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run the whole suite**

  Run: `uv run pytest`

  Expected: PASS. The `tests/semantic/` parity tests cover both front ends' role IRIs.

- [ ] **Step 5: Commit**

  Message: `iris.role_iri asks builders the front ends register, instead of importing them`

### Task 7: Docs, changelog, spec sequencing and 0.14.0

**Files:**
- Create: `docs/engine.rst` (linked from `docs/index.rst`)
- Modify: `CHANGELOG.rst`, `CLAUDE.md` (architecture list), `docs/superpowers/specs/2026-12-08-framework-neutral-core-design.md` (§3 phase 5 dependency, §4 diagram)
- Modify: `pyproject.toml` + `uv.lock` (`uv version 0.14.0`)

- [ ] **Step 1: Write `docs/engine.rst`**

  Title: "Using the policy engine without Django". Cover:
  - which modules are neutral;
  - `config.configure(...)` with the same forms as `SCOPED_RBAC`;
  - `build_policy(defaults, assignments)` and `RootPolicy.should_allow`;
  - that, in a Django project, `SCOPED_RBAC` applies through `conf` and `configure()` should not be called;
  - that grants from storage, list filtering, writes and workflow are later phases.

  Include one runnable example (`configure` → `build_policy` → `should_allow`), and run it in a test: `tests/core/test_engine_doc_example.py` reads the code block from the `.rst` file and executes it.

- [ ] **Step 2: Add the changelog entry**

  Under `v0.14.0`:
  - **Added:** `scoped_rbac.config` (`configure`, `current`, `reset`, `ConfigurationError`), `contexts`, `errors`, `engine` and `definitions`; `contexts.register_lazy_types`; `iris.register_role_iri_builder`; the Django-free CI job.
  - **Changed:** configuration errors are `config.ConfigurationError` (still `ImproperlyConfigured` under Django); the release flow; `__version__`.
  - State that every old import path still works and that `scoped_rbac.cel`'s public API is unchanged.

- [ ] **Step 3: Update the spec's sequencing**

  Phase 5a depends on phase 2 (it needs `RequestFieldsResource`, `refusal_reasons` and the `may_*` checks to be neutral). Phase 6 still needs only phase 1.

  ```
  P0 ─ P1 ─┬─ P2 ─┬─ P3 ─ P4 ─ P5c
           │      └─ P5a ─┴─ P5b (after P3)
           └─ P6
  ```

- [ ] **Step 4: Bump and verify**

  Run `uv version 0.14.0`. Then run:

  ```
  uv run pytest
  uv run ruff check
  uv run ruff format --check
  uv run lint-imports
  uv lock --check
  uv build
  ```

  Inspect `dist/`. The wheel must contain no `scoped_rbac_core/` and no `.sw?` file, and must contain the new modules. Delete `dist/`.

  Then run the `test-core` command. Expected: all green.

- [ ] **Step 5: Commit**

  Message: `0.14.0: the engine without Django; docs/engine.rst`

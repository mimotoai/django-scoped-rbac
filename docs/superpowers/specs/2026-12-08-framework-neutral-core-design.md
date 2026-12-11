# Framework-neutral scoped RBAC and workflow authorization: development and packaging plan

Status: proposal, decisions recorded 2026-12-08 (§8). Baselines: django-scoped-rbac `master` @ d00e483
(0.13.1), scrud-django `develop` @ 384466c (0.19.0).

Goal: an application that does not use Django (FastAPI/Starlette, Flask, plain
Python; SQLAlchemy or no ORM) can use (1) the scoped RBAC engine (scoped roles and
CEL-conditioned policies) and (2) workflow authorization (policy-gated state
transitions), with the same decisions the Django stack makes today. Existing Django
users must not have to change anything.

## 1. Where things stand

**Almost nothing runs without Django today.** "Framework-neutral" in both repos
currently means "neutral between DRF and ninja", not "neutral of Django".

- scoped-rbac: only `rbac_contexts.py`, `registry.py`, `bodies.py` and
  `__init__.py` are free of Django. `policy.py` has no Django import of its own,
  but it pulls in `cel.py` (`ImproperlyConfigured`, `import_string`) and `conf.py`
  (`django.conf.settings`). So every CEL compile and every operator lookup reads
  Django settings.
- `access.py` is the authorization core, but it queries `RoleAssignment.objects`,
  filters with `Q`/`__in`/`__startswith`, and reads `_meta`/`_state`. It runs
  `transaction.atomic` and assumes `request.user` has Django's auth attributes.
- scrud-django workflow: the decision logic is pure. That covers `TransitionData`,
  `WorkflowPolicy`, `WorkflowDecision`, the override rule, the `scrud_workflow`
  operator, `when`, facts, action dispatch rules and outbox payload shaping.
  `core/decisions.py` already has no Django imports. The coupling is incidental
  (settings lookups, `ImproperlyConfigured`, `django.urls` in `exceptions.py`)
  plus structural: the Django request carries the principal, the policy cache, the
  one-save mark and the facts record as attributes.
- **Dependency direction is clean.** Workflow authorization needs only
  engine-level scoped-rbac (policy, CEL, context helpers,
  `RequestFieldsResource`, refusal reasons) plus one data capability: a
  principal's grants. The engine never needs workflow. **The blocker** is that
  the engine's operator registry is reached through Django settings
  (`policy.py:25`, `:536`), so scoped-rbac must be decoupled first.

**What makes it feasible:**

- The engine only needs, from storage, a principal's grants ordered by
  (role, assignment).
- List authorization never translates CEL to SQL. A list is "context IN the
  outright contexts, OR key IN the rows of conditional contexts whose condition
  held in Python", capped by `CONDITIONAL_LIST_MAX_ROWS`. That splits cleanly into
  a pure planner and a small collection port.
- `conf.Settings` is already source-agnostic.
- scrudful already ships a Django-free core with DRF and FastAPI adapters, so the
  web-layer precedent exists.

## 2. Target architecture

```
scoped-rbac-core  (new PyPI dist; deps: cel-expr-python; extras: [fastapi], [sqlalchemy])
  scoped_rbac_core/        engine (forbidden to import django, rest_framework, ninja, scoped_rbac)
    config.py              Settings + operator/CEL-function registries; configure()/current()/reset()
    cel.py, policy.py      as today, config injected; ConfigurationError
    contexts.py            rbac_contexts, context_name, as_contexts, usable_contexts, reserved-context rules
    definitions.py         role-definition checker + LRU (today models.py:14-168)
    engine.py              AccessError family, effective_policy(principal, grants, config),
                           authorize_request, authorized_object, refusal reasons, RequestFieldsResource
    listing.py             list planner + per-row residual evaluator + filter over ScopedCollection
    ports.py               Principal, Grant, GrantSource (+ async), RequestAdapter,
                           ScopedCollection, UnitOfWork
    http/                  bodies, RFC 9457 problems, semantic registry (url_for hook), preconditions
    workflow/              workflow authorization, actions and outbox shaping (see §5)
    sqlalchemy/            GrantSource, ScopedCollection, UnitOfWork, Repository, WorkflowPolicySource
    fastapi/               dependencies building Principal/RequestAdapter; front end on scrudful.fastapi
    testing/               in-memory adapters + adapter conformance suite (pytest plugin)

django-scoped-rbac  (existing dist; deps: scoped-rbac-core==X.Y.Z, Django; extras [drf], [ninja])
  scoped_rbac/__init__.py, models, migrations, admin, apps, checks, urls, semantic_urls,
  conf.py (Django settings → core config), access.py (Django RequestAdapter, GrantSource,
  ScopedCollection, SaveCheck, CollectionLock), DRF and ninja front ends,
  plus re-export shims for every module whose logic moved

scrud-django  (unchanged dist; deps: django-scoped-rbac, scoped-rbac-core)
  stored WorkflowPolicy model and queries, policy-type lock, settings loaders, signals as
  DecisionSink, transaction.on_commit as scheduler, OutboxEvent as OutboxStore,
  ModelWorkflow as the ORM write_checked, checks, DRF/ninja wiring, shims
```

### Packaging decisions (owner decisions 2026-12-08 marked ✔)

1. ✔ **One repo, two distributions (uv workspace).** The django-scoped-rbac repo
   root stays the `django-scoped-rbac` dist, so no paths move. A new member,
   `packages/scoped-rbac-core/`, builds the `scoped-rbac-core` dist.
   - The dist name matches the import name. `scoped-rbac-core` was free on PyPI
     on 2026-12-08.
   - New repos would make every engine change a two-repo change and add entries
     to the fork sync. A single dist with Django optional would make non-Django
     users install `django-scoped-rbac[fastapi]`.
2. ✔ **The core is a separate top-level package, `scoped_rbac_core`.** A distinct
   name makes it obvious, in review and in every import line, when Django-side
   code is being added to the core. It also needs no namespace-package tricks
   (`extend_path`).
   - **New paths only.** The core dist must never ship a file that the Django
     dist ships or has shipped. Moving an existing file such as
     `scoped_rbac/policy.py` from one dist to the other breaks `pip install -U`:
     pip installs the new core, then uninstalls the old Django dist, whose RECORD
     deletes the moved file. This was verified with throwaway wheels and pip
     26.3. A separate top-level name satisfies this by construction.
   - **Three guards keep Django out:**
     - An import-linter `forbidden` contract: `scoped_rbac_core` must not import
       `django`, `rest_framework`, `ninja` or `scoped_rbac`.
     - A test that blocks those modules through `sys.meta_path` and imports every
       core module.
     - A CI job that installs only the core wheel in a clean venv and runs the
       core suite.

     Optional adapter modules (`scoped_rbac_core.sqlalchemy`,
     `scoped_rbac_core.fastapi`) are subject to the same Django ban.
   - **Guard:** a test pins each wheel's file list, so no path is ever owned by
     both dists.
3. **Shims use `sys.modules` aliasing, not star re-exports.**
   `scoped_rbac.policy` *is* `scoped_rbac_core.policy`. Tests monkeypatch
   `conf.RESOLVED_SETTINGS`, and scrud-django mutates `conf.DEFAULTS` and uses
   private names (`access._filter_per_object`, `rest._problem_for`). A copy of
   the module would make those writes silently miss.
   `INSTALLED_APPS = ["scoped_rbac"]`, the app label, tables and migrations stay
   unchanged.
4. **Lockstep versions.** Both dists release together at the same version, and
   `django-scoped-rbac` pins `scoped-rbac-core==X.Y.Z`.
   - Retire the auto-patch-bump-and-commit-back CI job. It has produced 23 PyPI
     releases with no tags after 0.7.1.
   - Use the `scripts/release.py` flow scrudful and scrud-django already have:
     version set in the MR, one `vX.Y.Z` tag plus GitLab release, publish only
     from the branch tip, `uv build --all-packages`, `uv publish`. CI needs uv
     0.9 or later.
5. **Adapters follow the scrudful template, with a better import guard:** one
   submodule per framework, extras on the core dist, imports guarded with an
   install hint, and CI jobs at each adapter's oldest and newest supported
   version. Add one more job, which scrudful lacks: install only the core wheel
   in a clean venv, with Django, DRF and ninja absent.
6. **Conformance corpus.** Move `tests/conformance/` to a top-level
   `conformance/`, generated by the core alone. Attach it to each release as a
   versioned, checksummed asset for other implementations to pin.
   `tests/semantic/` (DRF-vs-ninja parity) becomes an HTTP-client-level parity
   suite that the FastAPI front end must also pass.

## 3. Phases

Each phase ships on its own and leaves every existing suite green unchanged.

### Phase 0: groundwork (small)

- Register `scoped-rbac-core` on PyPI, with a trusted publisher if possible.
- Port `scripts/release.py` to django-scoped-rbac and retire the auto-bump job.
- Make CI use uv 0.9 or later.
- Fix minor issues the analysis found:
  - `__init__.__version__` says `0.0.1`.
  - CLAUDE.md places `policy_for` in `permissions.py`, but it lives in
    `access.py:321`.
  - A `.permissions.py.swo` swap file sits in `src/`.

### Phase 1: decouple the engine in place (django-scoped-rbac, still one dist)

- **Config:** a neutral `config` module holding `Settings` and the
  operator/CEL-function registries, with `configure()`/`current()`/`reset()`.
  The Django side feeds it from `settings.SCOPED_RBAC`, on `AppConfig.ready` and
  on `setting_changed`.
  - Engine-level settings: `DEFAULT_*` policies, `CEL_FUNCTIONS`, `OPERATORS`,
    `REQUEST_FIELDS`, `CONDITIONAL_LIST_MAX_ROWS`, `USER_IRI`.
  - Web-level settings: `UNIFORM_ERRORS`, `NINJA_USER`, `USER_FROM_IRI`.
- **Configuration errors:** `config.ConfigurationError` is neutral and has a
  registered error class: `config.configuration_error()` builds an instance of the
  class set with `config.set_configuration_error_class()`. Importing `conf`
  registers `DjangoConfigurationError(ConfigurationError, ImproperlyConfigured)`,
  so under Django existing `except ImproperlyConfigured` clauses still match.
  `config` uses `importlib` instead of Django's `import_string`.
- **Definitions:** move the role-definition checker out of `models.py`.
- **Layering:** fix the `iris.role_iri` inversion; it currently reaches up into
  the DRF and ninja modules.
- **Import-blocking test:** block `django`, `rest_framework` and `ninja`
  through `sys.meta_path`, then import `policy`, `cel`, `config`, `contexts` and
  `definitions`.
- **Conformance without Django:** make `conformance/generate.py` and its test
  run without `django.setup()`.
- **Django-free CI job:** run the roughly 300 of 1,160 tests that need only
  mechanical edits. Several pure tests import `build_policy` via DRF's
  `permissions.py`, and an autouse fixture in `conftest.py` imports `access`.
- **Where the code lives:** everything stays inside `scoped_rbac/`. New neutral
  modules (`config.py`, `contexts.py`, `definitions.py`) are new files in the
  Django dist, and in phase 3 they become shims there. Never ship a
  `scoped_rbac_core/` directory from the Django dist: moving it to the core
  dist later would trigger the pip deletion hazard. The rule: a file the Django
  dist has ever shipped stays in the Django dist, as a shim if necessary.
- **Release:** 0.14.0, with no breaking change to the existing public API.

### Phase 2: ports and engine extraction (still one dist)

- **Ports (in `ports.py`):**
  - `Principal`: `pk`, `is_anonymous`, `is_superuser`, `is_staff`.
  - `Grant(role_key, definition, context, order)`.
  - `GrantSource.grants_for()`, plus an async variant, because `policy_for`
    queries the database synchronously today, which matters for async frameworks.
  - `RequestAdapter`: principal, method, OPTIONS-probe detection, and
    per-request state, so the policy cache stops living on Django's request.
  - `ScopedCollection`: about 10 methods (exclude reserved, contexts in / not in,
    key IN, bounded iteration).
  - `UnitOfWork`: used by `SaveCheck`.
- **Engine and listing:** move the pure parts of `access.py` into `engine.py`
  and the list planner into `listing.py`. `access.py` becomes the Django
  implementation of the ports, and its signatures stay the same.
- **In-memory reference adapters** (`scoped_rbac_core.testing`), used by the
  Django-free tests.
- **Semantics contract:** write `docs/semantics.rst`, the invariants every
  adapter must keep (§6).

### Phase 3: split the distribution

- **Workspace layout:** add the uv workspace and `packages/scoped-rbac-core/`
  (module `scoped_rbac_core`). Move the engine code into it, and leave
  `sys.modules` shims at the old `scoped_rbac.*` paths.
- **Tests and guards:** the wheel-file-list test, the import-linter contract, the
  import-blocking test re-pointed at `scoped_rbac_core`, and the clean-venv
  core-only install job.
- **Gates the phase 1 review found:**
  - `config.DEFAULTS` names Django-side functions by dotted path
    (`scoped_rbac.access.default_request_fields`, `scoped_rbac.iris.default_user_iri`,
    `default_user_from_iri`); import-linter cannot see strings, so a test must
    check that the neutral defaults import nothing Django-side, or the defaults
    must move out of the neutral module.
  - Web-level settings (`UNIFORM_ERRORS`, `NINJA_USER`, `USER_FROM_IRI`) are still
    in the core `DEFAULTS` and `Settings`; they belong to the Django side.
  - One shared sources normalizer for `conf` and `configure()`: today a
    `SCOPED_RBAC` list holds only dotted paths, while `configure()` also accepts
    mappings and callables in a list.
- **Release:** first lockstep release of both dists (0.15.0).
- **Downstream check:** scrud-django's suite must pass unchanged against it.

### Phase 4: HTTP layer and non-Django adapters

- **HTTP layer:** `scoped_rbac_core.http` covers bodies, problems, the semantic
  registry with a `url_for` hook, and preconditions. It is built on scrudful's
  Django-free core.
- **SQLAlchemy adapter:** `scoped_rbac_core.sqlalchemy` provides a `GrantSource` over
  role and assignment tables (a SQLAlchemy model of the same schema, plus an
  Alembic migration or DDL), a `ScopedCollection` over `Select`, a `UnitOfWork`
  (`Session.begin()`, `after_commit`), and the conditional-create lock.
- **FastAPI front end:** `scoped_rbac_core.fastapi`, built on `scrudful.fastapi`.
- **Proof:** a FastAPI + SQLAlchemy example app, and the HTTP-level parity suite
  run against it.

### Phase 5: workflow authorization

5a depends on phase 2 (it needs `RequestFieldsResource`, `refusal_reasons` and the
`may_*` checks to be neutral). Phase 6 still needs only phase 1.

- **5a. Extract inside scrud-django.** Create a Django-free subpackage with an
  import-blocking test.
  - **Ports:** `Operation`, `GrantPolicyProvider`, `WorkflowPolicySource`,
    `Subject`, `UnitOfWork`, `Repository.get_for_update`, `PolicyWriteLock`,
    `DecisionSink`, `OutboxStore`.
  - **Orchestrator:** a neutral `write_checked`, modelled on
    `ModelWorkflow._checked_save`. `ModelWorkflow` becomes its ORM
    implementation.
  - **Request state:** move it off the request object into the ports and
    contextvars.
  - **Tests:** about 65 tests port as-is; about 150 tests' worth of cases become
    a fake-backed conformance table. Estimate 1.5–2 weeks of test work on top of
    the code split.
  - **Release:** a scrud-django release.
- **5b. Move to `scoped_rbac_core.workflow`**, together with the actions and
  outbox shaping, in the `scoped-rbac-core` dist. scrud-django keeps shims at
  the old paths and starts depending on `scoped-rbac-core` directly. The `scrud_workflow`
  operator name and the stored-policy type IRI stay byte-for-byte, because stored
  data references them. They are persisted identifiers, not branding.
- **5c. SQLAlchemy implementations** of the workflow ports, plus the workflow
  conformance table run against both the Django and SQLAlchemy adapters.

### Phase 6: JS client-side policy evaluator (can start after P1)

Scope (✔ owner decision 2026-12-08): option (a) only. A browser library reads
the `/policy` wire format a server returns (`RootPolicy.to_json`) and answers
"may this user do X in context C?" so a UI can show, hide or disable things.
The server stays the only enforcement point. The library has no storage, no
grants, no list filtering and no workflow.

- **Where:** `js/` in this repo, published as npm `scoped-rbac` 0.1.0. That
  release replaces the 2020 0.0.2 API (no CEL, no wire format) and is breaking.
  Archive the old js-scoped-rbac repo with a pointer here.
- **What it implements:**
  - The fixed-depth wire-format reader, with the version checked.
  - The `context → action IRI → resource type IRI` lookups with `"*"`
    matching.
  - `allow_all`, children and `sum_with` semantics.
  - The three-valued `Decision`, and the `Operator` conditions.
- **CEL:** in 0.1.0, every CEL condition evaluates to *undetermined*. It never
  becomes allowed: a CEL condition that can't be evaluated must not turn into
  "show". A later release can evaluate CEL over a resource the client holds,
  using a JS CEL library, but only once the corpus proves it agrees with
  `cel-expr-python`. Datetimes and number types are the likely gaps.
- **Contract:**
  - The `conformance/` corpus gains a wire-format section: policy JSON, a
    query, and the expected decision, including the undetermined cases.
  - The JS suite runs that corpus from the release asset or from the repo
    copy.
  - Python generates the corpus, so the format can't change without breaking
    the JS suite.
  - The wire format becomes a documented, versioned public interface in
    `docs/policies.rst`.
- **CI:** a Node job in `.gitlab-ci.yml`, which is GitLab-primary. The old repo
  ran CI only on the GitHub fork.
- **UI guidance (documented):** the decision is advisory, an undetermined
  answer is the app's choice (show, then handle 403, or hide), and the policy
  JSON is already the user's own view of their grants, so it exposes nothing
  new.

## 4. Sequencing

```
P0 ─ P1 ─┬─ P2 ─┬─ P3 ─ P4 ─ P5c
         │      └─ P5a ─┴─ P5b (after P3)
         └─ P6 (JS evaluator; needs only the Django-free corpus generator)
```

The critical path is P1. It is also the cheapest phase with the most value: it
removes Django from the engine's import graph and starts the Django-free CI job.

## 5. Scope boundary for `scoped_rbac_core.workflow`

**In scope (the authorization part):**

- `TransitionData`, reserved names, `WorkflowPolicy`, the compiled-policy cache.
- The `workflow_check` algorithm over `Operation`, `GrantPolicyProvider` and
  `WorkflowPolicySource`.
- `WorkflowDecision`, the override rule, the `scrud_workflow` operator and
  `when`.
- The facts model and CEL functions, refusal reasons.
- The `write_checked` orchestrator and its ports. A check that nothing enforces
  at save time fails open, so the enforcement point must travel with the check.

**Also in scope (✔ owner decision 2026-12-08): action dispatch and outbox
event shaping,** as `scoped_rbac_core.workflow.actions`. They are side effects,
not authorization. They travel with it because on-commit actions must capture
the actor and labels when they are scheduled, and that rule is easy for an
adapter to get wrong. scrud-django keeps only the storage: the `OutboxEvent`
model as an `OutboxStore`, and signals as a `DecisionSink`.

**Out of scope:** scrud-django's resource and type registry, versioning, lists
and UI. A neutral `scrud-core` is a possible later step, not part of this plan.

## 6. Semantics every adapter must reproduce

Put these in the contract doc and in the adapter conformance suite
(`scoped_rbac_core.testing`), which every adapter runs:

- **Isolation:** READ COMMITTED (CollectionLock and the stored-policy uniqueness
  re-check depend on it). Read prior state under the row lock, and read policies
  from the primary.
- **Fresh re-read:** after a save, conditions read a fresh copy of the object. A
  SQLAlchemy identity map breaks this unless the object is refreshed or expired.
- **Policy timing:** build the policy before the save, and cache it per request,
  so post-save checks use the grants from before it.
- **Check order:** validation before authorization. A save that writes or
  transitions differently from what was checked is rolled back. Everything fails
  closed.
- **Hidden == missing:** an unreadable object is 404 for every method and user.
  Readable but not permitted is 403, or 401 for anonymous.
- **Reserved contexts:** the `__` prefix filter must escape `_` in `LIKE`. A
  naive `LIKE '__%'` matches almost everything.
- **Web layer:** session CSRF on unsafe requests, and OPTIONS-probe handling.
- **Ordering:** no dependence on JSON key order, and grants are ordered by
  (role, assignment).
- **Datetimes:** `modified_at` mixes naive and aware datetimes, and how
  `cel-expr-python` handles datetimes is unverified. Decide on aware UTC and pin
  it in the corpus.

## 7. Risks

- **`cel-expr-python` ships wheels only:** no sdist, no musl build. That excludes
  Alpine, PyPy and Pyodide users. Mitigations: import it lazily so policies that
  use only operators work without it, or make it an extra (`scoped-rbac-core[cel]`).
  ✔ Decision 2026-12-08: CEL stays required for now. Keep the CEL calls behind
  `scoped_rbac_core.cel`, so making it optional later is a local change.
- **The pip file-transfer hazard recurs** for any future move of a module between
  the two dists. The wheel-file-list test is the guard.
- **Async frameworks** need the async `GrantSource` and an async `UnitOfWork`, or
  documented thread offloading.
- **Engine overlap:** scrud-django and the core keep evolving at the same time.
  P1–P3 touch modules scrud-django imports about 30 times, so scrud-django's
  suite must run against each core release candidate.

## 8. Decisions

Decided 2026-12-08:

1. Split inside the existing django-scoped-rbac repo (uv workspace, two dists).
2. A separate top-level package, `scoped_rbac_core` (dist `scoped-rbac-core`),
   so Django code can't slip into the core unnoticed, with the three guards in
   §2.
3. Workflow authorization, actions and outbox shaping go in the core dist as
   `scoped_rbac_core.workflow`.
4. CEL stays a required dependency for now.
5. Lockstep versions. The first split release is 0.15.0, and 0.14.0 is the
   in-place decoupling.
6. JS: a client-side policy evaluator only (option (a), phase 6). The
   rejected alternative was a full Node.js enforcement engine, which would
   copy the whole engine and every §6 invariant into a second language.

Still open: the dist name `scoped-rbac-core` (assumed so it matches the
import name).

# Plan 3: Semantic HTTP 0.1 front ends for DRF and django-ninja — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve scoped-rbac's own resources, and give adopters a base for theirs, through DRF and through django-ninja. Both front ends must comply with Semantic HTTP 0.1 and give the same response to the same request. Errors are uniform RFC 9457 problem details, which can be turned off (opt-out).

**Architecture:**
- Plan 1's `scoped_rbac.access` core decides authorization.
- Four new framework-neutral modules hold what both front ends share:
  - `problems.py`: problem-details bodies and the problem entity;
  - `iris.py`: resource IRIs, and the user-IRI hook;
  - `semantic.py`: the registry of schemas and contexts, and the views that serve them;
  - `src/scoped_rbac/semantic/`: the shipped JSON Schema and JSON-LD documents.
- `scoped_rbac.rest` (DRF) configures scrudful 0.6's DRF adapter.
- A new `scoped_rbac.ninja` package configures `scrudful.ninja`. It offers:
  - building blocks: `rbac_load`, `authorized_list`, `authorize_write`, `save_checked`, error handlers;
  - a `crud_router` factory, the ninja counterpart of `AccessControlledModelViewSet`.
- A single conformance suite of HTTP exchanges runs against both front ends, and against both mounted at once, and compares their responses.

**Tech Stack:** Python ≥3.11, Django 5.2, DRF ≥3.15, django-ninja ≥1.7,<2 (pydantic 2), scrudful ≥0.6,<0.7, pytest, jsonschema (dev only).

**Spec:** `docs/superpowers/specs/2026-10-25-semantic-http-drf-ninja-design.md` (all sections). Read `~/dev/scrudful/docs/source/ninja.rst` and `usage.rst` (0.6) before tasks 5–8.

**Sequence:** This is plan 3 of 3. Requires plan 1 (merged into `feat/semantic-http-drf-ninja`) and **scrudful 0.6.0 on PyPI** (plan 2).

## Global Constraints

- Branch `feat/semantic-http-drf-ninja`. Merge to `master` only at the end of task 10, with the owner's approval. That merge publishes the release.
- `pyproject.toml`:
  - `dependencies = ["cel-expr-python>=0.1.3", "django>=5.2", "scrudful>=0.6,<0.7"]`
  - `[project.optional-dependencies] drf = ["djangorestframework>=3.15", "scrudful[drf]>=0.6,<0.7"]`, `ninja = ["django-ninja>=1.7,<2", "scrudful[ninja]>=0.6,<0.7"]`
  - The dev group installs both, plus `jsonschema>=4`.
  - Run `uv lock` after every dependency change.
- Import rules:
  - `scoped_rbac.{policy, cel, conf, models, registry, access, problems, iris, semantic}` import with neither framework installed.
  - `scoped_rbac.ninja` imports without DRF.
  - `scoped_rbac.rest`, `permissions`, `filters`, `serializers`, `urls` import without ninja.
- Parity, the main anti-goal: for the same request and data, both front ends give the same status, the same `ETag`, `Last-Modified`, `Link`, `Location`, `Allow` and `Content-Type`, and the same JSON body. The only normalization allowed is:
  - replacing the mount prefix (`/drf/…` vs `/ninja/…`);
  - ignoring `Date`, `Vary`, `WWW-Authenticate` and framework cookies;
  - nothing else. Validation messages are scoped-rbac's own wording (below), so they match too.
- Semantic HTTP 0.1 Links come from scrudful:
  - schema: `rel="describedby"`, `type="application/schema+json"`;
  - context: `rel="http://www.w3.org/ns/json-ld#context"`, `type="application/ld+json"`.
- Problem details:
  - Media type `application/problem+json`.
  - Links: schema `https://w3id.org/semantic-http/0.1/problem-details.schema.json`, context `https://w3id.org/semantic-http/0.1/problem-details.context.jsonld`.
  - Members: `type` (`"about:blank"`), `title` (the HTTP reason phrase), `status`, `detail`, plus the extension `code` (the error code, e.g. `permission_denied`, `reserved_rbac_context`, `primary_key_changed`, `not_found`, `invalid`, `not_authenticated`, `method_not_allowed`, `parse_error`).
- Validation errors are **400**, with the extension `errors: {"<dotted.field.path>": [{"code": <canonical code>, "message": str}, ...]}`. Non-field errors go under the key `""`.
  - The canonical codes are `required`, `null`, `blank`, `invalid`, `min_length`, `max_length`, `min_value`, `max_value`.
  - DRF `ErrorDetail.code`s map to themselves when they are in that set. `incorrect_type`, `not_a_dict`, `not_a_list`, `does_not_exist` and every other code map to `invalid`.
  - pydantic error `type`s map as follows: `missing` → `required`; a `*_type` error whose input is `None` → `null`; `string_too_short` → `min_length`; `string_too_long` → `max_length`; `greater_than*` → `min_value`; `less_than*` → `max_value`; everything else → `invalid`.
  - Owner decision (2026-10-25): **the message is scoped-rbac's own wording**, fixed per code, never the framework's text. `problems.VALIDATION_MESSAGES`:
    - `required`: "This field is required."
    - `null`: "This field may not be null."
    - `blank`: "This field may not be blank."
    - `invalid`: "This value is not valid."
    - `min_length`: "This value is too short."
    - `max_length`: "This value is too long."
    - `min_value`: "This value is too small."
    - `max_value`: "This value is too large."
  - Errors scoped-rbac raises itself (for example `{"role": ["Not a role of this API."]}`) keep their own message, with code `invalid`.
- Unauthenticated is **401** in both front ends.
- OPTIONS needs no RBAC grant and no authenticated user in either front end. The body lists every method the endpoint serves, as scrudful generates it.
- Hidden vs missing: plan 1's rule, through `access.check_object_access`. PUT never creates.
- List envelope: scrudful's, with `page` (default 1) and `page_size` (default 100, max 1000).
- A `role` reference is an absolute IRI: the role's detail URL on the serving front end. Input accepts the detail URL of either front end. A `user` reference is an IRI from `SCOPED_RBAC["USER_IRI"]` (dotted path or callable, `(request, user) -> str`) and back through `SCOPED_RBAC["USER_FROM_IRI"]` (`(request, iri) -> User | None`). The defaults are `urn:scoped-rbac:user:<pk>` and its parse.
- The opt-out setting is `SCOPED_RBAC["UNIFORM_ERRORS"]`: `True` (default), `False`, or a dict `{"drf": bool, "ninja": bool}`.
- Async ninja handlers are out of scope. `UserViewSet` stays unrouted.
- Every task: `uv run pytest -q`, `uv run ruff check && uv run ruff format --check`.
- Every task adds its user-visible changes to the `Unreleased` CHANGELOG section that plan 1 started.

## Review Focus

1. **A ninja request body that fails pydantic validation.** It must be 400 problem+json with `errors` keyed exactly like the DRF serializer's errors for the same body, not ninja's 422. Task 7 test `test_validation_error_parity`.
2. **A PUT that moves an object to a context where the user may PUT but not GET.** scrudful's post-write re-`load` in ninja (and DRF's `get_object()` refresh) must not turn a committed 200 into an error. The response is 200 with fresh validators in both front ends. Task 7 test `test_put_into_write_only_context_returns_200_in_both`.
3. **A role IRI from the other front end's mount, or from a foreign host.** Another front end's role detail URL is accepted. A foreign-host URL or a non-role URL is a 400 field error on `role`, never a 500. Task 3 test `test_role_iri_from_other_mount_or_host`.
4. **A conditional list grant combined with pagination in ninja.** `count` and pages must match DRF exactly. Task 8 parity corpus entry `conditional-list-page-2`.
5. **The opt-out turned on for one front end only.** That front end's errors go back to native and the other's stay problem+json. The conformance suite skips the error-body comparison for that front end and keeps every other comparison. Task 9 test `test_uniform_errors_opt_out_per_front_end`.

---

### Task 0 (carried from plan 1's final review, do first): mark detail lookups in `get_object`

**Why:** plan 1's fix wave (025fc87) chooses `RbacFilter`'s context-only detail scope (`access.scope_by_context`, no per-row CEL) when the view's lookup kwarg is in `view.kwargs`. That fails open in two cases (probed):
- a `list` route whose URL carries a kwarg named like the lookup (e.g. `groups/<pk>/things/`). This includes conditional-only users through the #5 list deferral, and returns every row in the conditional contexts.
- a custom `@action(detail=True)` that calls `self.filter_queryset(...)` to list rows.

**Files:** `src/scoped_rbac/rest.py` (`AccessControlledAPIView.get_object`), `src/scoped_rbac/filters.py` (`RbacFilter.is_detail_request`), `docs/policies.rst` (~225), `CHANGELOG.rst`, tests in `tests/test_list_filtering.py` / `tests/test_hidden_objects.py`.

**Interfaces:**
- `AccessControlledAPIView.get_object` sets a private view attribute (e.g. `self._rbac_one_object = True`) around its `super().get_object()` call and clears it in a `finally`.
- `RbacFilter.is_detail_request(request, view) -> bool` returns that attribute (default False).
- Views that don't subclass `AccessControlledAPIView`, or that override `get_object` without calling `super()`, fall back to per-row filtering. That fails closed and is only slower.

- [ ] **Step 1: Write the failing regression tests** (they are 200 with every row today):
  - `test_list_route_with_lookup_named_kwarg_is_filtered_per_object`: a conditional-only user, and a user with an outright grant plus a conditional one, each get only the matching rows;
  - `test_detail_action_listing_via_filter_queryset_is_filtered_per_object`;
  - keep `test_retrieve_makes_constant_should_allow_calls` and the hidden-vs-missing identity tests green.
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement**, and update the docs and CHANGELOG wording ("only `get_object` lookups use the context-only scope").
- [ ] **Step 4:** `uv run pytest -q`, `uv run ruff check && uv run ruff format --check src tests`. Expect all pass.
- [ ] **Step 5:** Commit: `RbacFilter: context-only scope only inside get_object`.

---

### Task 1: Packaging, optional extras and import boundaries

**Files:**
- Modify: `pyproject.toml`, `uv.lock`
- Modify: `src/scoped_rbac/rest.py`, `permissions.py`, `filters.py`, `serializers.py`, `urls.py`. Each gets a top-of-module import guard that raises `ImportError("scoped_rbac.<mod> needs Django REST framework: pip install 'django-scoped-rbac[drf]'")` when `rest_framework` is missing.
- Test: `tests/test_packaging.py` (new)

**Interfaces:**
- Produces: the extras `drf` and `ninja`. Plan 1 guarantees `scoped_rbac.access` imports without DRF.

- [ ] **Step 1: Write failing tests.** Run subprocess imports with a blocked module (`sys.modules[name] = None`, then `settings.configure(...)`, `django.setup()`), like plan 1's `test_access_imports_without_rest_framework`:
  - `test_core_imports_without_either_framework` (block `rest_framework` and `ninja`; import `policy, cel, conf, models, registry, access`)
  - `test_rest_needs_drf_with_a_helpful_error` (block `rest_framework`; `import scoped_rbac.rest` raises ImportError whose message contains `django-scoped-rbac[drf]`)
  - `test_metadata_declares_extras` (`importlib.metadata.metadata("django-scoped-rbac").get_all("Provides-Extra")` contains `drf` and `ninja`)
- [ ] **Step 2:** `uv run pytest --no-cov tests/test_packaging.py -q`. Expect FAIL.
- [ ] **Step 3: Edit `pyproject.toml`** as in Global Constraints, add the guards, then `uv lock` and `uv sync`.
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Changed** (breaking): "DRF is now an optional extra: install `django-scoped-rbac[drf]`." Commit: `Packaging: drf and ninja extras, scrudful 0.6`.

(`test_ninja_imports_without_drf` is added in task 6, when `scoped_rbac.ninja` exists.)

---

### Task 2: `scoped_rbac/problems.py`, problem details shared by both front ends

**Files:**
- Create: `src/scoped_rbac/problems.py`
- Test: `tests/test_problems.py`

**Interfaces:**
- Produces:
  - `PROBLEM_JSON = "application/problem+json"`
  - `PROBLEM_SCHEMA = "https://w3id.org/semantic-http/0.1/problem-details.schema.json"`
  - `PROBLEM_CONTEXT = "https://w3id.org/semantic-http/0.1/problem-details.context.jsonld"`
  - `problem_entity() -> scrudful.entity.Entity` (media type `PROBLEM_JSON`, the two links)
  - `problem(status: int, *, code: str, detail: str | None = None, **extensions) -> dict`. It returns `{"type": "about:blank", "title": reason_phrase(status), "status": status, "detail": detail or title, "code": code, **extensions}`, with `reason_phrase` from `scrudful._adapter`.
  - `from_access_error(exc: access.AccessError) -> tuple[int, dict]`. The statuses are: `AccessDenied` 403, `ObjectNotFound` 404, `ReservedContext` 400, `PrimaryKeyChanged` 400.
  - `validation_problem(errors: Mapping[str, list[tuple[str, str | None]]]) -> dict` takes `(code, message)` pairs per field. A `None` message means "use `VALIDATION_MESSAGES[code]`". It returns `problem(400, code="invalid", detail="Invalid input.", errors={field: [{"code": c, "message": m}, ...]})`.
  - `VALIDATION_MESSAGES: dict[str, str]`, as in Global Constraints.
  - `drf_error_code(code: str) -> str` and `pydantic_error_code(error: dict) -> str` implement the canonical-code mapping in Global Constraints.
  - `conditional_problem(request, result) -> dict`. It is the `error_body_func` for scrudful, delegating to `scrudful.problem.problem_details` and adding `code`: `"precondition_failed"` for 412, `"precondition_required"` for 428, `"malformed_precondition"` for 400.
  - `uniform_errors(front_end: Literal["drf", "ninja"]) -> bool`, read from `SCOPED_RBAC["UNIFORM_ERRORS"]` through `scoped_rbac.conf`.

- [ ] **Step 1: Write failing tests:**
  - `test_problem_members`
  - `test_from_access_error_statuses` (all four)
  - `test_validation_problem_shape`
  - `test_drf_error_codes_map_to_canonical`, `test_pydantic_error_codes_map_to_canonical` (one assertion per mapping rule)
  - `test_conditional_problem_keeps_accepted_headers` (a 428 `ConditionalResult` keeps `accepted-precondition-headers`)
  - `test_uniform_errors_setting` (`True`, `False`, and the dict form)
  - `test_problem_validates_against_published_schema`: load `PROBLEM_SCHEMA` from a vendored copy at `tests/semantic/fixtures/problem-details.schema.json`, copied from `~/dev/semantic-http-spec/source/_extra/0.1/`, and validate with `jsonschema`.
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** Commit: `problems: RFC 9457 problem details shared by both front ends`.

---

### Task 3: Representations and IRIs

**Files:**
- Create: `src/scoped_rbac/iris.py`
- Modify: `src/scoped_rbac/models.py`:
  - `Role.save` / `RoleAssignment.save` set `etag = uuid4().hex` and `modified_at = now()` on every save, so both front ends get fresh validators without serializer fields.
  - `Meta.ordering = ["pk"]`.
  - Add a migration, generated with the example project settings.
- Modify: `src/scoped_rbac/serializers.py`:
  - `RoleSerializer` and `RoleAssignmentSerializer` become `ModelSerializer`s emitting the canonical shapes below; drop the `HiddenField`s.
  - `role` and `user` become custom fields using `iris`.
- Modify: existing tests and helpers that read the old shapes (`helpers.role_link`, `helpers.user_link`, `scrudful_preconditions` (now `quote_etag(obj.etag)`), and the `results`/hyperlink assertions). Change only the representation they read, not what they check.
- Test: `tests/test_iris.py`, `tests/test_representations.py`

**Interfaces:**
- Canonical JSON (*plan's call*, the design leaves the shape to the builder). The same keys in the same order in both front ends:
  - Role: `{"url": <role IRI>, "rbac_context": str, "definition": object}`
  - RoleAssignment: `{"url": <assignment IRI>, "rbac_context": str, "user": <user IRI>, "role": <role IRI>}`
  - Writes accept the same keys minus `url`. PATCH accepts any subset.
- `iris.py`:
  - `user_iri(request, user) -> str` and `user_from_iri(request, iri: str) -> User | None`. They use the settings hooks, and the defaults are `urn:scoped-rbac:user:<pk>` and its parse.
  - `ROLE_DETAIL_URL_NAMES: set[str]`, which each front end adds its role-detail URL name to (DRF `"role-detail"`, ninja `"scoped-rbac-role-detail"`).
  - `role_from_iri(request, iri: str) -> Role | None`. The scheme and host must equal `request.get_host()`'s; the path is `resolve()`d, and `match.url_name` must be in `ROLE_DETAIL_URL_NAMES`. Otherwise it returns `None`, and callers turn `None` into a field error `{"role": ["Not a role of this API."]}`.
  - `absolute(request, path: str) -> str`, which is `request.build_absolute_uri(path)`.

- [ ] **Step 1: Write failing tests:**
  - `test_default_user_iri_round_trip`
  - `test_user_iri_hook` (settings override)
  - `test_role_iri_from_other_mount_or_host`: in task 3, only the DRF mount exists. Assert that a DRF URL is accepted, a foreign host is `None`, and a non-role URL is `None`. Task 7 extends it to the ninja mount.
  - `test_role_representation`
  - `test_role_assignment_representation`
  - `test_role_assignment_accepts_iris`
  - `test_role_assignment_rejects_bad_role_iri_with_400`
  - `test_save_refreshes_etag_and_modified_at`
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement**, generate the migration, and fix the representation-reading tests.
- [ ] **Step 4:** `uv run pytest -q`, which includes `test_migrations.py`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Changed** (breaking): the new Role/RoleAssignment shapes, IRIs, and the `USER_IRI`/`USER_FROM_IRI` settings. Commit: `Canonical Role/RoleAssignment representations with IRIs`.

---

### Task 4: Schemas, JSON-LD contexts and the semantic registry

**Files:**
- Create:
  - `src/scoped_rbac/semantic.py`
  - `src/scoped_rbac/semantic_urls.py` (plain Django views, no framework)
  - `src/scoped_rbac/semantic/` (package data): `rbac.Role.schema.json`, `rbac.Role.context.jsonld`, `rbac.RoleAssignment.schema.json`, `rbac.RoleAssignment.context.jsonld`, `rbac.Policy.schema.json`, `rbac.Policy.context.jsonld`, and list variants `rbac.Role.list.*`, `rbac.RoleAssignment.list.*` built with `scrudful.collection.collection_schema` / `collection_context`
- Create: `src/scoped_rbac/checks.py`, registered in `apps.py`
- Test: `tests/test_semantic.py`

**Interfaces:**
- `semantic.py`:
  - `register_schema(iri: str, schema: Mapping | Callable[[], Mapping], *, front_end: str | None = None) -> None`. With `front_end=None` it is explicit, and an explicit schema always wins.
  - `register_context(iri: str, context: Mapping | str) -> None`. A `str` is an absolute URL the adopter hosts, which is then linked instead of served.
  - `schema_for(iri) -> Mapping` and `context_for(iri) -> Mapping | str`.
  - `schema_link(request, iri) -> str` and `context_link(request, iri) -> str`. These are absolute URLs of `semantic_urls`' views (`scoped-rbac-schema` / `scoped-rbac-context`, with kwarg `iri`), or the registered context URL.
  - `link_options(iri: str) -> dict`, the `schema_link_or_func` / `context_link_or_func` kwargs for scrudful (callables of `(request, obj)` in ninja and `(view, request, …)` in DRF; provide `link_options(iri, front_end="drf"|"ninja")`).
  - `served_by: dict[str, set[str]]` (iri → front ends), filled by the front ends.
  - On import, it registers the shipped documents for `rbac.Role`, `rbac.RoleAssignment`, `rbac.Policy` and the list variants.
- `semantic_urls.urlpatterns`:
  - `schemas/<str:iri>.json` serves `application/schema+json`;
  - `contexts/<str:iri>.jsonld` serves `application/ld+json`;
  - both are 404 for unknown IRIs.
  - Adopters `include("scoped_rbac.semantic_urls")` once, whichever front ends they use.
- `checks.py`: system check `scoped_rbac.E001`, "resource `<iri>` is served by both DRF and ninja but has no explicitly registered schema". It reads `semantic.served_by` after forcing URLconf import (`get_resolver().url_patterns`).
- Contexts (*plan's call*): Role and RoleAssignment contexts map `url` → `@id`, `role` and `user` → `{"@type": "@id"}`, `definition` → `{"@type": "@json"}`, `rbac_context` → `https://w3id.org/scoped-rbac/0.1#rbacContext`, and `@type` per resource IRI (`rbac.Role` → `https://w3id.org/scoped-rbac/0.1#Role`). The vocabulary base `https://w3id.org/scoped-rbac/0.1#` is a placeholder the owner can change in one constant, `semantic.VOCABULARY`.

- [ ] **Step 1: Write failing tests:**
  - `test_shipped_schemas_are_valid_json_schema` (`jsonschema.Draft202012Validator.check_schema`)
  - `test_role_representation_validates_against_shipped_schema` (task 3's canonical JSON)
  - `test_policy_to_json_validates_against_shipped_schema`: several `build_policy` outputs, including the `tests/conformance/fixtures` cases, through `RootPolicy.to_json`.
  - `test_contexts_are_valid_json_ld`: a structural check: top-level `@context`, every term maps to an IRI or term definition.
  - `test_schema_and_context_views_serve_media_types`
  - `test_unknown_iri_is_404`
  - `test_explicit_schema_wins_over_generated`
  - `test_check_e001_when_served_by_both_without_schema`
  - `test_registered_context_url_is_linked_not_served`
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement.** Mount `semantic_urls` in `tests/urls.py` under `api/semantic/`.
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Added**. Commit: `Semantic registry, shipped schemas and JSON-LD contexts`.

---

### Task 5: DRF front end on scrudful 0.6

**Files:**
- Modify: `src/scoped_rbac/rest.py`:
  - `AccessControlledModelViewSet` becomes scrudful-enabled by default:
    - `__init_subclass__` applies `scrudful_viewset` and builds a `Meta` with `object_validators=True`;
    - `etag_func` / `last_modified_func` read the model's `etag` / `modified_at` when they exist, and can be overridden on the subclass's own `Meta`;
    - `href_func` / `location_func` use the detail route;
    - `error=problems.problem_entity()` and `error_body_func=problems.conditional_problem`;
    - the schema/context Links come from `semantic.link_options(self.resource_type_iri, front_end="drf")`;
    - `pagination_class = ScrudfulPagination`.
  - `RoleViewSet` / `RoleAssignmentViewSet` lose their unscoped `Meta` callbacks (#14).
  - **Amendments from plans 1 and 2 (binding):**
    - The plan 1 CHANGELOG entry "404 for every method" must be true for the Role and RoleAssignment viewsets **including conditional requests**: hidden and missing objects give byte-identical responses for GET/HEAD with `If-None-Match`/`If-Modified-Since` and for PUT/PATCH/DELETE with `If-Match`. Add a test for each.
    - Plan 1 kept retrieve out of `defers_to_object_checks` (Ruling 8) because validators ran before `get_object()`. With `object_validators` they no longer do. Leave retrieve not deferring anyway, for parity with ninja's `authorized_object` (task 6).
    - With object_validators, `get_object()` must keep plan 1's bare-`Http404` normalization.
    - DRF answers 400 for a bad `page`/`page_size` (scrudful 0.6 `ScrudfulPagination` raises `ValidationError`) while ninja answers 422. The uniform error handling must give both 400 `validation_problem` with the same `errors` keys and canonical messages. Add a contract test.
    - scrudful 0.6 detail: `error_body_func` must return a `dict` and must be sync. `creates=True` / `location_func` need `object_validators`. A `many=True` create gets no 201 validators or Location.
  - `UserRbacPolicyView` gets the policy schema/context Links.
  - `exception_handler(exc, context)` is the scoped-rbac DRF handler. It calls `scrudful.rest_framework.exception_handler` for Links, then, when `problems.uniform_errors("drf")`, rewrites the body to problem details:
    - `ValidationError` → `validation_problem`, with DRF's `non_field_errors` mapped to `""` and each `ErrorDetail` to `(drf_error_code(d.code), None)`, so the canonical wording is used. scoped-rbac's own field errors, marked with the code `scoped_rbac_invalid` when raised, pass their message instead;
    - `NotAuthenticated` / `AuthenticationFailed` → 401, `not_authenticated`;
    - `PermissionDenied` → 403;
    - `NotFound` / `Http404` → 404;
    - `MethodNotAllowed` → 405;
    - `ParseError` → 400, `parse_error`.
    - It sets `Content-Type: application/problem+json`.
    - It carries `functools.wraps(scrudful's handler)` so OPTIONS describes the 400.
  - `AccessControlledModelViewSet.perform_create` / `perform_update`: on `access.AccessError`, raise the DRF equivalent with the same `code`.
- Modify: `src/scoped_rbac/permissions.py`. `IsAuthorized.has_permission` returns `True` for `OPTIONS`.
- Modify: `src/scoped_rbac/urls.py` (adds `ROLE_DETAIL_URL_NAMES`), `tests/conftest.py` (`REST_FRAMEWORK["EXCEPTION_HANDLER"] = "scoped_rbac.rest.exception_handler"`), example settings.
- Create: `tests/semantic/__init__.py`, `tests/semantic/exchanges.py` (the shared exchange helper), `tests/semantic/test_contract.py` (parametrized over `front_end`, with `["drf"]` only for now)
- Modify: existing tests that encode replaced behaviour:
  - writes now need `If-Match` (use `helpers.scrudful_preconditions`), otherwise 428;
  - error bodies are problem+json (`assert_permission_denied` / `assert_reserved_context_rejected` read `response.json()["code"]`);
  - lists use the envelope (`content`, not `results`).

**Interfaces:**
- `tests/semantic/exchanges.py`:
  - `MOUNTS = {"drf": "/drf/", "ninja": "/ninja/"}`
  - `@dataclass class Exchange(status: int, headers: dict[str, str], body: Any)`
  - `call(front_end, user, method, path, *, json=None, headers=None) -> Exchange`. It uses Django's test `Client` with `force_login`, prefixes `MOUNTS[front_end] + "scoped-rbac/"` for scoped-rbac paths, or `MOUNTS[front_end] + "example/"` for the worked example, and normalizes:
    - the mount prefix becomes `{mount}`, in bodies and headers;
    - only `ETag`, `Last-Modified`, `Link`, `Location`, `Allow` and `Content-Type` are kept;
    - `Link` values are split and sorted;
    - validation `errors` entries are compared whole (code and message).
- The test URLconf gains `path("drf/", include(...DRF router + scoped_rbac.urls...))`. Existing `/api/...` paths stay for the existing tests.

- [ ] **Step 1: Write failing contract tests** in `tests/semantic/test_contract.py`, each parametrized with `front_end` in `["drf"]`:
  - `test_item_get_sends_validators_and_links` (ETag, Last-Modified, schema + context Links pointing at `semantic_urls`)
  - `test_conditional_get_304`
  - `test_put_without_precondition_428_problem`
  - `test_put_stale_if_match_412_problem`
  - `test_create_201_location_validators_links`
  - `test_list_envelope_filtered_and_paged`
  - `test_options_public_lists_methods_problem_free` (anonymous OPTIONS → 200 HTTP Schema Resource)
  - `test_hidden_is_404_problem`, `test_visible_not_permitted_is_403_problem`
  - `test_validation_error_400_problem_with_errors`
  - `test_unauthenticated_401_problem`
  - `test_method_not_allowed_405_problem`
  - `test_reserved_context_400_problem`
  - `test_policy_endpoint_links`
  - `test_etag_not_computed_before_authorization` (#14: hidden pk with `If-None-Match` → 404, no ETag)
- [ ] **Step 2:** `uv run pytest --no-cov tests/semantic -q`. Expect FAIL.
- [ ] **Step 3: Implement.** Then run the whole suite and update only the existing tests that encode replaced behaviour (listed above).
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Changed** (breaking): Semantic HTTP 0.1 Links and OPTIONS body, conditional writes required (428), list envelope, problem+json errors, public OPTIONS, `EXCEPTION_HANDLER` setting. **Fixed**: #14. Commit: `DRF front end on scrudful 0.6: Semantic HTTP 0.1, problem details (#14)`.

---

### Task 6: ninja building blocks

**Files:**
- Modify: `src/scoped_rbac/access.py`. Add `recheck_saved(request, permission: Permission, obj, contexts: Sequence[str], new_rbac_context: str | None) -> None`. It raises `AccessDenied` unless `may_act_on(...)`, and, when `new_rbac_context` is set, also unless `may_act_in(request, permission, new_rbac_context, obj)`. This is the core equivalent of `check_post_save_permissions` for a single RBAC permission.
- **Amendment from plan 1's final review (controller Ruling 12, binding):** the order of checks lives in the core, and both front ends call it. Add to `access.py`, and refactor the DRF classes (`IsAuthorized.has_permission`, `RbacFilter`, `AccessControlledAPIView.check_object_permissions`/`get_object`) to call the same helpers with no behaviour change (the existing suite stays green):
  - `authorize_request(request, permission, contexts, resource=None, *, list_request: bool) -> None`. It is the request-level gate. It raises `AccessDenied` unless `may_request(..., allow_undetermined=list_request)`. That is DRF's `has_permission`, including the plan 1 rule that a conditional grant passes the gate only for a list whose objects are filtered per object.
  - `authorized_list(request, queryset, permission) -> QuerySet`, which is `authorize_request(..., [SOME_CONTEXT], list_request=True)` then `filter_authorized`.
  - `authorized_object(request, permission, load: Callable[[], Model | None], contexts_for) -> Model`:
    1. `authorize_request(..., [SOME_CONTEXT], list_request=False)` (POST/PUT pass the body contexts and resource instead, as `has_permission` does);
    2. `load()`, which raises `ObjectNotFound` when the object is missing;
    3. `check_object_access(...)`.

    A user with no grant of the method anywhere therefore gets 403 before any lookup in both front ends. A conditional-only grantee gets 403 on detail requests (plan 1 Ruling 8).
  - Detail lookups use plan 1's `scope_by_context` (context-only, no per-row CEL), never `filter_authorized`.
  - The ninja blocks below are thin wrappers over these. `rbac_load` builds a `load` from the queryset/lookup and returns `authorized_object(...)`, and `authorized_list` delegates.
  - SaveCheck framework-free tests (load-bearing for ninja; from plan 1's review): default `check_reserved` raising `ReservedContext` with rollback; `PrimaryKeyChanged` on an update; `recheck` receiving the new context or `None`.
- Create: `src/scoped_rbac/ninja/__init__.py` (re-exports) and `src/scoped_rbac/ninja/blocks.py`
- Test: `tests/test_ninja_blocks.py`, plus `test_ninja_imports_without_drf` in `tests/test_packaging.py`

**Interfaces** (all in `scoped_rbac.ninja`):
- `resolve_user(request) -> None`:
  - if `SCOPED_RBAC["NINJA_USER"]` is set (a dotted path or callable `(request) -> User`), set `request.user` to its result;
  - else, if `request.auth` is an `AbstractBaseUser`, set `request.user = request.auth`;
  - otherwise leave `request.user` (Django's middleware) alone.
  - Every block below calls it first.
- `rbac_load(model, iri: str, *, contexts_for=access.object_contexts, queryset=None, lookup: str = "pk") -> Callable[..., Model]`. It returns a scrudful `load` callable `(request, **params)` that:
  - fetches `queryset or model._base_manager`'s row by `lookup=params[lookup]`, raising `access.ObjectNotFound` if it is missing;
  - then calls `access.check_object_access(request, Permission(access.action_iri_for(request.method), iri), obj, contexts_for(obj))`.
- `authorized_list(request, queryset, iri: str) -> QuerySet`:
  - it checks `access.may_request(request, Permission(action, f"{iri}/list"), [SOME_CONTEXT])`, raising `AccessDenied` if denied;
  - then it returns `access.filter_authorized(queryset, access.policy_for(request), Permission("http.GET", f"{iri}/list"))`.
- `authorize_write(request, iri: str, contexts: Sequence[str], resource=None) -> None` raises `AccessDenied` unless `access.may_request(...)`. Contexts come from the body, as `IsAuthorized.contexts_from` does.
- `save_checked(request, iri: str, *, instance: Model | None, save: Callable[[], Model], contexts_for=access.object_contexts, written_contexts=None, queryset=None) -> Model`. It runs `access.SaveCheck`'s `create` (instance `None`) or `update`, with `recheck = lambda obj, ctx: access.recheck_saved(request, Permission(action, iri), obj, contexts_for(obj), ctx)` and `db = router.db_for_write(type)`.
- `install_error_handlers(api: NinjaAPI) -> None`. It registers handlers for:
  - `access.AccessError` → `problems.from_access_error`;
  - `ninja.errors.ValidationError` → 400 `validation_problem`, mapping each `loc` to a dotted path: drop the leading `"body"` and the payload parameter name, or the leading `"query"` / `"path"`. Each error becomes `(pydantic_error_code(e), None)`, which uses the canonical wording;
  - a body that isn't JSON (whichever exception, or `HttpError(400)`, ninja 1.x raises for it) → 400 `parse_error`;
  - `ninja.errors.AuthenticationError` → 401;
  - `ninja.errors.HttpError` → `problem(status, code=…)` (404 `not_found`, 405 `method_not_allowed`, else `"error"`);
  - `django.http.Http404` → 404.
  - Each response is `application/problem+json`.
  - Then it calls `scrudful.ninja.add_error_links(api, problems.problem_entity())`.
  - When `problems.uniform_errors("ninja")` is false, it registers only the `AccessError` handler, mapping to ninja's native `{"detail": message}` with the same statuses.

- [ ] **Step 1: Write failing tests.** Use a small test `NinjaAPI` with `ScrudfulRouter`s defined in the test module, over `ExampleAccessControlledModel`, mounted through `pytest.mark.urls`:
  - `test_ninja_imports_without_drf`
  - `test_rbac_load_hidden_404_visible_403_allowed_returns_obj`
  - `test_rbac_load_missing_404`
  - `test_no_grant_anywhere_is_403_before_lookup` (existing and missing pk give the same 403)
  - `test_conditional_only_grantee_detail_is_403_list_is_filtered`
  - `test_saved_check_defaults_framework_free` (reserved → rollback; primary key changed; recheck ctx/None)
  - `test_authorized_list_filters_per_permission`, `test_authorized_list_denied_without_list_grant`
  - `test_authorize_write_uses_body_contexts`
  - `test_save_checked_rolls_back_on_forbidden_destination` (row unchanged, 403)
  - `test_save_checked_rejects_reserved_context` (400 `reserved_rbac_context`)
  - `test_resolve_user_from_auth`, `test_resolve_user_hook`
  - `test_error_handlers_validation_400_with_dotted_fields`
  - `test_error_handlers_opt_out_native`
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Added**: the `scoped_rbac.ninja` building blocks and the `NINJA_USER` setting. Commit: `ninja building blocks over the access core`.

---

### Task 7: `crud_router` and scoped-rbac's own ninja endpoints

**Files:**
- Create: `src/scoped_rbac/ninja/crud.py`, `src/scoped_rbac/ninja/schemas.py` (pydantic `RoleIn`/`RolePatch`/`RoleOut`, `RoleAssignmentIn`/`Patch`/`Out`), `src/scoped_rbac/ninja/api.py`
- Modify: `tests/urls.py` (mount a `NinjaAPI` at `ninja/`, with `scoped_rbac.ninja.api.router()` at `scoped-rbac/` and the worked example at `example/`)
- Modify: `tests/semantic/test_contract.py`. The `front_end` parameter becomes `["drf", "ninja"]`.
- Modify: `tests/test_iris.py` (`test_role_iri_from_other_mount_or_host` covers the ninja mount)
- Test: `tests/test_ninja_crud.py`

**Interfaces:**
- `crud_router(*, model, iri: str, schema_in, schema_out, schema_patch=None, contexts_for=access.object_contexts, contexts_from=None, queryset=None, url_name: str, etag_func=None, last_modified_func=None, schema: Mapping | None = None) -> ScrudfulRouter`. It declares:
  - `GET`/`HEAD ""` with `scrudful_list(href_func=…, page_size=100, max_page_size=1000, error=problem_entity, error_body_func=conditional_problem, **link options)`, whose handler returns `authorized_list(...)`;
  - `POST ""` with `scrudful_create(location_func=…, …)`. The handler calls `authorize_write` with `contexts_from(payload)` (default `[payload.rbac_context]`), then `save_checked(instance=None, …)`.
  - `GET`/`HEAD`, `PUT`, `PATCH`, `DELETE "/{pk}"` with `@scrudful(load=rbac_load(...), …)`. PUT and PATCH additionally `authorize_write` the destination contexts from the body (as DRF's `has_permission` does for PUT), then `save_checked(instance=obj, …)`. DELETE checks nothing extra.
  - The detail operation is named `url_name`, and `iris.ROLE_DETAIL_URL_NAMES` gets `"scoped-rbac-role-detail"`.
  - The validators default to the model's `etag` / `modified_at`.
  - It records `semantic.served_by[iri].add("ninja")` and `register_schema(iri, schema_out.model_json_schema, front_end="ninja")` unless `schema` is given.
  - The DRF side records `served_by[iri].add("drf")` in `AccessControlledModelViewSet.as_view` (task 5's `__init_subclass__` may do it instead), and registers a generated schema from the serializer through `rest_framework.schemas.openapi.AutoSchema().map_serializer`.
- `api.router() -> ScrudfulRouter`: roles and role-assignments through `crud_router` with the shipped schemas, plus `GET`/`HEAD "/user-rbac-policy/"`, which returns `policy_for(request).to_json()` with the policy Links.
- Adopter worked example (tests): `ExampleAccessControlledModel` served by both front ends, with an explicit schema (task 4's E001).

- [ ] **Step 1: Write failing tests:**
  - `tests/test_ninja_crud.py`: one test per operation, plus `test_crud_router_registers_served_by_and_schema`.
  - Turn on `ninja` in the contract suite.
  - `test_validation_error_parity`: send the same invalid body (`{"definition": "x"}`) and compare the `errors` of both front ends.
  - `test_put_into_write_only_context_returns_200_in_both`.
- [ ] **Step 2:** `uv run pytest --no-cov tests/test_ninja_crud.py tests/semantic -q`. Expect FAIL (ninja params).
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass, with every contract test passing for both front ends.
- [ ] **Step 5:** CHANGELOG **Added**: `scoped_rbac.ninja.crud_router` and `scoped_rbac.ninja.api.router`. Commit: `ninja front end: crud_router and scoped-rbac's endpoints`.

---

### Task 8: Parity suite, both front ends compared, and both mounted at once

**Files:**
- Create: `tests/semantic/corpus.py`, `tests/semantic/test_parity.py`

**Interfaces:**
- `corpus.py`:
  - `CASES: list[Case]`, where `Case(id: str, setup: Callable[[User], dict], method: str, path: str, json=None, headers: Callable[[dict], dict] | None = None)`.
  - `setup` creates rows and grants and returns names used to build `path` and `headers` (for example, the current ETag).
  - Each case runs on fresh data per front end, with `transaction` isolation through `django_db`.
- Required cases, one per contract row and fixed rule, at least:
  - item GET; 304; 412; 428; 400 malformed `If-Match`; create 201; PUT; PATCH; DELETE 204;
  - list page 1 and `conditional-list-page-2`; list HEAD; OPTIONS item and list (anonymous);
  - hidden 404 for each method; visible 403; write-only PATCH 200;
  - move to a forbidden context 403 with rollback; reserved context 400; primary key change 400;
  - validation 400; unauthenticated 401; 405; policy GET;
  - #13 is DRF-only (a non-RBAC DRF view), so it is excluded from the corpus and covered by plan 1.

- [ ] **Step 1: Write the failing parity tests:**
  - `test_same_response_from_both[<case id>]`: run the case on `drf` and on `ninja` and assert the two `Exchange`s are equal.
  - `test_both_mounted_share_state`: create through DRF, GET through ninja with the DRF `ETag` in `If-None-Match` → 304; PATCH through ninja with that ETag → 200.
  - `test_role_iri_accepted_across_mounts`: a role assignment POSTed to ninja with the DRF role IRI.
- [ ] **Step 2:** `uv run pytest --no-cov tests/semantic/test_parity.py -q`. Expect the differences to show as failures.
- [ ] **Step 3: Fix each difference at its source,** never in the comparison. Only the Global Constraints' normalization is allowed. If a difference comes from scrudful itself, stop and report it (it needs a scrudful patch release) rather than working around it here.
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** Commit: `Parity suite: DRF and ninja compared on every contract case`.

---

### Task 9: Opt-out of uniform errors

**Files:**
- Modify: `src/scoped_rbac/rest.py` (`exception_handler` returns scrudful's or DRF's native response when off), `src/scoped_rbac/ninja/blocks.py` (task 6 already branches; verify it), `tests/semantic/exchanges.py`
- Test: `tests/semantic/test_opt_out.py`

**Interfaces:**
- When `uniform_errors(front_end)` is false:
  - that front end's error **bodies and media types** are native: DRF's `{"detail": ...}` / field dict, ninja's `{"detail": ...}`, and scrudful's `{"detail": ...}` for 400/412/428, because `error_body_func` is not passed;
  - **statuses stay as decided** (403/404 rule, 401) except validation: DRF 400, ninja 422 (native);
  - Links, validators and OPTIONS are unchanged.
- `exchanges.call` gains `compare_errors: bool`, so the parity suite skips error-body comparison for an opted-out front end.

- [ ] **Step 1: Write failing tests:**
  - `test_uniform_errors_off_drf_native_bodies`, `test_uniform_errors_off_ninja_native_bodies`
  - `test_uniform_errors_opt_out_per_front_end` (the dict form: one off, one on)
  - `test_opt_out_keeps_links_and_validators`
- [ ] **Step 2:** Run. Expect FAIL.
- [ ] **Step 3: Implement.** `error_body_func`, the problem error entity and the handlers are applied only when on.
- [ ] **Step 4:** `uv run pytest -q`. Expect all pass.
- [ ] **Step 5:** CHANGELOG **Added**: the `UNIFORM_ERRORS` setting. Commit: `UNIFORM_ERRORS opt-out per front end`.

---

### Task 10: Docs, example project, release

**Files:**
- Rewrite: `docs/resource_envelope.rst`, `docs/paging.rst`, `docs/roles_collection.rst`, `docs/role_assignments_collection.rst`, `docs/role.rst`, `docs/role_assignment.rst` (0.1 shapes: Links, envelope, problem details, IRIs)
- Create: `docs/drf.rst`, `docs/ninja.rst` (parallel guides, each with the worked `Project` adopter example and every hook: IRI, context, validators, schema, `contexts_from`/`contexts_for`, error entity, user resolver, `UNIFORM_ERRORS`), `docs/semantic_http.rst` (the shared contract table from the design, section 6, plus how to add a `handler404`/`handler500` limited to the API prefix for site-wide problem+json, which this release doesn't install)
- Modify: `docs/index.rst` toctree, `README.rst`, `CLAUDE.md` (architecture: `access`, `problems`, `iris`, `semantic`, `ninja`; the new commands, if any)
- Modify: `examples/scoped_rbac_example/` (mount DRF and ninja, `semantic_urls`, `EXCEPTION_HANDLER`, `AllowAny` on non-RBAC views)
- Modify: `CHANGELOG.rst`, `pyproject.toml`/`uv.lock` (version)

- [ ] **Step 1:** `uv run --group docs make -C docs html`. Expect the build to succeed with no new warnings (use the `build-docs` skill).
- [ ] **Step 2:** `cd examples && uv run python manage.py check && uv run python manage.py migrate --run-syncdb` with a throwaway SQLite database. Expect no errors and no `scoped_rbac.E001`.
- [ ] **Step 3: Release prep** with the `release` skill:
  - This is breaking, so `uv version --bump minor` (0.10.x → 0.11.0; CI publishes 0.11.1).
  - Move `Unreleased` under the version heading, with a short summary paragraph naming the design document.
  - `uv run pytest`, `uv run ruff check`, `uv run ruff format --check`, `uv lock --check`, then `uv build` (inspect `dist/`, delete it). Check that the wheel contains `scoped_rbac/semantic/*.json*` and `scoped_rbac/ninja/`.
- [ ] **Step 4:** Commit `0.11: Semantic HTTP 0.1 DRF and django-ninja front ends`. Push the branch and open the MR to `master`. **Ask the owner before pushing, and merge only with their approval.** The merge publishes the release. After the merge, ask before closing #5, #13 and #14 on GitLab.
